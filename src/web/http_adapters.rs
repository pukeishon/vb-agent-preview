//! Built-in HTTP service connectors (`http:searxng`, `http:firecrawl`,
//! `http:crawl4ai`, `http:jina`) using operator-supplied URLs/env ONLY (REV1 §2.1–§2.2, W2).
//!
//! Security invariants enforced here:
//! - Zero hardcoded cloud URLs or undeclared fallback endpoints.
//! - Adapter endpoints themselves are validated (http/https, no userinfo,
//!   unconditional IMDS floor) AND checked against `WebPolicy` allow/deny
//!   rules (`check_fetch_origin`) before dispatch while allowing local/Docker
//!   loopback/bridge hosts when admitted by policy.
//! - Every external extractor call validates the target `requested_url` BEFORE
//!   dispatch AND re-validates the returned post-redirect `final_url` through
//!   W1's SSRF/IMDS/deny/allow policy (`validate_and_pin_hop`) BEFORE accepting
//!   any extracted body (discarding content on violation).
//! - Origin HTTP errors (e.g. Firecrawl reporting target `statusCode: 404` or
//!   `403` / `is_origin_error: true`) return `BackendFailure::OriginError` and
//!   never fail over to `builtin:http`.

use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::Url;
use serde_json::{json, Value};

use crate::types::CancellationToken;
use crate::web::chain::BackendFailure;
use crate::web::extract::{ExtractedDocument, ExtractionStatus, OutputFormat};
use crate::web::fetch::{await_with_cancel, FetchOutcome, FinalUrlVerification};
use crate::web::guard::{validate_adapter_endpoint, validate_and_pin_hop, DnsResolver, GuardError};
use crate::web::policy::{
    EgressMode, WebPolicy, HTTP_CRAWL4AI_BACKEND, HTTP_FIRECRAWL_BACKEND, HTTP_JINA_BACKEND,
    HTTP_SEARXNG_BACKEND,
};
use crate::web::search::{parse_retry_after_ms, SearchHit, SearchRecency};

const ADAPTER_USER_AGENT: &str = "vb-agent/0.2";
const MAX_ADAPTER_JSON_BYTES: usize = 8 * 1024 * 1024; // 8 MiB response ceiling

fn read_optional_api_key(policy: &WebPolicy, backend: &str) -> Option<String> {
    let env_name = policy.adapter_api_key_env(backend)?;
    std::env::var(env_name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn build_adapter_client(
    api_key: Option<&str>,
    remaining: Duration,
) -> Result<reqwest::Client, BackendFailure> {
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(ADAPTER_USER_AGENT));
    headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
    if let Some(key) = api_key {
        let auth = format!("Bearer {}", key);
        if let Ok(hv) = HeaderValue::from_str(&auth) {
            headers.insert(AUTHORIZATION, hv);
        }
    }
    reqwest::Client::builder()
        .redirect(RedirectPolicy::none())
        .no_proxy()
        .default_headers(headers)
        .connect_timeout(remaining.min(Duration::from_secs(10)))
        .timeout(remaining)
        .build()
        .map_err(|e| BackendFailure::Transport(format!("failed to build adapter HTTP client: {}", e)))
}

async fn read_bounded_body(
    resp: &mut reqwest::Response,
    max_bytes: usize,
    cancel: &CancellationToken,
    deadline: Instant,
    backend: &str,
) -> Result<Vec<u8>, BackendFailure> {
    let mut body = Vec::new();
    loop {
        if cancel.is_cancelled() {
            return Err(BackendFailure::Cancelled(
                "WEB_CANCELLED: adapter read cancelled".into(),
            ));
        }
        let chunk = await_with_cancel(resp.chunk(), cancel, deadline)
            .await
            .map_err(|msg| {
                if msg.contains("WEB_CANCELLED") {
                    BackendFailure::Cancelled(msg)
                } else {
                    BackendFailure::Timeout(format!("{} timed out reading body: {}", backend, msg))
                }
            })?
            .map_err(|e| {
                if e.is_timeout() {
                    BackendFailure::Timeout(format!("{} body read timed out: {}", backend, e))
                } else {
                    BackendFailure::Transport(format!("{} body read error: {}", backend, e))
                }
            })?;
        let Some(bytes) = chunk else {
            break;
        };
        if body.len().saturating_add(bytes.len()) > max_bytes {
            return Err(BackendFailure::ProviderUnavailable(format!(
                "{} response exceeded {} byte cap",
                backend, max_bytes
            )));
        }
        body.extend_from_slice(&bytes);
    }
    Ok(body)
}

fn map_provider_http_error(
    backend: &str,
    status: u16,
    headers: &HeaderMap,
    body_preview: &str,
) -> BackendFailure {
    let snippet = body_preview.trim();
    let suffix = if snippet.is_empty() {
        String::new()
    } else {
        format!(": {}", &snippet[..snippet.len().min(200)])
    };
    match status {
        429 => BackendFailure::RateLimited {
            message: format!("{} rate limited (HTTP 429){}", backend, suffix),
            challenge_detected: false,
            retry_after_ms: parse_retry_after_ms(headers),
        },
        401 | 402 | 403 => BackendFailure::ProviderAuth(format!(
            "{} rejected credentials/quota (HTTP {}){}",
            backend, status, suffix
        )),
        500..=599 => BackendFailure::ProviderUnavailable(format!(
            "{} server error (HTTP {}){}",
            backend, status, suffix
        )),
        _ => BackendFailure::ProviderUnavailable(format!(
            "{} unexpected HTTP {}{}",
            backend, status, suffix
        )),
    }
}

// ===========================================================================
// Search Adapters: http:searxng, http:firecrawl, http:jina
// ===========================================================================

/// Search via operator-configured `http:searxng` (`/search?format=json`).
/// Sorts hits by descending `score` (ties preserve upstream order) and emits
/// `EmptyWithUnresponsiveEngines` when `results` is empty while
/// `unresponsive_engines` is non-empty.
pub async fn search_searxng(
    query: &str,
    limit: usize,
    recency: Option<SearchRecency>,
    policy: &WebPolicy,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<Vec<SearchHit>, BackendFailure> {
    let base_raw = policy
        .adapter_url(HTTP_SEARXNG_BACKEND, true)
        .ok_or_else(|| {
            BackendFailure::ProviderUnavailable(
                "http:searxng endpoint URL is not configured".into(),
            )
        })?;
    let mut url = validate_adapter_endpoint(HTTP_SEARXNG_BACKEND, base_raw)
        .map_err(BackendFailure::ProviderUnavailable)?;
    policy
        .check_fetch_origin(&url)
        .map_err(|m| BackendFailure::Guard(GuardError::PolicyDenied(m)))?;
    let path = url.path().trim_end_matches('/');
    let search_path = if path.ends_with("/search") {
        path.to_string()
    } else {
        format!("{}/search", path)
    };
    url.set_path(&search_path);
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("q", query);
        qp.append_pair("format", "json");
        qp.append_pair("pageno", "1");
        if let Some(rec) = recency {
            qp.append_pair("time_range", rec.searxng_time_range());
        }
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(BackendFailure::Timeout(
            "http:searxng deadline exceeded".into(),
        ));
    }
    let api_key = read_optional_api_key(policy, HTTP_SEARXNG_BACKEND);
    let client = build_adapter_client(api_key.as_deref(), remaining)?;

    let mut resp = await_with_cancel(client.get(url).send(), cancel, deadline)
        .await
        .map_err(|msg| {
            if msg.contains("WEB_CANCELLED") {
                BackendFailure::Cancelled(msg)
            } else {
                BackendFailure::Timeout(format!("http:searxng timed out: {}", msg))
            }
        })?
        .map_err(|e| {
            if e.is_timeout() {
                BackendFailure::Timeout(format!("http:searxng request timed out: {}", e))
            } else {
                BackendFailure::Transport(format!("http:searxng transport error: {}", e))
            }
        })?;

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = read_bounded_body(
        &mut resp,
        MAX_ADAPTER_JSON_BYTES,
        cancel,
        deadline,
        HTTP_SEARXNG_BACKEND,
    )
    .await?;
    let text = String::from_utf8_lossy(&body);
    if status != 200 {
        return Err(map_provider_http_error(
            HTTP_SEARXNG_BACKEND,
            status,
            &headers,
            &text,
        ));
    }

    let json: Value = serde_json::from_slice(&body).map_err(|e| {
        BackendFailure::ProviderUnavailable(format!("http:searxng invalid JSON response: {}", e))
    })?;
    parse_searxng_json(&json, limit)
}

pub fn parse_searxng_json(json: &Value, limit: usize) -> Result<Vec<SearchHit>, BackendFailure> {
    let unresponsive = json
        .get("unresponsive_engines")
        .and_then(Value::as_array)
        .map(|a| !a.is_empty())
        .unwrap_or(false);

    let Some(raw_results) = json.get("results").and_then(Value::as_array) else {
        if unresponsive {
            return Err(BackendFailure::EmptyWithUnresponsiveEngines(
                "http:searxng returned no results array with unresponsive upstream engines".into(),
            ));
        }
        return Err(BackendFailure::ProviderUnavailable(
            "http:searxng malformed JSON response: missing \"results\" array".into(),
        ));
    };

    let mut scored: Vec<(f64, usize, SearchHit)> = Vec::new();
    for (idx, item) in raw_results.iter().enumerate() {
        let Some(url) = item.get("url").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        let Ok(parsed) = Url::parse(url) else {
            continue;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            continue;
        }
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let snippet = item
            .get("content")
            .or_else(|| item.get("snippet"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let published_at = item
            .get("publishedDate")
            .or_else(|| item.get("published_at"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let score = item
            .get("score")
            .and_then(Value::as_f64)
            .filter(|s| s.is_finite())
            .unwrap_or(0.0);
        scored.push((
            score,
            idx,
            SearchHit {
                title: if title.is_empty() {
                    parsed.to_string()
                } else {
                    title
                },
                url: parsed.to_string(),
                snippet,
                published_at,
            },
        ));
    }

    if scored.is_empty() {
        if unresponsive {
            return Err(BackendFailure::EmptyWithUnresponsiveEngines(
                "http:searxng returned 0 hits with unresponsive upstream engines".into(),
            ));
        }
        return Ok(Vec::new());
    }

    // Deterministic descending score sort; preserve original order on ties.
    scored.sort_by(|a, b| {
        b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1))
    });
    Ok(scored.into_iter().take(limit).map(|(_, _, h)| h).collect())
}

/// Search via operator-configured `http:firecrawl` (`POST /v2/search`).
pub async fn search_firecrawl(
    query: &str,
    limit: usize,
    recency: Option<SearchRecency>,
    policy: &WebPolicy,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<Vec<SearchHit>, BackendFailure> {
    let base_raw = policy
        .adapter_url(HTTP_FIRECRAWL_BACKEND, true)
        .ok_or_else(|| {
            BackendFailure::ProviderUnavailable(
                "http:firecrawl endpoint URL is not configured".into(),
            )
        })?;
    let mut url = validate_adapter_endpoint(HTTP_FIRECRAWL_BACKEND, base_raw)
        .map_err(BackendFailure::ProviderUnavailable)?;
    policy
        .check_fetch_origin(&url)
        .map_err(|m| BackendFailure::Guard(GuardError::PolicyDenied(m)))?;
    let path = url.path().trim_end_matches('/');
    let search_path = if path.ends_with("/search") {
        path.to_string()
    } else {
        format!("{}/v2/search", path)
    };
    url.set_path(&search_path);

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(BackendFailure::Timeout(
            "http:firecrawl search deadline exceeded".into(),
        ));
    }
    let api_key = read_optional_api_key(policy, HTTP_FIRECRAWL_BACKEND);
    let client = build_adapter_client(api_key.as_deref(), remaining)?;

    let mut payload = json!({
        "query": query,
        "limit": limit,
    });
    if let Some(rec) = recency {
        payload["tbs"] = json!(rec.firecrawl_tbs());
    }

    let req = client
        .post(url)
        .header(CONTENT_TYPE, "application/json")
        .json(&payload);
    let mut resp = await_with_cancel(req.send(), cancel, deadline)
        .await
        .map_err(|msg| {
            if msg.contains("WEB_CANCELLED") {
                BackendFailure::Cancelled(msg)
            } else {
                BackendFailure::Timeout(format!("http:firecrawl search timed out: {}", msg))
            }
        })?
        .map_err(|e| {
            if e.is_timeout() {
                BackendFailure::Timeout(format!("http:firecrawl search timed out: {}", e))
            } else {
                BackendFailure::Transport(format!("http:firecrawl search transport error: {}", e))
            }
        })?;

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = read_bounded_body(
        &mut resp,
        MAX_ADAPTER_JSON_BYTES,
        cancel,
        deadline,
        HTTP_FIRECRAWL_BACKEND,
    )
    .await?;
    let text = String::from_utf8_lossy(&body);
    if status != 200 {
        return Err(map_provider_http_error(
            HTTP_FIRECRAWL_BACKEND,
            status,
            &headers,
            &text,
        ));
    }
    let json: Value = serde_json::from_slice(&body).map_err(|e| {
        BackendFailure::ProviderUnavailable(format!("http:firecrawl invalid JSON: {}", e))
    })?;

    // Accept both `{ data: [...] }` and `{ data: { web: [...] } }` v2 shapes.
    let items = json
        .get("data")
        .and_then(|d| d.as_array().or_else(|| d.get("web").and_then(Value::as_array)))
        .cloned()
        .unwrap_or_default();

    let mut hits = Vec::new();
    for item in items.into_iter().take(limit) {
        let Some(u) = item.get("url").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        let Ok(parsed) = Url::parse(u) else {
            continue;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            continue;
        }
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let snippet = item
            .get("description")
            .or_else(|| item.get("snippet"))
            .or_else(|| item.get("markdown"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let published_at = item
            .get("publishedDate")
            .or_else(|| item.get("published_at"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        hits.push(SearchHit {
            title: if title.is_empty() {
                parsed.to_string()
            } else {
                title
            },
            url: parsed.to_string(),
            snippet,
            published_at,
        });
    }
    Ok(hits)
}

/// Search via operator-configured `http:jina` (operator-supplied `JINA_SEARCH_URL`
/// or `JINA_API_URL` only — zero hardcoded cloud endpoint).
pub async fn search_jina(
    query: &str,
    limit: usize,
    policy: &WebPolicy,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<Vec<SearchHit>, BackendFailure> {
    let base_raw = policy
        .adapter_url(HTTP_JINA_BACKEND, true)
        .ok_or_else(|| {
            BackendFailure::ProviderUnavailable("http:jina search URL is not configured".into())
        })?;
    let mut url = validate_adapter_endpoint(HTTP_JINA_BACKEND, base_raw)
        .map_err(BackendFailure::ProviderUnavailable)?;
    policy
        .check_fetch_origin(&url)
        .map_err(|m| BackendFailure::Guard(GuardError::PolicyDenied(m)))?;
    {
        let mut qp = url.query_pairs_mut();
        qp.append_pair("q", query);
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(BackendFailure::Timeout(
            "http:jina search deadline exceeded".into(),
        ));
    }
    let api_key = read_optional_api_key(policy, HTTP_JINA_BACKEND);
    let client = build_adapter_client(api_key.as_deref(), remaining)?;

    let mut resp = await_with_cancel(client.get(url).send(), cancel, deadline)
        .await
        .map_err(|msg| {
            if msg.contains("WEB_CANCELLED") {
                BackendFailure::Cancelled(msg)
            } else {
                BackendFailure::Timeout(format!("http:jina search timed out: {}", msg))
            }
        })?
        .map_err(|e| {
            if e.is_timeout() {
                BackendFailure::Timeout(format!("http:jina search timed out: {}", e))
            } else {
                BackendFailure::Transport(format!("http:jina search transport error: {}", e))
            }
        })?;

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = read_bounded_body(
        &mut resp,
        MAX_ADAPTER_JSON_BYTES,
        cancel,
        deadline,
        HTTP_JINA_BACKEND,
    )
    .await?;
    let text = String::from_utf8_lossy(&body);
    if status != 200 {
        return Err(map_provider_http_error(
            HTTP_JINA_BACKEND,
            status,
            &headers,
            &text,
        ));
    }
    let json: Value = serde_json::from_slice(&body).map_err(|e| {
        BackendFailure::ProviderUnavailable(format!("http:jina invalid JSON: {}", e))
    })?;
    let items = json
        .get("data")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut hits = Vec::new();
    for item in items.into_iter().take(limit) {
        let Some(u) = item.get("url").and_then(Value::as_str).map(str::trim) else {
            continue;
        };
        let Ok(parsed) = Url::parse(u) else {
            continue;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            continue;
        }
        let title = item
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let snippet = item
            .get("description")
            .or_else(|| item.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        hits.push(SearchHit {
            title: if title.is_empty() {
                parsed.to_string()
            } else {
                title
            },
            url: parsed.to_string(),
            snippet,
            published_at: None,
        });
    }
    Ok(hits)
}

// ===========================================================================
// Extract Adapters: http:firecrawl, http:crawl4ai, http:jina
// ===========================================================================

/// Re-validate an external extractor's reported `final_url` through W1's full
/// SSRF/IMDS/deny/allow/secret policy BEFORE accepting any body. If denied,
/// body is discarded and a non-failover `BackendFailure::Guard` is returned.
fn revalidate_external_final_url(
    final_url: &str,
    policy: &WebPolicy,
    secret_envs: &[String],
    resolver: &dyn DnsResolver,
) -> Result<String, BackendFailure> {
    let hop = validate_and_pin_hop(final_url, policy, secret_envs, resolver)
        .map_err(BackendFailure::Guard)?;
    Ok(hop.wire_url.to_string())
}

/// Extract via operator-configured `http:firecrawl` (`POST /v2/scrape`).
#[allow(clippy::too_many_arguments)]
pub async fn extract_firecrawl(
    requested_url: &str,
    policy: &WebPolicy,
    secret_envs: &[String],
    resolver: &dyn DnsResolver,
    format: OutputFormat,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<FetchOutcome, BackendFailure> {
    // 1. Pre-dispatch host guard: never send denied/SSRF/secret URLs to external service.
    let pre_hop = validate_and_pin_hop(requested_url, policy, secret_envs, resolver)
        .map_err(BackendFailure::Guard)?;

    let base_raw = policy
        .adapter_url(HTTP_FIRECRAWL_BACKEND, false)
        .ok_or_else(|| {
            BackendFailure::ProviderUnavailable(
                "http:firecrawl endpoint URL is not configured".into(),
            )
        })?;
    let mut endpoint = validate_adapter_endpoint(HTTP_FIRECRAWL_BACKEND, base_raw)
        .map_err(BackendFailure::ProviderUnavailable)?;
    policy
        .check_fetch_origin(&endpoint)
        .map_err(|m| BackendFailure::Guard(GuardError::PolicyDenied(m)))?;
    let path = endpoint.path().trim_end_matches('/');
    let scrape_path = if path.ends_with("/scrape") {
        path.to_string()
    } else {
        format!("{}/v2/scrape", path)
    };
    endpoint.set_path(&scrape_path);

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(BackendFailure::Timeout(
            "http:firecrawl scrape deadline exceeded".into(),
        ));
    }
    let api_key = read_optional_api_key(policy, HTTP_FIRECRAWL_BACKEND);
    let client = build_adapter_client(api_key.as_deref(), remaining)?;

    let payload = json!({
        "url": pre_hop.wire_url.as_str(),
        "formats": ["markdown"],
    });
    let req = client
        .post(endpoint)
        .header(CONTENT_TYPE, "application/json")
        .json(&payload);
    let mut resp = await_with_cancel(req.send(), cancel, deadline)
        .await
        .map_err(|msg| {
            if msg.contains("WEB_CANCELLED") {
                BackendFailure::Cancelled(msg)
            } else {
                BackendFailure::Timeout(format!("http:firecrawl scrape timed out: {}", msg))
            }
        })?
        .map_err(|e| {
            if e.is_timeout() {
                BackendFailure::Timeout(format!("http:firecrawl scrape timed out: {}", e))
            } else {
                BackendFailure::Transport(format!("http:firecrawl scrape transport error: {}", e))
            }
        })?;

    let http_status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = read_bounded_body(
        &mut resp,
        MAX_ADAPTER_JSON_BYTES,
        cancel,
        deadline,
        HTTP_FIRECRAWL_BACKEND,
    )
    .await?;
    let text = String::from_utf8_lossy(&body);

    // Check explicit JSON origin error even on non-200 HTTP if Firecrawl wraps it.
    if let Ok(json_val) = serde_json::from_slice::<Value>(&body) {
        let explicit_origin_err = json_val
            .get("is_origin_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let meta_status = json_val
            .get("data")
            .and_then(|d| d.get("metadata"))
            .and_then(|m| m.get("statusCode").or_else(|| m.get("status_code")))
            .and_then(Value::as_u64)
            .map(|n| n as u16)
            .or_else(|| {
                json_val
                    .get("statusCode")
                    .or_else(|| json_val.get("status_code"))
                    .and_then(Value::as_u64)
                    .map(|n| n as u16)
            });

        // Re-validate reported `final_url` BEFORE checking content (so a bad redirect
        // to IMDS/denied origin is always caught even on error responses).
        if let Some(reported_final) = json_val
            .get("data")
            .and_then(|d| d.get("metadata"))
            .and_then(|m| m.get("url").or_else(|| m.get("sourceURL")))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
        {
            revalidate_external_final_url(reported_final, policy, secret_envs, resolver)?;
        }

        if explicit_origin_err || meta_status.is_some_and(|s| s >= 400) {
            let code = meta_status.unwrap_or(if http_status >= 400 { http_status } else { 502 });
            let err_detail = json_val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("origin HTTP error");
            return Err(BackendFailure::OriginError {
                status: code,
                message: format!(
                    "WEB_ORIGIN_HTTP_ERROR: http:firecrawl reported origin HTTP {} ({})",
                    code, err_detail
                ),
            });
        }

        if http_status != 200 {
            return Err(map_provider_http_error(
                HTTP_FIRECRAWL_BACKEND,
                http_status,
                &headers,
                &text,
            ));
        }

        if json_val.get("success").and_then(Value::as_bool) == Some(false) {
            let err_msg = json_val
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("firecrawl scrape failed");
            return Err(BackendFailure::ProviderUnavailable(format!(
                "http:firecrawl error: {}",
                err_msg
            )));
        }

        let data = json_val.get("data").unwrap_or(&json_val);
        let meta = data.get("metadata");
        let reported_final = meta
            .and_then(|m| m.get("url").or_else(|| m.get("sourceURL")))
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(pre_hop.wire_url.as_str());

        // Mandatory post-call W1 SSRF/IMDS/policy validation on `final_url` BEFORE accepting body.
        let validated_final =
            revalidate_external_final_url(reported_final, policy, secret_envs, resolver)?;

        let title = meta
            .and_then(|m| m.get("title"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let content = data
            .get("markdown")
            .or_else(|| data.get("content"))
            .or_else(|| data.get("text"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if content.is_empty() && meta_status != Some(204) {
            return Err(BackendFailure::EmptyExtraction(
                "http:firecrawl returned empty extracted content".into(),
            ));
        }

        return Ok(FetchOutcome {
            requested_url: requested_url.to_string(),
            final_url: validated_final,
            final_url_verification: FinalUrlVerification::Verified,
            status_code: Some(meta_status.unwrap_or(200)),
            redirects: 0,
            ua_retried: false,
            served_by: HTTP_FIRECRAWL_BACKEND.to_string(),
            document: ExtractedDocument {
                content_kind: match format {
                    OutputFormat::Markdown => "markdown".into(),
                    OutputFormat::Text => "text".into(),
                },
                extraction_status: ExtractionStatus::Ok,
                title,
                content,
                error: None,
            },
            guard_error: None,
            worker_pid: None,
            terminated_by_host: false,
        });
    }

    if http_status != 200 {
        return Err(map_provider_http_error(
            HTTP_FIRECRAWL_BACKEND,
            http_status,
            &headers,
            &text,
        ));
    }
    Err(BackendFailure::ProviderUnavailable(
        "http:firecrawl returned non-JSON body".into(),
    ))
}

/// Extract via operator-configured `http:crawl4ai` (`POST /crawl`).
#[allow(clippy::too_many_arguments)]
pub async fn extract_crawl4ai(
    requested_url: &str,
    policy: &WebPolicy,
    secret_envs: &[String],
    resolver: &dyn DnsResolver,
    format: OutputFormat,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<FetchOutcome, BackendFailure> {
    let pre_hop = validate_and_pin_hop(requested_url, policy, secret_envs, resolver)
        .map_err(BackendFailure::Guard)?;

    let base_raw = policy
        .adapter_url(HTTP_CRAWL4AI_BACKEND, false)
        .ok_or_else(|| {
            BackendFailure::ProviderUnavailable(
                "http:crawl4ai endpoint URL is not configured".into(),
            )
        })?;
    let mut endpoint = validate_adapter_endpoint(HTTP_CRAWL4AI_BACKEND, base_raw)
        .map_err(BackendFailure::ProviderUnavailable)?;
    policy
        .check_fetch_origin(&endpoint)
        .map_err(|m| BackendFailure::Guard(GuardError::PolicyDenied(m)))?;
    let path = endpoint.path().trim_end_matches('/');
    let crawl_path = if path.ends_with("/crawl") {
        path.to_string()
    } else {
        format!("{}/crawl", path)
    };
    endpoint.set_path(&crawl_path);

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(BackendFailure::Timeout(
            "http:crawl4ai deadline exceeded".into(),
        ));
    }
    let api_key = read_optional_api_key(policy, HTTP_CRAWL4AI_BACKEND);
    let client = build_adapter_client(api_key.as_deref(), remaining)?;

    let payload = json!({ "urls": [pre_hop.wire_url.as_str()] });
    let req = client
        .post(endpoint)
        .header(CONTENT_TYPE, "application/json")
        .json(&payload);
    let mut resp = await_with_cancel(req.send(), cancel, deadline)
        .await
        .map_err(|msg| {
            if msg.contains("WEB_CANCELLED") {
                BackendFailure::Cancelled(msg)
            } else {
                BackendFailure::Timeout(format!("http:crawl4ai timed out: {}", msg))
            }
        })?
        .map_err(|e| {
            if e.is_timeout() {
                BackendFailure::Timeout(format!("http:crawl4ai timed out: {}", e))
            } else {
                BackendFailure::Transport(format!("http:crawl4ai transport error: {}", e))
            }
        })?;

    let http_status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = read_bounded_body(
        &mut resp,
        MAX_ADAPTER_JSON_BYTES,
        cancel,
        deadline,
        HTTP_CRAWL4AI_BACKEND,
    )
    .await?;
    let text = String::from_utf8_lossy(&body);
    if http_status != 200 {
        return Err(map_provider_http_error(
            HTTP_CRAWL4AI_BACKEND,
            http_status,
            &headers,
            &text,
        ));
    }

    let json_val: Value = serde_json::from_slice(&body).map_err(|e| {
        BackendFailure::ProviderUnavailable(format!("http:crawl4ai invalid JSON: {}", e))
    })?;
    let entry = json_val
        .get("results")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .unwrap_or(&json_val);

    let reported_final = entry
        .get("redirected_url")
        .or_else(|| entry.get("final_url"))
        .or_else(|| entry.get("url"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(pre_hop.wire_url.as_str());

    // Post-call W1 SSRF/IMDS/policy validation on `final_url` BEFORE accepting body.
    let validated_final =
        revalidate_external_final_url(reported_final, policy, secret_envs, resolver)?;

    let origin_status = entry
        .get("status_code")
        .and_then(Value::as_u64)
        .map(|n| n as u16);
    if entry.get("is_origin_error").and_then(Value::as_bool) == Some(true)
        || origin_status.is_some_and(|s| s >= 400)
    {
        let code = origin_status.unwrap_or(502);
        return Err(BackendFailure::OriginError {
            status: code,
            message: format!("WEB_ORIGIN_HTTP_ERROR: http:crawl4ai reported origin HTTP {}", code),
        });
    }

    let content = match entry.get("markdown") {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Object(obj)) => obj
            .get("fit_markdown")
            .or_else(|| obj.get("raw_markdown"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
        _ => entry
            .get("fit_markdown")
            .or_else(|| entry.get("content"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string(),
    };
    if content.is_empty() && origin_status != Some(204) {
        return Err(BackendFailure::EmptyExtraction(
            "http:crawl4ai returned empty extracted content".into(),
        ));
    }
    let title = entry
        .get("metadata")
        .and_then(|m| m.get("title"))
        .or_else(|| entry.get("title"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    Ok(FetchOutcome {
        requested_url: requested_url.to_string(),
        final_url: validated_final,
        final_url_verification: FinalUrlVerification::Verified,
        status_code: Some(origin_status.unwrap_or(200)),
        redirects: 0,
        ua_retried: false,
        served_by: HTTP_CRAWL4AI_BACKEND.to_string(),
        document: ExtractedDocument {
            content_kind: match format {
                OutputFormat::Markdown => "markdown".into(),
                OutputFormat::Text => "text".into(),
            },
            extraction_status: ExtractionStatus::Ok,
            title,
            content,
            error: None,
        },
        guard_error: None,
        worker_pid: None,
        terminated_by_host: false,
    })
}

/// Extract via operator-configured `http:jina` (`GET <jina_url>/<target_url>`).
/// Zero hardcoded cloud endpoints: requires operator-supplied URL.
#[allow(clippy::too_many_arguments)]
pub async fn extract_jina(
    requested_url: &str,
    policy: &WebPolicy,
    secret_envs: &[String],
    resolver: &dyn DnsResolver,
    format: OutputFormat,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<FetchOutcome, BackendFailure> {
    let pre_hop = validate_and_pin_hop(requested_url, policy, secret_envs, resolver)
        .map_err(BackendFailure::Guard)?;

    let base_raw = policy
        .adapter_url(HTTP_JINA_BACKEND, false)
        .ok_or_else(|| {
            BackendFailure::ProviderUnavailable("http:jina reader URL is not configured".into())
        })?;
    let base_url = validate_adapter_endpoint(HTTP_JINA_BACKEND, base_raw)
        .map_err(BackendFailure::ProviderUnavailable)?;
    policy
        .check_fetch_origin(&base_url)
        .map_err(|m| BackendFailure::Guard(GuardError::PolicyDenied(m)))?;
    let full_endpoint = format!(
        "{}/{}",
        base_url.as_str().trim_end_matches('/'),
        pre_hop.wire_url.as_str()
    );
    let endpoint = Url::parse(&full_endpoint)
        .map_err(|e| BackendFailure::ProviderUnavailable(format!("http:jina bad URL: {}", e)))?;

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(BackendFailure::Timeout(
            "http:jina reader deadline exceeded".into(),
        ));
    }
    let api_key = read_optional_api_key(policy, HTTP_JINA_BACKEND);
    let client = build_adapter_client(api_key.as_deref(), remaining)?;

    let mut resp = await_with_cancel(client.get(endpoint).send(), cancel, deadline)
        .await
        .map_err(|msg| {
            if msg.contains("WEB_CANCELLED") {
                BackendFailure::Cancelled(msg)
            } else {
                BackendFailure::Timeout(format!("http:jina reader timed out: {}", msg))
            }
        })?
        .map_err(|e| {
            if e.is_timeout() {
                BackendFailure::Timeout(format!("http:jina reader timed out: {}", e))
            } else {
                BackendFailure::Transport(format!("http:jina reader transport error: {}", e))
            }
        })?;

    let http_status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body = read_bounded_body(
        &mut resp,
        MAX_ADAPTER_JSON_BYTES,
        cancel,
        deadline,
        HTTP_JINA_BACKEND,
    )
    .await?;
    let text = String::from_utf8_lossy(&body);
    if http_status != 200 {
        return Err(map_provider_http_error(
            HTTP_JINA_BACKEND,
            http_status,
            &headers,
            &text,
        ));
    }

    let requires_final_url_verification =
        policy.egress_mode == EgressMode::AllowlistOnly || !policy.fetch_deny.is_empty();

    if let Ok(json_val) = serde_json::from_slice::<Value>(&body) {
        let data = json_val.get("data").unwrap_or(&json_val);
        let reported_final_opt = data
            .get("url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let (validated_final, final_url_verification) = match reported_final_opt {
            Some(reported_final) => (
                revalidate_external_final_url(reported_final, policy, secret_envs, resolver)?,
                FinalUrlVerification::Verified,
            ),
            None => {
                if requires_final_url_verification {
                    return Err(BackendFailure::Guard(GuardError::PolicyDenied(
                        "WEB_POLICY_DENIED: http:jina JSON response omitted final_url and cannot verify post-redirect final_url under strict policy".into(),
                    )));
                }
                (pre_hop.wire_url.to_string(), FinalUrlVerification::Unverifiable)
            }
        };

        let origin_status = data
            .get("status_code")
            .or_else(|| data.get("statusCode"))
            .and_then(Value::as_u64)
            .map(|n| n as u16);
        if data.get("is_origin_error").and_then(Value::as_bool) == Some(true)
            || origin_status.is_some_and(|s| s >= 400)
        {
            let code = origin_status.unwrap_or(502);
            return Err(BackendFailure::OriginError {
                status: code,
                message: format!("WEB_ORIGIN_HTTP_ERROR: http:jina reported origin HTTP {}", code),
            });
        }

        let title = data
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let content = data
            .get("content")
            .or_else(|| data.get("markdown"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        if content.is_empty() && origin_status != Some(204) {
            return Err(BackendFailure::EmptyExtraction(
                "http:jina returned empty extracted content".into(),
            ));
        }

        return Ok(FetchOutcome {
            requested_url: requested_url.to_string(),
            final_url: validated_final,
            final_url_verification,
            status_code: Some(origin_status.unwrap_or(200)),
            redirects: 0,
            ua_retried: false,
            served_by: HTTP_JINA_BACKEND.to_string(),
            document: ExtractedDocument {
                content_kind: match format {
                    OutputFormat::Markdown => "markdown".into(),
                    OutputFormat::Text => "text".into(),
                },
                extraction_status: ExtractionStatus::Ok,
                title,
                content,
                error: None,
            },
            guard_error: None,
            worker_pid: None,
            terminated_by_host: false,
        });
    }

    // Plain markdown response carries no post-redirect `final_url` metadata.
    // Under strict egress (`allowlist_only` or non-empty `fetch_deny`), reject
    // fail-closed and discard the body rather than trusting `pre_hop.wire_url`.
    if requires_final_url_verification {
        return Err(BackendFailure::Guard(GuardError::PolicyDenied(
            "WEB_POLICY_DENIED: http:jina plain-markdown response cannot verify post-redirect final_url under strict policy".into(),
        )));
    }
    let content = text.trim().to_string();
    if content.is_empty() {
        return Err(BackendFailure::EmptyExtraction(
            "http:jina returned empty plain-markdown content".into(),
        ));
    }
    Ok(FetchOutcome {
        requested_url: requested_url.to_string(),
        final_url: pre_hop.wire_url.to_string(),
        final_url_verification: FinalUrlVerification::Unverifiable,
        status_code: Some(200),
        redirects: 0,
        ua_retried: false,
        served_by: HTTP_JINA_BACKEND.to_string(),
        document: ExtractedDocument {
            content_kind: match format {
                OutputFormat::Markdown => "markdown".into(),
                OutputFormat::Text => "text".into(),
            },
            extraction_status: ExtractionStatus::Ok,
            title: None,
            content,
            error: None,
        },
        guard_error: None,
        worker_pid: None,
        terminated_by_host: false,
    })
}
