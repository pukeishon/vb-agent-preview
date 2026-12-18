//! Native Rust HTTP fetcher (`builtin:http`) with connect-time IP pinning,
//! manual per-hop redirect validation, streaming post-decompression cap,
//! robots.txt compliance, and routing to HTML/Markdown/PDF extractors (REV1 §2.1).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_TYPE, LOCATION, USER_AGENT};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::types::CancellationToken;
use crate::web::extract::{
    extract_non_pdf, mime_essence, sniff_magic, ExtractedDocument, ExtractionStatus, OutputFormat,
    SniffedKind,
};
use crate::web::guard::{
    validate_and_pin_hop, DialRemap, DnsResolver, GuardError, PinnedResolver, SystemDnsResolver,
    ValidatedHop,
};
use crate::web::pdf::{extract_pdf_isolated, PdfLimits, PdfWorkerSpec};
use crate::web::policy::{RobotsPolicy, WebPolicy, BUILTIN_HTTP_BACKEND};

const DEFAULT_UA: &str = "Mozilla/5.0 (compatible; vb-agent/0.2)";
const RETRY_BROWSER_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const ACCEPT_HEADER: &str =
    "text/markdown;q=1.0, text/html;q=0.9, application/pdf;q=0.85, text/plain;q=0.8, */*;q=0.1";
const ROBOTS_MAX_BYTES: usize = 256 * 1024;
const ROBOTS_TIMEOUT: Duration = Duration::from_secs(5);

/// Whether the host directly observed and verified the post-redirect
/// `final_url` (`verified`), whether an external plugin reported a `final_url`
/// that passed host `WebPolicy`/SSRF checks without host-observed redirects
/// (`delegated_reported`), or whether an external adapter/plugin omitted a
/// post-redirect URL (`unverifiable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalUrlVerification {
    #[default]
    Verified,
    DelegatedReported,
    Unverifiable,
}

#[derive(Debug, Clone)]
pub struct FetchOutcome {
    pub requested_url: String,
    pub final_url: String,
    pub final_url_verification: FinalUrlVerification,
    pub status_code: Option<u16>,
    pub redirects: usize,
    pub ua_retried: bool,
    pub served_by: String,
    pub document: ExtractedDocument,
    pub guard_error: Option<GuardError>,
    pub worker_pid: Option<u32>,
    pub terminated_by_host: bool,
}

#[derive(Debug, Clone, Default)]
struct RobotsRules {
    allow: Vec<String>,
    disallow: Vec<String>,
}

impl RobotsRules {
    fn parse(text: &str) -> Self {
        let mut specific = RobotsRules::default();
        let mut wildcard = RobotsRules::default();
        let mut has_specific = false;
        let mut active_specific = false;
        let mut active_wildcard = false;
        let mut seen_rule_in_group = false;

        for raw_line in text.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let Some((field, val)) = line.split_once(':') else {
                continue;
            };
            let field_lower = field.trim().to_ascii_lowercase();
            let val = val.trim();
            match field_lower.as_str() {
                "user-agent" => {
                    if seen_rule_in_group {
                        active_specific = false;
                        active_wildcard = false;
                        seen_rule_in_group = false;
                    }
                    let ua = val.to_ascii_lowercase();
                    if ua == "vb-agent" {
                        has_specific = true;
                        active_specific = true;
                    } else if ua == "*" {
                        active_wildcard = true;
                    }
                }
                "disallow" => {
                    seen_rule_in_group = true;
                    if !val.is_empty() {
                        if active_specific {
                            specific.disallow.push(val.to_string());
                        }
                        if active_wildcard {
                            wildcard.disallow.push(val.to_string());
                        }
                    }
                }
                "allow" => {
                    seen_rule_in_group = true;
                    if !val.is_empty() {
                        if active_specific {
                            specific.allow.push(val.to_string());
                        }
                        if active_wildcard {
                            wildcard.allow.push(val.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if has_specific {
            specific
        } else {
            wildcard
        }
    }

    fn is_allowed(&self, path_and_query: &str) -> bool {
        let longest_allow = self
            .allow
            .iter()
            .filter(|p| robots_prefix_match(p, path_and_query))
            .map(|p| p.len())
            .max();
        let longest_disallow = self
            .disallow
            .iter()
            .filter(|p| robots_prefix_match(p, path_and_query))
            .map(|p| p.len())
            .max();
        match (longest_allow, longest_disallow) {
            (None, None) => true,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (Some(a), Some(d)) => a >= d,
        }
    }
}

fn robots_prefix_match(pattern: &str, target: &str) -> bool {
    if let Some(exact) = pattern.strip_suffix('$') {
        target == exact
    } else {
        target.starts_with(pattern)
    }
}

pub struct BuiltinHttpFetcher {
    resolver: Arc<dyn DnsResolver>,
    dial_remap: Option<DialRemap>,
    pdf_worker: Option<PdfWorkerSpec>,
    robots_cache: Mutex<HashMap<String, RobotsRules>>,
}

impl Default for BuiltinHttpFetcher {
    fn default() -> Self {
        Self {
            resolver: Arc::new(SystemDnsResolver),
            dial_remap: None,
            pdf_worker: None,
            robots_cache: Mutex::new(HashMap::new()),
        }
    }
}

impl BuiltinHttpFetcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Test-only constructor injecting a deterministic DNS resolver, optional
    /// post-validation dial remap (for offline testing of `allow_private_urls=false`),
    /// and optional PDF worker spec.
    pub fn with_test_hooks(
        resolver: Arc<dyn DnsResolver>,
        dial_remap: Option<DialRemap>,
        pdf_worker: Option<PdfWorkerSpec>,
    ) -> Self {
        Self {
            resolver,
            dial_remap,
            pdf_worker,
            robots_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_pdf_worker(&mut self, spec: PdfWorkerSpec) {
        self.pdf_worker = Some(spec);
    }

    pub async fn fetch(
        &self,
        raw_url: &str,
        policy: &WebPolicy,
        secret_envs: &[String],
        format: OutputFormat,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> FetchOutcome {
        let mut current_url = raw_url.to_string();
        let mut redirects = 0usize;
        let mut ua_retried = false;

        loop {
            if cancel.is_cancelled() {
                return error_outcome(raw_url, &current_url, None, redirects, ua_retried, "WEB_CANCELLED: fetch cancelled".into(), None);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return error_outcome(raw_url, &current_url, None, redirects, ua_retried, "WEB_TIMEOUT: fetch deadline exceeded".into(), None);
            }

            // 1. Validate hop (scheme, userinfo, secrets in query/fragment, WebPolicy,
            //    IMDS floor, DNS resolution, connect-time IP validation).
            let hop = match validate_and_pin_hop(&current_url, policy, secret_envs, self.resolver.as_ref()) {
                Ok(h) => h,
                Err(ge) => {
                    let msg = ge.message().to_string();
                    return error_outcome(raw_url, &current_url, None, redirects, ua_retried, msg, Some(ge));
                }
            };

            // 2. Check robots.txt if configured.
            if policy.robots_txt == RobotsPolicy::Respect {
                if let Err(reason) = self
                    .check_robots(&hop, policy, secret_envs, cancel, deadline)
                    .await
                {
                    return error_outcome(raw_url, hop.wire_url.as_str(), None, redirects, ua_retried, reason, None);
                }
            }

            // 3. Perform one pinned HTTP GET hop (manual redirects; fixed headers).
            let ua = if ua_retried { RETRY_BROWSER_UA } else { DEFAULT_UA };
            let hop_result = self
                .execute_pinned_get(&hop, ua, policy.max_response_bytes, cancel, deadline)
                .await;

            match hop_result {
                Err(err_msg) => {
                    return error_outcome(raw_url, hop.wire_url.as_str(), None, redirects, ua_retried, err_msg, None);
                }
                Ok(HopResponse::Redirect { status, location }) => {
                    if redirects >= policy.max_redirects {
                        return error_outcome(
                            raw_url,
                            hop.wire_url.as_str(),
                            Some(status),
                            redirects,
                            ua_retried,
                            format!(
                                "WEB_REDIRECT_LIMIT: exceeded max_redirects ({})",
                                policy.max_redirects
                            ),
                            None,
                        );
                    }
                    let next_url = match hop.wire_url.join(&location) {
                        Ok(u) => u,
                        Err(e) => {
                            return error_outcome(
                                raw_url,
                                hop.wire_url.as_str(),
                                Some(status),
                                redirects,
                                ua_retried,
                                format!("WEB_REDIRECT_INVALID: bad Location header {:?}: {}", location, e),
                                None,
                            );
                        }
                    };
                    redirects += 1;
                    current_url = next_url.to_string();
                    // Next iteration re-validates the new hop (scheme, policy, IMDS, SSRF,
                    // secret-in-URL) and builds a fresh pinned client with clean headers
                    // (stripping any origin-bound credentials across redirects).
                    continue;
                }
                Ok(HopResponse::Body {
                    status,
                    content_type,
                    bytes,
                }) => {
                    // One-shot browser User-Agent retry on HTTP 401/403 (REV1 §2.1).
                    if matches!(status, 401 | 403) && !ua_retried {
                        ua_retried = true;
                        continue;
                    }
                    if status >= 400 {
                        return error_outcome(
                            raw_url,
                            hop.wire_url.as_str(),
                            Some(status),
                            redirects,
                            ua_retried,
                            format!("WEB_HTTP_ERROR: origin returned HTTP {}", status),
                            None,
                        );
                    }

                    // Route PDF vs non-PDF based on magic bytes and Content-Type.
                    let mime = mime_essence(content_type.as_deref());
                    let sniffed = sniff_magic(&bytes);
                    let is_pdf = sniffed == SniffedKind::Pdf
                        || (mime == "application/pdf" && !matches!(sniffed, SniffedKind::Binary(_)));

                    if is_pdf {
                        let pdf_rem = deadline
                            .saturating_duration_since(Instant::now())
                            .min(Duration::from_millis(policy.pdf_timeout_ms));
                        let limits = PdfLimits {
                            max_input_bytes: policy.max_response_bytes,
                            max_pages: policy.pdf_max_pages,
                            max_objects: policy.pdf_max_objects,
                            max_decoded_stream_bytes: policy.pdf_max_decoded_stream_bytes,
                            timeout: pdf_rem.max(Duration::from_millis(1)),
                            ..PdfLimits::default()
                        };
                        let pdf_res = extract_pdf_isolated(
                            &bytes,
                            &limits,
                            cancel,
                            self.pdf_worker.as_ref(),
                        );
                        let worker_pid = pdf_res.worker_pid;
                        let terminated_by_host = pdf_res.terminated_by_host;
                        let doc = pdf_res.into_extracted_document();
                        return FetchOutcome {
                            requested_url: raw_url.to_string(),
                            final_url: hop.wire_url.to_string(),
                            final_url_verification: FinalUrlVerification::Verified,
                            status_code: Some(status),
                            redirects,
                            ua_retried,
                            served_by: BUILTIN_HTTP_BACKEND.to_string(),
                            document: doc,
                            guard_error: None,
                            worker_pid,
                            terminated_by_host,
                        };
                    }

                    let final_url_str = hop.wire_url.to_string();
                    let ct_clone = content_type.clone();
                    let doc = tokio::task::spawn_blocking(move || {
                        extract_non_pdf(&bytes, ct_clone.as_deref(), &final_url_str, format)
                    })
                    .await
                    .unwrap_or_else(|e| ExtractedDocument {
                        content_kind: "error".into(),
                        extraction_status: ExtractionStatus::Error,
                        title: None,
                        content: String::new(),
                        error: Some(format!("WEB_EXTRACT_ERROR: extraction task failed: {}", e)),
                    });

                    return FetchOutcome {
                        requested_url: raw_url.to_string(),
                        final_url: hop.wire_url.to_string(),
                        final_url_verification: FinalUrlVerification::Verified,
                        status_code: Some(status),
                        redirects,
                        ua_retried,
                        served_by: BUILTIN_HTTP_BACKEND.to_string(),
                        document: doc,
                        guard_error: None,
                        worker_pid: None,
                        terminated_by_host: false,
                    };
                }
            }
        }
    }

    async fn check_robots(
        &self,
        hop: &ValidatedHop,
        policy: &WebPolicy,
        secret_envs: &[String],
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<(), String> {
        let origin_key = format!("{}://{}:{}", hop.wire_url.scheme(), hop.host, hop.port);
        let cached = self
            .robots_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&origin_key)
            .cloned();
        let rules = match cached {
            Some(r) => r,
            None => {
                let mut robots_url = hop.wire_url.clone();
                robots_url.set_path("/robots.txt");
                robots_url.set_query(None);
                robots_url.set_fragment(None);

                let fetched = if let Ok(robots_hop) = validate_and_pin_hop(
                    robots_url.as_str(),
                    policy,
                    secret_envs,
                    self.resolver.as_ref(),
                ) {
                    let robots_deadline = deadline.min(Instant::now() + ROBOTS_TIMEOUT);
                    match self
                        .execute_pinned_get(
                            &robots_hop,
                            DEFAULT_UA,
                            ROBOTS_MAX_BYTES,
                            cancel,
                            robots_deadline,
                        )
                        .await
                    {
                        Ok(HopResponse::Body { status, bytes, .. })
                            if (200..300).contains(&status) =>
                        {
                            RobotsRules::parse(&String::from_utf8_lossy(&bytes))
                        }
                        _ => RobotsRules::default(),
                    }
                } else {
                    RobotsRules::default()
                };
                self.robots_cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(origin_key, fetched.clone());
                fetched
            }
        };

        let path_and_query = match hop.wire_url.query() {
            Some(q) => format!("{}?{}", hop.wire_url.path(), q),
            None => hop.wire_url.path().to_string(),
        };
        if !rules.is_allowed(&path_and_query) {
            return Err(format!(
                "WEB_ROBOTS_DISALLOWED: robots.txt disallows fetching {}",
                hop.wire_url
            ));
        }
        Ok(())
    }

    async fn execute_pinned_get(
        &self,
        hop: &ValidatedHop,
        user_agent: &str,
        max_bytes: usize,
        cancel: &CancellationToken,
        deadline: Instant,
    ) -> Result<HopResponse, String> {
        let dial_addrs = match &self.dial_remap {
            Some(remap) => remap(&hop.validated_addrs),
            None => hop.validated_addrs.clone(),
        };
        let pinned = Arc::new(PinnedResolver::new(&hop.host, dial_addrs));
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("WEB_TIMEOUT: fetch deadline exceeded".into());
        }

        let mut headers = HeaderMap::new();
        headers.insert(
            USER_AGENT,
            HeaderValue::from_str(user_agent).unwrap_or_else(|_| HeaderValue::from_static(DEFAULT_UA)),
        );
        headers.insert(ACCEPT, HeaderValue::from_static(ACCEPT_HEADER));
        headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate"));

        let client = reqwest::Client::builder()
            .dns_resolver(pinned)
            .redirect(RedirectPolicy::none())
            .no_proxy()
            .default_headers(headers)
            .connect_timeout(remaining.min(Duration::from_secs(10)))
            .timeout(remaining)
            .build()
            .map_err(|e| format!("WEB_TRANSPORT_ERROR: failed to build HTTP client: {}", e))?;

        let send_fut = client.get(hop.wire_url.clone()).send();
        let mut resp = await_with_cancel(send_fut, cancel, deadline)
            .await?
            .map_err(|e| {
                if e.is_timeout() {
                    format!("WEB_TIMEOUT: request timed out: {}", e)
                } else {
                    format!("WEB_TRANSPORT_ERROR: {}", e)
                }
            })?;

        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let location = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
                .ok_or_else(|| {
                    format!(
                        "WEB_REDIRECT_INVALID: HTTP {} missing valid Location header",
                        status
                    )
                })?;
            return Ok(HopResponse::Redirect { status, location });
        }

        // Enforce allowed Content-Encoding (gzip/deflate/identity only; reject
        // stacked encodings like `gzip, gzip` or unsupported `br`/`zstd`).
        if let Some(ce) = resp.headers().get(CONTENT_ENCODING).and_then(|v| v.to_str().ok()) {
            let norm = ce.trim().to_ascii_lowercase();
            if !norm.is_empty() && !matches!(norm.as_str(), "identity" | "gzip" | "deflate") {
                return Err(format!(
                    "WEB_UNSUPPORTED_ENCODING: Content-Encoding {:?} is not admitted (only identity, gzip, deflate)",
                    ce
                ));
            }
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        // Stream response chunks and enforce hard post-decompression byte ceiling.
        // Because `reqwest` decompresses `gzip`/`deflate` lazily as `chunk()` is
        // polled, a decompression bomb is terminated as soon as decoded bytes
        // exceed `max_bytes`.
        let mut body = Vec::new();
        loop {
            if cancel.is_cancelled() {
                return Err("WEB_CANCELLED: fetch cancelled while streaming body".into());
            }
            let chunk_opt = await_with_cancel(resp.chunk(), cancel, deadline)
                .await?
                .map_err(|e| {
                    if e.is_timeout() {
                        format!("WEB_TIMEOUT: body read timed out: {}", e)
                    } else {
                        format!("WEB_TRANSPORT_ERROR: body stream failed: {}", e)
                    }
                })?;
            let Some(chunk) = chunk_opt else {
                break;
            };
            if body.len().saturating_add(chunk.len()) > max_bytes {
                return Err(format!(
                    "WEB_FETCH_TOO_LARGE: post-decompression response exceeded {} bytes",
                    max_bytes
                ));
            }
            body.extend_from_slice(&chunk);
        }

        Ok(HopResponse::Body {
            status,
            content_type,
            bytes: body,
        })
    }
}

enum HopResponse {
    Redirect {
        status: u16,
        location: String,
    },
    Body {
        status: u16,
        content_type: Option<String>,
        bytes: Vec<u8>,
    },
}

pub(crate) async fn await_with_cancel<F, T>(
    fut: F,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<T, String>
where
    F: std::future::Future<Output = T>,
{
    tokio::pin!(fut);
    let mut poll_interval = tokio::time::interval(Duration::from_millis(20));
    loop {
        if cancel.is_cancelled() {
            return Err("WEB_CANCELLED: request cancelled".into());
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err("WEB_TIMEOUT: request deadline exceeded".into());
        }
        tokio::select! {
            biased;
            res = &mut fut => return Ok(res),
            _ = poll_interval.tick() => {
                if cancel.is_cancelled() {
                    return Err("WEB_CANCELLED: request cancelled".into());
                }
                if Instant::now() >= deadline {
                    return Err("WEB_TIMEOUT: request deadline exceeded".into());
                }
            }
        }
    }
}

fn error_outcome(
    requested_url: &str,
    final_url: &str,
    status_code: Option<u16>,
    redirects: usize,
    ua_retried: bool,
    error: String,
    guard_error: Option<GuardError>,
) -> FetchOutcome {
    FetchOutcome {
        requested_url: requested_url.to_string(),
        final_url: final_url.to_string(),
        final_url_verification: FinalUrlVerification::Verified,
        status_code,
        redirects,
        ua_retried,
        served_by: BUILTIN_HTTP_BACKEND.to_string(),
        document: ExtractedDocument {
            content_kind: "error".to_string(),
            extraction_status: ExtractionStatus::Error,
            title: None,
            content: String::new(),
            error: Some(error),
        },
        guard_error,
        worker_pid: None,
        terminated_by_host: false,
    }
}

/// Normalize a URL string for deterministic citation keying (fragment stripped).
pub fn canonicalize_url_for_citation(url: &str) -> String {
    match Url::parse(url) {
        Ok(mut u) => {
            u.set_fragment(None);
            u.to_string()
        }
        Err(_) => url.to_string(),
    }
}
