//! Native credential-free search (`builtin:ddg_html`) and normalized search
//! result types (REV1 §1.3 & §2.1, Increment W2).
//!
//! `builtin:ddg_html` performs an HTTP POST to DuckDuckGo's no-JS HTML endpoint,
//! parses organic results, unwraps `uddg=` redirect wrappers, and explicitly
//! detects bot/challenge responses (`anomaly-modal`, HTTP 202/403/429, or
//! non-result interstitials) as typed `BackendFailure::RateLimited { challenge_detected: true }`
//! so explicit fallback chains advance cleanly instead of treating challenges as
//! clean empty results.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, ACCEPT_ENCODING, CONTENT_TYPE, USER_AGENT};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::types::CancellationToken;
use crate::web::chain::BackendFailure;
use crate::web::fetch::await_with_cancel;
use crate::web::guard::{validate_and_pin_hop, DialRemap, DnsResolver, PinnedResolver};
use crate::web::policy::WebPolicy;

pub const DEFAULT_DDG_HTML_ENDPOINT: &str = "https://html.duckduckgo.com/html/";
const DDG_MAX_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const DDG_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchRecency {
    Day,
    Week,
    Month,
    Year,
}

impl SearchRecency {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "day" | "d" => Ok(Self::Day),
            "week" | "w" => Ok(Self::Week),
            "month" | "m" => Ok(Self::Month),
            "year" | "y" => Ok(Self::Year),
            other => Err(format!(
                "invalid recency {:?}; expected \"day\", \"week\", \"month\", or \"year\"",
                other
            )),
        }
    }

    pub fn ddg_df(self) -> &'static str {
        match self {
            Self::Day => "d",
            Self::Week => "w",
            Self::Month => "m",
            Self::Year => "y",
        }
    }

    pub fn searxng_time_range(self) -> &'static str {
        match self {
            Self::Day => "day",
            Self::Week => "week",
            Self::Month => "month",
            Self::Year => "year",
        }
    }

    pub fn firecrawl_tbs(self) -> &'static str {
        match self {
            Self::Day => "qdr:d",
            Self::Week => "qdr:w",
            Self::Month => "qdr:m",
            Self::Year => "qdr:y",
        }
    }
}

/// Normalized search hit returned by any search backend (before host citation tagging).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
}

/// Execute a native credential-free `builtin:ddg_html` search query.
#[allow(clippy::too_many_arguments)]
pub async fn search_ddg_html(
    query: &str,
    limit: usize,
    recency: Option<SearchRecency>,
    endpoint_override: Option<&str>,
    policy: &WebPolicy,
    secret_envs: &[String],
    resolver: &dyn DnsResolver,
    dial_remap: Option<&DialRemap>,
    cancel: &CancellationToken,
    deadline: Instant,
) -> Result<Vec<SearchHit>, BackendFailure> {
    if cancel.is_cancelled() {
        return Err(BackendFailure::Cancelled(
            "WEB_CANCELLED: search cancelled".into(),
        ));
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(BackendFailure::Timeout(
            "WEB_TIMEOUT: search deadline exceeded before dispatch".into(),
        ));
    }

    let endpoint = endpoint_override.unwrap_or(DEFAULT_DDG_HTML_ENDPOINT);
    // Validate DDG endpoint through full `WebPolicy` (`allowlist_only` / `fetch_allow`
    // and `fetch_deny`), scheme/userinfo, IMDS floor, and connect-time IP pinning.
    let hop = validate_and_pin_hop(endpoint, policy, secret_envs, resolver)
        .map_err(BackendFailure::Guard)?;

    let dial_addrs = match dial_remap {
        Some(remap) => remap(&hop.validated_addrs),
        None => hop.validated_addrs.clone(),
    };
    let pinned = Arc::new(PinnedResolver::new(&hop.host, dial_addrs));

    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(DDG_USER_AGENT));
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("text/html,application/xhtml+xml;q=0.9,*/*;q=0.1"),
    );
    headers.insert(ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate"));
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );

    let client = reqwest::Client::builder()
        .dns_resolver(pinned)
        .redirect(RedirectPolicy::none())
        .no_proxy()
        .default_headers(headers)
        .connect_timeout(remaining.min(Duration::from_secs(10)))
        .timeout(remaining)
        .build()
        .map_err(|e| BackendFailure::Transport(format!("failed to build DDG HTTP client: {}", e)))?;

    let mut form_body = format!("q={}", url_form_encode(query));
    if let Some(rec) = recency {
        form_body.push_str("&df=");
        form_body.push_str(rec.ddg_df());
    }

    let send_fut = client.post(hop.wire_url).body(form_body).send();
    let mut resp = await_with_cancel(send_fut, cancel, deadline)
        .await
        .map_err(|msg| {
            if msg.contains("WEB_CANCELLED") {
                BackendFailure::Cancelled(msg)
            } else {
                BackendFailure::Timeout(msg)
            }
        })?
        .map_err(|e| {
            if e.is_timeout() {
                BackendFailure::Timeout(format!("DDG search timed out: {}", e))
            } else {
                BackendFailure::Transport(format!("DDG transport error: {}", e))
            }
        })?;

    let status = resp.status().as_u16();
    let retry_after_ms = parse_retry_after_ms(resp.headers());

    // HTTP 202, 403, or 429 from DDG HTML endpoint are explicit bot-challenge / rate-limit signals.
    if matches!(status, 202 | 403 | 429) {
        return Err(BackendFailure::RateLimited {
            message: format!(
                "builtin:ddg_html bot challenge / rate limit (HTTP {})",
                status
            ),
            challenge_detected: true,
            retry_after_ms,
        });
    }
    if status >= 500 {
        return Err(BackendFailure::ProviderUnavailable(format!(
            "builtin:ddg_html returned HTTP {}",
            status
        )));
    }
    if status != 200 {
        return Err(BackendFailure::ProviderUnavailable(format!(
            "builtin:ddg_html unexpected HTTP status {}",
            status
        )));
    }

    let mut body = Vec::new();
    loop {
        if cancel.is_cancelled() {
            return Err(BackendFailure::Cancelled(
                "WEB_CANCELLED: search cancelled while reading body".into(),
            ));
        }
        let chunk = await_with_cancel(resp.chunk(), cancel, deadline)
            .await
            .map_err(|msg| {
                if msg.contains("WEB_CANCELLED") {
                    BackendFailure::Cancelled(msg)
                } else {
                    BackendFailure::Timeout(msg)
                }
            })?
            .map_err(|e| {
                if e.is_timeout() {
                    BackendFailure::Timeout(format!("DDG body read timed out: {}", e))
                } else {
                    BackendFailure::Transport(format!("DDG body read error: {}", e))
                }
            })?;
        let Some(bytes) = chunk else {
            break;
        };
        if body.len().saturating_add(bytes.len()) > DDG_MAX_BODY_BYTES {
            break;
        }
        body.extend_from_slice(&bytes);
    }

    let html = String::from_utf8_lossy(&body);
    parse_ddg_html_response(&html, limit)
}

/// Parse a DDG HTML SERP page, detect bot challenges, and unwrap redirect URLs.
pub fn parse_ddg_html_response(html: &str, limit: usize) -> Result<Vec<SearchHit>, BackendFailure> {
    if is_ddg_challenge_page(html) {
        return Err(BackendFailure::RateLimited {
            message: "builtin:ddg_html bot challenge detected in HTTP 200 response".into(),
            challenge_detected: true,
            retry_after_ms: None,
        });
    }

    let hits = extract_ddg_organic_hits(html, limit);
    if hits.is_empty() {
        // Distinguish a genuine "No results" SERP from an unrecognized challenge or DOM drift.
        let lower = html.to_ascii_lowercase();
        if lower.contains("class=\"no-results\"")
            || lower.contains("class='no-results'")
            || lower.contains("no results.")
            || lower.contains("no results found")
        {
            return Ok(Vec::new());
        }
        return Err(BackendFailure::RateLimited {
            message: "builtin:ddg_html returned HTTP 200 with zero parsed organic hits and no explicit no-results marker (possible challenge or DOM drift)".into(),
            challenge_detected: true,
            retry_after_ms: None,
        });
    }

    Ok(hits)
}

fn is_ddg_challenge_page(html: &str) -> bool {
    let lower = html.to_ascii_lowercase();
    lower.contains("anomaly-modal")
        || lower.contains("challenge-form")
        || lower.contains("bots use duckduckgo too")
        || lower.contains("please complete the following challenge")
        || lower.contains("g-recaptcha")
        || lower.contains("cc=botnet")
        || lower.contains("unfortunately, bots use duckduckgo")
}

fn extract_ddg_organic_hits(html: &str, limit: usize) -> Vec<SearchHit> {
    let mut hits = Vec::new();
    let mut seen_urls = HashSet::new();

    // Locate anchor tags with `result__a` class (standard html.duckduckgo.com/html/ markup)
    // and pair each with the next `result__snippet` before the following `result__a`.
    let mut anchor_positions = Vec::new();
    let mut scan = 0usize;
    while let Some(rel) = find_ascii_ci(&html.as_bytes()[scan..], b"<a ") {
        let tag_start = scan + rel;
        let Some(gt_rel) = html.as_bytes()[tag_start..].iter().position(|&b| b == b'>') else {
            break;
        };
        let tag_end = tag_start + gt_rel + 1;
        let open_tag = &html[tag_start..tag_end];
        if attr_has_class(open_tag, "result__a") {
            anchor_positions.push((tag_start, tag_end));
        }
        scan = tag_end;
    }

    for (idx, &(tag_start, tag_end)) in anchor_positions.iter().enumerate() {
        if hits.len() >= limit {
            break;
        }
        let open_tag = &html[tag_start..tag_end];
        let Some(raw_href) = extract_attr(open_tag, "href") else {
            continue;
        };
        let decoded_href = decode_html_entities(&raw_href);
        let Some(clean_url) = unwrap_ddg_redirect_url(&decoded_href) else {
            continue;
        };
        if !seen_urls.insert(clean_url.clone()) {
            continue;
        }

        let block_end = anchor_positions
            .get(idx + 1)
            .map(|&(next_start, _)| next_start)
            .unwrap_or(html.len());

        // Title is inner text up to `</a>`
        let title = if let Some(close_rel) = find_ascii_ci(&html.as_bytes()[tag_end..block_end], b"</a>") {
            clean_inline_text(&html[tag_end..tag_end + close_rel])
        } else {
            String::new()
        };
        if title.is_empty() {
            continue;
        }

        // Snippet: first element in this result block having class `result__snippet`.
        let snippet = extract_snippet_in_block(&html[tag_end..block_end]);

        hits.push(SearchHit {
            title,
            url: clean_url,
            snippet,
            published_at: None,
        });
    }

    hits
}

fn extract_snippet_in_block(block: &str) -> String {
    let bytes = block.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = find_ascii_ci(&bytes[pos..], b"result__snippet") {
        let hit_pos = pos + rel;
        // Walk backward to '<' of the opening tag containing `result__snippet`.
        if let Some(lt) = block[..hit_pos].rfind('<') {
            if let Some(gt_rel) = bytes[hit_pos..].iter().position(|&b| b == b'>') {
                let open_tag = &block[lt..hit_pos + gt_rel + 1];
                if attr_has_class(open_tag, "result__snippet") {
                    // Determine tag name (`a`, `div`, `span`, etc.)
                    let tag_name: String = open_tag[1..]
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric())
                        .collect::<String>()
                        .to_ascii_lowercase();
                    let content_start = hit_pos + gt_rel + 1;
                    let close_pat = format!("</{}", tag_name);
                    if let Some(close_rel) =
                        find_ascii_ci(&bytes[content_start..], close_pat.as_bytes())
                    {
                        return clean_inline_text(&block[content_start..content_start + close_rel]);
                    }
                }
            }
        }
        pos = hit_pos + "result__snippet".len();
    }
    String::new()
}

/// Unwrap DDG redirect URLs (`//duckduckgo.com/l/?uddg=...`, `/l/?uddg=...`,
/// `https://duckduckgo.com/l/?uddg=...`) and reject ad links (`y.js`).
pub fn unwrap_ddg_redirect_url(raw_href: &str) -> Option<String> {
    let trimmed = raw_href.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Skip DDG sponsored/ad links.
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("duckduckgo.com/y.js") || lower.starts_with("/y.js") {
        return None;
    }

    let normalized = if trimmed.starts_with("//") {
        format!("https:{}", trimmed)
    } else if trimmed.starts_with('/') {
        format!("https://duckduckgo.com{}", trimmed)
    } else {
        trimmed.to_string()
    };

    let parsed = Url::parse(&normalized).ok()?;
    let host_lower = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let is_ddg_redirect = (host_lower == "duckduckgo.com" || host_lower.ends_with(".duckduckgo.com"))
        && parsed.path().starts_with("/l/");

    let final_url = if is_ddg_redirect {
        let mut target = None;
        for (k, v) in parsed.query_pairs() {
            if k == "uddg" && !v.trim().is_empty() {
                target = Some(v.into_owned());
                break;
            }
        }
        target?
    } else {
        parsed.to_string()
    };

    let final_parsed = Url::parse(&final_url).ok()?;
    if !matches!(final_parsed.scheme(), "http" | "https") {
        return None;
    }
    Some(final_parsed.to_string())
}

fn attr_has_class(open_tag: &str, class_name: &str) -> bool {
    let Some(val) = extract_attr(open_tag, "class") else {
        return false;
    };
    val.split_whitespace()
        .any(|c| c.eq_ignore_ascii_case(class_name))
}

fn extract_attr(open_tag: &str, attr_name: &str) -> Option<String> {
    let lower = open_tag.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let needle = format!("{}=", attr_name.to_ascii_lowercase());
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find(&needle) {
        let abs = pos + rel;
        let boundary_ok = abs == 0 || bytes[abs - 1].is_ascii_whitespace();
        if boundary_ok {
            let after_eq = abs + needle.len();
            let rest = &open_tag[after_eq..];
            let trimmed = rest.trim_start();
            if let Some(quoted) = trimmed.strip_prefix('"') {
                let end = quoted.find('"')?;
                return Some(quoted[..end].to_string());
            }
            if let Some(quoted) = trimmed.strip_prefix('\'') {
                let end = quoted.find('\'')?;
                return Some(quoted[..end].to_string());
            }
            let end = trimmed
                .find(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .unwrap_or(trimmed.len());
            return Some(trimmed[..end].to_string());
        }
        pos = abs + needle.len();
    }
    None
}

fn clean_inline_text(fragment: &str) -> String {
    // Strip inner HTML tags (e.g. `<b>`, `<span>`), decode entities, collapse whitespace.
    let mut no_tags = String::with_capacity(fragment.len());
    let mut in_tag = false;
    for ch in fragment.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => no_tags.push(ch),
            _ => {}
        }
    }
    let decoded = decode_html_entities(&no_tags);
    decoded.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn decode_html_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(semi_rel) = bytes[i..bytes.len().min(i + 12)].iter().position(|&b| b == b';')
            {
                let ent = &s[i + 1..i + semi_rel];
                let replacement = match ent {
                    "amp" => Some("&".to_string()),
                    "lt" => Some("<".to_string()),
                    "gt" => Some(">".to_string()),
                    "quot" => Some("\"".to_string()),
                    "apos" | "#39" | "#x27" | "#X27" => Some("'".to_string()),
                    "nbsp" => Some(" ".to_string()),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                            .map(|c| c.to_string())
                    }
                    _ if ent.starts_with('#') => ent[1..]
                        .parse::<u32>()
                        .ok()
                        .and_then(char::from_u32)
                        .map(|c| c.to_string()),
                    _ => None,
                };
                if let Some(rep) = replacement {
                    out.push_str(&rep);
                    i += semi_rel + 1;
                    continue;
                }
            }
        }
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn url_form_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            other => {
                out.push_str(&format!("%{:02X}", other));
            }
        }
    }
    out
}

pub(crate) fn parse_retry_after_ms(headers: &HeaderMap) -> Option<u64> {
    let raw = headers.get("retry-after")?.to_str().ok()?.trim();
    raw.parse::<u64>().ok().map(|secs| secs.saturating_mul(1000))
}

fn find_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || needle_lower.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle_lower.len())
        .position(|w| w.eq_ignore_ascii_case(needle_lower))
}
