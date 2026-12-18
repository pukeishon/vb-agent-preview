//! Host-enforced network admission, SSRF / IMDS blocking, connect-time DNS
//! pinning, and pre-dispatch secret-in-URL screening (REV1 §2.1 & §4).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::Url;

use crate::web::policy::WebPolicy;

/// Unconditional cloud metadata hostnames — blocked even when
/// `allow_private_urls: true`.
const IMDS_HOSTNAMES: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "instance-data",
    "instance-data.ec2.internal",
];

/// High-confidence secret token prefixes refused in host-dispatched URLs
/// (query strings and fragments, raw or percent-decoded).
const SECRET_TOKEN_PREFIXES: &[&str] = &[
    "sk-proj-",
    "sk-ant-",
    "sk-or-v1-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "AKIA",
    "ASIA",
    "AIzaSy",
    "hf_",
    "npm_",
    "pypi-",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardError {
    PolicyDenied(String),
    SsrfBlocked(String),
    SecretInUrl(String),
    InvalidUrl(String),
    DnsError(String),
}

impl GuardError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::PolicyDenied(_) => "WEB_POLICY_DENIED",
            Self::SsrfBlocked(_) => "WEB_SSRF_BLOCKED",
            Self::SecretInUrl(_) => "WEB_SECRET_IN_URL",
            Self::InvalidUrl(_) => "WEB_INVALID_URL",
            Self::DnsError(_) => "WEB_DNS_ERROR",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::PolicyDenied(m)
            | Self::SsrfBlocked(m)
            | Self::SecretInUrl(m)
            | Self::InvalidUrl(m)
            | Self::DnsError(m) => m,
        }
    }
}

impl std::fmt::Display for GuardError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message())
    }
}

impl std::error::Error for GuardError {}

/// Pluggable DNS resolution seam so connect-time IP pinning can be tested
/// deterministically offline (including DNS-rebinding negative controls).
pub trait DnsResolver: Send + Sync {
    fn resolve_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String>;
}

#[derive(Debug, Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let addrs: Vec<SocketAddr> = (host, port)
            .to_socket_addrs()
            .map_err(|e| format!("DNS resolution failed for {}: {}", host, e))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("DNS resolution returned no addresses for {}", host));
        }
        Ok(addrs)
    }
}

/// Single-hop pinned resolver passed to `reqwest::ClientBuilder::dns_resolver`.
/// Always returns the exact pre-validated `SocketAddr` list without performing
/// a second DNS lookup — defeating DNS rebinding (TOCTOU) while preserving
/// original hostname for `Host` header and TLS SNI.
pub struct PinnedResolver {
    expected_host: String,
    addrs: Vec<SocketAddr>,
}

impl PinnedResolver {
    pub fn new(expected_host: &str, addrs: Vec<SocketAddr>) -> Self {
        Self {
            expected_host: expected_host.trim_end_matches('.').to_ascii_lowercase(),
            addrs,
        }
    }
}

impl Resolve for PinnedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let got = name.as_str().trim_end_matches('.').to_ascii_lowercase();
        let expected = self.expected_host.clone();
        let addrs = self.addrs.clone();
        Box::pin(async move {
            if got != expected {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "WEB_SSRF_BLOCKED: pinned resolver refused unexpected host {:?} (expected {:?})",
                        got, expected
                    ),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Optional test-only dial-address remap applied *after* the real IP guard has
/// validated the resolved IP (lets offline tests exercise `allow_private_urls: false`
/// against a local loopback test HTTP server without weakening production guards).
pub type DialRemap = Arc<dyn Fn(&[SocketAddr]) -> Vec<SocketAddr> + Send + Sync>;

/// Result of validating one HTTP(S) hop before dialing.
#[derive(Debug, Clone)]
pub struct ValidatedHop {
    /// Clean URL with `#fragment` stripped for HTTP transmission.
    pub wire_url: Url,
    /// Original parsed URL (including fragment if present, after secret screening).
    pub requested_url: String,
    pub host: String,
    pub port: u16,
    /// Validated IP addresses (before any test-only dial remap).
    pub validated_addrs: Vec<SocketAddr>,
}

/// Validate a URL structurally, screen for secrets in query & fragment, enforce
/// `WebPolicy`, check IMDS floor, resolve DNS once, and validate every resolved IP.
pub fn validate_and_pin_hop(
    raw_url: &str,
    policy: &WebPolicy,
    secret_envs: &[String],
    resolver: &dyn DnsResolver,
) -> Result<ValidatedHop, GuardError> {
    if raw_url.trim().is_empty() {
        return Err(GuardError::InvalidUrl(
            "WEB_INVALID_URL: URL must not be empty".into(),
        ));
    }
    if raw_url.chars().any(|c| c.is_control()) {
        return Err(GuardError::InvalidUrl(
            "WEB_INVALID_URL: URL contains control characters".into(),
        ));
    }
    // Check raw/decoded URL (including query and #fragment) for secrets BEFORE
    // any network activity or logging.
    screen_url_for_secrets(raw_url, secret_envs)?;

    let parsed = Url::parse(raw_url)
        .map_err(|e| GuardError::InvalidUrl(format!("WEB_INVALID_URL: {}", e)))?;

    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(GuardError::PolicyDenied(format!(
            "WEB_POLICY_DENIED: scheme {:?} is not allowed; only http and https are admitted",
            parsed.scheme()
        )));
    }
    // Reject authority userinfo (stops `http://allowed.com@127.0.0.1/` confusion)
    // and raw backslashes in authority.
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GuardError::InvalidUrl(
            "WEB_INVALID_URL: URL userinfo (user:pass@host) is prohibited".into(),
        ));
    }
    if let Some(after_scheme) = raw_url.split("://").nth(1) {
        let authority = after_scheme
            .split(['/', '?', '#'])
            .next()
            .unwrap_or(after_scheme);
        if authority.contains('\\') || authority.contains('@') {
            return Err(GuardError::InvalidUrl(
                "WEB_INVALID_URL: ambiguous authority characters ('\\' or '@') are prohibited"
                    .into(),
            ));
        }
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| GuardError::InvalidUrl("WEB_INVALID_URL: missing host".into()))?
        .to_string();
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| GuardError::InvalidUrl("WEB_INVALID_URL: unknown port".into()))?;

    // Unconditional IMDS hostname & IP-literal floor (never bypassable, always
    // classified as WEB_SSRF_BLOCKED even under allowlist_only).
    if is_imds_hostname(&host) {
        return Err(GuardError::SsrfBlocked(format!(
            "WEB_SSRF_BLOCKED: host {:?} is a blocked cloud metadata endpoint",
            host
        )));
    }
    if let Ok(ip) = parse_host_ip(&host) {
        if is_imds_or_link_local(ip) {
            return Err(GuardError::SsrfBlocked(format!(
                "WEB_SSRF_BLOCKED: address {} is a blocked cloud metadata / link-local IP (unconditional floor)",
                ip
            )));
        }
    }

    // Check WebPolicy (egress_mode + fetch_deny + fetch_allow).
    policy
        .check_fetch_origin(&parsed)
        .map_err(GuardError::PolicyDenied)?;

    // Resolve IP literals directly without DNS, or resolve host once via DnsResolver.
    let raw_addrs = if let Ok(ip) = parse_host_ip(&host) {
        vec![SocketAddr::new(ip, port)]
    } else {
        resolver
            .resolve_host(&host, port)
            .map_err(|e| GuardError::DnsError(format!("WEB_DNS_ERROR: {}", e)))?
    };

    if raw_addrs.is_empty() {
        return Err(GuardError::DnsError(format!(
            "WEB_DNS_ERROR: no addresses resolved for {}",
            host
        )));
    }

    // Validate EVERY resolved address fail-closed. If any address is IMDS or a
    // disallowed private IP, reject the entire hop.
    for sa in &raw_addrs {
        validate_ip(sa.ip(), policy.allow_private_urls)?;
    }

    // Strip #fragment before HTTP transmission (already screened above).
    let mut wire_url = parsed.clone();
    wire_url.set_fragment(None);

    Ok(ValidatedHop {
        wire_url,
        requested_url: raw_url.to_string(),
        host,
        port,
        validated_addrs: raw_addrs,
    })
}

fn parse_host_ip(host: &str) -> Result<IpAddr, std::net::AddrParseError> {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    trimmed.parse::<IpAddr>()
}

pub fn is_imds_hostname(host: &str) -> bool {
    let norm = host.trim_end_matches('.').to_ascii_lowercase();
    IMDS_HOSTNAMES.iter().any(|h| norm == *h)
}

/// Extract an embedded IPv4 address from IPv4-mapped (`::ffff:a.b.c.d`),
/// IPv4-compatible (`::a.b.c.d`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`),
/// or Teredo (`2001:0000::/32`) IPv6 encodings.
fn extract_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    let s = v6.segments();
    // IPv4-compatible (deprecated ::a.b.c.d, excluding :: and ::1)
    if s[0..6] == [0, 0, 0, 0, 0, 0] && !(s[6] == 0 && s[7] <= 1) {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if (s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0])
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
    {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            (s[6] & 0xff) as u8,
            (s[7] >> 8) as u8,
            (s[7] & 0xff) as u8,
        ));
    }
    // 6to4: 2002:AABB:CCDD::/48
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            (s[1] & 0xff) as u8,
            (s[2] >> 8) as u8,
            (s[2] & 0xff) as u8,
        ));
    }
    // Teredo: 2001:0000::/32 (client IPv4 is bitwise-inverted in last 32 bits)
    if s[0] == 0x2001 && s[1] == 0x0000 {
        return Some(Ipv4Addr::new(
            !((s[6] >> 8) as u8),
            !((s[6] & 0xff) as u8),
            !((s[7] >> 8) as u8),
            !((s[7] & 0xff) as u8),
        ));
    }
    None
}

/// Returns true for unconditional cloud metadata / link-local addresses that
/// MUST NEVER be reached even when `allow_private_urls == true`.
pub fn is_imds_or_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_v4_imds_or_link_local(v4),
        IpAddr::V6(v6) => {
            // AWS IPv6 IMDS fd00:ec2::254
            if v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            // IPv6 link-local fe80::/10
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            if let Some(v4) = extract_embedded_ipv4(v6) {
                if is_v4_imds_or_link_local(v4) {
                    return true;
                }
            }
            false
        }
    }
}

fn is_v4_imds_or_link_local(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 169.254.0.0/16 (AWS/GCP/Azure/OpenStack IMDS + link-local)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // Alibaba Cloud IMDS 100.100.100.200
    if o == [100, 100, 100, 200] {
        return true;
    }
    false
}

/// Returns true if `ip` is private, loopback, RFC1918, ULA, CGNAT, link-local,
/// unspecified, multicast, documentation, or reserved.
pub fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_v4_non_global(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let s = v6.segments();
            // ULA fc00::/7
            if (s[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // Link-local fe80::/10
            if (s[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // Site-local deprecated fec0::/10
            if (s[0] & 0xffc0) == 0xfec0 {
                return true;
            }
            // Discard-only 100::/64
            if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
                return true;
            }
            // Documentation 2001:db8::/32
            if s[0] == 0x2001 && s[1] == 0x0db8 {
                return true;
            }
            if let Some(v4) = extract_embedded_ipv4(v6) {
                if is_v4_non_global(v4) {
                    return true;
                }
            }
            false
        }
    }
}

fn is_v4_non_global(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8 (unspecified / "this network")
    o[0] == 0
        // 10.0.0.0/8 (RFC1918)
        || o[0] == 10
        // 100.64.0.0/10 (CGNAT RFC6598, also covers Alibaba IMDS 100.100.100.200)
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // 127.0.0.0/8 (loopback)
        || o[0] == 127
        // 169.254.0.0/16 (link-local / IMDS)
        || (o[0] == 169 && o[1] == 254)
        // 172.16.0.0/12 (RFC1918)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 192.0.2.0/24 (TEST-NET-1)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        // 192.168.0.0/16 (RFC1918)
        || (o[0] == 192 && o[1] == 168)
        // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // 198.51.100.0/24 (TEST-NET-2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        // 203.0.113.0/24 (TEST-NET-3)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
        || o[0] >= 224
}

pub fn validate_ip(ip: IpAddr, allow_private_urls: bool) -> Result<(), GuardError> {
    if is_imds_or_link_local(ip) {
        return Err(GuardError::SsrfBlocked(format!(
            "WEB_SSRF_BLOCKED: address {} is a blocked cloud metadata / link-local IP (unconditional floor)",
            ip
        )));
    }
    if !allow_private_urls && is_non_global_ip(ip) {
        return Err(GuardError::SsrfBlocked(format!(
            "WEB_SSRF_BLOCKED: address {} is a non-global/private IP (allow_private_urls=false)",
            ip
        )));
    }
    Ok(())
}

/// Percent-decode ASCII `%XX` sequences (up to 2 passes to catch double-encoding).
fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Scan raw URL, percent-decoded URL (1x and 2x), query string, and `#fragment`
/// against active credential environment values and known secret token prefixes.
pub fn screen_url_for_secrets(raw_url: &str, secret_envs: &[String]) -> Result<(), GuardError> {
    let decoded1 = percent_decode_once(raw_url);
    let decoded2 = percent_decode_once(&decoded1);
    let variants = [raw_url, decoded1.as_str(), decoded2.as_str()];

    for v in &variants {
        if crate::policy::contains_credential(v, secret_envs) {
            return Err(GuardError::SecretInUrl(
                "WEB_SECRET_IN_URL: URL refused because it contains a configured credential value"
                    .into(),
            ));
        }
        if contains_known_secret_prefix(v) {
            return Err(GuardError::SecretInUrl(
                "WEB_SECRET_IN_URL: URL refused because it contains a known secret token prefix"
                    .into(),
            ));
        }
    }
    Ok(())
}

fn contains_known_secret_prefix(text: &str) -> bool {
    for prefix in SECRET_TOKEN_PREFIXES {
        let mut start = 0;
        while let Some(pos) = text[start..].find(prefix) {
            let abs = start + pos;
            // Ensure prefix starts at a token boundary (start, =, &, ?, #, /, :, space)
            let boundary_ok = abs == 0
                || matches!(
                    text.as_bytes()[abs - 1],
                    b'=' | b'&' | b'?' | b'#' | b'/' | b':' | b' ' | b',' | b';' | b'"' | b'\''
                );
            if boundary_ok {
                let rest = &text[abs..];
                let token_len = rest
                    .bytes()
                    .take_while(|b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
                    })
                    .count();
                // Require realistic secret token length (>= 16 chars) so short
                // words/paths do not false-positive.
                if token_len >= 16 && token_len > prefix.len() + 4 {
                    return true;
                }
            }
            start = abs + prefix.len();
        }
    }
    false
}

/// Redact query & fragment values when journaling URLs that failed secret checks
/// so no secret bytes can ever land in `journal.jsonl` (AP-1 R3.3).
pub fn redact_url_for_journal(raw_url: &str) -> String {
    match Url::parse(raw_url) {
        Ok(mut u) => {
            if u.query().is_some() {
                u.set_query(Some("REDACTED"));
            }
            if u.fragment().is_some() {
                u.set_fragment(Some("REDACTED"));
            }
            if !u.username().is_empty() || u.password().is_some() {
                let _ = u.set_username("***");
                let _ = u.set_password(None);
            }
            u.to_string()
        }
        Err(_) => "<redacted-invalid-url>".to_string(),
    }
}

/// Screen a search query string (raw and percent-decoded) against active
/// credential env values and known secret token prefixes before egress.
pub fn screen_query_for_secrets(query: &str, secret_envs: &[String]) -> Result<(), GuardError> {
    screen_url_for_secrets(query, secret_envs).map_err(|_| {
        GuardError::SecretInUrl(
            "WEB_SECRET_IN_URL: search query refused because it contains a credential or secret token"
                .into(),
        )
    })
}

/// Validate an operator-configured HTTP service adapter base URL (e.g. local
/// Docker SearXNG / Firecrawl / Crawl4AI / Jina). Loopback and private Docker
/// bridge addresses are permitted for operator-configured service endpoints, but
/// scheme, userinfo, control-char hygiene and the unconditional IMDS floor are
/// always enforced.
pub fn validate_adapter_endpoint(field: &str, raw_url: &str) -> Result<Url, String> {
    if raw_url.trim().is_empty() || raw_url.chars().any(|c| c.is_control()) {
        return Err(format!("invalid {} endpoint URL {:?}", field, raw_url));
    }
    let parsed = Url::parse(raw_url)
        .map_err(|e| format!("invalid {} endpoint URL {:?}: {}", field, raw_url, e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "invalid {} endpoint scheme {:?}; expected http or https",
            field,
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "invalid {} endpoint URL: userinfo credentials in URL are prohibited (use api_key_env)",
            field
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("invalid {} endpoint URL: missing host", field))?;
    if is_imds_hostname(host) {
        return Err(format!(
            "WEB_SSRF_BLOCKED: {} endpoint {:?} targets a blocked cloud metadata host",
            field, host
        ));
    }
    if let Ok(ip) = parse_host_ip(host) {
        if is_imds_or_link_local(ip) {
            return Err(format!(
                "WEB_SSRF_BLOCKED: {} endpoint {} targets a blocked cloud metadata / link-local IP",
                field, ip
            ));
        }
    }
    Ok(parsed)
}
