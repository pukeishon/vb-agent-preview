//! Web subsystem policy and configuration schema (REV1 §1.1, §2.1–§2.2, §3.5).
//!
//! `egress_mode` defaults to `public_internet` in interactive research profiles
//! while unconditionally enforcing private-network SSRF, cloud-metadata (IMDS),
//! explicit denylists, and pre-dispatch secret-in-URL guards. Strict
//! `allowlist_only` mode remains configurable for high-sensitivity / autonomous
//! manifests.
//!
//! W2 extends this schema with `web_search` settings, built-in HTTP service
//! adapters (`http:searxng`, `http:firecrawl`, `http:crawl4ai`, `http:jina`),
//! and explicit operator-authored ordered chains with `optional: true` tagging.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 5 * 1024 * 1024; // 5 MiB
pub const HARD_MAX_RESPONSE_BYTES: usize = 10 * 1024 * 1024; // 10 MiB
pub const DEFAULT_CHAR_LIMIT: usize = 15_000;
pub const MIN_CHAR_LIMIT: usize = 2_000;
pub const MAX_CHAR_LIMIT: usize = 100_000;
pub const DEFAULT_MAX_REDIRECTS: usize = 5;
pub const HARD_MAX_REDIRECTS: usize = 10;
pub const DEFAULT_FETCH_TIMEOUT_MS: u64 = 30_000;
pub const DEFAULT_SEARCH_TIMEOUT_MS: u64 = 20_000;
pub const DEFAULT_SEARCH_MAX_QUERIES: usize = 4;
pub const HARD_SEARCH_MAX_QUERIES: usize = 4;
pub const DEFAULT_SEARCH_MAX_RESULTS: usize = 20;
pub const HARD_SEARCH_MAX_RESULTS: usize = 20;
pub const DEFAULT_SEARCH_LIMIT: usize = 5;
pub const DEFAULT_PDF_TIMEOUT_MS: u64 = 10_000;
pub const DEFAULT_PDF_MAX_PAGES: usize = 200;
pub const DEFAULT_PDF_MAX_OBJECTS: usize = 50_000;
pub const DEFAULT_PDF_MAX_DECODED_STREAM_BYTES: usize = 16 * 1024 * 1024; // 16 MiB
pub const DEFAULT_PDF_MAX_OBJECT_STREAMS: usize = 64;

pub const BUILTIN_HTTP_BACKEND: &str = "builtin:http";
pub const BUILTIN_DDG_HTML_BACKEND: &str = "builtin:ddg_html";
pub const PLUGIN_KEYLESS_RING_BACKEND: &str = "plugin:keyless-ring";
pub const HTTP_SEARXNG_BACKEND: &str = "http:searxng";
pub const HTTP_FIRECRAWL_BACKEND: &str = "http:firecrawl";
pub const HTTP_CRAWL4AI_BACKEND: &str = "http:crawl4ai";
pub const HTTP_JINA_BACKEND: &str = "http:jina";

pub const SUPPORTED_SEARCH_BACKENDS: &[&str] = &[
    BUILTIN_DDG_HTML_BACKEND,
    HTTP_SEARXNG_BACKEND,
    HTTP_FIRECRAWL_BACKEND,
    HTTP_JINA_BACKEND,
];

pub const SUPPORTED_EXTRACT_BACKENDS: &[&str] = &[
    BUILTIN_HTTP_BACKEND,
    HTTP_FIRECRAWL_BACKEND,
    HTTP_CRAWL4AI_BACKEND,
    HTTP_JINA_BACKEND,
];

/// Parse a `plugin:<id>` backend selector. Valid plugin IDs match
/// `[a-z0-9][a-z0-9_-]{0,63}` (no path separators, traversal, or uppercase).
pub fn parse_plugin_backend(name: &str) -> Option<&str> {
    let id = name.strip_prefix("plugin:")?;
    if id.is_empty() || id.len() > 64 {
        return None;
    }
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return None,
    }
    if chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_') {
        Some(id)
    } else {
        None
    }
}

/// Secret-free frozen identity of a resolved `web_search`, `web_extract`, or
/// `web_browser` capability plugin, bound into `WebPolicy`, `PolicyManifest::hash()`,
/// and `WebSnapshot` (never contains secret env values).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPluginDescriptor {
    pub id: String,
    pub version: String,
    pub roles: Vec<String>,
    pub manifest_sha256: String,
    pub code_sha256: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_key_env: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_capabilities: Option<crate::web::browser::policy::BrowserCapabilities>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    /// Interactive research default: public internet allowed, with unconditional
    /// SSRF/private-network/IMDS/denylist/secret-in-URL protections.
    #[default]
    PublicInternet,
    /// Strict mode: only origins explicitly matching `fetch_allow` / `browser_allow`
    /// are admitted (still enforcing IMDS and private-IP protections).
    AllowlistOnly,
}

impl EgressMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicInternet => "public_internet",
            Self::AllowlistOnly => "allowlist_only",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "public_internet" => Ok(Self::PublicInternet),
            "allowlist_only" => Ok(Self::AllowlistOnly),
            other => Err(format!(
                "unknown web egress_mode {:?}; expected public_internet or allowlist_only",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RobotsPolicy {
    #[default]
    Respect,
    Ignore,
}

impl RobotsPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Respect => "respect",
            Self::Ignore => "ignore",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "respect" => Ok(Self::Respect),
            "ignore" => Ok(Self::Ignore),
            other => Err(format!(
                "unknown web robots_txt policy {:?}; expected respect or ignore",
                other
            )),
        }
    }
}

/// Browser external-side-effect authorization policy schema stub (enforced in W4;
/// validated and snapshotted starting in W1 per REV1 §3.5 & §6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserInteractionPolicy {
    #[default]
    ReadOnly,
    Interactive,
    Ask,
    InteractiveUnattended,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserJsEvalPolicy {
    #[default]
    Disabled,
    Ask,
    Allow,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserDownloadPolicy {
    #[default]
    Deny,
    Quarantine,
}

pub use crate::web::browser::policy::{BrowserCapabilities, BrowserPolicy, RiskAcceptance};

/// Backwards-compatible alias for W1–W3 callers referencing `BrowserPolicyStub`.
pub type BrowserPolicyStub = BrowserPolicy;

/// One element in an explicit operator-authored chain (`search.chain` or `extract.chain`).
/// Accepts either `"http:searxng"` or `{ backend: "http:searxng", optional: true }` in YAML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ChainEntryInput {
    Name(String),
    Detailed {
        backend: String,
        #[serde(default)]
        optional: bool,
    },
}

impl ChainEntryInput {
    pub fn backend(&self) -> &str {
        match self {
            Self::Name(s) => s,
            Self::Detailed { backend, .. } => backend,
        }
    }

    pub fn is_optional(&self) -> bool {
        match self {
            Self::Name(_) => false,
            Self::Detailed { optional, .. } => *optional,
        }
    }
}

impl From<&str> for ChainEntryInput {
    fn from(s: &str) -> Self {
        Self::Name(s.to_string())
    }
}

impl From<String> for ChainEntryInput {
    fn from(s: String) -> Self {
        Self::Name(s)
    }
}

/// Configuration provenance for a resolved web backend chain (F7).
/// Distinguishes a host-synthesized default chain from an operator-authored
/// explicit chain without inferring optionality by value equality.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainSource {
    /// Host-synthesized default chain (no operator-authored chain supplied).
    #[default]
    Default,
    /// Explicitly configured by the operator (YAML profile, env var, or explicit API).
    Explicit,
}

impl ChainSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Explicit => "explicit",
        }
    }
}

/// Resolved chain entry recorded in `WebPolicy` and `WebSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedChainEntry {
    pub backend: String,
    #[serde(default)]
    pub optional: bool,
    /// True only when an explicitly `optional: true` entry in a multi-element
    /// chain lacked its required operator endpoint URL/env at resolution time.
    #[serde(default)]
    pub unconfigured: bool,
}

/// Operator-supplied endpoint config for one built-in HTTP service adapter.
/// Secret values are NEVER stored here — only env var names (`api_key_env`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpAdapterConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Optional separate search URL (used by `http:jina` when search & reader
    /// endpoints differ).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search_url: Option<String>,
    /// Env var name holding an optional Bearer API key/token (name only; never value).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
}

impl HttpAdapterConfig {
    pub fn merge(base: &Self, over: &Self) -> Self {
        Self {
            url: over.url.clone().or_else(|| base.url.clone()),
            search_url: over.search_url.clone().or_else(|| base.search_url.clone()),
            api_key_env: over.api_key_env.clone().or_else(|| base.api_key_env.clone()),
        }
    }
}

/// Operator-supplied HTTP adapter endpoints (no hardcoded cloud URLs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebAdaptersConfig {
    #[serde(default)]
    pub searxng: HttpAdapterConfig,
    #[serde(default)]
    pub firecrawl: HttpAdapterConfig,
    #[serde(default)]
    pub crawl4ai: HttpAdapterConfig,
    #[serde(default)]
    pub jina: HttpAdapterConfig,
}

impl WebAdaptersConfig {
    pub fn merge(base: &Self, over: &Self) -> Self {
        Self {
            searxng: HttpAdapterConfig::merge(&base.searxng, &over.searxng),
            firecrawl: HttpAdapterConfig::merge(&base.firecrawl, &over.firecrawl),
            crawl4ai: HttpAdapterConfig::merge(&base.crawl4ai, &over.crawl4ai),
            jina: HttpAdapterConfig::merge(&base.jina, &over.jina),
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn default_true() -> bool {
    true
}
fn default_extract_chain() -> Vec<String> {
    vec![
        BUILTIN_HTTP_BACKEND.to_string(),
        PLUGIN_KEYLESS_RING_BACKEND.to_string(),
    ]
}
fn default_extract_chain_entries() -> Vec<ResolvedChainEntry> {
    vec![
        ResolvedChainEntry {
            backend: BUILTIN_HTTP_BACKEND.to_string(),
            optional: false,
            unconfigured: false,
        },
        ResolvedChainEntry {
            backend: PLUGIN_KEYLESS_RING_BACKEND.to_string(),
            optional: true,
            unconfigured: false,
        },
    ]
}
fn default_search_chain() -> Vec<String> {
    vec![
        BUILTIN_DDG_HTML_BACKEND.to_string(),
        PLUGIN_KEYLESS_RING_BACKEND.to_string(),
    ]
}
fn default_search_chain_entries() -> Vec<ResolvedChainEntry> {
    vec![
        ResolvedChainEntry {
            backend: BUILTIN_DDG_HTML_BACKEND.to_string(),
            optional: false,
            unconfigured: false,
        },
        ResolvedChainEntry {
            backend: PLUGIN_KEYLESS_RING_BACKEND.to_string(),
            optional: true,
            unconfigured: false,
        },
    ]
}
fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BYTES
}
fn default_char_limit() -> usize {
    DEFAULT_CHAR_LIMIT
}
fn default_max_redirects() -> usize {
    DEFAULT_MAX_REDIRECTS
}
fn default_fetch_timeout_ms() -> u64 {
    DEFAULT_FETCH_TIMEOUT_MS
}
fn default_search_timeout_ms() -> u64 {
    DEFAULT_SEARCH_TIMEOUT_MS
}
fn default_search_max_queries() -> usize {
    DEFAULT_SEARCH_MAX_QUERIES
}
fn default_search_max_results() -> usize {
    DEFAULT_SEARCH_MAX_RESULTS
}
fn default_search_limit() -> usize {
    DEFAULT_SEARCH_LIMIT
}
fn default_pdf_timeout_ms() -> u64 {
    DEFAULT_PDF_TIMEOUT_MS
}
fn default_pdf_max_pages() -> usize {
    DEFAULT_PDF_MAX_PAGES
}
fn default_pdf_max_objects() -> usize {
    DEFAULT_PDF_MAX_OBJECTS
}
fn default_pdf_max_decoded_stream_bytes() -> usize {
    DEFAULT_PDF_MAX_DECODED_STREAM_BYTES
}

/// Effective web policy bound into `PolicyManifest::hash()` and the immutable
/// effective-config snapshot. Contains zero secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebPolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub search_enabled: bool,
    #[serde(default = "default_true")]
    pub extract_enabled: bool,
    #[serde(default)]
    pub egress_mode: EgressMode,
    #[serde(default)]
    pub fetch_allow: Vec<String>,
    #[serde(default)]
    pub fetch_deny: Vec<String>,
    /// Permits private/loopback/RFC1918 targets when explicitly opted in.
    /// Cloud metadata (IMDS) remains unconditionally blocked regardless.
    #[serde(default)]
    pub allow_private_urls: bool,
    #[serde(default)]
    pub robots_txt: RobotsPolicy,
    #[serde(default = "default_search_chain")]
    pub search_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub search_chain_entries: Vec<ResolvedChainEntry>,
    #[serde(default)]
    pub search_chain_source: ChainSource,
    #[serde(default = "default_search_max_queries")]
    pub search_max_queries: usize,
    #[serde(default = "default_search_max_results")]
    pub search_max_results: usize,
    #[serde(default = "default_search_limit")]
    pub search_default_limit: usize,
    #[serde(default = "default_search_timeout_ms")]
    pub search_timeout_ms: u64,
    #[serde(default = "default_extract_chain")]
    pub extract_chain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extract_chain_entries: Vec<ResolvedChainEntry>,
    #[serde(default)]
    pub extract_chain_source: ChainSource,
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_char_limit")]
    pub default_char_limit: usize,
    #[serde(default = "default_max_redirects")]
    pub max_redirects: usize,
    #[serde(default = "default_fetch_timeout_ms")]
    pub fetch_timeout_ms: u64,
    #[serde(default = "default_pdf_timeout_ms")]
    pub pdf_timeout_ms: u64,
    #[serde(default = "default_pdf_max_pages")]
    pub pdf_max_pages: usize,
    #[serde(default = "default_pdf_max_objects")]
    pub pdf_max_objects: usize,
    #[serde(default = "default_pdf_max_decoded_stream_bytes")]
    pub pdf_max_decoded_stream_bytes: usize,
    #[serde(default, skip_serializing_if = "WebAdaptersConfig::is_empty")]
    pub adapters: WebAdaptersConfig,
    /// Frozen descriptors of resolved `plugin:<id>` web capability plugins
    /// (secret-free; omitted when no plugin backends are configured).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<WebPluginDescriptor>,
    #[serde(default)]
    pub browser: BrowserPolicyStub,
}

impl Default for WebPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            search_enabled: true,
            extract_enabled: true,
            egress_mode: EgressMode::PublicInternet,
            fetch_allow: Vec::new(),
            fetch_deny: Vec::new(),
            allow_private_urls: false,
            robots_txt: RobotsPolicy::Respect,
            search_chain: default_search_chain(),
            search_chain_entries: default_search_chain_entries(),
            search_chain_source: ChainSource::Default,
            search_max_queries: DEFAULT_SEARCH_MAX_QUERIES,
            search_max_results: DEFAULT_SEARCH_MAX_RESULTS,
            search_default_limit: DEFAULT_SEARCH_LIMIT,
            search_timeout_ms: DEFAULT_SEARCH_TIMEOUT_MS,
            extract_chain: default_extract_chain(),
            extract_chain_entries: default_extract_chain_entries(),
            extract_chain_source: ChainSource::Default,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            default_char_limit: DEFAULT_CHAR_LIMIT,
            max_redirects: DEFAULT_MAX_REDIRECTS,
            fetch_timeout_ms: DEFAULT_FETCH_TIMEOUT_MS,
            pdf_timeout_ms: DEFAULT_PDF_TIMEOUT_MS,
            pdf_max_pages: DEFAULT_PDF_MAX_PAGES,
            pdf_max_objects: DEFAULT_PDF_MAX_OBJECTS,
            pdf_max_decoded_stream_bytes: DEFAULT_PDF_MAX_DECODED_STREAM_BYTES,
            adapters: WebAdaptersConfig::default(),
            plugins: Vec::new(),
            browser: BrowserPolicyStub::default(),
        }
    }
}

/// Declarative YAML input shape under `profiles.<name>.web`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfigInput {
    pub enabled: Option<bool>,
    pub search: Option<WebSearchConfigInput>,
    pub extract: Option<WebExtractConfigInput>,
    pub adapters: Option<WebAdaptersConfig>,
    pub policy: Option<WebPolicyConfigInput>,
    pub browser: Option<BrowserConfigInput>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSearchConfigInput {
    pub enabled: Option<bool>,
    pub chain: Option<Vec<ChainEntryInput>>,
    pub max_queries: Option<usize>,
    pub max_results: Option<usize>,
    pub default_limit: Option<usize>,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebExtractConfigInput {
    pub enabled: Option<bool>,
    pub chain: Option<Vec<ChainEntryInput>>,
    pub max_response_bytes: Option<usize>,
    pub default_char_limit: Option<usize>,
    pub max_redirects: Option<usize>,
    pub fetch_timeout_ms: Option<u64>,
    pub pdf_timeout_ms: Option<u64>,
    pub pdf_max_pages: Option<usize>,
    pub pdf_max_objects: Option<usize>,
    pub pdf_max_decoded_stream_bytes: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebPolicyConfigInput {
    pub egress_mode: Option<String>,
    pub fetch_allow: Option<Vec<String>>,
    pub fetch_deny: Option<Vec<String>>,
    pub browser_allow: Option<Vec<String>>,
    pub browser_deny: Option<Vec<String>>,
    pub allow_private_urls: Option<bool>,
    pub robots_txt: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserConfigInput {
    pub backend: Option<String>,
    pub attach_cdp_url: Option<String>,
    pub profile: Option<String>,
    pub profile_root: Option<String>,
    pub allowed_origins: Option<Vec<String>>,
    pub interaction_policy: Option<String>,
    pub js_eval: Option<String>,
    pub downloads: Option<String>,
    pub allow_uploads: Option<bool>,
    pub upload_staging_dir: Option<String>,
    pub allow_delegated_browser_egress: Option<bool>,
    pub max_open_tabs: Option<usize>,
    pub max_snapshot_nodes: Option<usize>,
    pub max_wait_ms: Option<u64>,
    pub max_eval_timeout_ms: Option<u64>,
    pub max_viewport_width: Option<u64>,
    pub max_viewport_height: Option<u64>,
    pub max_screenshot_bytes: Option<usize>,
    pub max_download_bytes: Option<usize>,
    pub action_timeout_ms: Option<u64>,
    pub session_idle_timeout_ms: Option<u64>,
    pub risk_acceptance: Option<RiskAcceptance>,
}

impl WebConfigInput {
    pub fn merge(base: &Self, over: &Self) -> Self {
        Self {
            enabled: over.enabled.or(base.enabled),
            search: match (&base.search, &over.search) {
                (Some(b), Some(o)) => Some(WebSearchConfigInput {
                    enabled: o.enabled.or(b.enabled),
                    chain: o.chain.clone().or_else(|| b.chain.clone()),
                    max_queries: o.max_queries.or(b.max_queries),
                    max_results: o.max_results.or(b.max_results),
                    default_limit: o.default_limit.or(b.default_limit),
                    timeout_ms: o.timeout_ms.or(b.timeout_ms),
                }),
                (None, Some(o)) => Some(o.clone()),
                (Some(b), None) => Some(b.clone()),
                (None, None) => None,
            },
            extract: match (&base.extract, &over.extract) {
                (Some(b), Some(o)) => Some(WebExtractConfigInput {
                    enabled: o.enabled.or(b.enabled),
                    chain: o.chain.clone().or_else(|| b.chain.clone()),
                    max_response_bytes: o.max_response_bytes.or(b.max_response_bytes),
                    default_char_limit: o.default_char_limit.or(b.default_char_limit),
                    max_redirects: o.max_redirects.or(b.max_redirects),
                    fetch_timeout_ms: o.fetch_timeout_ms.or(b.fetch_timeout_ms),
                    pdf_timeout_ms: o.pdf_timeout_ms.or(b.pdf_timeout_ms),
                    pdf_max_pages: o.pdf_max_pages.or(b.pdf_max_pages),
                    pdf_max_objects: o.pdf_max_objects.or(b.pdf_max_objects),
                    pdf_max_decoded_stream_bytes: o
                        .pdf_max_decoded_stream_bytes
                        .or(b.pdf_max_decoded_stream_bytes),
                }),
                (None, Some(o)) => Some(o.clone()),
                (Some(b), None) => Some(b.clone()),
                (None, None) => None,
            },
            adapters: match (&base.adapters, &over.adapters) {
                (Some(b), Some(o)) => Some(WebAdaptersConfig::merge(b, o)),
                (None, Some(o)) => Some(o.clone()),
                (Some(b), None) => Some(b.clone()),
                (None, None) => None,
            },
            policy: match (&base.policy, &over.policy) {
                (Some(b), Some(o)) => Some(WebPolicyConfigInput {
                    egress_mode: o.egress_mode.clone().or_else(|| b.egress_mode.clone()),
                    fetch_allow: o.fetch_allow.clone().or_else(|| b.fetch_allow.clone()),
                    fetch_deny: o.fetch_deny.clone().or_else(|| b.fetch_deny.clone()),
                    browser_allow: o.browser_allow.clone().or_else(|| b.browser_allow.clone()),
                    browser_deny: o.browser_deny.clone().or_else(|| b.browser_deny.clone()),
                    allow_private_urls: o.allow_private_urls.or(b.allow_private_urls),
                    robots_txt: o.robots_txt.clone().or_else(|| b.robots_txt.clone()),
                }),
                (None, Some(o)) => Some(o.clone()),
                (Some(b), None) => Some(b.clone()),
                (None, None) => None,
            },
            browser: match (&base.browser, &over.browser) {
                (Some(b), Some(o)) => Some(BrowserConfigInput {
                    backend: o.backend.clone().or_else(|| b.backend.clone()),
                    attach_cdp_url: o.attach_cdp_url.clone().or_else(|| b.attach_cdp_url.clone()),
                    profile: o.profile.clone().or_else(|| b.profile.clone()),
                    profile_root: o.profile_root.clone().or_else(|| b.profile_root.clone()),
                    allowed_origins: o
                        .allowed_origins
                        .clone()
                        .or_else(|| b.allowed_origins.clone()),
                    interaction_policy: o
                        .interaction_policy
                        .clone()
                        .or_else(|| b.interaction_policy.clone()),
                    js_eval: o.js_eval.clone().or_else(|| b.js_eval.clone()),
                    downloads: o.downloads.clone().or_else(|| b.downloads.clone()),
                    allow_uploads: o.allow_uploads.or(b.allow_uploads),
                    upload_staging_dir: o
                        .upload_staging_dir
                        .clone()
                        .or_else(|| b.upload_staging_dir.clone()),
                    allow_delegated_browser_egress: o
                        .allow_delegated_browser_egress
                        .or(b.allow_delegated_browser_egress),
                    max_open_tabs: o.max_open_tabs.or(b.max_open_tabs),
                    max_snapshot_nodes: o.max_snapshot_nodes.or(b.max_snapshot_nodes),
                    max_wait_ms: o.max_wait_ms.or(b.max_wait_ms),
                    max_eval_timeout_ms: o.max_eval_timeout_ms.or(b.max_eval_timeout_ms),
                    max_viewport_width: o.max_viewport_width.or(b.max_viewport_width),
                    max_viewport_height: o.max_viewport_height.or(b.max_viewport_height),
                    max_screenshot_bytes: o.max_screenshot_bytes.or(b.max_screenshot_bytes),
                    max_download_bytes: o.max_download_bytes.or(b.max_download_bytes),
                    action_timeout_ms: o.action_timeout_ms.or(b.action_timeout_ms),
                    session_idle_timeout_ms: o
                        .session_idle_timeout_ms
                        .or(b.session_idle_timeout_ms),
                    risk_acceptance: o
                        .risk_acceptance
                        .clone()
                        .or_else(|| b.risk_acceptance.clone()),
                }),
                (None, Some(o)) => Some(o.clone()),
                (Some(b), None) => Some(b.clone()),
                (None, None) => None,
            },
        }
    }
}

/// Secret-free snapshot representation published in `effective-config-<sha>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WebSnapshot {
    pub enabled: bool,
    pub search_enabled: bool,
    pub extract_enabled: bool,
    pub egress_mode: String,
    pub search_chain: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub search_chain_entries: Vec<ResolvedChainEntry>,
    pub search_chain_source: ChainSource,
    pub search_max_queries: usize,
    pub search_max_results: usize,
    pub search_default_limit: usize,
    pub search_timeout_ms: u64,
    pub extract_chain: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extract_chain_entries: Vec<ResolvedChainEntry>,
    pub extract_chain_source: ChainSource,
    pub fetch_allow: Vec<String>,
    pub fetch_deny: Vec<String>,
    pub allow_private_urls: bool,
    pub robots_txt: String,
    pub max_response_bytes: usize,
    pub default_char_limit: usize,
    pub max_redirects: usize,
    pub fetch_timeout_ms: u64,
    pub pdf_timeout_ms: u64,
    pub pdf_max_pages: usize,
    pub pdf_max_objects: usize,
    pub pdf_max_decoded_stream_bytes: usize,
    #[serde(skip_serializing_if = "WebAdaptersConfig::is_empty")]
    pub adapters: WebAdaptersConfig,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plugins: Vec<WebPluginDescriptor>,
    pub browser: BrowserPolicyStub,
}

impl From<&WebPolicy> for WebSnapshot {
    fn from(p: &WebPolicy) -> Self {
        Self {
            enabled: p.enabled,
            search_enabled: p.search_enabled,
            extract_enabled: p.extract_enabled,
            egress_mode: p.egress_mode.as_str().to_string(),
            search_chain: p.search_chain.clone(),
            search_chain_entries: p.search_chain_entries.clone(),
            search_chain_source: p.search_chain_source,
            search_max_queries: p.search_max_queries,
            search_max_results: p.search_max_results,
            search_default_limit: p.search_default_limit,
            search_timeout_ms: p.search_timeout_ms,
            extract_chain: p.extract_chain.clone(),
            extract_chain_entries: p.extract_chain_entries.clone(),
            extract_chain_source: p.extract_chain_source,
            fetch_allow: p.fetch_allow.clone(),
            fetch_deny: p.fetch_deny.clone(),
            allow_private_urls: p.allow_private_urls,
            robots_txt: p.robots_txt.as_str().to_string(),
            max_response_bytes: p.max_response_bytes,
            default_char_limit: p.default_char_limit,
            max_redirects: p.max_redirects,
            fetch_timeout_ms: p.fetch_timeout_ms,
            pdf_timeout_ms: p.pdf_timeout_ms,
            pdf_max_pages: p.pdf_max_pages,
            pdf_max_objects: p.pdf_max_objects,
            pdf_max_decoded_stream_bytes: p.pdf_max_decoded_stream_bytes,
            adapters: p.adapters.clone(),
            plugins: p.plugins.clone(),
            browser: p.browser.clone(),
        }
    }
}

fn non_empty_str(opt: &Option<String>) -> Option<&str> {
    opt.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

fn validate_domain_rule(field: &str, rule: &str) -> Result<(), String> {
    let trimmed = rule.trim();
    if trimmed.is_empty()
        || trimmed != rule
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('@')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!(
            "invalid domain rule {:?} in {}: expected bare host, *.domain, or host:port",
            rule, field
        ));
    }
    let host_part = if let Some(rest) = trimmed.strip_prefix("*.") {
        if rest.is_empty() || rest.contains('*') || rest.starts_with('.') {
            return Err(format!("invalid wildcard domain rule {:?} in {}", rule, field));
        }
        rest
    } else if trimmed.contains('*') {
        return Err(format!(
            "unsupported wildcard placement in {:?} ({}): only leading '*.' is allowed",
            rule, field
        ));
    } else {
        trimmed
    };
    // Optional :port suffix (for IPv4 / DNS hostnames).
    if let Some((h, p)) = host_part.rsplit_once(':') {
        if h.is_empty() || p.parse::<u16>().is_err() {
            return Err(format!("invalid host:port rule {:?} in {}", rule, field));
        }
    }
    Ok(())
}

impl WebPolicy {
    /// Explicitly author the search chain programmatically with `ChainSource::Explicit`
    /// provenance (all entries required unless explicitly marked optional).
    pub fn set_explicit_search_chain(&mut self, chain: Vec<String>) {
        self.search_chain_entries = chain
            .iter()
            .map(|b| ResolvedChainEntry {
                backend: b.clone(),
                optional: false,
                unconfigured: false,
            })
            .collect();
        self.search_chain = chain;
        self.search_chain_source = ChainSource::Explicit;
    }

    /// Explicitly author the extract chain programmatically with `ChainSource::Explicit`
    /// provenance (all entries required unless explicitly marked optional).
    pub fn set_explicit_extract_chain(&mut self, chain: Vec<String>) {
        self.extract_chain_entries = chain
            .iter()
            .map(|b| ResolvedChainEntry {
                backend: b.clone(),
                optional: false,
                unconfigured: false,
            })
            .collect();
        self.extract_chain = chain;
        self.extract_chain_source = ChainSource::Explicit;
    }

    /// Effective ordered search chain entries using explicit configuration
    /// provenance (`search_chain_source`), never inferring `optional: true`
    /// by value equality against the default chain (F7).
    pub fn effective_search_entries(&self) -> Vec<ResolvedChainEntry> {
        if !self.search_chain_entries.is_empty()
            && self
                .search_chain_entries
                .iter()
                .map(|e| e.backend.as_str())
                .eq(self.search_chain.iter().map(String::as_str))
        {
            return self.search_chain_entries.clone();
        }
        if self.search_chain_source == ChainSource::Default
            && self.search_chain_entries.is_empty()
            && self.search_chain == default_search_chain()
        {
            return default_search_chain_entries();
        }
        self.search_chain
            .iter()
            .map(|b| ResolvedChainEntry {
                backend: b.clone(),
                optional: false,
                unconfigured: false,
            })
            .collect()
    }

    /// Effective ordered extract chain entries using explicit configuration
    /// provenance (`extract_chain_source`), never inferring `optional: true`
    /// by value equality against the default chain (F7).
    pub fn effective_extract_entries(&self) -> Vec<ResolvedChainEntry> {
        if !self.extract_chain_entries.is_empty()
            && self
                .extract_chain_entries
                .iter()
                .map(|e| e.backend.as_str())
                .eq(self.extract_chain.iter().map(String::as_str))
        {
            return self.extract_chain_entries.clone();
        }
        if self.extract_chain_source == ChainSource::Default
            && self.extract_chain_entries.is_empty()
            && self.extract_chain == default_extract_chain()
        {
            return default_extract_chain_entries();
        }
        self.extract_chain
            .iter()
            .map(|b| ResolvedChainEntry {
                backend: b.clone(),
                optional: false,
                unconfigured: false,
            })
            .collect()
    }

    /// Look up the configured operator base URL for an `http:*` adapter
    /// (`for_search = true` allows `jina.search_url` fallback to `jina.url`).
    pub fn adapter_url(&self, backend: &str, for_search: bool) -> Option<&str> {
        match backend {
            HTTP_SEARXNG_BACKEND => non_empty_str(&self.adapters.searxng.url),
            HTTP_FIRECRAWL_BACKEND => non_empty_str(&self.adapters.firecrawl.url),
            HTTP_CRAWL4AI_BACKEND => non_empty_str(&self.adapters.crawl4ai.url),
            HTTP_JINA_BACKEND => {
                if for_search {
                    non_empty_str(&self.adapters.jina.search_url)
                        .or_else(|| non_empty_str(&self.adapters.jina.url))
                } else {
                    non_empty_str(&self.adapters.jina.url)
                }
            }
            _ => None,
        }
    }

    /// Look up the declared API key env var name (never secret value) for an adapter.
    pub fn adapter_api_key_env(&self, backend: &str) -> Option<&str> {
        match backend {
            HTTP_SEARXNG_BACKEND => non_empty_str(&self.adapters.searxng.api_key_env),
            HTTP_FIRECRAWL_BACKEND => non_empty_str(&self.adapters.firecrawl.api_key_env),
            HTTP_CRAWL4AI_BACKEND => non_empty_str(&self.adapters.crawl4ai.api_key_env),
            HTTP_JINA_BACKEND => non_empty_str(&self.adapters.jina.api_key_env),
            _ => None,
        }
    }

    /// Validate and reconcile optional/unconfigured entries in `search_chain_entries`
    /// and `extract_chain_entries` against configured adapter endpoints.
    ///
    /// Rules (REV1 §2.2 & W2 spec):
    /// - Unknown or wrong-capability backend IDs fail closed.
    /// - Duplicate backend IDs in one chain fail closed.
    /// - Empty chains fail closed.
    /// - Missing required endpoint URL for a sole configured backend OR any non-optional
    ///   backend fails closed.
    /// - In a multi-element chain, an `http:*` backend lacking its endpoint URL is
    ///   marked `unconfigured = true` ONLY if explicitly tagged `optional: true`,
    ///   and at least one backend in the chain remains configured.
    pub fn resolve_and_validate_chains(&mut self) -> Result<(), String> {
        self.resolve_and_validate_chains_with_plugin_dir(None)
    }

    pub fn resolve_and_validate_chains_with_plugin_dir(
        &mut self,
        plugin_dir: Option<&Path>,
    ) -> Result<(), String> {
        let mut bound_plugins: BTreeMap<String, WebPluginDescriptor> = BTreeMap::new();
        let search_entries = self.effective_search_entries();
        let resolved_search = validate_chain_entries(
            "web.search.chain",
            &search_entries,
            SUPPORTED_SEARCH_BACKENDS,
            true,
            self,
            plugin_dir,
            Some(&mut bound_plugins),
        )?;
        self.search_chain = resolved_search.iter().map(|e| e.backend.clone()).collect();
        self.search_chain_entries = resolved_search;

        let extract_entries = self.effective_extract_entries();
        let resolved_extract = validate_chain_entries(
            "web.extract.chain",
            &extract_entries,
            SUPPORTED_EXTRACT_BACKENDS,
            false,
            self,
            plugin_dir,
            Some(&mut bound_plugins),
        )?;
        self.extract_chain = resolved_extract.iter().map(|e| e.backend.clone()).collect();
        self.extract_chain_entries = resolved_extract;

        // Validate and freeze W4 `web_browser` plugin identity into `self.plugins` (BASE-DESIGN §3.1).
        if let Some(loaded) = self.browser.validate(self.egress_mode, plugin_dir, None)? {
            bound_plugins
                .entry(loaded.manifest.id.clone())
                .or_insert_with(|| WebPluginDescriptor {
                    id: loaded.manifest.id.clone(),
                    version: loaded.manifest.version.clone(),
                    roles: loaded.manifest.roles.clone(),
                    manifest_sha256: loaded.manifest_sha256.clone(),
                    code_sha256: loaded.code_sha256.clone(),
                    api_key_env: loaded.manifest.api_key_env.clone(),
                    endpoints: loaded.manifest.endpoints.clone(),
                    browser_capabilities: loaded.manifest.browser_capabilities.clone(),
                });
        }

        self.plugins = bound_plugins.into_values().collect();
        Ok(())
    }

    /// Fail-closed validation (OM-1.V): rejects unknown W2/W3/W4 backends, malformed
    /// chains, missing required adapter URLs or plugins, out-of-range limits,
    /// malformed domain rules, or invalid W4 browser configuration.
    pub fn validate(&self) -> Result<(), String> {
        self.validate_with_plugin_dir(None)
    }

    pub fn validate_with_plugin_dir(&self, plugin_dir: Option<&Path>) -> Result<(), String> {
        self.validate_with_plugin_dir_and_worktree(plugin_dir, None)
    }

    pub fn validate_with_plugin_dir_and_worktree(
        &self,
        plugin_dir: Option<&Path>,
        worktree: Option<&Path>,
    ) -> Result<(), String> {
        let search_entries = self.effective_search_entries();
        validate_chain_entries(
            "web.search.chain",
            &search_entries,
            SUPPORTED_SEARCH_BACKENDS,
            true,
            self,
            plugin_dir,
            None,
        )?;
        let extract_entries = self.effective_extract_entries();
        validate_chain_entries(
            "web.extract.chain",
            &extract_entries,
            SUPPORTED_EXTRACT_BACKENDS,
            false,
            self,
            plugin_dir,
            None,
        )?;

        // Validate every configured adapter endpoint URL (http/https, no userinfo,
        // unconditional IMDS floor).
        for (name, opt_url) in [
            ("web.adapters.searxng.url", &self.adapters.searxng.url),
            ("web.adapters.firecrawl.url", &self.adapters.firecrawl.url),
            ("web.adapters.crawl4ai.url", &self.adapters.crawl4ai.url),
            ("web.adapters.jina.url", &self.adapters.jina.url),
            ("web.adapters.jina.search_url", &self.adapters.jina.search_url),
        ] {
            if let Some(u) = opt_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                crate::web::guard::validate_adapter_endpoint(name, u)?;
            }
        }

        self.browser
            .validate(self.egress_mode, plugin_dir, worktree)?;
        if self.search_max_queries == 0 || self.search_max_queries > HARD_SEARCH_MAX_QUERIES {
            return Err(format!(
                "web.search.max_queries {} out of range 1..={}",
                self.search_max_queries, HARD_SEARCH_MAX_QUERIES
            ));
        }
        if self.search_max_results == 0 || self.search_max_results > HARD_SEARCH_MAX_RESULTS {
            return Err(format!(
                "web.search.max_results {} out of range 1..={}",
                self.search_max_results, HARD_SEARCH_MAX_RESULTS
            ));
        }
        if self.search_default_limit == 0 || self.search_default_limit > self.search_max_results {
            return Err(format!(
                "web.search.default_limit {} out of range 1..={}",
                self.search_default_limit, self.search_max_results
            ));
        }
        if self.search_timeout_ms == 0 {
            return Err("web.search.timeout_ms must be > 0".into());
        }
        if self.max_response_bytes == 0 || self.max_response_bytes > HARD_MAX_RESPONSE_BYTES {
            return Err(format!(
                "web.extract.max_response_bytes {} out of range 1..={}",
                self.max_response_bytes, HARD_MAX_RESPONSE_BYTES
            ));
        }
        if self.default_char_limit < MIN_CHAR_LIMIT || self.default_char_limit > MAX_CHAR_LIMIT {
            return Err(format!(
                "web.extract.default_char_limit {} out of range {}..={}",
                self.default_char_limit, MIN_CHAR_LIMIT, MAX_CHAR_LIMIT
            ));
        }
        if self.max_redirects > HARD_MAX_REDIRECTS {
            return Err(format!(
                "web.extract.max_redirects {} exceeds hard ceiling {}",
                self.max_redirects, HARD_MAX_REDIRECTS
            ));
        }
        if self.fetch_timeout_ms == 0 {
            return Err("web.extract.fetch_timeout_ms must be > 0".into());
        }
        if self.pdf_timeout_ms == 0 {
            return Err("web.extract.pdf_timeout_ms must be > 0".into());
        }
        if self.pdf_max_pages == 0 {
            return Err("web.extract.pdf_max_pages must be > 0".into());
        }
        if self.pdf_max_objects == 0 {
            return Err("web.extract.pdf_max_objects must be > 0".into());
        }
        if self.pdf_max_decoded_stream_bytes == 0 {
            return Err("web.extract.pdf_max_decoded_stream_bytes must be > 0".into());
        }
        for r in &self.fetch_allow {
            validate_domain_rule("web.policy.fetch_allow", r)?;
        }
        for r in &self.fetch_deny {
            validate_domain_rule("web.policy.fetch_deny", r)?;
        }
        for r in &self.browser.browser_allow {
            validate_domain_rule("web.policy.browser_allow", r)?;
        }
        for r in &self.browser.browser_deny {
            validate_domain_rule("web.policy.browser_deny", r)?;
        }
        Ok(())
    }

    /// Check whether `url` is admitted by `egress_mode`, `fetch_deny`, and `fetch_allow`.
    pub fn check_fetch_origin(&self, url: &reqwest::Url) -> Result<(), String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!(
                "WEB_POLICY_DENIED: scheme {:?} is not allowed; only http and https are admitted",
                url.scheme()
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| "WEB_POLICY_DENIED: URL is missing a host".to_string())?;
        let port = url.port_or_known_default();
        if self
            .fetch_deny
            .iter()
            .any(|rule| domain_matches_rule(host, port, rule))
        {
            return Err(format!(
                "WEB_POLICY_DENIED: host {:?} matches fetch_deny policy",
                host
            ));
        }
        match self.egress_mode {
            EgressMode::PublicInternet => Ok(()),
            EgressMode::AllowlistOnly => {
                if self
                    .fetch_allow
                    .iter()
                    .any(|rule| domain_matches_rule(host, port, rule))
                {
                    Ok(())
                } else {
                    Err(format!(
                        "WEB_POLICY_DENIED: host {:?} is not in fetch_allow under egress_mode=allowlist_only",
                        host
                    ))
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_chain_entries(
    field: &str,
    entries: &[ResolvedChainEntry],
    allowed: &[&str],
    for_search: bool,
    policy: &WebPolicy,
    plugin_dir: Option<&Path>,
    mut bound_plugins: Option<&mut BTreeMap<String, WebPluginDescriptor>>,
) -> Result<Vec<ResolvedChainEntry>, String> {
    if entries.is_empty() {
        return Err(format!("{} must not be empty", field));
    }
    let is_sole = entries.len() == 1;
    let mut seen = BTreeSet::new();
    let mut resolved = Vec::with_capacity(entries.len());
    let mut configured_count = 0usize;
    let required_role = if for_search { "web_search" } else { "web_extract" };

    for entry in entries {
        let name = entry.backend.trim();
        if name.is_empty() || name != entry.backend {
            return Err(format!(
                "malformed backend entry {:?} in {}",
                entry.backend, field
            ));
        }
        let plugin_id = parse_plugin_backend(name);
        if !allowed.contains(&name) && plugin_id.is_none() {
            return Err(format!(
                "unsupported {} backend {:?} in W3; supported: {:?} or plugin:<id> (no silent substitution)",
                field, name, allowed
            ));
        }
        if !seen.insert(name.to_string()) {
            return Err(format!(
                "duplicate backend {:?} in {}",
                name, field
            ));
        }

        if let Some(pid) = plugin_id {
            match crate::plugin::load_plugin(pid, plugin_dir, required_role) {
                Ok(loaded) => {
                    configured_count += 1;
                    if let Some(ref mut map) = bound_plugins {
                        map.entry(loaded.manifest.id.clone()).or_insert_with(|| {
                            WebPluginDescriptor {
                                id: loaded.manifest.id.clone(),
                                version: loaded.manifest.version.clone(),
                                roles: loaded.manifest.roles.clone(),
                                manifest_sha256: loaded.manifest_sha256.clone(),
                                code_sha256: loaded.code_sha256.clone(),
                                api_key_env: loaded.manifest.api_key_env.clone(),
                                endpoints: loaded.manifest.endpoints.clone(),
                                browser_capabilities: loaded.manifest.browser_capabilities.clone(),
                            }
                        });
                    }
                    resolved.push(ResolvedChainEntry {
                        backend: name.to_string(),
                        optional: entry.optional,
                        unconfigured: false,
                    });
                }
                Err(_) if !is_sole && entry.optional && !crate::plugin::plugin_exists(pid, plugin_dir) => {
                    resolved.push(ResolvedChainEntry {
                        backend: name.to_string(),
                        optional: true,
                        unconfigured: true,
                    });
                }
                Err(e) => {
                    return Err(format!(
                        "invalid {} plugin backend {:?}: {}",
                        field, name, e
                    ));
                }
            }
            continue;
        }

        let requires_url = name.starts_with("http:");
        let has_url = !requires_url || policy.adapter_url(name, for_search).is_some();

        if has_url {
            if let Some(u) = policy.adapter_url(name, for_search) {
                crate::web::guard::validate_adapter_endpoint(name, u)?;
            }
            configured_count += 1;
            resolved.push(ResolvedChainEntry {
                backend: name.to_string(),
                optional: entry.optional,
                unconfigured: false,
            });
        } else if !is_sole && entry.optional {
            resolved.push(ResolvedChainEntry {
                backend: name.to_string(),
                optional: true,
                unconfigured: true,
            });
        } else {
            return Err(format!(
                "missing required endpoint URL/env for {} backend {:?} ({})",
                field,
                name,
                expected_env_hint(name, for_search)
            ));
        }
    }

    if configured_count == 0 {
        return Err(format!(
            "{} has zero configured backends (all entries unconfigured); refusing silent substitution",
            field
        ));
    }

    Ok(resolved)
}

fn expected_env_hint(backend: &str, for_search: bool) -> &'static str {
    match backend {
        HTTP_SEARXNG_BACKEND => "set SEARXNG_URL or web.adapters.searxng.url",
        HTTP_FIRECRAWL_BACKEND => "set FIRECRAWL_API_URL or web.adapters.firecrawl.url",
        HTTP_CRAWL4AI_BACKEND => "set CRAWL4AI_URL or web.adapters.crawl4ai.url",
        HTTP_JINA_BACKEND if for_search => {
            "set JINA_SEARCH_URL / JINA_API_URL or web.adapters.jina.search_url"
        }
        HTTP_JINA_BACKEND => "set JINA_READER_URL / JINA_API_URL or web.adapters.jina.url",
        _ => "configure required endpoint",
    }
}

/// Match a URL host (+ optional port) against a rule (`example.com`, `*.example.com`,
/// or `localhost:3000`). Case-insensitive, trailing-dot normalized.
pub fn domain_matches_rule(host: &str, port: Option<u16>, rule: &str) -> bool {
    let host_norm = host.trim_end_matches('.').to_ascii_lowercase();
    let rule_norm = rule.trim().to_ascii_lowercase();
    if rule_norm.is_empty() {
        return false;
    }
    let (rule_host, rule_port) = if let Some((h, p)) = rule_norm.rsplit_once(':') {
        if let Ok(parsed_port) = p.parse::<u16>() {
            (h, Some(parsed_port))
        } else {
            (rule_norm.as_str(), None)
        }
    } else {
        (rule_norm.as_str(), None)
    };
    if let Some(rp) = rule_port {
        if port != Some(rp) {
            return false;
        }
    }
    let rule_host = rule_host.trim_end_matches('.');
    if let Some(suffix) = rule_host.strip_prefix("*.") {
        // Matches strictly subdomains of `suffix` (e.g. `api.github.com` for `*.github.com`),
        // never `evilgithub.com` and never bare `github.com`.
        host_norm.len() > suffix.len() + 1
            && host_norm.ends_with(suffix)
            && host_norm.as_bytes()[host_norm.len() - suffix.len() - 1] == b'.'
    } else {
        host_norm == rule_host
    }
}

pub fn parse_browser_interaction_policy(raw: &str) -> Result<BrowserInteractionPolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "read_only" => Ok(BrowserInteractionPolicy::ReadOnly),
        "interactive" => Ok(BrowserInteractionPolicy::Interactive),
        "ask" => Ok(BrowserInteractionPolicy::Ask),
        "interactive_unattended" => Ok(BrowserInteractionPolicy::InteractiveUnattended),
        other => Err(format!(
            "unknown web.browser.interaction_policy {:?}; expected read_only, interactive, ask, or interactive_unattended",
            other
        )),
    }
}

pub fn parse_browser_js_eval_policy(raw: &str) -> Result<BrowserJsEvalPolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "disabled" => Ok(BrowserJsEvalPolicy::Disabled),
        "ask" => Ok(BrowserJsEvalPolicy::Ask),
        "allow" => Ok(BrowserJsEvalPolicy::Allow),
        other => Err(format!(
            "unknown web.browser.js_eval {:?}; expected disabled, ask, or allow",
            other
        )),
    }
}

pub fn parse_browser_download_policy(raw: &str) -> Result<BrowserDownloadPolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "deny" => Ok(BrowserDownloadPolicy::Deny),
        "quarantine" => Ok(BrowserDownloadPolicy::Quarantine),
        other => Err(format!(
            "unknown web.browser.downloads {:?}; expected deny or quarantine",
            other
        )),
    }
}
