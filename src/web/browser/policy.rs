//! Browser capability policy, adapter capabilities, risk acceptance,
//! origin/URL admission, and panic-free numeric/viewport clamping
//! (Increment W4 — BASE-DESIGN §3.1–§3.2, Correction 01 §2.1, A04 §3.1–§3.4).

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use reqwest::Url;
use serde::{Deserialize, Serialize};

use crate::types::sha256_hex;
use crate::web::guard::{
    is_imds_hostname, is_imds_or_link_local, screen_url_for_secrets, validate_ip, DnsResolver,
    GuardError,
};
use crate::web::policy::{
    domain_matches_rule, parse_plugin_backend, BrowserDownloadPolicy, BrowserInteractionPolicy,
    BrowserJsEvalPolicy, EgressMode, WebPolicy,
};

pub const DEFAULT_MAX_OPEN_TABS: usize = 4;
pub const MIN_MAX_OPEN_TABS: usize = 1;
pub const HARD_MAX_OPEN_TABS: usize = 8;

pub const DEFAULT_MAX_SNAPSHOT_NODES: usize = 500;
pub const MIN_SNAPSHOT_NODES: usize = 50;
pub const HARD_MAX_SNAPSHOT_NODES: usize = 2_000;

pub const DEFAULT_MAX_WAIT_MS: u64 = 10_000;
pub const HARD_MAX_WAIT_MS: u64 = 10_000;

pub const DEFAULT_MAX_EVAL_TIMEOUT_MS: u64 = 5_000;
pub const MIN_EVAL_TIMEOUT_MS: u64 = 100;
pub const HARD_MAX_EVAL_TIMEOUT_MS: u64 = 5_000;

pub const DEFAULT_MAX_VIEWPORT_WIDTH: u64 = 1_920;
pub const MIN_VIEWPORT_WIDTH: u64 = 320;
pub const HARD_MAX_VIEWPORT_WIDTH: u64 = 3_840;

pub const DEFAULT_MAX_VIEWPORT_HEIGHT: u64 = 1_080;
pub const MIN_VIEWPORT_HEIGHT: u64 = 240;
pub const HARD_MAX_VIEWPORT_HEIGHT: u64 = 2_160;

pub const DEFAULT_OWNED_VIEWPORT_WIDTH: u64 = 1_280;
pub const DEFAULT_OWNED_VIEWPORT_HEIGHT: u64 = 720;

pub const MIN_OBSERVED_VIEWPORT_DIM: u64 = 1;
pub const MAX_OBSERVED_VIEWPORT_DIM: u64 = 10_000;
pub const MAX_RELATIVE_DELTA: i64 = 10_000;

pub const DEFAULT_MAX_SCREENSHOT_BYTES: usize = 5 * 1024 * 1024;
pub const HARD_MAX_SCREENSHOT_BYTES: usize = 10 * 1024 * 1024;

pub const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 10 * 1024 * 1024;
pub const HARD_MAX_DOWNLOAD_BYTES: usize = 25 * 1024 * 1024;

pub const DEFAULT_ACTION_TIMEOUT_MS: u64 = 20_000;
pub const DEFAULT_SESSION_IDLE_TIMEOUT_MS: u64 = 300_000;

pub const ALLOWED_ENGINES: &[&str] = &["chromium", "firefox", "webkit", "fixture"];
pub const ALLOWED_INTERCEPTION_SCOPES: &[&str] = &[
    "document",
    "redirect",
    "subresource",
    "xhr_fetch",
    "form_post",
    "websocket_handshake",
];

pub const IMDS_BLOCKED_HOSTS: &[&str] = &[
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",
    "fd00:ec2::254",
];

/// Honest three-level security boundary classification (BASE-DESIGN §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnforcementLabel {
    #[serde(rename = "HOST-ENFORCED")]
    HostEnforced,
    #[serde(rename = "PARTIAL")]
    Partial,
    #[serde(rename = "DELEGATED (NOT HOST-ENFORCED)")]
    Delegated,
}

impl EnforcementLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostEnforced => "HOST-ENFORCED",
            Self::Partial => "PARTIAL",
            Self::Delegated => "DELEGATED (NOT HOST-ENFORCED)",
        }
    }
}

/// Static manifest & runtime handshake browser adapter capabilities (BASE-DESIGN §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserCapabilities {
    pub engine: String,
    pub supports_request_interception: bool,
    #[serde(default)]
    pub interception_scope: Vec<String>,
    pub supports_network_telemetry: bool,
    pub supports_download_control: bool,
    pub supports_ax_snapshot: bool,
    pub supports_screenshot: bool,
    pub supports_js_eval: bool,
    pub supports_owned_launch: bool,
    pub supports_attach_cdp: bool,
    pub supports_isolated_profiles: bool,
}

impl BrowserCapabilities {
    pub fn validate(&self) -> Result<(), String> {
        if !ALLOWED_ENGINES.contains(&self.engine.as_str()) {
            return Err(format!(
                "invalid browser_capabilities.engine {:?}; expected one of {:?}",
                self.engine, ALLOWED_ENGINES
            ));
        }
        let mut seen = BTreeSet::new();
        for scope in &self.interception_scope {
            if !ALLOWED_INTERCEPTION_SCOPES.contains(&scope.as_str()) {
                return Err(format!(
                    "invalid browser_capabilities.interception_scope entry {:?}",
                    scope
                ));
            }
            if !seen.insert(scope.as_str()) {
                return Err(format!(
                    "duplicate browser_capabilities.interception_scope entry {:?}",
                    scope
                ));
            }
        }
        if self.supports_request_interception && self.interception_scope.is_empty() {
            return Err(
                "browser_capabilities.interception_scope must be non-empty when supports_request_interception is true"
                    .into(),
            );
        }
        if !self.supports_ax_snapshot {
            return Err(
                "browser_capabilities.supports_ax_snapshot must be true for compliant W4 adapters"
                    .into(),
            );
        }
        if !self.supports_isolated_profiles {
            return Err(
                "browser_capabilities.supports_isolated_profiles must be true for compliant W4 adapters"
                    .into(),
            );
        }
        Ok(())
    }

    /// True iff adapter declares both `supports_request_interception: true` and
    /// at least `"subresource"` and `"redirect"` in `interception_scope` (BASE-DESIGN §3.2).
    pub fn has_strict_request_interception(&self) -> bool {
        self.supports_request_interception
            && self.interception_scope.iter().any(|s| s == "subresource")
            && self.interception_scope.iter().any(|s| s == "redirect")
    }

    /// Enforce BASE-DESIGN §3.2 capability consistency between frozen manifest
    /// capabilities and runtime `init.result.capabilities`:
    /// - Security-relevant booleans may never downgrade from `true` to `false`.
    /// - Runtime `init` may never upgrade any capability beyond the frozen manifest.
    pub fn verify_runtime_consistency(&self, runtime: &BrowserCapabilities) -> Result<(), String> {
        runtime.validate().map_err(|e| {
            format!(
                "WEB_ADAPTER_CAPABILITY_MISMATCH: invalid runtime capabilities: {}",
                e
            )
        })?;
        if runtime.engine != self.engine {
            return Err(format!(
                "WEB_ADAPTER_CAPABILITY_MISMATCH: runtime engine {:?} != manifest engine {:?}",
                runtime.engine, self.engine
            ));
        }

        let security_flags = [
            (
                "supports_request_interception",
                self.supports_request_interception,
                runtime.supports_request_interception,
            ),
            (
                "supports_network_telemetry",
                self.supports_network_telemetry,
                runtime.supports_network_telemetry,
            ),
            (
                "supports_download_control",
                self.supports_download_control,
                runtime.supports_download_control,
            ),
            (
                "supports_owned_launch",
                self.supports_owned_launch,
                runtime.supports_owned_launch,
            ),
            (
                "supports_attach_cdp",
                self.supports_attach_cdp,
                runtime.supports_attach_cdp,
            ),
            (
                "supports_isolated_profiles",
                self.supports_isolated_profiles,
                runtime.supports_isolated_profiles,
            ),
        ];
        for (name, manifest_val, runtime_val) in security_flags {
            if manifest_val && !runtime_val {
                return Err(format!(
                    "WEB_ADAPTER_CAPABILITY_MISMATCH: runtime init downgraded {} from true to false",
                    name
                ));
            }
            if !manifest_val && runtime_val {
                return Err(format!(
                    "WEB_ADAPTER_CAPABILITY_MISMATCH: runtime init upgraded {} from false to true",
                    name
                ));
            }
        }

        let non_security_flags = [
            (
                "supports_ax_snapshot",
                self.supports_ax_snapshot,
                runtime.supports_ax_snapshot,
            ),
            (
                "supports_screenshot",
                self.supports_screenshot,
                runtime.supports_screenshot,
            ),
            (
                "supports_js_eval",
                self.supports_js_eval,
                runtime.supports_js_eval,
            ),
        ];
        for (name, manifest_val, runtime_val) in non_security_flags {
            if !manifest_val && runtime_val {
                return Err(format!(
                    "WEB_ADAPTER_CAPABILITY_MISMATCH: runtime init upgraded {} from false to true",
                    name
                ));
            }
        }

        let manifest_scopes: BTreeSet<&str> =
            self.interception_scope.iter().map(String::as_str).collect();
        let runtime_scopes: BTreeSet<&str> = runtime
            .interception_scope
            .iter()
            .map(String::as_str)
            .collect();
        for extra in runtime_scopes.difference(&manifest_scopes) {
            return Err(format!(
                "WEB_ADAPTER_CAPABILITY_MISMATCH: runtime init added undeclared interception_scope {:?}",
                extra
            ));
        }
        if self.has_strict_request_interception() && !runtime.has_strict_request_interception() {
            return Err(
                "WEB_ADAPTER_CAPABILITY_MISMATCH: runtime init dropped strict interception_scope (subresource/redirect)"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Structured operator risk acceptance bound into `PolicyManifest::hash()` (BASE-DESIGN §2 D3 & §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskAcceptance {
    pub operator_id: String,
    pub reason: String,
    pub accepted_tiers: Vec<String>,
    pub profile_id: String,
    pub allowed_origins: Vec<String>,
    pub expires_at_utc: String,
}

impl RiskAcceptance {
    pub fn sha256(&self) -> String {
        let canonical = serde_json::to_string(self).unwrap_or_default();
        sha256_hex(canonical.as_bytes())
    }

    pub fn accepts_tier(&self, tier: &str) -> bool {
        self.accepted_tiers.iter().any(|t| t == tier)
    }

    pub fn validate(
        &self,
        expected_profile_id: &str,
        egress_mode: EgressMode,
        browser_allow: &[String],
        browser_deny: &[String],
        now_unix_secs: i64,
    ) -> Result<(), String> {
        if self.operator_id.trim().is_empty() {
            return Err("web.browser.risk_acceptance.operator_id must not be empty".into());
        }
        if self.reason.trim().is_empty() {
            return Err("web.browser.risk_acceptance.reason must not be empty".into());
        }
        if self.accepted_tiers.is_empty() {
            return Err("web.browser.risk_acceptance.accepted_tiers must not be empty".into());
        }
        let mut seen_tiers = BTreeSet::new();
        for t in &self.accepted_tiers {
            if !matches!(t.as_str(), "T2" | "T3") {
                return Err(format!(
                    "web.browser.risk_acceptance.accepted_tiers contains invalid tier {:?}; expected \"T2\" or \"T3\"",
                    t
                ));
            }
            if !seen_tiers.insert(t.as_str()) {
                return Err(format!(
                    "web.browser.risk_acceptance.accepted_tiers contains duplicate tier {:?}",
                    t
                ));
            }
        }
        if self.profile_id != expected_profile_id {
            return Err(format!(
                "web.browser.risk_acceptance.profile_id {:?} does not match configured profile {:?}",
                self.profile_id, expected_profile_id
            ));
        }
        if self.allowed_origins.is_empty() {
            return Err("web.browser.risk_acceptance.allowed_origins must be non-empty".into());
        }
        for origin in &self.allowed_origins {
            validate_exact_origin(
                "web.browser.risk_acceptance.allowed_origins",
                origin,
                egress_mode,
                browser_allow,
                browser_deny,
            )?;
        }
        let expires_unix = parse_rfc3339_utc(&self.expires_at_utc).map_err(|e| {
            format!(
                "invalid web.browser.risk_acceptance.expires_at_utc {:?}: {}",
                self.expires_at_utc, e
            )
        })?;
        if expires_unix <= now_unix_secs {
            return Err(format!(
                "web.browser.risk_acceptance expired at {}",
                self.expires_at_utc
            ));
        }
        Ok(())
    }
}

fn default_max_open_tabs() -> usize {
    DEFAULT_MAX_OPEN_TABS
}
fn default_max_snapshot_nodes() -> usize {
    DEFAULT_MAX_SNAPSHOT_NODES
}
fn default_max_wait_ms() -> u64 {
    DEFAULT_MAX_WAIT_MS
}
fn default_max_eval_timeout_ms() -> u64 {
    DEFAULT_MAX_EVAL_TIMEOUT_MS
}
fn default_max_viewport_width() -> u64 {
    DEFAULT_MAX_VIEWPORT_WIDTH
}
fn default_max_viewport_height() -> u64 {
    DEFAULT_MAX_VIEWPORT_HEIGHT
}
fn default_max_screenshot_bytes() -> usize {
    DEFAULT_MAX_SCREENSHOT_BYTES
}
fn default_max_download_bytes() -> usize {
    DEFAULT_MAX_DOWNLOAD_BYTES
}
fn default_action_timeout_ms() -> u64 {
    DEFAULT_ACTION_TIMEOUT_MS
}
fn default_session_idle_timeout_ms() -> u64 {
    DEFAULT_SESSION_IDLE_TIMEOUT_MS
}

fn is_default_max_open_tabs(v: &usize) -> bool {
    *v == DEFAULT_MAX_OPEN_TABS
}
fn is_default_max_snapshot_nodes(v: &usize) -> bool {
    *v == DEFAULT_MAX_SNAPSHOT_NODES
}
fn is_default_max_wait_ms(v: &u64) -> bool {
    *v == DEFAULT_MAX_WAIT_MS
}
fn is_default_max_eval_timeout_ms(v: &u64) -> bool {
    *v == DEFAULT_MAX_EVAL_TIMEOUT_MS
}
fn is_default_max_viewport_width(v: &u64) -> bool {
    *v == DEFAULT_MAX_VIEWPORT_WIDTH
}
fn is_default_max_viewport_height(v: &u64) -> bool {
    *v == DEFAULT_MAX_VIEWPORT_HEIGHT
}
fn is_default_max_screenshot_bytes(v: &usize) -> bool {
    *v == DEFAULT_MAX_SCREENSHOT_BYTES
}
fn is_default_max_download_bytes(v: &usize) -> bool {
    *v == DEFAULT_MAX_DOWNLOAD_BYTES
}
fn is_default_action_timeout_ms(v: &u64) -> bool {
    *v == DEFAULT_ACTION_TIMEOUT_MS
}
fn is_default_session_idle_timeout_ms(v: &u64) -> bool {
    *v == DEFAULT_SESSION_IDLE_TIMEOUT_MS
}

/// Complete W4 browser policy (promoted in-place from `BrowserPolicyStub`,
/// preserving 100% W1–W3 YAML/snapshot backwards compatibility).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attach_cdp_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_root: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub interaction_policy: BrowserInteractionPolicy,
    #[serde(default)]
    pub js_eval: BrowserJsEvalPolicy,
    #[serde(default)]
    pub downloads: BrowserDownloadPolicy,
    #[serde(default)]
    pub allow_uploads: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_staging_dir: Option<String>,
    #[serde(default)]
    pub allow_delegated_browser_egress: bool,
    #[serde(default)]
    pub browser_allow: Vec<String>,
    #[serde(default)]
    pub browser_deny: Vec<String>,
    #[serde(
        default = "default_max_open_tabs",
        skip_serializing_if = "is_default_max_open_tabs"
    )]
    pub max_open_tabs: usize,
    #[serde(
        default = "default_max_snapshot_nodes",
        skip_serializing_if = "is_default_max_snapshot_nodes"
    )]
    pub max_snapshot_nodes: usize,
    #[serde(
        default = "default_max_wait_ms",
        skip_serializing_if = "is_default_max_wait_ms"
    )]
    pub max_wait_ms: u64,
    #[serde(
        default = "default_max_eval_timeout_ms",
        skip_serializing_if = "is_default_max_eval_timeout_ms"
    )]
    pub max_eval_timeout_ms: u64,
    #[serde(
        default = "default_max_viewport_width",
        skip_serializing_if = "is_default_max_viewport_width"
    )]
    pub max_viewport_width: u64,
    #[serde(
        default = "default_max_viewport_height",
        skip_serializing_if = "is_default_max_viewport_height"
    )]
    pub max_viewport_height: u64,
    #[serde(
        default = "default_max_screenshot_bytes",
        skip_serializing_if = "is_default_max_screenshot_bytes"
    )]
    pub max_screenshot_bytes: usize,
    #[serde(
        default = "default_max_download_bytes",
        skip_serializing_if = "is_default_max_download_bytes"
    )]
    pub max_download_bytes: usize,
    #[serde(
        default = "default_action_timeout_ms",
        skip_serializing_if = "is_default_action_timeout_ms"
    )]
    pub action_timeout_ms: u64,
    #[serde(
        default = "default_session_idle_timeout_ms",
        skip_serializing_if = "is_default_session_idle_timeout_ms"
    )]
    pub session_idle_timeout_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_acceptance: Option<RiskAcceptance>,
}

impl Default for BrowserPolicy {
    fn default() -> Self {
        Self {
            backend: None,
            attach_cdp_url: None,
            profile: None,
            profile_root: None,
            allowed_origins: Vec::new(),
            interaction_policy: BrowserInteractionPolicy::ReadOnly,
            js_eval: BrowserJsEvalPolicy::Disabled,
            downloads: BrowserDownloadPolicy::Deny,
            allow_uploads: false,
            upload_staging_dir: None,
            allow_delegated_browser_egress: false,
            browser_allow: Vec::new(),
            browser_deny: Vec::new(),
            max_open_tabs: DEFAULT_MAX_OPEN_TABS,
            max_snapshot_nodes: DEFAULT_MAX_SNAPSHOT_NODES,
            max_wait_ms: DEFAULT_MAX_WAIT_MS,
            max_eval_timeout_ms: DEFAULT_MAX_EVAL_TIMEOUT_MS,
            max_viewport_width: DEFAULT_MAX_VIEWPORT_WIDTH,
            max_viewport_height: DEFAULT_MAX_VIEWPORT_HEIGHT,
            max_screenshot_bytes: DEFAULT_MAX_SCREENSHOT_BYTES,
            max_download_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
            action_timeout_ms: DEFAULT_ACTION_TIMEOUT_MS,
            session_idle_timeout_ms: DEFAULT_SESSION_IDLE_TIMEOUT_MS,
            risk_acceptance: None,
        }
    }
}

impl BrowserPolicy {
    pub fn is_enabled(&self) -> bool {
        self.backend_trimmed().is_some()
    }

    pub fn backend_trimmed(&self) -> Option<&str> {
        let raw = self.backend.as_deref()?.trim();
        if raw.is_empty() || raw.eq_ignore_ascii_case("none") {
            None
        } else {
            Some(raw)
        }
    }

    pub fn backend_plugin_id(&self) -> Option<&str> {
        let raw = self.backend_trimmed()?;
        parse_plugin_backend(raw)
    }

    pub fn effective_profile_id(&self) -> &str {
        self.profile
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("ephemeral")
    }

    pub fn is_ephemeral(&self) -> bool {
        self.effective_profile_id() == "ephemeral"
    }

    pub fn attach_cdp_url_trimmed(&self) -> Option<&str> {
        self.attach_cdp_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    pub fn ownership(&self) -> &'static str {
        if self.attach_cdp_url_trimmed().is_some() {
            "attached"
        } else {
            "owned"
        }
    }

    pub fn is_attached(&self) -> bool {
        self.attach_cdp_url_trimmed().is_some()
    }

    /// Validate numeric bounds, profile id, origins, attach URL, uploads,
    /// risk acceptance, and static capability gates (BASE-DESIGN §3.1, Correction 01 §2.1).
    pub fn validate(
        &self,
        egress_mode: EgressMode,
        plugin_dir: Option<&Path>,
        worktree: Option<&Path>,
    ) -> Result<Option<crate::plugin::LoadedPlugin>, String> {
        // Always validate numeric bounds even if disabled so invalid config fails closed.
        if self.max_open_tabs < MIN_MAX_OPEN_TABS || self.max_open_tabs > HARD_MAX_OPEN_TABS {
            return Err(format!(
                "web.browser.max_open_tabs {} out of range {}..={}",
                self.max_open_tabs, MIN_MAX_OPEN_TABS, HARD_MAX_OPEN_TABS
            ));
        }
        if self.max_snapshot_nodes < MIN_SNAPSHOT_NODES
            || self.max_snapshot_nodes > HARD_MAX_SNAPSHOT_NODES
        {
            return Err(format!(
                "web.browser.max_snapshot_nodes {} out of range {}..={}",
                self.max_snapshot_nodes, MIN_SNAPSHOT_NODES, HARD_MAX_SNAPSHOT_NODES
            ));
        }
        if self.max_wait_ms > HARD_MAX_WAIT_MS {
            return Err(format!(
                "web.browser.max_wait_ms {} out of range 0..={}",
                self.max_wait_ms, HARD_MAX_WAIT_MS
            ));
        }
        if self.max_eval_timeout_ms < MIN_EVAL_TIMEOUT_MS
            || self.max_eval_timeout_ms > HARD_MAX_EVAL_TIMEOUT_MS
        {
            return Err(format!(
                "web.browser.max_eval_timeout_ms {} out of range {}..={}",
                self.max_eval_timeout_ms, MIN_EVAL_TIMEOUT_MS, HARD_MAX_EVAL_TIMEOUT_MS
            ));
        }
        if self.max_viewport_width < MIN_VIEWPORT_WIDTH
            || self.max_viewport_width > HARD_MAX_VIEWPORT_WIDTH
        {
            return Err(format!(
                "web.browser.max_viewport_width {} out of range {}..={}",
                self.max_viewport_width, MIN_VIEWPORT_WIDTH, HARD_MAX_VIEWPORT_WIDTH
            ));
        }
        if self.max_viewport_height < MIN_VIEWPORT_HEIGHT
            || self.max_viewport_height > HARD_MAX_VIEWPORT_HEIGHT
        {
            return Err(format!(
                "web.browser.max_viewport_height {} out of range {}..={}",
                self.max_viewport_height, MIN_VIEWPORT_HEIGHT, HARD_MAX_VIEWPORT_HEIGHT
            ));
        }
        if self.max_screenshot_bytes == 0 || self.max_screenshot_bytes > HARD_MAX_SCREENSHOT_BYTES {
            return Err(format!(
                "web.browser.max_screenshot_bytes {} out of range 1..={}",
                self.max_screenshot_bytes, HARD_MAX_SCREENSHOT_BYTES
            ));
        }
        if self.max_download_bytes == 0 || self.max_download_bytes > HARD_MAX_DOWNLOAD_BYTES {
            return Err(format!(
                "web.browser.max_download_bytes {} out of range 1..={}",
                self.max_download_bytes, HARD_MAX_DOWNLOAD_BYTES
            ));
        }
        if self.action_timeout_ms == 0 {
            return Err("web.browser.action_timeout_ms must be >= 1".into());
        }
        if self.session_idle_timeout_ms == 0 {
            return Err("web.browser.session_idle_timeout_ms must be >= 1".into());
        }

        let Some(raw_backend) = self.backend_trimmed() else {
            return Ok(None);
        };

        let Some(plugin_id) = parse_plugin_backend(raw_backend) else {
            return Err(format!(
                "invalid web.browser.backend {:?}; expected \"none\" or \"plugin:<id>\" where <id> matches [a-z0-9][a-z0-9_-]{{0,63}}",
                raw_backend
            ));
        };

        let loaded = crate::plugin::load_plugin(plugin_id, plugin_dir, "web_browser")
            .map_err(|e| format!("invalid web.browser.backend {:?}: {}", raw_backend, e))?;
        let caps = loaded
            .manifest
            .browser_capabilities
            .as_ref()
            .ok_or_else(|| {
                format!(
                    "web_browser plugin {:?} is missing required browser_capabilities",
                    plugin_id
                )
            })?;
        caps.validate()?;

        // Profile ID validation
        let profile_id = self.effective_profile_id();
        if profile_id != "ephemeral" && !valid_profile_id(profile_id) {
            return Err(format!(
                "invalid web.browser.profile {:?}; expected \"ephemeral\" or [a-z0-9][a-z0-9_-]{{0,63}}",
                profile_id
            ));
        }

        // Attach CDP URL validation (loopback only, http or ws, no userinfo)
        if let Some(cdp) = self.attach_cdp_url_trimmed() {
            validate_loopback_cdp_url(cdp)?;
            if !caps.supports_attach_cdp {
                return Err(format!(
                    "web.browser.attach_cdp_url is set but plugin {:?} declares supports_attach_cdp: false",
                    plugin_id
                ));
            }
        } else if !caps.supports_owned_launch {
            return Err(format!(
                "web.browser owned mode requires supports_owned_launch: true on plugin {:?}",
                plugin_id
            ));
        }

        // Named profile requires non-empty allowed_origins; validate all allowed_origins
        if !self.is_ephemeral() && self.allowed_origins.is_empty() {
            return Err(format!(
                "named browser profile {:?} requires non-empty web.browser.allowed_origins",
                profile_id
            ));
        }
        for origin in &self.allowed_origins {
            validate_exact_origin(
                "web.browser.allowed_origins",
                origin,
                egress_mode,
                &self.browser_allow,
                &self.browser_deny,
            )?;
        }

        // Uploads validation
        if self.allow_uploads {
            let staging = self
                .upload_staging_dir
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "web.browser.allow_uploads=true requires a valid web.browser.upload_staging_dir"
                        .to_string()
                })?;
            if let Some(wt) = worktree {
                crate::web::browser::profile::ensure_path_outside_worktree_and_git(
                    Path::new(staging),
                    wt,
                    "web.browser.upload_staging_dir",
                )?;
            } else {
                ensure_not_git_dir_syntax(Path::new(staging), "web.browser.upload_staging_dir")?;
            }
        }

        if let Some(ref root) = self.profile_root {
            let trimmed = root.trim();
            if trimmed.is_empty() {
                return Err("web.browser.profile_root must not be empty when specified".into());
            }
            if let Some(wt) = worktree {
                crate::web::browser::profile::ensure_path_outside_worktree_and_git(
                    Path::new(trimmed),
                    wt,
                    "web.browser.profile_root",
                )?;
            } else {
                ensure_not_git_dir_syntax(Path::new(trimmed), "web.browser.profile_root")?;
            }
        }

        // Downloads quarantine requires adapter download control
        if self.downloads == BrowserDownloadPolicy::Quarantine && !caps.supports_download_control {
            return Err(format!(
                "web.browser.downloads=quarantine requires supports_download_control: true on plugin {:?}",
                plugin_id
            ));
        }

        // Risk acceptance validation
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if self.interaction_policy == BrowserInteractionPolicy::InteractiveUnattended {
            let ra = self.risk_acceptance.as_ref().ok_or_else(|| {
                "web.browser.interaction_policy=interactive_unattended requires a valid web.browser.risk_acceptance"
                    .to_string()
            })?;
            ra.validate(
                profile_id,
                egress_mode,
                &self.browser_allow,
                &self.browser_deny,
                now_unix,
            )?;
            if !ra.accepts_tier("T2") {
                return Err(
                    "web.browser.interaction_policy=interactive_unattended requires risk_acceptance.accepted_tiers to include \"T2\""
                        .into(),
                );
            }
        } else if let Some(ref ra) = self.risk_acceptance {
            ra.validate(
                profile_id,
                egress_mode,
                &self.browser_allow,
                &self.browser_deny,
                now_unix,
            )?;
        }

        // Decision 1: allowlist_only requires strict request interception unless
        // allow_delegated_browser_egress: true is explicitly opted in.
        if egress_mode == EgressMode::AllowlistOnly
            && !caps.has_strict_request_interception()
            && !self.allow_delegated_browser_egress
        {
            return Err(format!(
                "WEB_POLICY_DENIED: egress_mode=allowlist_only requires strict request interception (supports_request_interception=true with subresource & redirect scope) on plugin {:?}, or explicit allow_delegated_browser_egress=true",
                plugin_id
            ));
        }

        Ok(Some(loaded))
    }
}

fn ensure_not_git_dir_syntax(path: &Path, field: &str) -> Result<(), String> {
    for comp in path.components() {
        if let std::path::Component::Normal(s) = comp {
            if s.to_string_lossy().eq_ignore_ascii_case(".git") {
                return Err(format!(
                    "{} ({}) must not be inside .git/",
                    field,
                    path.display()
                ));
            }
        }
    }
    Ok(())
}

pub fn valid_profile_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    let mut chars = id.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

pub fn validate_loopback_cdp_url(raw: &str) -> Result<Url, String> {
    if raw.trim().is_empty() || raw.chars().any(|c| c.is_control()) {
        return Err(format!("invalid web.browser.attach_cdp_url {:?}", raw));
    }
    let parsed = Url::parse(raw)
        .map_err(|e| format!("invalid web.browser.attach_cdp_url {:?}: {}", raw, e))?;
    if !matches!(parsed.scheme(), "http" | "ws") {
        return Err(format!(
            "web.browser.attach_cdp_url scheme {:?} must be http or ws",
            parsed.scheme()
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("web.browser.attach_cdp_url must not contain userinfo".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "web.browser.attach_cdp_url missing host".to_string())?;
    let host_lc = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let is_loopback = host_lc == "127.0.0.1" || host_lc == "::1" || host_lc == "localhost";
    if !is_loopback {
        return Err(format!(
            "web.browser.attach_cdp_url host {:?} must be loopback (127.0.0.1, [::1], or localhost)",
            host
        ));
    }
    Ok(parsed)
}

pub fn normalize_origin(url: &Url) -> Option<String> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?.to_ascii_lowercase();
    let default_port = match url.scheme() {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let port = url.port().filter(|p| *p != default_port);
    match port {
        Some(p) => Some(format!("{}://{}:{}", url.scheme(), host, p)),
        None => Some(format!("{}://{}", url.scheme(), host)),
    }
}

pub fn validate_exact_origin(
    field: &str,
    raw: &str,
    egress_mode: EgressMode,
    browser_allow: &[String],
    browser_deny: &[String],
) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed != raw || raw.chars().any(|c| c.is_control()) {
        return Err(format!("invalid origin {:?} in {}", raw, field));
    }
    let parsed =
        Url::parse(trimmed).map_err(|e| format!("invalid origin {:?} in {}: {}", raw, field, e))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "invalid origin scheme {:?} in {}: expected http or https",
            parsed.scheme(),
            field
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "origin {:?} in {} must not contain userinfo",
            raw, field
        ));
    }
    if parsed.query().is_some()
        || parsed.fragment().is_some()
        || (!parsed.path().is_empty() && parsed.path() != "/")
        || raw.ends_with('/')
    {
        return Err(format!(
            "origin {:?} in {} must be exact scheme://host[:port] with no path, query, or fragment",
            raw, field
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| format!("origin {:?} in {} missing host", raw, field))?;
    if is_imds_hostname(host) {
        return Err(format!(
            "WEB_SSRF_BLOCKED: origin {:?} in {} targets blocked IMDS host",
            raw, field
        ));
    }
    if let Ok(ip) = parse_host_ip(host) {
        if is_imds_or_link_local(ip) {
            return Err(format!(
                "WEB_SSRF_BLOCKED: origin {:?} in {} targets blocked IMDS/link-local IP",
                raw, field
            ));
        }
    }
    let port = parsed.port_or_known_default();
    if browser_deny
        .iter()
        .any(|rule| domain_matches_rule(host, port, rule))
    {
        return Err(format!(
            "WEB_POLICY_DENIED: origin {:?} in {} matches browser_deny",
            raw, field
        ));
    }
    if egress_mode == EgressMode::AllowlistOnly
        && !browser_allow
            .iter()
            .any(|rule| domain_matches_rule(host, port, rule))
    {
        return Err(format!(
            "WEB_POLICY_DENIED: origin {:?} in {} is not admitted by browser_allow under allowlist_only",
            raw, field
        ));
    }
    normalize_origin(&parsed).ok_or_else(|| format!("failed to normalize origin {:?}", raw))
}

fn parse_host_ip(host: &str) -> Result<IpAddr, std::net::AddrParseError> {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    trimmed.parse::<IpAddr>()
}

/// Result of host-enforced browser top-level URL validation.
#[derive(Debug, Clone)]
pub struct CheckedBrowserUrl {
    pub url: String,
    pub origin: Option<String>,
    pub is_about_blank: bool,
}

/// Host-enforced top-level URL admission combining `WebPolicy` (`egress_mode`,
/// `browser_allow`, `browser_deny`, `allow_private_urls`), `profile.allowed_origins`,
/// unconditional IMDS/SSRF guards, and pre-dispatch secret-in-URL screening.
pub fn check_browser_origin(
    web_policy: &WebPolicy,
    raw_url: &str,
    secret_envs: &[String],
    resolver: &dyn DnsResolver,
    allow_about_blank: bool,
) -> Result<CheckedBrowserUrl, GuardError> {
    let trimmed = raw_url.trim();
    if allow_about_blank && trimmed == "about:blank" {
        return Ok(CheckedBrowserUrl {
            url: "about:blank".to_string(),
            origin: None,
            is_about_blank: true,
        });
    }
    if trimmed.is_empty() {
        return Err(GuardError::InvalidUrl(
            "WEB_INVALID_URL: URL must not be empty".into(),
        ));
    }
    if raw_url.chars().any(|c| c.is_control()) {
        return Err(GuardError::InvalidUrl(
            "WEB_INVALID_URL: URL contains control characters".into(),
        ));
    }
    screen_url_for_secrets(raw_url, secret_envs)?;

    let parsed = Url::parse(trimmed)
        .map_err(|e| GuardError::InvalidUrl(format!("WEB_INVALID_URL: {}", e)))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(GuardError::PolicyDenied(format!(
            "WEB_POLICY_DENIED: scheme {:?} is not allowed; only http and https are admitted",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(GuardError::InvalidUrl(
            "WEB_INVALID_URL: URL userinfo (user:pass@host) is prohibited".into(),
        ));
    }
    if let Some(after_scheme) = trimmed.split("://").nth(1) {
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
        .ok_or_else(|| GuardError::InvalidUrl("WEB_INVALID_URL: missing host".into()))?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| GuardError::InvalidUrl("WEB_INVALID_URL: unknown port".into()))?;

    if is_imds_hostname(host) {
        return Err(GuardError::SsrfBlocked(format!(
            "WEB_SSRF_BLOCKED: host {:?} is a blocked cloud metadata endpoint",
            host
        )));
    }
    if let Ok(ip) = parse_host_ip(host) {
        if is_imds_or_link_local(ip) {
            return Err(GuardError::SsrfBlocked(format!(
                "WEB_SSRF_BLOCKED: address {} is a blocked cloud metadata / link-local IP",
                ip
            )));
        }
    }

    if web_policy
        .browser
        .browser_deny
        .iter()
        .any(|rule| domain_matches_rule(host, Some(port), rule))
    {
        return Err(GuardError::PolicyDenied(format!(
            "WEB_POLICY_DENIED: host {:?} matches browser_deny policy",
            host
        )));
    }

    if web_policy.egress_mode == EgressMode::AllowlistOnly
        && !web_policy
            .browser
            .browser_allow
            .iter()
            .any(|rule| domain_matches_rule(host, Some(port), rule))
    {
        return Err(GuardError::PolicyDenied(format!(
            "WEB_POLICY_DENIED: host {:?} is not in browser_allow under egress_mode=allowlist_only",
            host
        )));
    }

    let origin = normalize_origin(&parsed).ok_or_else(|| {
        GuardError::InvalidUrl("WEB_INVALID_URL: could not extract origin".into())
    })?;

    // Profile `allowed_origins` enforcement: required for named profiles, narrows ephemeral when non-empty.
    if !web_policy.browser.allowed_origins.is_empty() {
        let allowed_norm: Vec<String> = web_policy
            .browser
            .allowed_origins
            .iter()
            .filter_map(|o| Url::parse(o).ok().and_then(|u| normalize_origin(&u)))
            .collect();
        if !allowed_norm.iter().any(|a| a == &origin) {
            return Err(GuardError::PolicyDenied(format!(
                "WEB_POLICY_DENIED: origin {:?} is not in profile allowed_origins",
                origin
            )));
        }
    }

    // IP / DNS SSRF guard
    let addrs = if let Ok(ip) = parse_host_ip(host) {
        vec![std::net::SocketAddr::new(ip, port)]
    } else {
        resolver
            .resolve_host(host, port)
            .map_err(|e| GuardError::DnsError(format!("WEB_DNS_ERROR: {}", e)))?
    };
    if addrs.is_empty() {
        return Err(GuardError::DnsError(format!(
            "WEB_DNS_ERROR: no addresses resolved for {}",
            host
        )));
    }
    for sa in &addrs {
        validate_ip(sa.ip(), web_policy.allow_private_urls)?;
    }

    Ok(CheckedBrowserUrl {
        url: parsed.to_string(),
        origin: Some(origin),
        is_about_blank: false,
    })
}

// ---------------------------------------------------------------------------
// Panic-free, overflow-free bounding formulas (Correction 01 §2.1 & A04 §3.4)
// ---------------------------------------------------------------------------

/// Panic-free `browser_eval` wire `timeout_ms` calculation (Correction 01 §2.1 Step 6).
pub fn clamp_eval_timeout_ms(
    requested_timeout_ms: Option<u64>,
    max_eval_timeout_ms: u64,
    action_timeout_ms: u64,
    rem_dispatch: u64,
) -> u64 {
    let floored_ms = requested_timeout_ms
        .unwrap_or(max_eval_timeout_ms)
        .max(MIN_EVAL_TIMEOUT_MS);
    let ceiling_ms = max_eval_timeout_ms.min(action_timeout_ms).min(rem_dispatch);
    floored_ms.min(ceiling_ms)
}

/// Panic-free non-eval `browser.*` RPC wire `timeout_ms` (Correction 01 §2.1 Step 6).
pub fn clamp_rpc_timeout_ms(action_timeout_ms: u64, rem_dispatch: u64) -> u64 {
    action_timeout_ms.min(rem_dispatch)
}

/// Panic-free `browser_act.wait_ms` calculation (Correction 01 §2.1 Step 6).
pub fn clamp_wait_ms(
    requested_wait_ms: u64,
    max_wait_ms: u64,
    action_timeout_ms: u64,
    rem_dispatch: u64,
) -> u64 {
    requested_wait_ms
        .min(max_wait_ms)
        .min(action_timeout_ms)
        .min(rem_dispatch)
}

/// Panic-free `browser_snapshot.max_nodes` calculation (Correction 01 §2.1 Step 6).
pub fn clamp_max_nodes(requested: Option<usize>, max_snapshot_nodes: usize) -> usize {
    requested
        .unwrap_or(max_snapshot_nodes)
        .max(MIN_SNAPSHOT_NODES)
        .min(max_snapshot_nodes)
}

/// Panic-free `browser_open.viewport` clamping (A04 §3.2.A.1).
pub fn clamp_open_viewport(
    requested_w: u64,
    requested_h: u64,
    max_viewport_width: u64,
    max_viewport_height: u64,
) -> (u64, u64) {
    let w = requested_w.max(MIN_VIEWPORT_WIDTH).min(max_viewport_width);
    let h = requested_h
        .max(MIN_VIEWPORT_HEIGHT)
        .min(max_viewport_height);
    (w, h)
}

/// Panic-free `scroll` delta clamping (Correction 01 §2.1 L92 & A04 §3.4).
pub fn clamp_scroll_delta(requested_delta: i64) -> i64 {
    requested_delta
        .max(-MAX_RELATIVE_DELTA)
        .min(MAX_RELATIVE_DELTA)
}

/// Result of pure signed relative `resize_viewport` computation (A04 §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResizePlan {
    pub target_w: u64,
    pub target_h: u64,
    pub effective_dx: i64,
    pub effective_dy: i64,
}

/// Pure, panic-free, overflow-free `resize_viewport` computation from honest observed
/// viewport `(obs_w, obs_h) ∈ [1, 10_000]²` (A04 §3.4 & F-2).
pub fn compute_resize_viewport(
    obs_w: u64,
    obs_h: u64,
    requested_dx: Option<i64>,
    requested_dy: Option<i64>,
    max_viewport_width: u64,
    max_viewport_height: u64,
) -> ResizePlan {
    let clamped_dx: i64 = requested_dx
        .unwrap_or(0)
        .max(-MAX_RELATIVE_DELTA)
        .min(MAX_RELATIVE_DELTA);
    let clamped_dy: i64 = requested_dy
        .unwrap_or(0)
        .max(-MAX_RELATIVE_DELTA)
        .min(MAX_RELATIVE_DELTA);

    let raw_w: i64 = (obs_w as i64).saturating_add(clamped_dx);
    let raw_h: i64 = (obs_h as i64).saturating_add(clamped_dy);

    let target_w: u64 = raw_w
        .max(MIN_VIEWPORT_WIDTH as i64)
        .min(max_viewport_width as i64) as u64;
    let target_h: u64 = raw_h
        .max(MIN_VIEWPORT_HEIGHT as i64)
        .min(max_viewport_height as i64) as u64;

    let effective_dx: i64 = (target_w as i64) - (obs_w as i64);
    let effective_dy: i64 = (target_h as i64) - (obs_h as i64);

    ResizePlan {
        target_w,
        target_h,
        effective_dx,
        effective_dy,
    }
}

/// Strict validation outcome for wire `ViewportObservation` objects (`1..=10_000`,
/// exact keys `{"width", "height"}`, `additionalProperties: false`, A04 §3.1 N-4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ViewportValidationError {
    /// Well-formed positive-integer `{width, height}` object where `width > 10_000 || height > 10_000`.
    /// Must map to `WEB_BROWSER_VIEWPORT_INVALID` AND emit `"browser:viewport_outside_observation_domain"`.
    OutsideObservationDomain { width: u64, height: u64 },
    /// Structurally/type-malformed, missing, null, extra/missing keys, non-integer, 0, negative, or > u64::MAX.
    /// Must map to `WEB_BROWSER_VIEWPORT_INVALID` WITHOUT `"browser:viewport_outside_observation_domain"`.
    Malformed(String),
}

pub fn validate_viewport_observation(
    val: Option<&serde_json::Value>,
) -> Result<(u64, u64), ViewportValidationError> {
    let Some(v) = val else {
        return Err(ViewportValidationError::Malformed(
            "viewport object is missing".into(),
        ));
    };
    let Some(map) = v.as_object() else {
        return Err(ViewportValidationError::Malformed(
            "viewport must be a JSON object".into(),
        ));
    };
    if map.len() != 2 || !map.contains_key("width") || !map.contains_key("height") {
        return Err(ViewportValidationError::Malformed(
            "viewport must contain exact keys \"width\" and \"height\" with no additional keys"
                .into(),
        ));
    }
    let Some(w) = map.get("width").and_then(serde_json::Value::as_u64) else {
        return Err(ViewportValidationError::Malformed(
            "viewport.width must be an exact non-negative JSON integer".into(),
        ));
    };
    let Some(h) = map.get("height").and_then(serde_json::Value::as_u64) else {
        return Err(ViewportValidationError::Malformed(
            "viewport.height must be an exact non-negative JSON integer".into(),
        ));
    };
    if w < MIN_OBSERVED_VIEWPORT_DIM || h < MIN_OBSERVED_VIEWPORT_DIM {
        return Err(ViewportValidationError::Malformed(format!(
            "viewport dimensions {}x{} must be >= 1",
            w, h
        )));
    }
    if w > MAX_OBSERVED_VIEWPORT_DIM || h > MAX_OBSERVED_VIEWPORT_DIM {
        return Err(ViewportValidationError::OutsideObservationDomain {
            width: w,
            height: h,
        });
    }
    Ok((w, h))
}

/// Pure-Rust strict RFC 3339 timestamp parser returning Unix seconds (UTC).
/// Accepts `YYYY-MM-DDTHH:MM:SS[.frac](Z|+HH:MM|-HH:MM)`.
pub fn parse_rfc3339_utc(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if s.len() < 20 {
        return Err("timestamp too short for RFC 3339".into());
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err("malformed RFC 3339 date/time separators".into());
    }
    let year: i64 = s[0..4].parse().map_err(|_| "invalid year".to_string())?;
    let month: u32 = s[5..7].parse().map_err(|_| "invalid month".to_string())?;
    let day: u32 = s[8..10].parse().map_err(|_| "invalid day".to_string())?;
    let hour: u32 = s[11..13].parse().map_err(|_| "invalid hour".to_string())?;
    let minute: u32 = s[14..16]
        .parse()
        .map_err(|_| "invalid minute".to_string())?;
    let second: u32 = s[17..19]
        .parse()
        .map_err(|_| "invalid second".to_string())?;

    if !(1..=12).contains(&month) {
        return Err("month out of range".into());
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return Err("day out of range".into());
    }
    if hour > 23 || minute > 59 || second > 59 {
        return Err("time component out of range".into());
    }

    let mut rest = &s[19..];
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_len = after_dot.bytes().take_while(|b| b.is_ascii_digit()).count();
        if frac_len == 0 {
            return Err("empty fractional seconds".into());
        }
        rest = &after_dot[frac_len..];
    }

    let offset_secs: i64 = if rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign: i64 = if rest.as_bytes()[0] == b'+' { 1 } else { -1 };
        let oh: i64 = rest[1..3]
            .parse()
            .map_err(|_| "invalid tz hour".to_string())?;
        let om: i64 = rest[4..6]
            .parse()
            .map_err(|_| "invalid tz minute".to_string())?;
        if !(0..=23).contains(&oh) || !(0..=59).contains(&om) {
            return Err("tz offset out of range".into());
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return Err("missing or malformed RFC 3339 timezone designator".into());
    };

    let days = days_from_civil(year, month, day);
    let secs =
        days * 86_400 + (hour as i64) * 3600 + (minute as i64) * 60 + (second as i64) - offset_secs;
    Ok(secs)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = m as i64 + if m > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn timeout_clamping_is_panic_free_across_correction_01_matrix() {
        // Case 1: action_timeout_ms = 50 (< 100 floor)
        assert_eq!(clamp_eval_timeout_ms(Some(5000), 5000, 50, 9_990), 50);
        assert_eq!(clamp_eval_timeout_ms(None, 5000, 50, 9_990), 50);
        assert_eq!(clamp_eval_timeout_ms(Some(10), 5000, 50, 9_990), 50);

        // Case 2: sub-100 rem_dispatch = 40
        assert_eq!(clamp_eval_timeout_ms(Some(2000), 5000, 20_000, 40), 40);
        assert_eq!(clamp_eval_timeout_ms(Some(20), 5000, 20_000, 40), 40);
        assert_eq!(clamp_wait_ms(500, 10_000, 20_000, 40), 40);
        assert_eq!(clamp_rpc_timeout_ms(20_000, 40), 40);

        // Case 4a/4b/4c: nominal
        assert_eq!(clamp_eval_timeout_ms(Some(5000), 1500, 3000, 59_990), 1500);
        assert_eq!(clamp_eval_timeout_ms(Some(800), 1500, 3000, 59_990), 800);
        assert_eq!(clamp_eval_timeout_ms(Some(25), 1500, 3000, 59_990), 100);
        assert_eq!(clamp_eval_timeout_ms(None, 1500, 3000, 59_990), 1500);
    }

    #[test]
    fn resize_viewport_math_is_overflow_free_and_matches_a04_matrix() {
        // V1: grow
        assert_eq!(
            compute_resize_viewport(1280, 720, Some(200), Some(100), 1600, 900),
            ResizePlan {
                target_w: 1480,
                target_h: 820,
                effective_dx: 200,
                effective_dy: 100,
            }
        );
        // V2: shrink
        assert_eq!(
            compute_resize_viewport(1280, 720, Some(-280), Some(-120), 1600, 900),
            ResizePlan {
                target_w: 1000,
                target_h: 600,
                effective_dx: -280,
                effective_dy: -120,
            }
        );
        // V3: upper ceiling
        assert_eq!(
            compute_resize_viewport(1280, 720, Some(5000), Some(5000), 1600, 900),
            ResizePlan {
                target_w: 1600,
                target_h: 900,
                effective_dx: 320,
                effective_dy: 180,
            }
        );
        // V4: lower floor
        assert_eq!(
            compute_resize_viewport(1280, 720, Some(-5000), Some(-5000), 1600, 900),
            ResizePlan {
                target_w: 320,
                target_h: 240,
                effective_dx: -960,
                effective_dy: -480,
            }
        );
        // V5: extreme i64::MIN / i64::MAX at default, floor, and ceiling
        assert_eq!(
            compute_resize_viewport(1280, 720, Some(i64::MIN), Some(i64::MAX), 1600, 900),
            ResizePlan {
                target_w: 320,
                target_h: 900,
                effective_dx: -960,
                effective_dy: 180,
            }
        );
        assert_eq!(
            compute_resize_viewport(320, 240, Some(i64::MIN), Some(i64::MAX), 3840, 2160),
            ResizePlan {
                target_w: 320,
                target_h: 2160,
                effective_dx: 0,
                effective_dy: 1920,
            }
        );
        assert_eq!(
            compute_resize_viewport(3840, 2160, Some(i64::MAX), Some(i64::MIN), 3840, 2160),
            ResizePlan {
                target_w: 3840,
                target_h: 240,
                effective_dx: 0,
                effective_dy: -1920,
            }
        );
        // V10b (F-2): omitted axis with out-of-policy attached viewport
        assert_eq!(
            compute_resize_viewport(2400, 1200, Some(-200), None, 1600, 900),
            ResizePlan {
                target_w: 1600,
                target_h: 900,
                effective_dx: -800,
                effective_dy: -300,
            }
        );
    }

    #[test]
    fn viewport_observation_validation_distinguishes_over_range_from_malformed() {
        assert_eq!(
            validate_viewport_observation(Some(&json!({"width": 1280, "height": 720}))),
            Ok((1280, 720))
        );
        assert_eq!(
            validate_viewport_observation(Some(&json!({"width": 1, "height": 10000}))),
            Ok((1, 10000))
        );
        assert_eq!(
            validate_viewport_observation(Some(&json!({"width": 10001, "height": 720}))),
            Err(ViewportValidationError::OutsideObservationDomain {
                width: 10001,
                height: 720
            })
        );
        for bad in [
            None,
            Some(json!(null)),
            Some(json!({})),
            Some(json!({"width": 1280})),
            Some(json!({"width": 1280, "height": 720, "extra": 1})),
            Some(json!({"width": 0, "height": 720})),
            Some(json!({"width": -1, "height": 720})),
            Some(json!({"width": "1280", "height": 720})),
            Some(json!({"width": 1280.5, "height": 720})),
        ] {
            assert!(
                matches!(
                    validate_viewport_observation(bad.as_ref()),
                    Err(ViewportValidationError::Malformed(_))
                ),
                "expected Malformed for {:?}",
                bad
            );
        }
    }

    #[test]
    fn rfc3339_parser_handles_utc_and_offsets() {
        let z = parse_rfc3339_utc("2026-12-01T00:00:00Z").unwrap();
        let off = parse_rfc3339_utc("2026-11-30T21:00:00-03:00").unwrap();
        assert_eq!(z, off);
        assert!(parse_rfc3339_utc("not-a-date").is_err());
    }
}
