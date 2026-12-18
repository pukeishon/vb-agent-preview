//! Configuration surface: selector validation and precedence.
//!
//! This is a validation/resolution layer over the host's existing CLI + env
//! mechanisms. It is **not** a configuration store and not a second source of
//! truth: it validates the selectors the host already reads and resolves them
//! with a documented precedence. No secrets are stored or logged here.
//!
//! Precedence (highest first):
//!
//! | Selector | CLI | env | default |
//! |---|---|---|---|
//! | loop | `--loop` | — | `react` |
//! | provider | `--provider` | — | `mock` (demo path) |
//! | model | `--model` | `OPENAI_MODEL` | `gpt-4o-mini` (requires provider `openai`) |
//! | wire API | — | `OPENAI_WIRE_API` | `chat` |
//! | policy | — | `--approval-mode`, `VB_POLICY` | `ask` for `run` |
//! | context budget | — | `VB_CONTEXT_BUDGET` | `DEFAULT_CONTEXT_BUDGET_TOKENS` |
//! | request timeout | — | `OPENAI_TIMEOUT_SECS` | `120` |
//! | provider strict | — | `OPENAI_PROVIDER_STRICT` | `false` |
//! | provider order | — | `OPENAI_PROVIDER_ORDER` | none |
//! | plugin dirs | `--plugin-dir` | `VB_PLUGIN_DIR`, `VB_PLUGIN_PATH` | — |
//!
//! Invalid values are rejected with [`ConfigError`], never silently defaulted
//! or substituted (OM-1.V).

use crate::loops::LoopKind;
use crate::policy::{default_policy, shell_policy, PolicyManifest};
use crate::provider::WireApi;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    UnknownLoop(String),
    StrategyLoopConflict,
    UnknownProvider(String),
    ModelRequiresOpenAi,
    UnknownWireApi(String),
    UnknownPolicyPreset(String),
    InvalidValue {
        name: String,
        value: String,
        expected: String,
    },
    MissingValue {
        name: String,
        expected: String,
    },
    MissingFile(String),
    InvalidManifest(String),
    Provider(String),
    SnapshotWrite(String),
    Session(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownLoop(s) => {
                write!(f, "unknown --loop {:?}; supported: react, focus, single, plugin:<id>", s)
            }
            Self::StrategyLoopConflict => write!(
                f,
                "cannot combine strategy_policy (--strategy-policy / VB_STRATEGY_POLICY / profile.strategy_policy) with an explicit legacy loop selector (--loop / profile.loop)"
            ),
            Self::UnknownProvider(s) => {
                write!(f, "unknown --provider {:?}; supported: openai, mock", s)
            }
            Self::ModelRequiresOpenAi => write!(f, "--model requires --provider openai"),
            Self::UnknownWireApi(s) => write!(
                f,
                "unknown OPENAI_WIRE_API {:?}; supported: chat, responses",
                s
            ),
            Self::UnknownPolicyPreset(s) => {
                write!(f, "unknown VB_POLICY {:?}; supported: full, smart, ask, default, shell, workspace-dev", s)
            }
            Self::InvalidValue {
                name,
                value,
                expected,
            } => write!(f, "invalid {} {:?}; expected {}", name, value, expected),
            Self::MissingValue { name, expected } => {
                write!(f, "missing {}; expected {}", name, expected)
            }
            Self::MissingFile(p) => write!(f, "file not found: {}", p),
            Self::InvalidManifest(m) => write!(f, "invalid manifest: {}", m),
            Self::Provider(m) => write!(f, "provider configuration error: {}", m),
            Self::SnapshotWrite(m) => write!(f, "snapshot publication failed: {}", m),
            Self::Session(m) => write!(f, "session error: {}", m),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderSelector {
    OpenAi,
    Mock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AuthKind {
    #[default]
    ApiKey,
    Siwc,
}

impl AuthKind {
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "api_key" => Ok(Self::ApiKey),
            "siwc" => Ok(Self::Siwc),
            _ => Err(ConfigError::InvalidValue {
                name: "provider.auth".into(),
                value: raw.into(),
                expected: "api_key or siwc".into(),
            }),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::Siwc => "siwc",
        }
    }
}

const SIWC_FORBIDDEN_PROVIDER_KNOBS: &[&str] = &[
    "background",
    "conversation",
    "max_output_tokens",
    "max_tool_calls",
    "metadata",
    "moderation",
    "multi_agent",
    "prompt",
    "prompt_cache_retention",
    "safety_identifier",
    "temperature",
    "top_logprobs",
    "top_p",
    "truncation",
    "user",
    "previous_response_id",
];

/// Resolve the loop selector: `--loop` > default `react`.
pub fn resolve_loop(cli: Option<&str>) -> Result<LoopKind, ConfigError> {
    match cli {
        None => Ok(LoopKind::React),
        Some(s) => LoopKind::parse(s).ok_or_else(|| ConfigError::UnknownLoop(s.into())),
    }
}

/// Resolve the provider selector: `--provider` > default `mock` (demo path).
pub fn resolve_provider(cli: Option<&str>) -> Result<ProviderSelector, ConfigError> {
    match cli {
        None | Some("mock") => Ok(ProviderSelector::Mock),
        Some("openai") => Ok(ProviderSelector::OpenAi),
        Some(other) => Err(ConfigError::UnknownProvider(other.into())),
    }
}

/// `--model` is only meaningful with the OpenAI-compatible provider.
pub fn resolve_model(
    cli: Option<&str>,
    provider: ProviderSelector,
) -> Result<Option<String>, ConfigError> {
    match cli {
        None => Ok(None),
        Some(m) if provider == ProviderSelector::OpenAi => Ok(Some(m.into())),
        Some(_) => Err(ConfigError::ModelRequiresOpenAi),
    }
}

/// Resolve the wire API: `OPENAI_WIRE_API` > default `chat`.
pub fn resolve_wire_api(env: Option<&str>) -> Result<WireApi, ConfigError> {
    match env {
        None => Ok(WireApi::Chat),
        Some(v) if v.trim().eq_ignore_ascii_case("chat") => Ok(WireApi::Chat),
        Some(v) if v.trim().eq_ignore_ascii_case("responses") => Ok(WireApi::Responses),
        Some(other) => Err(ConfigError::UnknownWireApi(other.into())),
    }
}

/// Resolve the policy preset: `VB_POLICY` > default.
pub fn resolve_policy(env: Option<&str>) -> Result<PolicyManifest, ConfigError> {
    match env {
        None => Ok(default_policy()),
        Some(v) if v.trim().eq_ignore_ascii_case("default") => Ok(default_policy()),
        Some(v) if v.trim().eq_ignore_ascii_case("shell") => Ok(shell_policy()),
        Some(v) if v.trim().eq_ignore_ascii_case("workspace-dev") => {
            Ok(crate::policy::workspace_dev_policy())
        }
        Some(v) if matches!(v.trim().to_ascii_lowercase().as_str(), "full" | "yolo" | "ask" | "smart") => {
            use crate::policy::CommandMode;
            let mode = match v.trim().to_ascii_lowercase().as_str() {
                "full" | "yolo" => CommandMode::Full,
                "smart" => CommandMode::Smart,
                _ => CommandMode::Ask,
            };
            Ok(PolicyManifest::for_mode(mode))
        }
        Some(other) => Err(ConfigError::UnknownPolicyPreset(other.into())),
    }
}

/// Parse a positive-integer env var. Invalid values are rejected, not defaulted.
pub fn parse_positive_int(name: &str, value: &str) -> Result<usize, ConfigError> {
    match value.trim().parse::<usize>() {
        Ok(n) if n > 0 => Ok(n),
        _ => Err(ConfigError::InvalidValue {
            name: name.into(),
            value: value.into(),
            expected: "a positive integer".into(),
        }),
    }
}

/// Parse a boolean env var (`1`/`0`/`true`/`false`, case-insensitive).
pub fn parse_bool(name: &str, value: &str) -> Result<bool, ConfigError> {
    let v = value.trim();
    if v == "1" || v.eq_ignore_ascii_case("true") {
        return Ok(true);
    }
    if v == "0" || v.eq_ignore_ascii_case("false") {
        return Ok(false);
    }
    Err(ConfigError::InvalidValue {
        name: name.into(),
        value: value.into(),
        expected: "1, 0, true or false".into(),
    })
}

/// Parse a comma-separated provider order. Empty entries are rejected.
pub fn parse_provider_order(value: &str) -> Result<Option<Vec<String>>, ConfigError> {
    let slugs: Vec<&str> = value.split(',').map(str::trim).collect();
    if slugs.len() == 1 && slugs[0].is_empty() {
        return Ok(None);
    }
    for s in &slugs {
        if s.is_empty() {
            return Err(ConfigError::InvalidValue {
                name: "OPENAI_PROVIDER_ORDER".into(),
                value: value.into(),
                expected: "comma-separated provider slugs with no empty entries".into(),
            });
        }
    }
    Ok(Some(slugs.into_iter().map(str::to_string).collect()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionMode {
    Disabled,
    CreateNew,
    Resume(String),
    Continue,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSelection {
    pub mode: SessionMode,
    pub session_dir: Option<std::path::PathBuf>,
}

/// Validate and resolve CLI session persistence selectors (`--no-session`,
/// `--resume <id>`, `--continue`, `--session-dir <path>`). Fails closed on
/// mutually exclusive combinations or invalid selectors.
pub fn resolve_session_selection(
    no_session: bool,
    resume: Option<&str>,
    continue_session: bool,
    session_dir: Option<&str>,
) -> Result<SessionSelection, ConfigError> {
    if no_session && (resume.is_some() || continue_session) {
        return Err(ConfigError::InvalidValue {
            name: "--no-session".into(),
            value: "combined with --resume or --continue".into(),
            expected: "--no-session cannot be combined with --resume or --continue".into(),
        });
    }
    if resume.is_some() && continue_session {
        return Err(ConfigError::InvalidValue {
            name: "--resume / --continue".into(),
            value: "both specified".into(),
            expected: "either --resume <id> or --continue, not both".into(),
        });
    }
    let session_dir = match session_dir {
        Some(raw) => {
            if raw.trim().is_empty() {
                return Err(ConfigError::MissingValue {
                    name: "--session-dir".into(),
                    expected: "a non-empty directory path".into(),
                });
            }
            let p = std::path::PathBuf::from(raw);
            if p.exists() && !p.is_dir() {
                return Err(ConfigError::InvalidValue {
                    name: "--session-dir".into(),
                    value: raw.into(),
                    expected: "a directory path, not a regular file".into(),
                });
            }
            Some(p)
        }
        None => None,
    };
    let mode = if no_session {
        SessionMode::Disabled
    } else if let Some(id) = resume {
        crate::session::validate_session_id(id).map_err(|_| ConfigError::InvalidValue {
            name: "--resume".into(),
            value: id.into(),
            expected: "1..=128 ASCII letters, digits, '-' or '_'".into(),
        })?;
        SessionMode::Resume(id.to_string())
    } else if continue_session {
        SessionMode::Continue
    } else {
        SessionMode::CreateNew
    };
    Ok(SessionSelection { mode, session_dir })
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn policy_label_names_workspace_dev() {
        assert_eq!(policy_label("workspace-dev"), "workspace-dev");
        assert_eq!(policy_label("WORKSPACE-DEV"), "workspace-dev");
    }
    #[test]
    fn loop_precedence_and_rejection() {
        assert_eq!(resolve_loop(None).unwrap(), LoopKind::React);
        assert_eq!(resolve_loop(Some("react")).unwrap(), LoopKind::React);
        assert_eq!(
            resolve_loop(Some("plugin:pev-fsm")).unwrap(),
            LoopKind::Plugin("pev-fsm".into())
        );
        assert!(matches!(
            resolve_loop(Some("bogus")),
            Err(ConfigError::UnknownLoop(_))
        ));
        assert!(matches!(
            resolve_loop(Some("plugin:")),
            Err(ConfigError::UnknownLoop(_))
        ));
    }

    #[test]
    fn provider_rejection_and_model_gate() {
        assert_eq!(resolve_provider(None).unwrap(), ProviderSelector::Mock);
        assert_eq!(resolve_provider(Some("mock")).unwrap(), ProviderSelector::Mock);
        assert_eq!(
            resolve_provider(Some("openai")).unwrap(),
            ProviderSelector::OpenAi
        );
        assert!(matches!(
            resolve_provider(Some("azure")),
            Err(ConfigError::UnknownProvider(_))
        ));
        // --model without --provider openai is rejected, not silently ignored.
        assert!(matches!(
            resolve_model(Some("m"), ProviderSelector::Mock),
            Err(ConfigError::ModelRequiresOpenAi)
        ));
        assert_eq!(
            resolve_model(Some("m"), ProviderSelector::OpenAi).unwrap(),
            Some("m".into())
        );
    }

    #[test]
    fn wire_policy_and_scalar_validation() {
        assert!(matches!(resolve_wire_api(None).unwrap(), WireApi::Chat));
        assert!(matches!(
            resolve_wire_api(Some("responses")).unwrap(),
            WireApi::Responses
        ));
        assert!(matches!(
            resolve_wire_api(Some("bogus")),
            Err(ConfigError::UnknownWireApi(_))
        ));
        assert!(matches!(
            resolve_policy(Some("bogus")),
            Err(ConfigError::UnknownPolicyPreset(_))
        ));
        assert!(resolve_policy(Some("shell")).unwrap().allowed_commands.len() > 1);
        assert!(matches!(
            parse_positive_int("VB_CONTEXT_BUDGET", "bogus"),
            Err(ConfigError::InvalidValue { .. })
        ));
        assert!(matches!(
            parse_positive_int("VB_CONTEXT_BUDGET", "0"),
            Err(ConfigError::InvalidValue { .. })
        ));
        assert_eq!(parse_positive_int("VB_CONTEXT_BUDGET", "262144").unwrap(), 262144);
        assert!(matches!(
            parse_bool("OPENAI_PROVIDER_STRICT", "yes"),
            Err(ConfigError::InvalidValue { .. })
        ));
        assert!(parse_bool("OPENAI_PROVIDER_STRICT", "true").unwrap());
        assert!(matches!(
            parse_provider_order("a,,b"),
            Err(ConfigError::InvalidValue { .. })
        ));
        assert_eq!(parse_provider_order("").unwrap(), None);
        assert_eq!(
            parse_provider_order("relace/fp4,other").unwrap(),
            Some(vec!["relace/fp4".to_string(), "other".to_string()])
        );
    }
}

// ---------------------------------------------------------------------------
// E1: declarative config file (profiles) + deterministic resolver
// ---------------------------------------------------------------------------

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::types::{Budget, ModelPricing};

/// Prompt-cache breakpoint layout declared by a provider capability record (PC-2 C1).
/// Native Anthropic layout is deferred; only `none` and `envelope` are admissible in PC-2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointLayout {
    #[default]
    None,
    Envelope,
}

/// Prompt-cache retention/TTL wire form declared by a provider capability record (PC-2 C1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RetentionForm {
    #[default]
    None,
    PromptCacheRetention,
    PromptCacheOptionsTtl,
}

/// Appended reasoning-effort transition wire form declared by a provider capability record (PC-4 C2/F1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffortTransitionForm {
    #[default]
    None,
    OpenAiConfigurationUpdate,
    AnthropicSystemUpdate,
    OpenRouterInHistory,
}

impl EffortTransitionForm {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::OpenAiConfigurationUpdate => "open_ai_configuration_update",
            Self::AnthropicSystemUpdate => "anthropic_system_update",
            Self::OpenRouterInHistory => "open_router_in_history",
        }
    }
}

/// Usage counters declared as supported by a provider capability record (PC-2 C1/C4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheCountersDeclared {
    #[serde(default)]
    pub cache_read: bool,
    #[serde(default)]
    pub cache_write: bool,
}

/// Declarative, data-only prompt-cache capability record (PC-2 C1).
/// Resolves per `(provider profile × model × wire × auth-kind)`. Unknown fields
/// are rejected fail-closed (`deny_unknown_fields`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheCapabilityRecord {
    /// Optional explicit model binding; omitted binds to `ProviderConfig.model`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Optional explicit wire binding (`chat` | `responses`); omitted binds to
    /// any effective wire (PC-3 C1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire: Option<String>,
    /// Optional explicit auth binding (`api_key` | `siwc`); omitted binds to
    /// `ProviderConfig.auth` (default `api_key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    #[serde(default)]
    pub cache_key_support: bool,
    #[serde(default)]
    pub breakpoint_layout: BreakpointLayout,
    #[serde(default)]
    pub retention_form: RetentionForm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_header: Option<String>,
    #[serde(default)]
    pub effort_transition_form: EffortTransitionForm,
    #[serde(default)]
    pub counters_declared: CacheCountersDeclared,
}

fn is_valid_affinity_header_name(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    // RFC 7230 token characters only (no whitespace, control chars, or colons).
    let valid_token = name.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^'
                    | b'_' | b'`' | b'|' | b'~'
            )
    });
    if !valid_token {
        return false;
    }
    // Reject security-sensitive transport/auth headers.
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization" | "host" | "content-length" | "content-type" | "transfer-encoding" | "accept"
    )
}

impl CacheCapabilityRecord {
    pub fn none() -> Self {
        Self::default()
    }

    /// Fail-closed validation of all declarative fields on this record (PC-2 C5).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(ref m) = self.model {
            if m.trim().is_empty() {
                return Err(ConfigError::InvalidValue {
                    name: "provider.cache_capability.model".into(),
                    value: m.clone(),
                    expected: "a non-empty model identifier".into(),
                });
            }
        }
        if let Some(ref w) = self.wire {
            let parsed_wire = resolve_wire_api(Some(w))?;
            if parsed_wire == WireApi::Chat
                && self.retention_form == RetentionForm::PromptCacheRetention
            {
                return Err(ConfigError::InvalidValue {
                    name: "provider.cache_capability.retention_form".into(),
                    value: "prompt_cache_retention".into(),
                    expected: "prompt_cache_retention is unsupported with wire=chat (D6); use wire=responses or omit wire".into(),
                });
            }
            if parsed_wire == WireApi::Chat
                && self.effort_transition_form == EffortTransitionForm::OpenAiConfigurationUpdate
            {
                return Err(ConfigError::InvalidValue {
                    name: "provider.cache_capability.effort_transition_form".into(),
                    value: "open_ai_configuration_update".into(),
                    expected: "open_ai_configuration_update is unsupported with wire=chat; use wire=responses or omit wire".into(),
                });
            }
        }
        if let Some(ref a) = self.auth {
            AuthKind::parse(a)?;
        }
        if let Some(ref hdr) = self.affinity_header {
            if !is_valid_affinity_header_name(hdr) {
                return Err(ConfigError::InvalidValue {
                    name: "provider.cache_capability.affinity_header".into(),
                    value: hdr.clone(),
                    expected: "a valid non-sensitive HTTP header name".into(),
                });
            }
        }
        Ok(())
    }

    /// Force all request-emitting cache capabilities off for SIWC while preserving
    /// counter declarations for telemetry (PC-2 C3 / C4 / A5 / PC-4 C4).
    pub fn clamped_for_siwc(&self) -> Self {
        Self {
            model: self.model.clone(),
            wire: self.wire.clone(),
            auth: self.auth.clone(),
            cache_key_support: false,
            breakpoint_layout: BreakpointLayout::None,
            retention_form: RetentionForm::None,
            affinity_header: None,
            effort_transition_form: EffortTransitionForm::None,
            counters_declared: self.counters_declared,
        }
    }
}

/// Resolve a declarative cache capability record for `(provider profile × model × wire × auth)`.
/// Returns `None` (all-none / zero hints) when no record matches or model/wire/auth is unknown.
pub fn resolve_cache_capability(
    provider: &ProviderConfig,
    model: &str,
    wire: WireApi,
    auth: AuthKind,
) -> Option<CacheCapabilityRecord> {
    let cap = provider.cache_capability.as_ref()?;
    if cap.validate().is_err() {
        return None;
    }
    let target_model = model.trim();
    if target_model.is_empty() {
        return None;
    }
    let declared_model = cap
        .model
        .as_deref()
        .or(provider.model.as_deref())
        .map(str::trim)
        .filter(|m| !m.is_empty())?;
    if declared_model != target_model {
        return None;
    }
    if let Some(ref w) = cap.wire {
        let declared_wire = resolve_wire_api(Some(w)).ok()?;
        if declared_wire != wire {
            return None;
        }
    }
    let declared_auth = match cap.auth.as_deref().or(provider.auth.as_deref()) {
        Some(a) => AuthKind::parse(a).ok()?,
        None => AuthKind::ApiKey,
    };
    if declared_auth != auth {
        return None;
    }
    if auth == AuthKind::Siwc {
        Some(cap.clamped_for_siwc())
    } else {
        Some(cap.clone())
    }
}

/// Resolve a declarative cache capability record given a raw wire selector string.
/// Unknown wire strings fail closed to `None` (all-none / zero hints).
pub fn resolve_cache_capability_for_wire_str(
    provider: &ProviderConfig,
    model: &str,
    wire: &str,
    auth: AuthKind,
) -> Option<CacheCapabilityRecord> {
    let parsed_wire = resolve_wire_api(Some(wire)).ok()?;
    resolve_cache_capability(provider, model, parsed_wire, auth)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub kind: Option<String>,
    pub auth: Option<String>,
    pub account: Option<String>,
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub wire: Option<String>,
    pub timeout_secs: Option<u64>,
    pub provider_order: Option<Vec<String>>,
    pub strict: Option<bool>,
    /// PA-1b: opt-in Chat-completions SSE streaming (`provider.stream`).
    /// Config-only in v1; default false when unset.
    pub stream: Option<bool>,
    /// Request `thinking.type=disabled` on compatible Chat endpoints only.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_bool"
    )]
    pub disable_thinking: Option<bool>,
    pub api_key_env: Option<String>,
    /// PC-2 C1: optional declarative prompt-cache capability record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_capability: Option<CacheCapabilityRecord>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PricingConfig {
    pub input_per_1m_usd: Option<f64>,
    pub output_per_1m_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_per_1m_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_per_1m_usd: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Profile {
    pub provider: Option<ProviderConfig>,
    #[serde(rename = "loop")]
    pub loop_sel: Option<String>,
    pub plugin_dir: Option<String>,
    pub tool_plugins: Option<Vec<String>>,
    pub policy: Option<String>,
    pub context_budget: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_trigger_tokens: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present_compactor")]
    pub compactor: Option<String>,
    pub pricing: Option<PricingConfig>,
    pub budget: Option<Budget>,
    pub scope_paths: Option<Vec<String>>,
    pub generated_roots: Option<Vec<String>>,
    pub candidate_overrides: Option<Vec<String>>,
    /// Path to a JSON capability authorization allow-list (C3-R3.2).
    pub capability_policy: Option<String>,
    /// Path to a host-owned strict v1 JSON strategy policy (PC-6a).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<crate::prompt_context::PromptConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<crate::web::WebConfigInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<crate::memory::MemoryConfigInput>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConfigFile {
    pub version: Option<u32>,
    pub profile: Option<String>,
    pub profiles: Option<BTreeMap<String, Profile>>,
}

// Explicit null must not silently inherit an opt-in from the base profile.
fn present_bool<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<bool>, D::Error> {
    bool::deserialize(d).map(Some)
}

// Omission is the default. An explicit YAML null is not a selector.
fn present_compactor<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    <String as Deserialize>::deserialize(d).map(Some)
}

/// Load and validate a config file. The source file is never mutated.
pub fn load_file(path: &Path) -> Result<ConfigFile, ConfigError> {
    load_file_with_hash(path).map(|(config, _)| config)
}

pub fn load_file_with_hash(path: &Path) -> Result<(ConfigFile, String), ConfigError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ConfigError::InvalidManifest(format!("{}: {}", path.display(), e)))?;
    let cf: ConfigFile = serde_yaml::from_str(&text)
        .map_err(|e| ConfigError::InvalidManifest(e.to_string()))?;
    match cf.version {
        None | Some(1) => {}
        Some(other) => {
            return Err(ConfigError::InvalidValue {
                name: "version".into(),
                value: other.to_string(),
                expected: "1".into(),
            })
        }
    }
    Ok((cf, crate::types::sha256_hex(text.as_bytes())))
}

fn merge_provider(base: &ProviderConfig, over: &ProviderConfig) -> ProviderConfig {
    let mut extra = base.extra.clone();
    for (k, v) in &over.extra {
        extra.insert(k.clone(), v.clone());
    }
    ProviderConfig {
        kind: over.kind.clone().or_else(|| base.kind.clone()),
        auth: over.auth.clone().or_else(|| base.auth.clone()),
        account: over.account.clone().or_else(|| base.account.clone()),
        base_url: over.base_url.clone().or_else(|| base.base_url.clone()),
        model: over.model.clone().or_else(|| base.model.clone()),
        wire: over.wire.clone().or_else(|| base.wire.clone()),
        timeout_secs: over.timeout_secs.or(base.timeout_secs),
        provider_order: over
            .provider_order
            .clone()
            .or_else(|| base.provider_order.clone()),
        strict: over.strict.or(base.strict),
        stream: over.stream.or(base.stream),
        disable_thinking: over.disable_thinking.or(base.disable_thinking),
        api_key_env: over
            .api_key_env
            .clone()
            .or_else(|| base.api_key_env.clone()),
        cache_capability: over
            .cache_capability
            .clone()
            .or_else(|| base.cache_capability.clone()),
        extra,
    }
}

fn merge_profile(base: &Profile, over: &Profile) -> Profile {
    Profile {
        provider: match (&base.provider, &over.provider) {
            (Some(b), Some(o)) => Some(merge_provider(b, o)),
            (None, Some(o)) => Some(o.clone()),
            (Some(b), None) => Some(b.clone()),
            (None, None) => None,
        },
        loop_sel: over.loop_sel.clone().or_else(|| base.loop_sel.clone()),
        plugin_dir: over.plugin_dir.clone().or_else(|| base.plugin_dir.clone()),
        tool_plugins: over
            .tool_plugins
            .clone()
            .or_else(|| base.tool_plugins.clone()),
        capability_policy: over
            .capability_policy
            .clone()
            .or_else(|| base.capability_policy.clone()),
        strategy_policy: over
            .strategy_policy
            .clone()
            .or_else(|| base.strategy_policy.clone()),
        policy: over.policy.clone().or_else(|| base.policy.clone()),
        context_budget: over.context_budget.or(base.context_budget),
        summary_trigger_tokens: over.summary_trigger_tokens.or(base.summary_trigger_tokens),
        compactor: over.compactor.clone().or_else(|| base.compactor.clone()),
        prompt: over.prompt.clone().or_else(|| base.prompt.clone()),
        web: match (&base.web, &over.web) {
            (Some(b), Some(o)) => Some(crate::web::WebConfigInput::merge(b, o)),
            (None, Some(o)) => Some(o.clone()),
            (Some(b), None) => Some(b.clone()),
            (None, None) => None,
        },
        memory: match (&base.memory, &over.memory) {
            (Some(b), Some(o)) => Some(crate::memory::MemoryConfigInput::merge(b, o)),
            (None, Some(o)) => Some(o.clone()),
            (Some(b), None) => Some(b.clone()),
            (None, None) => None,
        },
        pricing: over.pricing.clone().or_else(|| base.pricing.clone()),
        budget: over.budget.clone().or_else(|| base.budget.clone()),
        scope_paths: over
            .scope_paths
            .clone()
            .or_else(|| base.scope_paths.clone()),
        generated_roots: over
            .generated_roots
            .clone()
            .or_else(|| base.generated_roots.clone()),
        candidate_overrides: over
            .candidate_overrides
            .clone()
            .or_else(|| base.candidate_overrides.clone()),
    }
}

/// Effective profile = the `default` profile merged under the selected profile.
pub fn select_profile(
    cf: &ConfigFile,
    cli_profile: Option<&str>,
) -> Result<(String, Profile), ConfigError> {
    let profiles = cf
        .profiles
        .as_ref()
        .ok_or_else(|| ConfigError::MissingValue {
            name: "profiles".into(),
            expected: "at least one profile".into(),
        })?;
    let name = cli_profile
        .map(str::to_string)
        .or_else(|| cf.profile.clone())
        .unwrap_or_else(|| "default".to_string());
    let base = profiles.get("default").cloned().unwrap_or_default();
    if name == "default" {
        return Ok((name, base));
    }
    let over = profiles
        .get(&name)
        .ok_or_else(|| ConfigError::MissingValue {
            name: format!("profile {:?}", name),
            expected: "a profile defined in the config file".into(),
        })?;
    Ok((name, merge_profile(&base, over)))
}

/// Raw CLI selectors, already parsed by the caller.
#[derive(Debug, Clone, Default)]
pub struct CliInput {
    pub loop_: Option<String>,
    pub compactor: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub plugin_dir: Option<String>,
    pub tool_plugins: Vec<String>,
    /// `--profile <name>`: selects the profile to resolve before any merge.
    pub profile: Option<String>,
    /// `--capability-policy <file>`: JSON allow-list for capability calls.
    pub capability_policy: Option<String>,
    /// `--strategy-policy <file>`: host-owned strict v1 JSON strategy policy (PC-6a).
    pub strategy_policy: Option<String>,
}

/// The effective configuration, resolved with CLI > env > config > default.
#[derive(Debug, Clone)]
pub struct ResolvedConfig {
    /// Env assignments the host will read (the existing mechanisms).
    pub env: Vec<(String, String)>,
    pub provider: ProviderSelector,
    pub provider_explicit: bool,
    pub auth: AuthKind,
    pub account: Option<String>,
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub wire: WireApi,
    pub timeout_secs: Option<u64>,
    pub provider_order: Option<Vec<String>>,
    pub provider_strict: bool,
    /// PA-1b Chat-wire streaming opt-in (`provider.stream`, default false).
    pub stream: bool,
    pub disable_thinking: bool,
    pub api_key_env: String,
    pub cache_capability: Option<CacheCapabilityRecord>,
    pub loop_kind: LoopKind,
    pub loop_explicit: bool,
    pub plugin_dir: Option<String>,
    pub tool_plugins: Vec<String>,
    pub capability_policy: Option<String>,
    pub strategy_policy: Option<String>,
    pub policy: PolicyManifest,
    pub policy_name: String,
    pub policy_explicit: bool,
    pub context_budget: usize,
    context_budget_explicit: bool,
    pub context_envelope: Option<crate::context::ContextEnvelope>,
    pub summary_trigger_tokens: Option<usize>,
    pub context_policy: crate::ContextPolicy,
    pub compactor_plugin: Option<String>,
    pub pricing: Option<ModelPricing>,
    pub budget: Option<Budget>,
    pub scope_paths: Option<Vec<String>>,
    pub generated_roots: Option<Vec<String>>,
    pub candidate_overrides: Option<Vec<String>>,
    pub profile: String,
    pub config_file: Option<String>,
    pub config_file_sha256: Option<String>,
    pub prompt: Option<crate::prompt_context::PromptConfig>,
}

impl ResolvedConfig {
    pub fn context_capacity(&self) -> Option<crate::context::ContextCapacity> {
        if self.provider != ProviderSelector::OpenAi { return None; }
        crate::context::ContextCapacity::for_route(
            self.base_url.as_deref()?, self.model.as_deref()?, self.wire, self.auth,
        )
    }

    /// The final task budget is not known at profile resolution (manifest or CLI).
    /// Freeze once before compactor admission and effective snapshot publication.
    pub fn bind_context(&mut self, output: usize) -> Result<(), ConfigError> {
        let Some(capacity) = self.context_capacity() else { return Ok(()); };
        let envelope = capacity.envelope(output);
        let target = if self.context_budget_explicit {
            self.context_budget
        } else {
            envelope.prompt_limit_tokens
        };
        if !envelope.admits(target) || target == 0 {
            return Err(ConfigError::InvalidValue {
                name: "context_budget".into(), value: target.to_string(),
                expected: format!("positive and at most {} after reserving {} output and {} safety tokens",
                    envelope.prompt_limit_tokens, envelope.output_reserve_tokens, envelope.safety_tokens),
            });
        }
        if let Some(trigger) = self.summary_trigger_tokens.filter(|&n| n >= target) {
            return Err(ConfigError::InvalidValue {
                name: "summary_trigger_tokens".into(), value: trigger.to_string(),
                expected: "below the bound context_budget".into(),
            });
        }
        self.context_budget = target;
        self.context_envelope = Some(envelope);
        Ok(())
    }

    /// Use the same frozen native binding for snapshot publication and dispatch.
    pub fn summary_binding(&self) -> Option<crate::compactor::BoundCompactorV1> {
        (self.context_policy == crate::ContextPolicy::ProgressiveSummary).then(|| {
            crate::compactor::BoundCompactorV1::bind_progressive_summary(
                self.context_budget,
                self.summary_trigger_tokens,
            )
        })
    }
}

pub fn resolve<F: Fn(&str) -> Option<String>>(
    cli: &CliInput,
    config: Option<&ConfigFile>,
    env: F,
) -> Result<ResolvedConfig, ConfigError> {
    let (profile_name, profile) = match config {
        Some(cf) => select_profile(cf, cli.profile.as_deref())?,
        None => {
            // `--profile` selects a profile from the config file; without one
            // there is nothing to select, so fail closed instead of silently
            // ignoring the flag (AP-1 §0.4).
            if let Some(p) = cli.profile.as_deref() {
                return Err(ConfigError::MissingValue {
                    name: format!("--profile {}", p),
                    expected: "--config <file> required to select a profile".into(),
                });
            }
            ("default".to_string(), Profile::default())
        }
    };
    let pc = profile.provider.clone().unwrap_or_default();
    let (context_policy, compactor_plugin) = match cli.compactor.clone().or_else(|| env("VB_COMPACTOR")).or_else(|| profile.compactor.clone()).as_deref() {
        None | Some("truncate") => (crate::ContextPolicy::Truncate, None),
        Some("trace-fold") => (crate::ContextPolicy::TraceFold, None),
        Some("progressive-summary") => (crate::ContextPolicy::ProgressiveSummary, None),
        Some(value) if value.strip_prefix("plugin:").is_some_and(crate::compactor::valid_plugin_id) =>
            (crate::ContextPolicy::TraceFold, Some(value["plugin:".len()..].to_owned())),
        Some(value) => return Err(ConfigError::InvalidValue {
            name: "compactor selector".into(), value: value.into(), expected: "truncate, trace-fold, progressive-summary, or plugin:<id>".into(),
        }),
    };

    // auth kind: config > default(api_key)
    let auth = match pc.auth.as_deref() {
        Some(v) => AuthKind::parse(v)?,
        None => AuthKind::ApiKey,
    };
    let account = pc
        .account
        .clone()
        .filter(|v| !v.trim().is_empty());

    // provider kind: CLI > config > default(mock; openai when auth=siwc)
    let provider_explicit = cli.provider.is_some() || pc.kind.is_some() || auth == AuthKind::Siwc;
    let provider = match &cli.provider {
        Some(v) => self::resolve_provider(Some(v))?,
        None => match pc.kind.as_deref() {
            Some(v) => self::resolve_provider(Some(v))?,
            None if auth == AuthKind::Siwc => ProviderSelector::OpenAi,
            None => ProviderSelector::Mock,
        },
    };
    // base URL: env > config > default
    let mut base_url = env("OPENAI_BASE_URL")
        .filter(|v| !v.trim().is_empty())
        .or(pc.base_url.clone());
    // model: CLI > env > config > default
    let model = match &cli.model {
        Some(v) => self::resolve_model(Some(v), provider)?,
        None => match env("OPENAI_MODEL").filter(|v| !v.trim().is_empty()) {
            Some(v) => Some(v),
            None => pc.model.clone(),
        },
    };
    // wire: env > config > default(chat)
    let wire = match env("OPENAI_WIRE_API").filter(|v| !v.trim().is_empty()) {
        Some(v) => self::resolve_wire_api(Some(&v))?,
        None => match pc.wire.as_deref() {
            Some(v) => self::resolve_wire_api(Some(v))?,
            None => WireApi::Chat,
        },
    };
    // timeout: env > config > default(120)
    let timeout_secs = match env("OPENAI_TIMEOUT_SECS").filter(|v| !v.trim().is_empty()) {
        Some(v) => Some(self::parse_positive_int("OPENAI_TIMEOUT_SECS", &v)? as u64),
        None => pc.timeout_secs,
    };
    // provider order: env > config > none
    let provider_order = match env("OPENAI_PROVIDER_ORDER").filter(|v| !v.trim().is_empty()) {
        Some(v) => self::parse_provider_order(&v)?,
        None => pc.provider_order.clone(),
    };
    // strict: env > config > default(false)
    let provider_strict = match env("OPENAI_PROVIDER_STRICT").filter(|v| !v.trim().is_empty()) {
        Some(v) => self::parse_bool("OPENAI_PROVIDER_STRICT", &v)?,
        None => pc.strict.unwrap_or(false),
    };
    // stream (PA-1b): config only, default false. Chat-wire SSE opt-in.
    let stream = pc.stream.unwrap_or(false);
    if auth == AuthKind::Siwc && pc.stream.is_some() {
        return Err(ConfigError::InvalidValue {
            name: "provider.stream".into(),
            value: pc.stream.unwrap_or(false).to_string(),
            expected: "provider.stream is unsupported with provider.auth=siwc (SIWC Responses always streams)".into(),
        });
    }
    if stream && provider == ProviderSelector::Mock {
        return Err(ConfigError::InvalidValue {
            name: "provider.stream".into(),
            value: "true".into(),
            expected: "provider.stream requires provider kind=openai (mock never streams)".into(),
        });
    }
    if stream && wire == WireApi::Responses {
        return Err(ConfigError::InvalidValue {
            name: "provider.stream".into(),
            value: "true".into(),
            expected: "provider.stream is only supported with wire=chat (Responses wire remains non-streaming)".into(),
        });
    }
    let disable_thinking = pc.disable_thinking.unwrap_or(false);
    if disable_thinking
        && (provider != ProviderSelector::OpenAi || auth != AuthKind::ApiKey || wire != WireApi::Chat)
    {
        return Err(ConfigError::InvalidValue {
            name: "provider.disable_thinking".into(),
            value: "true".into(),
            expected: "requires kind=openai, auth=api_key and wire=chat".into(),
        });
    }
    let api_key_env = if auth == AuthKind::Siwc {
        if provider != ProviderSelector::OpenAi {
            return Err(ConfigError::InvalidValue {
                name: "provider.auth".into(),
                value: "siwc with mock".into(),
                expected: "provider.auth=siwc cannot be combined with provider mock".into(),
            });
        }
        if wire != WireApi::Responses {
            return Err(ConfigError::InvalidValue {
                name: "provider.wire".into(),
                value: "chat".into(),
                expected: "provider.auth=siwc requires wire=responses".into(),
            });
        }
        if let Some(ref k) = pc.api_key_env {
            return Err(ConfigError::InvalidValue {
                name: "provider.api_key_env".into(),
                value: k.clone(),
                expected: "api_key_env is forbidden when provider.auth=siwc".into(),
            });
        }
        if provider_order.is_some() {
            return Err(ConfigError::InvalidValue {
                name: "provider_order".into(),
                value: "set".into(),
                expected: "provider_order is unsupported with provider.auth=siwc".into(),
            });
        }
        if provider_strict {
            return Err(ConfigError::InvalidValue {
                name: "strict".into(),
                value: "true".into(),
                expected: "strict provider routing is unsupported with provider.auth=siwc".into(),
            });
        }
        for (k, v) in &pc.extra {
            if SIWC_FORBIDDEN_PROVIDER_KNOBS.contains(&k.as_str()) {
                return Err(ConfigError::InvalidValue {
                    name: format!("provider.{k}"),
                    value: v.to_string(),
                    expected: format!("{k} is unsupported on the SIWC Responses route"),
                });
            }
        }
        // Validate SIWC official endpoint restriction (or isolated loopback test policy).
        let ep_policy = {
            let test_iss = env(crate::siwc::SIWC_TEST_ISSUER_ENV).filter(|v| !v.trim().is_empty());
            let test_api = env(crate::siwc::SIWC_TEST_API_BASE_ENV).filter(|v| !v.trim().is_empty());
            let siwc_home = env(crate::siwc::SIWC_HOME_ENV).filter(|v| !v.trim().is_empty());
            if test_iss.is_some() || test_api.is_some() {
                if siwc_home.is_none() {
                    return Err(ConfigError::Provider(format!(
                        "{}/{} require isolated {}",
                        crate::siwc::SIWC_TEST_ISSUER_ENV,
                        crate::siwc::SIWC_TEST_API_BASE_ENV,
                        crate::siwc::SIWC_HOME_ENV
                    )));
                }
                let iss = test_iss.ok_or_else(|| {
                    ConfigError::Provider(format!(
                        "{} must be set for loopback test mode",
                        crate::siwc::SIWC_TEST_ISSUER_ENV
                    ))
                })?;
                let api = test_api.unwrap_or_else(|| format!("{}/v1", iss.trim_end_matches('/')));
                crate::siwc::EndpointPolicy::loopback_test(&iss, &api)
                    .map_err(|e| ConfigError::Provider(e.to_string()))?
            } else {
                crate::siwc::EndpointPolicy::official()
            }
        };
        let effective_base = base_url
            .clone()
            .unwrap_or_else(|| ep_policy.api_base_url.clone());
        let validated = ep_policy
            .validate_api_base_url(&effective_base)
            .map_err(|e| ConfigError::InvalidValue {
                name: "provider.base_url".into(),
                value: effective_base,
                expected: e.to_string(),
            })?;
        base_url = Some(validated);
        String::new()
    } else {
        pc.api_key_env
            .clone()
            .unwrap_or_else(|| "OPENAI_API_KEY".to_string())
    };

    // PC-2 C1/C5: fail-closed validation of declarative cache capability record,
    // then resolve per (profile × model × wire × auth).
    if let Some(ref cap) = pc.cache_capability {
        cap.validate()?;
    }
    let cache_capability = model
        .as_deref()
        .and_then(|m| resolve_cache_capability(&pc, m, wire, auth));

    // loop: CLI > config > default(react)
    let loop_explicit = cli.loop_.is_some() || profile.loop_sel.is_some();
    let loop_kind = match &cli.loop_ {
        Some(v) => self::resolve_loop(Some(v))?,
        None => match profile.loop_sel.as_deref() {
            Some(v) => self::resolve_loop(Some(v))?,
            None => LoopKind::React,
        },
    };
    // plugin dir: CLI > env(VB_PLUGIN_DIR) > config (AP-1 §3)
    let plugin_dir = cli
        .plugin_dir
        .clone()
        .or_else(|| env("VB_PLUGIN_DIR").filter(|v| !v.trim().is_empty()))
        .or_else(|| profile.plugin_dir.clone());
    // tool plugins: CLI > config > none
    let tool_plugins = if !cli.tool_plugins.is_empty() {
        cli.tool_plugins.clone()
    } else {
        profile.tool_plugins.clone().unwrap_or_default()
    };
    // capability policy: CLI > env(VB_CAPABILITY_POLICY) > config
    let capability_policy = cli
        .capability_policy
        .clone()
        .or_else(|| env("VB_CAPABILITY_POLICY").filter(|v| !v.trim().is_empty()))
        .or_else(|| profile.capability_policy.clone());
    // strategy policy: CLI > env(VB_STRATEGY_POLICY) > config (PC-6a)
    let strategy_policy = cli
        .strategy_policy
        .clone()
        .or_else(|| env("VB_STRATEGY_POLICY").filter(|v| !v.trim().is_empty()))
        .or_else(|| profile.strategy_policy.clone());
    // Validate only the selected value: a shadowed lower-precedence entry must
    // not reject startup when a higher-precedence source wins.
    if strategy_policy
        .as_deref()
        .is_some_and(|raw| raw.trim().is_empty())
    {
        return Err(ConfigError::InvalidValue {
            name: "strategy_policy".into(),
            value: String::new(),
            expected: "non-empty absolute host path outside the worktree".into(),
        });
    }
    // PC-6a C1: combining an explicit legacy loop selector with a strategy
    // policy document is a startup error.
    if loop_explicit && strategy_policy.is_some() {
        return Err(ConfigError::StrategyLoopConflict);
    }
    // PC-6a C2/C3: strategy policy path must be absolute and secret-free.
    if let Some(ref p) = strategy_policy {
        let secret_names: &[String] = if auth == AuthKind::Siwc {
            &[]
        } else {
            std::slice::from_ref(&api_key_env)
        };
        if crate::policy::contains_credential(p, secret_names) {
            return Err(ConfigError::InvalidValue {
                name: "strategy_policy".into(),
                value: "<redacted>".into(),
                expected: "a secret-free absolute host path outside the worktree".into(),
            });
        }
        if !std::path::Path::new(p).is_absolute() {
            return Err(ConfigError::InvalidValue {
                name: "strategy_policy".into(),
                value: p.clone(),
                expected: "an absolute host path outside the worktree".into(),
            });
        }
    }
    // policy: env > config > default
    let policy_selector = env("VB_POLICY").or_else(|| profile.policy.clone());
    let policy_explicit = policy_selector.is_some();
    let mut policy = self::resolve_policy(policy_selector.as_deref())?;
    let policy_name = policy_label(policy_selector.as_deref().unwrap_or("default"));
    // web policy (W1/W2/W3): env > config > default (only attached when web config or VB_WEB_* env is present)
    policy.web = resolve_web_policy(profile.web.as_ref(), plugin_dir.as_deref(), &env)?;
    // memory policy (M1): env > config > default (only attached when memory config or VB_MEMORY_* env is present)
    policy.memory = resolve_memory_policy(profile.memory.as_ref(), &env)?;
    // context budget: env > config > default
    let requested = match env("VB_CONTEXT_BUDGET").filter(|v| !v.trim().is_empty()) {
        Some(v) => Some(self::parse_positive_int("VB_CONTEXT_BUDGET", &v)?),
        None => profile.context_budget,
    };
    // Provisional upper bound only; bind_context subtracts the actual task reserve.
    let context_budget = requested.unwrap_or_else(|| {
        if provider == ProviderSelector::OpenAi {
            if let Some(cap) = crate::context::ContextCapacity::for_route(
                base_url.as_deref().unwrap_or_default(), model.as_deref().unwrap_or_default(), wire, auth,
            ) { return cap.window_tokens; }
        }
        crate::DEFAULT_CONTEXT_BUDGET_TOKENS
    });
    if let Some(trigger) = profile.summary_trigger_tokens {
        if context_policy != crate::ContextPolicy::ProgressiveSummary
            || trigger == 0 || trigger >= context_budget
        {
            return Err(ConfigError::InvalidValue {
                name: "summary_trigger_tokens".into(),
                value: trigger.to_string(),
                expected: "positive and below context_budget, only with progressive-summary".into(),
            });
        }
    }
    // pricing: env(VB_PRICE_*) > config > none
    let env_cached_input = match env("VB_PRICE_CACHED_INPUT_PER_1M").filter(|v| !v.trim().is_empty()) {
        Some(v) => Some(parse_f64("VB_PRICE_CACHED_INPUT_PER_1M", &v)?),
        None => None,
    };
    let env_cache_write = match env("VB_PRICE_CACHE_WRITE_PER_1M").filter(|v| !v.trim().is_empty()) {
        Some(v) => Some(parse_f64("VB_PRICE_CACHE_WRITE_PER_1M", &v)?),
        None => None,
    };
    let env_pricing = match (
        env("VB_PRICE_INPUT_PER_1M").filter(|v| !v.trim().is_empty()),
        env("VB_PRICE_OUTPUT_PER_1M").filter(|v| !v.trim().is_empty()),
    ) {
        (Some(i), Some(o)) => Some(ModelPricing {
            input_per_1m_usd: parse_f64("VB_PRICE_INPUT_PER_1M", &i)?,
            output_per_1m_usd: parse_f64("VB_PRICE_OUTPUT_PER_1M", &o)?,
            cached_input_per_1m_usd: env_cached_input,
            cache_write_per_1m_usd: env_cache_write,
        }),
        (None, None) => None,
        _ => {
            return Err(ConfigError::InvalidValue {
                name: "VB_PRICE_INPUT_PER_1M / VB_PRICE_OUTPUT_PER_1M".into(),
                value: "partially set".into(),
                expected: "both values together, or neither".into(),
            })
        }
    };
    let pricing = env_pricing.or_else(|| {
        let p = profile.pricing.as_ref()?;
        match (p.input_per_1m_usd, p.output_per_1m_usd) {
            (Some(i), Some(o)) => Some(ModelPricing {
                input_per_1m_usd: i,
                output_per_1m_usd: o,
                cached_input_per_1m_usd: env_cached_input.or(p.cached_input_per_1m_usd),
                cache_write_per_1m_usd: env_cache_write.or(p.cache_write_per_1m_usd),
            }),
            _ => None,
        }
    });

    // Env assignments the host will read. These are the *effective* values
    // after precedence; the host's existing mechanisms consume them unchanged.
    let mut env_assignments: Vec<(String, String)> = Vec::new();
    if let Some(b) = &base_url {
        env_assignments.push(("OPENAI_BASE_URL".into(), b.clone()));
    }
    if let Some(m) = &model {
        env_assignments.push(("OPENAI_MODEL".into(), m.clone()));
    }
    env_assignments.push((
        "OPENAI_WIRE_API".into(),
        match wire {
            WireApi::Chat => "chat",
            WireApi::Responses => "responses",
        }
        .into(),
    ));
    if let Some(t) = timeout_secs {
        env_assignments.push(("OPENAI_TIMEOUT_SECS".into(), t.to_string()));
    }
    if let Some(o) = &provider_order {
        env_assignments.push(("OPENAI_PROVIDER_ORDER".into(), o.join(",")));
    }
    if provider_strict {
        env_assignments.push(("OPENAI_PROVIDER_STRICT".into(), "1".into()));
    }
    if let Some(p) = &pricing {
        env_assignments.push(("VB_PRICE_INPUT_PER_1M".into(), p.input_per_1m_usd.to_string()));
        env_assignments.push(("VB_PRICE_OUTPUT_PER_1M".into(), p.output_per_1m_usd.to_string()));
        if let Some(c) = p.cached_input_per_1m_usd {
            env_assignments.push(("VB_PRICE_CACHED_INPUT_PER_1M".into(), c.to_string()));
        }
        if let Some(w) = p.cache_write_per_1m_usd {
            env_assignments.push(("VB_PRICE_CACHE_WRITE_PER_1M".into(), w.to_string()));
        }
    }

    Ok(ResolvedConfig {
        env: env_assignments,
        provider,
        provider_explicit,
        auth,
        account,
        base_url,
        model,
        wire,
        timeout_secs,
        provider_order,
        provider_strict,
        stream,
        disable_thinking,
        api_key_env,
        cache_capability,
        loop_kind,
        loop_explicit,
        plugin_dir,
        tool_plugins,
        capability_policy,
        strategy_policy,
        policy,
        policy_name,
        policy_explicit,
        context_budget,
        context_budget_explicit: requested.is_some(),
        context_envelope: None,
        summary_trigger_tokens: profile.summary_trigger_tokens,
        context_policy,
        compactor_plugin,
        pricing,
        budget: profile.budget.clone(),
        scope_paths: profile.scope_paths.clone(),
        generated_roots: profile.generated_roots.clone(),
        candidate_overrides: profile.candidate_overrides.clone(),
        profile: profile_name,
        config_file: None,
        config_file_sha256: None,
        prompt: profile.prompt,
    })
}

fn parse_f64(name: &str, value: &str) -> Result<f64, ConfigError> {
    value
        .trim()
        .parse::<f64>()
        .map_err(|_| ConfigError::InvalidValue {
            name: name.into(),
            value: value.into(),
            expected: "a number".into(),
        })
}

fn policy_label(v: &str) -> String {
    match v.trim().to_ascii_lowercase().as_str() {
        "yolo" => "full".into(),
        "shell" | "full" | "smart" | "ask" | "workspace-dev" => v.trim().to_ascii_lowercase(),
        _ => "default".into(),
    }
}

fn parse_csv_rules(name: &str, raw: &str) -> Result<Vec<String>, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let p = part.trim();
        if p.is_empty() {
            return Err(ConfigError::InvalidValue {
                name: name.into(),
                value: raw.into(),
                expected: "comma-separated domain rules with no empty entries".into(),
            });
        }
        out.push(p.to_string());
    }
    Ok(out)
}

fn resolve_web_policy<F: Fn(&str) -> Option<String>>(
    cfg: Option<&crate::web::WebConfigInput>,
    plugin_dir: Option<&str>,
    env: &F,
) -> Result<Option<crate::web::WebPolicy>, ConfigError> {
    let env_enabled = env("VB_WEB_ENABLED").filter(|v| !v.trim().is_empty());
    let env_search_enabled = env("VB_WEB_SEARCH_ENABLED").filter(|v| !v.trim().is_empty());
    let env_extract_enabled = env("VB_WEB_EXTRACT_ENABLED").filter(|v| !v.trim().is_empty());
    let env_egress = env("VB_WEB_EGRESS_MODE").filter(|v| !v.trim().is_empty());
    let env_allow = env("VB_WEB_FETCH_ALLOW");
    let env_deny = env("VB_WEB_FETCH_DENY");
    let env_private = env("VB_WEB_ALLOW_PRIVATE_URLS").filter(|v| !v.trim().is_empty());
    let env_robots = env("VB_WEB_ROBOTS").filter(|v| !v.trim().is_empty());
    let env_search_chain = env("VB_WEB_SEARCH_CHAIN").filter(|v| !v.trim().is_empty());
    let env_extract_chain = env("VB_WEB_EXTRACT_CHAIN").filter(|v| !v.trim().is_empty());

    // Operator-supplied adapter endpoints (env > config; never hardcoded cloud URLs).
    let env_searxng_url = env("SEARXNG_URL").filter(|v| !v.trim().is_empty());
    let env_firecrawl_url = env("FIRECRAWL_API_URL").filter(|v| !v.trim().is_empty());
    let env_crawl4ai_url = env("CRAWL4AI_URL").filter(|v| !v.trim().is_empty());
    let env_jina_url = env("JINA_READER_URL")
        .filter(|v| !v.trim().is_empty())
        .or_else(|| env("JINA_API_URL").filter(|v| !v.trim().is_empty()));
    let env_jina_search_url = env("JINA_SEARCH_URL")
        .filter(|v| !v.trim().is_empty())
        .or_else(|| env("JINA_API_URL").filter(|v| !v.trim().is_empty()));

    let any_web_env = env_enabled.is_some()
        || env_search_enabled.is_some()
        || env_extract_enabled.is_some()
        || env_egress.is_some()
        || env_allow.is_some()
        || env_deny.is_some()
        || env_private.is_some()
        || env_robots.is_some()
        || env_search_chain.is_some()
        || env_extract_chain.is_some();

    if cfg.is_none() && !any_web_env {
        return Ok(None);
    }

    let mut wp = crate::web::WebPolicy::default();
    if let Some(c) = cfg {
        if let Some(en) = c.enabled {
            wp.enabled = en;
        }
        if let Some(ref srch) = c.search {
            if let Some(en) = srch.enabled {
                wp.search_enabled = en;
            }
            if let Some(ref ch) = srch.chain {
                wp.search_chain = ch.iter().map(|e| e.backend().to_string()).collect();
                wp.search_chain_entries = ch
                    .iter()
                    .map(|e| crate::web::ResolvedChainEntry {
                        backend: e.backend().to_string(),
                        optional: e.is_optional(),
                        unconfigured: false,
                    })
                    .collect();
                wp.search_chain_source = crate::web::ChainSource::Explicit;
            }
            if let Some(v) = srch.max_queries {
                wp.search_max_queries = v;
            }
            if let Some(v) = srch.max_results {
                wp.search_max_results = v;
            }
            if let Some(v) = srch.default_limit {
                wp.search_default_limit = v;
            }
            if let Some(v) = srch.timeout_ms {
                wp.search_timeout_ms = v;
            }
        }
        if let Some(ref ext) = c.extract {
            if let Some(en) = ext.enabled {
                wp.extract_enabled = en;
            }
            if let Some(ref ch) = ext.chain {
                wp.extract_chain = ch.iter().map(|e| e.backend().to_string()).collect();
                wp.extract_chain_entries = ch
                    .iter()
                    .map(|e| crate::web::ResolvedChainEntry {
                        backend: e.backend().to_string(),
                        optional: e.is_optional(),
                        unconfigured: false,
                    })
                    .collect();
                wp.extract_chain_source = crate::web::ChainSource::Explicit;
            }
            if let Some(v) = ext.max_response_bytes {
                wp.max_response_bytes = v;
            }
            if let Some(v) = ext.default_char_limit {
                wp.default_char_limit = v;
            }
            if let Some(v) = ext.max_redirects {
                wp.max_redirects = v;
            }
            if let Some(v) = ext.fetch_timeout_ms {
                wp.fetch_timeout_ms = v;
            }
            if let Some(v) = ext.pdf_timeout_ms {
                wp.pdf_timeout_ms = v;
            }
            if let Some(v) = ext.pdf_max_pages {
                wp.pdf_max_pages = v;
            }
            if let Some(v) = ext.pdf_max_objects {
                wp.pdf_max_objects = v;
            }
            if let Some(v) = ext.pdf_max_decoded_stream_bytes {
                wp.pdf_max_decoded_stream_bytes = v;
            }
        }
        if let Some(ref adapters) = c.adapters {
            wp.adapters = adapters.clone();
        }
        if let Some(ref pol) = c.policy {
            if let Some(ref mode_s) = pol.egress_mode {
                wp.egress_mode = crate::web::EgressMode::parse(mode_s).map_err(|msg| {
                    ConfigError::InvalidValue {
                        name: "web.policy.egress_mode".into(),
                        value: mode_s.clone(),
                        expected: msg,
                    }
                })?;
            }
            if let Some(ref allow) = pol.fetch_allow {
                wp.fetch_allow = allow.clone();
            }
            if let Some(ref deny) = pol.fetch_deny {
                wp.fetch_deny = deny.clone();
            }
            if let Some(ref allow) = pol.browser_allow {
                wp.browser.browser_allow = allow.clone();
            }
            if let Some(ref deny) = pol.browser_deny {
                wp.browser.browser_deny = deny.clone();
            }
            if let Some(priv_ok) = pol.allow_private_urls {
                wp.allow_private_urls = priv_ok;
            }
            if let Some(ref rob) = pol.robots_txt {
                wp.robots_txt = crate::web::RobotsPolicy::parse(rob).map_err(|msg| {
                    ConfigError::InvalidValue {
                        name: "web.policy.robots_txt".into(),
                        value: rob.clone(),
                        expected: msg,
                    }
                })?;
            }
        }
        if let Some(ref br) = c.browser {
            wp.browser.backend = br.backend.clone();
            wp.browser.attach_cdp_url = br.attach_cdp_url.clone();
            wp.browser.profile = br.profile.clone();
            wp.browser.profile_root = br.profile_root.clone();
            if let Some(ref origins) = br.allowed_origins {
                wp.browser.allowed_origins = origins.clone();
            }
            if let Some(ref ip) = br.interaction_policy {
                wp.browser.interaction_policy = crate::web::parse_browser_interaction_policy(ip)
                    .map_err(|msg| ConfigError::InvalidValue {
                        name: "web.browser.interaction_policy".into(),
                        value: ip.clone(),
                        expected: msg,
                    })?;
            }
            if let Some(ref je) = br.js_eval {
                wp.browser.js_eval = crate::web::parse_browser_js_eval_policy(je).map_err(|msg| {
                    ConfigError::InvalidValue {
                        name: "web.browser.js_eval".into(),
                        value: je.clone(),
                        expected: msg,
                    }
                })?;
            }
            if let Some(ref dl) = br.downloads {
                wp.browser.downloads =
                    crate::web::parse_browser_download_policy(dl).map_err(|msg| {
                        ConfigError::InvalidValue {
                            name: "web.browser.downloads".into(),
                            value: dl.clone(),
                            expected: msg,
                        }
                    })?;
            }
            if let Some(up) = br.allow_uploads {
                wp.browser.allow_uploads = up;
            }
            wp.browser.upload_staging_dir = br.upload_staging_dir.clone();
            if let Some(del) = br.allow_delegated_browser_egress {
                wp.browser.allow_delegated_browser_egress = del;
            }
            if let Some(v) = br.max_open_tabs {
                wp.browser.max_open_tabs = v;
            }
            if let Some(v) = br.max_snapshot_nodes {
                wp.browser.max_snapshot_nodes = v;
            }
            if let Some(v) = br.max_wait_ms {
                wp.browser.max_wait_ms = v;
            }
            if let Some(v) = br.max_eval_timeout_ms {
                wp.browser.max_eval_timeout_ms = v;
            }
            if let Some(v) = br.max_viewport_width {
                wp.browser.max_viewport_width = v;
            }
            if let Some(v) = br.max_viewport_height {
                wp.browser.max_viewport_height = v;
            }
            if let Some(v) = br.max_screenshot_bytes {
                wp.browser.max_screenshot_bytes = v;
            }
            if let Some(v) = br.max_download_bytes {
                wp.browser.max_download_bytes = v;
            }
            if let Some(v) = br.action_timeout_ms {
                wp.browser.action_timeout_ms = v;
            }
            if let Some(v) = br.session_idle_timeout_ms {
                wp.browser.session_idle_timeout_ms = v;
            }
            wp.browser.risk_acceptance = br.risk_acceptance.clone();
        }
    }

    // Env overrides config (AP-1 §3 precedence). Secret env vars are referenced
    // strictly by name, never copied by value into WebPolicy/Snapshot.
    if let Some(v) = env_enabled {
        wp.enabled = parse_bool("VB_WEB_ENABLED", &v)?;
    }
    if let Some(v) = env_search_enabled {
        wp.search_enabled = parse_bool("VB_WEB_SEARCH_ENABLED", &v)?;
    }
    if let Some(v) = env_extract_enabled {
        wp.extract_enabled = parse_bool("VB_WEB_EXTRACT_ENABLED", &v)?;
    }
    if let Some(v) = env_egress {
        wp.egress_mode = crate::web::EgressMode::parse(&v).map_err(|msg| {
            ConfigError::InvalidValue {
                name: "VB_WEB_EGRESS_MODE".into(),
                value: v,
                expected: msg,
            }
        })?;
    }
    if let Some(v) = env_allow {
        wp.fetch_allow = parse_csv_rules("VB_WEB_FETCH_ALLOW", &v)?;
    }
    if let Some(v) = env_deny {
        wp.fetch_deny = parse_csv_rules("VB_WEB_FETCH_DENY", &v)?;
    }
    if let Some(v) = env_private {
        wp.allow_private_urls = parse_bool("VB_WEB_ALLOW_PRIVATE_URLS", &v)?;
    }
    if let Some(v) = env_robots {
        wp.robots_txt = crate::web::RobotsPolicy::parse(&v).map_err(|msg| {
            ConfigError::InvalidValue {
                name: "VB_WEB_ROBOTS".into(),
                value: v,
                expected: msg,
            }
        })?;
    }
    if let Some(v) = env_search_chain {
        let items = parse_csv_rules("VB_WEB_SEARCH_CHAIN", &v)?;
        wp.search_chain = items.clone();
        wp.search_chain_entries = items
            .into_iter()
            .map(|b| crate::web::ResolvedChainEntry {
                backend: b,
                optional: false,
                unconfigured: false,
            })
            .collect();
        wp.search_chain_source = crate::web::ChainSource::Explicit;
    }
    if let Some(v) = env_extract_chain {
        let items = parse_csv_rules("VB_WEB_EXTRACT_CHAIN", &v)?;
        wp.extract_chain = items.clone();
        wp.extract_chain_entries = items
            .into_iter()
            .map(|b| crate::web::ResolvedChainEntry {
                backend: b,
                optional: false,
                unconfigured: false,
            })
            .collect();
        wp.extract_chain_source = crate::web::ChainSource::Explicit;
    }

    // Adapter endpoint URLs: env > config (never hardcoded cloud defaults).
    if let Some(u) = env_searxng_url {
        wp.adapters.searxng.url = Some(u);
    }
    if wp.adapters.searxng.api_key_env.is_none()
        && env("SEARXNG_API_KEY").is_some_and(|v| !v.trim().is_empty())
    {
        wp.adapters.searxng.api_key_env = Some("SEARXNG_API_KEY".into());
    }
    if let Some(u) = env_firecrawl_url {
        wp.adapters.firecrawl.url = Some(u);
    }
    if wp.adapters.firecrawl.api_key_env.is_none()
        && env("FIRECRAWL_API_KEY").is_some_and(|v| !v.trim().is_empty())
    {
        wp.adapters.firecrawl.api_key_env = Some("FIRECRAWL_API_KEY".into());
    }
    if let Some(u) = env_crawl4ai_url {
        wp.adapters.crawl4ai.url = Some(u);
    }
    if wp.adapters.crawl4ai.api_key_env.is_none()
        && env("CRAWL4AI_API_TOKEN").is_some_and(|v| !v.trim().is_empty())
    {
        wp.adapters.crawl4ai.api_key_env = Some("CRAWL4AI_API_TOKEN".into());
    }
    if let Some(u) = env_jina_url {
        wp.adapters.jina.url = Some(u);
    }
    if let Some(u) = env_jina_search_url {
        wp.adapters.jina.search_url = Some(u);
    }
    if wp.adapters.jina.api_key_env.is_none()
        && env("JINA_API_KEY").is_some_and(|v| !v.trim().is_empty())
    {
        wp.adapters.jina.api_key_env = Some("JINA_API_KEY".into());
    }

    let pdir_path = plugin_dir.map(std::path::Path::new);
    wp.resolve_and_validate_chains_with_plugin_dir(pdir_path)
        .map_err(|msg| ConfigError::InvalidValue {
            name: "web".into(),
            value: "invalid web chain configuration".into(),
            expected: msg,
        })?;
    wp.validate_with_plugin_dir(pdir_path)
        .map_err(|msg| ConfigError::InvalidValue {
            name: "web".into(),
            value: "invalid web policy".into(),
            expected: msg,
        })?;
    Ok(Some(wp))
}

fn resolve_memory_policy<F: Fn(&str) -> Option<String>>(
    cfg: Option<&crate::memory::MemoryConfigInput>,
    env: &F,
) -> Result<Option<crate::memory::MemoryPolicy>, ConfigError> {
    let env_enabled = env("VB_MEMORY_ENABLED").filter(|v| !v.trim().is_empty());
    let env_backend = env("VB_MEMORY_BACKEND").filter(|v| !v.trim().is_empty());
    let env_mode = env("VB_MEMORY_MODE").filter(|v| !v.trim().is_empty());
    let env_scope = env("VB_MEMORY_SCOPE").filter(|v| !v.trim().is_empty());
    let env_store_dir = env("VB_MEMORY_STORE_DIR").filter(|v| !v.trim().is_empty());
    let env_max_results = env("VB_MEMORY_MAX_SEARCH_RESULTS").filter(|v| !v.trim().is_empty());

    let any_env = env_enabled.is_some()
        || env_backend.is_some()
        || env_mode.is_some()
        || env_scope.is_some()
        || env_store_dir.is_some()
        || env_max_results.is_some();

    if cfg.is_none() && !any_env {
        return Ok(None);
    }

    let mut mp = crate::memory::MemoryPolicy::default();
    if let Some(c) = cfg {
        if let Some(en) = c.enabled {
            mp.enabled = en;
        }
        if let Some(ref b) = c.backend {
            mp.backend = crate::memory::MemoryBackendKind::parse(b).map_err(|msg| {
                ConfigError::InvalidValue {
                    name: "memory.backend".into(),
                    value: b.clone(),
                    expected: msg,
                }
            })?;
        }
        if let Some(ref m) = c.mode {
            mp.mode = crate::memory::MemoryMode::parse(m).map_err(|msg| {
                ConfigError::InvalidValue {
                    name: "memory.mode".into(),
                    value: m.clone(),
                    expected: msg,
                }
            })?;
        }
        if let Some(ref s) = c.scope {
            mp.scope = s.clone();
        }
        if let Some(ref d) = c.store_dir {
            mp.store_dir = d.clone();
        }
        if let Some(max) = c.max_search_results {
            mp.max_search_results = max;
        }
    }

    // Env overrides config.
    if let Some(v) = env_enabled {
        mp.enabled = parse_bool("VB_MEMORY_ENABLED", &v)?;
    }
    if let Some(v) = env_backend {
        mp.backend = crate::memory::MemoryBackendKind::parse(&v).map_err(|msg| {
            ConfigError::InvalidValue {
                name: "VB_MEMORY_BACKEND".into(),
                value: v,
                expected: msg,
            }
        })?;
    }
    if let Some(v) = env_mode {
        mp.mode = crate::memory::MemoryMode::parse(&v).map_err(|msg| {
            ConfigError::InvalidValue {
                name: "VB_MEMORY_MODE".into(),
                value: v,
                expected: msg,
            }
        })?;
    }
    if let Some(v) = env_scope {
        mp.scope = v;
    }
    if let Some(v) = env_store_dir {
        mp.store_dir = v;
    }
    if let Some(v) = env_max_results {
        mp.max_search_results = parse_positive_int("VB_MEMORY_MAX_SEARCH_RESULTS", &v)?;
    }

    mp.validate().map_err(|msg| ConfigError::InvalidValue {
        name: "memory".into(),
        value: "invalid memory policy".into(),
        expected: msg,
    })?;
    Ok(Some(mp))
}

// ---------------------------------------------------------------------------
// E2: immutable, secret-free effective-configuration snapshot
// ---------------------------------------------------------------------------

fn is_false_flag(v: &bool) -> bool {
    !*v
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotProvider {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    pub base_url: Option<String>,
    pub model: Option<String>,
    pub wire: String,
    pub timeout_secs: Option<u64>,
    pub provider_order: Option<Vec<String>>,
    pub strict: bool,
    /// PA-1b: recorded only when streaming is enabled (omitted = false,
    /// keeping pre-PA-1b snapshots byte-identical).
    #[serde(skip_serializing_if = "is_false_flag")]
    pub stream: bool,
    #[serde(skip_serializing_if = "is_false_flag")]
    pub disable_thinking: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub api_key_env: String,
    pub api_key_present: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    pub schema: &'static str,
    pub profile: String,
    pub config_file: Option<String>,
    pub config_file_sha256: Option<String>,
    pub provider: SnapshotProvider,
    pub loop_sel: String,
    pub plugin_dir: Option<String>,
    pub tool_plugins: Vec<String>,
    pub capability_policy: Option<String>,
    pub capability_policy_sha256: Option<String>,
    pub policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command_policy_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_model: Option<String>,
    pub context_budget: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_envelope: Option<crate::context::ContextEnvelope>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary_trigger_tokens: Option<usize>,
    pub pricing: Option<ModelPricing>,
    pub budget: Option<Budget>,
    pub scope_paths: Option<Vec<String>>,
    pub generated_roots: Option<Vec<String>>,
    pub candidate_overrides: Option<Vec<String>>,
    /// SHA-256 of the resolved manifest artifact bound to this snapshot.
    pub resolved_manifest_sha256: String,
    /// Env var name -> "present" | "absent". Never a secret value.
    pub secrets: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compactor: Option<crate::compactor::CompactorDescriptor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_context: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub durable_checklist: Option<bool>,
    /// Execution intent evidence ("general" for ask; omitted otherwise).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub intent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub web: Option<crate::web::WebSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<crate::memory::MemorySnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy_policy_sha256: Option<String>,
}

/// Redact URL user-info (credentials) before it enters snapshots or telemetry.
pub fn redact_base_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after = scheme_end + 3;
    let authority_end = url[after..]
        .find(|c| c == '/' || c == '?' || c == '#')
        .map(|i| after + i)
        .unwrap_or(url.len());
    let authority = &url[after..authority_end];
    let Some(at) = authority.rfind('@') else {
        return url.to_string();
    };
    let mut redacted = String::with_capacity(url.len());
    redacted.push_str(&url[..after]);
    redacted.push_str("***");
    redacted.push_str(&url[after + at..]);
    redacted
}

/// Redact URL user-info AND strip query/fragment tokens and trailing slashes
/// before a base URL enters cache-epoch hash inputs or journal records (PC-3 C4).
pub fn redact_base_url_for_epoch(url: &str) -> String {
    let userinfo_redacted = redact_base_url(url.trim());
    let stripped = userinfo_redacted
        .split(['?', '#'])
        .next()
        .unwrap_or(&userinfo_redacted);
    stripped.trim_end_matches('/').to_string()
}

impl Snapshot {
    pub fn from_resolved(
        resolved: &ResolvedConfig,
        api_key_present: bool,
        resolved_manifest_sha256: &str,
    ) -> Self {
        let mut secrets = BTreeMap::new();
        if resolved.auth != AuthKind::Siwc {
            secrets.insert(
                resolved.api_key_env.clone(),
                if api_key_present { "present" } else { "absent" }.to_string(),
            );
        }
        Snapshot {
            schema: "vb-agent-effective-config/1",
            profile: resolved.profile.clone(),
            config_file: resolved.config_file.clone(),
            config_file_sha256: resolved.config_file_sha256.clone(),
            provider: SnapshotProvider {
                kind: match resolved.provider {
                    ProviderSelector::OpenAi => "openai",
                    ProviderSelector::Mock => "mock",
                }
                .into(),
                auth: (resolved.auth == AuthKind::Siwc).then(|| "siwc".to_string()),
                account: None,
                client_id: None,
                base_url: resolved.base_url.as_deref().map(redact_base_url),
                model: resolved.model.clone(),
                wire: match resolved.wire {
                    WireApi::Chat => "chat",
                    WireApi::Responses => "responses",
                }
                .into(),
                timeout_secs: resolved.timeout_secs,
                provider_order: resolved.provider_order.clone(),
                strict: resolved.provider_strict,
                stream: resolved.stream,
                disable_thinking: resolved.disable_thinking,
                api_key_env: if resolved.auth == AuthKind::Siwc {
                    String::new()
                } else {
                    resolved.api_key_env.clone()
                },
                api_key_present: if resolved.auth == AuthKind::Siwc {
                    false
                } else {
                    api_key_present
                },
            },
            loop_sel: resolved.loop_kind.name(),
            plugin_dir: resolved.plugin_dir.clone(),
            tool_plugins: resolved.tool_plugins.clone(),
            capability_policy: resolved.capability_policy.clone(),
            capability_policy_sha256: None,
            policy: resolved.policy_name.clone(),
            command_policy_sha256: resolved.policy.command_mode.map(|_| {
                let value = serde_json::to_value(&resolved.policy).expect("resolved command policy serializes");
                crate::types::sha256_hex(value.to_string().as_bytes())
            }),
            approval_model: None,
            prompt_context: None,
            durable_checklist: None,
            intent: None,
            web: resolved.policy.web.as_ref().map(crate::web::WebSnapshot::from),
            memory: resolved.policy.memory.as_ref().map(crate::memory::MemorySnapshot::from),
            strategy_policy: resolved.strategy_policy.as_ref().and_then(|p| {
                let secret_names: &[String] = if resolved.auth == AuthKind::Siwc {
                    &[]
                } else {
                    std::slice::from_ref(&resolved.api_key_env)
                };
                if crate::policy::contains_credential(p, secret_names) {
                    None
                } else {
                    Some(p.clone())
                }
            }),
            strategy_policy_sha256: None,
            context_budget: resolved.context_budget,
            context_envelope: resolved.context_envelope,
            summary_trigger_tokens: resolved.summary_trigger_tokens,
            pricing: resolved.pricing.clone(),
            budget: resolved.budget.clone(),
            scope_paths: resolved.scope_paths.clone(),
            generated_roots: resolved.generated_roots.clone(),
            candidate_overrides: resolved.candidate_overrides.clone(),
            resolved_manifest_sha256: resolved_manifest_sha256.to_string(),
            secrets,
            compactor: if resolved.compactor_plugin.is_some() {
                None // The external descriptor comes from a bound deployment, not the policy.
            } else if let Some(binding) = resolved.summary_binding() {
                binding.binding_descriptor()
            } else {
                crate::compactor::BoundCompactorV1::bind(
                    resolved.context_policy,
                    resolved.context_budget,
                )
                .binding_descriptor()
            },
        }
    }

    /// Bind the validated policy bytes captured before plugin spawn.
    pub fn with_capability_policy_hash(mut self, hash: Option<String>) -> Self {
        self.capability_policy_sha256 = hash;
        self
    }

    /// Bind the single host-resolved strategy decision (PC-6a C1/C2/C3) so
    /// `loop_sel`, `strategy_policy`, and `strategy_policy_sha256` match the
    /// exact bound loop and bytes evaluated before plugin registration.
    pub fn with_strategy_binding(mut self, decision: &crate::strategy::StrategyDecision) -> Self {
        self.loop_sel = decision.loop_kind.name();
        if let Some(ref p) = decision.snapshot_policy_path {
            self.strategy_policy = Some(p.clone());
        }
        self.strategy_policy_sha256 = decision.policy_sha256.clone();
        self
    }

    /// Record non-secret SIWC account fingerprint (`acct-<fp8>`) and issued `client_id`.
    /// Never records email or token material.
    pub fn with_siwc_identity(mut self, account_fingerprint: String, client_id: String) -> Self {
        self.provider.auth = Some("siwc".into());
        self.provider.account = Some(account_fingerprint);
        self.provider.client_id = Some(client_id);
        self
    }

    /// Deterministic compact JSON (struct field order is fixed).
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("snapshot serializes")
    }

    /// Content hash (SHA-256) of the canonical serialization.
    pub fn hash(&self) -> String {
        crate::types::sha256_hex(self.to_json().as_bytes())
    }

    /// One-line startup summary derived solely from this secret-free snapshot.
    pub fn provider_banner(&self) -> String {
        fn clean(raw: &str) -> String {
            raw.chars()
                .map(|c| if matches!(c, '\r' | '\n' | '\0') { ' ' } else { c })
                .collect()
        }
        let p = &self.provider;
        let is_mock = p.kind == "mock";
        let kind_label = if is_mock {
            "mock MOCK (demo)".to_string()
        } else {
            clean(&p.kind)
        };
        let base = match p.base_url.as_deref() {
            Some(url) => clean(url),
            None if is_mock => "-".to_string(),
            None => "https://api.openai.com/v1(default)".to_string(),
        };
        let model = match p.model.as_deref() {
            Some(m) => clean(m),
            None if is_mock => "mock".to_string(),
            None => "gpt-4o-mini(default)".to_string(),
        };
        let wire = clean(&p.wire);
        let profile = clean(&self.profile);
        if p.auth.as_deref() == Some("siwc") {
            let model_siwc = match p.model.as_deref() {
                Some(m) => clean(m),
                None => "-".to_string(),
            };
            let acct = p.account.as_deref().map(clean).unwrap_or_else(|| "-".into());
            let cid = p.client_id.as_deref().map(clean).unwrap_or_else(|| "-".into());
            return format!(
                "provider: kind={kind_label} auth=siwc account={acct} client_id={cid} base={base} model={model_siwc} wire={wire} profile={profile}"
            );
        }
        let key_env = clean(&p.api_key_env);
        let key_state = if p.api_key_present { "present" } else { "absent" };
        let stream_seg = if p.stream { " stream=true" } else { "" };
        let thinking_seg = if p.disable_thinking { " thinking=disabled" } else { "" };
        format!(
            "provider: kind={kind_label} base={base} model={model} wire={wire}{stream_seg}{thinking_seg} key_env={key_env}({key_state}) profile={profile}"
        )
    }
}


#[cfg(test)]
mod e1e2_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn env_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    }

    fn cfg_with(default: Profile, selected: Profile) -> ConfigFile {
        let mut profiles = BTreeMap::new();
        profiles.insert("default".to_string(), default);
        profiles.insert("selected".to_string(), selected);
        ConfigFile {
            version: Some(1),
            profile: Some("selected".into()),
            profiles: Some(profiles),
        }
    }

    #[test]
    fn precedence_cli_over_env_over_config() {
        let cfg = cfg_with(
            Profile::default(),
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    model: Some("cfg-model".into()),
                    wire: Some("responses".into()),
                    ..Default::default()
                }),
                policy: Some("shell".into()),
                ..Default::default()
            },
        );
        let cli = CliInput {
            model: Some("cli-model".into()),
            ..Default::default()
        };
        let env = env_map(&[("OPENAI_MODEL", "env-model"), ("OPENAI_WIRE_API", "chat")]);
        let r = resolve(&cli, Some(&cfg), env).unwrap();
        assert_eq!(r.provider, ProviderSelector::OpenAi);
        assert_eq!(r.model.as_deref(), Some("cli-model")); // CLI wins
        assert_eq!(r.wire, WireApi::Chat); // env wins over config
        assert_eq!(r.policy_name, "shell"); // config wins over default
    }

    #[test]
    fn config_beats_default_and_env_beats_default() {
        let cfg = cfg_with(
            Profile::default(),
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    wire: Some("responses".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        assert_eq!(r.provider, ProviderSelector::OpenAi);
        assert_eq!(r.wire, WireApi::Responses);
        assert_eq!(r.policy_name, "default");

        let r2 = resolve(
            &CliInput::default(),
            Some(&cfg),
            env_map(&[("VB_POLICY", "shell")]),
        )
        .unwrap();
        assert_eq!(r2.policy_name, "shell");
    }

    #[test]
    fn compactor_selector_precedence_cli_env_profile_default() {
        let cfg = cfg_with(
            Profile::default(),
            Profile {
                compactor: Some("progressive-summary".into()),
                ..Default::default()
            },
        );
        let cli = CliInput {
            compactor: Some("trace-fold".into()),
            ..Default::default()
        };
        let r = resolve(
            &cli,
            Some(&cfg),
            env_map(&[("VB_COMPACTOR", "truncate")]),
        )
        .unwrap();
        assert_eq!(r.context_policy, crate::ContextPolicy::TraceFold);
        assert!(r.compactor_plugin.is_none());

        let r = resolve(
            &CliInput::default(),
            Some(&cfg),
            env_map(&[("VB_COMPACTOR", "truncate")]),
        )
        .unwrap();
        assert_eq!(r.context_policy, crate::ContextPolicy::Truncate);

        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        assert_eq!(r.context_policy, crate::ContextPolicy::ProgressiveSummary);

        let r = resolve(&CliInput::default(), None, env_map(&[])).unwrap();
        assert_eq!(r.context_policy, crate::ContextPolicy::Truncate);
    }

    #[test]
    fn summary_trigger_is_opt_in_inherited_and_bound_to_the_effective_budget() {
        let cli = CliInput { compactor: Some("progressive-summary".into()), ..Default::default() };
        let cfg = |n| cfg_with(Profile {
            context_budget: Some(12000),
            summary_trigger_tokens: n,
            ..Default::default()
        }, Profile::default());
        let plain = resolve(&cli, Some(&cfg(None)), env_map(&[])).unwrap();
        let strict = Snapshot::from_resolved(&plain, false, "manifest");
        assert!(!strict.to_json().contains("summary_trigger_tokens"));
        let resolved = resolve(&cli, Some(&cfg(Some(5000))), env_map(&[])).unwrap();
        let snapshot = Snapshot::from_resolved(&resolved, false, "manifest");
        let binding = resolved.summary_binding().unwrap();
        assert_eq!(binding.summary_trigger_tokens, Some(5000));
        assert_eq!(snapshot.summary_trigger_tokens, Some(5000));
        assert_eq!(snapshot.compactor, binding.binding_descriptor());
        assert_ne!(snapshot.compactor, strict.compactor);
        for n in [0, 12000, 12001] {
            assert!(resolve(&cli, Some(&cfg(Some(n))), env_map(&[])).is_err());
        }
        let cfg = cfg(Some(5000));
        assert!(resolve(&cli, Some(&cfg), env_map(&[("VB_CONTEXT_BUDGET", "4000")])).is_err());
        assert!(resolve(&CliInput::default(), Some(&cfg), env_map(&[])).is_err());
    }

    #[test]
    fn compactor_selector_rejects_summarize_empty_and_malformed() {
        for bad in ["summarize", "", "bogus", "plugin:", "plugin:bad id"] {
            let cli = CliInput {
                compactor: Some(bad.into()),
                ..Default::default()
            };
            assert!(
                matches!(
                    resolve(&cli, None, env_map(&[])),
                    Err(ConfigError::InvalidValue { .. })
                ),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn invalid_config_values_are_rejected() {
        let bad_kind = cfg_with(
            Profile::default(),
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("bogus".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        assert!(matches!(
            resolve(&CliInput::default(), Some(&bad_kind), env_map(&[])),
            Err(ConfigError::UnknownProvider(_))
        ));

        let bad_wire = cfg_with(
            Profile::default(),
            Profile {
                provider: Some(ProviderConfig {
                    wire: Some("bogus".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        assert!(matches!(
            resolve(&CliInput::default(), Some(&bad_wire), env_map(&[])),
            Err(ConfigError::UnknownWireApi(_))
        ));

        let bad_policy = cfg_with(
            Profile::default(),
            Profile {
                policy: Some("bogus".into()),
                ..Default::default()
            },
        );
        assert!(matches!(
            resolve(&CliInput::default(), Some(&bad_policy), env_map(&[])),
            Err(ConfigError::UnknownPolicyPreset(_))
        ));
    }

    #[test]
    fn profile_merges_defaults_under_selected() {
        let cfg = cfg_with(
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    model: Some("base-model".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Profile {
                provider: Some(ProviderConfig {
                    wire: Some("responses".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let (name, _) = select_profile(&cfg, None).unwrap();
        assert_eq!(name, "selected");
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        assert_eq!(r.provider, ProviderSelector::OpenAi);
        assert_eq!(r.model.as_deref(), Some("base-model")); // from defaults
        assert_eq!(r.wire, WireApi::Responses); // from selected
    }

    #[test]
    fn unknown_profile_is_rejected() {
        let cfg = cfg_with(Profile::default(), Profile::default());
        assert!(matches!(
            select_profile(&cfg, Some("nope")),
            Err(ConfigError::MissingValue { .. })
        ));
    }

    #[test]
    fn snapshot_is_reproducible_and_secret_free() {
        let cfg = cfg_with(
            Profile::default(),
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    base_url: Some("https://example.invalid/v1".into()),
                    model: Some("m".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let a = resolve(
            &CliInput::default(),
            Some(&cfg),
            env_map(&[("OPENAI_API_KEY", "SUPER-SECRET-VALUE")]),
        )
        .unwrap();
        let b = resolve(
            &CliInput::default(),
            Some(&cfg),
            env_map(&[("OPENAI_API_KEY", "SUPER-SECRET-VALUE")]),
        )
        .unwrap();
        let manifest_hash = "manifest-hash".to_string();
        let sa = Snapshot::from_resolved(&a, true, &manifest_hash);
        let sb = Snapshot::from_resolved(&b, true, &manifest_hash);
        assert_eq!(sa.hash(), sb.hash());
        assert_eq!(sa.to_json(), sb.to_json());
        // The secret value never appears; only its env var name and presence.
        assert!(!sa.to_json().contains("SUPER-SECRET-VALUE"));
        assert!(sa.to_json().contains("OPENAI_API_KEY"));
        assert!(sa.to_json().contains("\"api_key_present\":true"));
        assert!(
            sa.to_json().contains("\"OPENAI_API_KEY\":\"present\""),
            "secrets map records presence: {}",
            sa.to_json()
        );
        // Absent key is reported as absent, never as a value.
        let sc = Snapshot::from_resolved(&a, false, &manifest_hash);
        assert!(sc.to_json().contains("\"api_key_present\":false"));
        assert!(
            sc.to_json().contains("\"OPENAI_API_KEY\":\"absent\""),
            "secrets map records absence: {}",
            sc.to_json()
        );
        assert_ne!(sa.hash(), sc.hash());
    }

    #[test]
    fn snapshot_includes_manifest_patch_intent() {
        let cfg = cfg_with(
            Profile::default(),
            Profile {
                budget: Some(Budget {
                    max_steps: 42,
                    max_wall_seconds: 10.0,
                    max_tool_seconds: 10.0,
                    max_output_tokens: 100,
                }),
                scope_paths: Some(vec!["src".into()]),
                ..Default::default()
            },
        );
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        assert_eq!(r.budget.as_ref().unwrap().max_steps, 42);
        assert_eq!(r.scope_paths.as_deref(), Some(&["src".to_string()][..]));
        let manifest_hash = "manifest-hash".to_string();
        let s = Snapshot::from_resolved(&r, false, &manifest_hash);
        assert!(s.to_json().contains("\"max_steps\":42"));
    }

    #[test]
    fn snapshot_redacts_base_url_userinfo() {
        let cfg = cfg_with(
            Profile::default(),
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    base_url: Some("https://user:secret@example.invalid/v1".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        let s = Snapshot::from_resolved(&r, false, "manifest-hash");
        let json = s.to_json();
        assert!(!json.contains("user:secret"), "credentials redacted: {}", json);
        assert!(
            json.contains("https://***@example.invalid/v1"),
            "redacted URL: {}",
            json
        );
    }

    #[test]
    fn snapshot_redacts_base_url_through_last_at() {
        let cfg = cfg_with(
            Profile::default(),
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    base_url: Some("https://user@pass:secret@example.invalid/v1".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        let s = Snapshot::from_resolved(&r, false, "manifest-hash");
        let json = s.to_json();
        assert!(!json.contains("pass:secret"), "credentials redacted: {}", json);
        assert!(!json.contains("user@"), "all user-info redacted: {}", json);
        assert!(
            json.contains("https://***@example.invalid/v1"),
            "redacted URL: {}",
            json
        );
    }

    #[test]
    fn snapshot_leaves_url_without_authority_userinfo_unchanged() {
        let cfg = cfg_with(
            Profile::default(),
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    base_url: Some("https://example.invalid/v1?token=a@b".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        let s = Snapshot::from_resolved(&r, false, "manifest-hash");
        let json = s.to_json();
        assert!(
            json.contains("https://example.invalid/v1?token=a@b"),
            "non-authority @ untouched: {}",
            json
        );
    }

    #[test]
    fn snapshot_binds_resolved_manifest_hash() {
        let cfg = cfg_with(Profile::default(), Profile::default());
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        let ha = "a".repeat(64);
        let hb = "b".repeat(64);
        let a = Snapshot::from_resolved(&r, false, &ha);
        let b = Snapshot::from_resolved(&r, false, &hb);
        assert_ne!(a.hash(), b.hash());
        assert!(a.to_json().contains(&ha));
    }

    #[test]
    fn disable_thinking_is_explicit_inherited_and_snapshotted() {
        let cfg: ConfigFile = serde_yaml::from_str(
            "profiles:
  default:
    provider: {kind: openai, disable_thinking: true}
  inherited:
    provider: {model: m}
  reset:
    provider: {disable_thinking: false}",
        )
        .unwrap();
        for (profile, expected) in [("inherited", true), ("reset", false)] {
            let cli = CliInput {
                profile: Some(profile.into()),
                ..Default::default()
            };
            let r = resolve(&cli, Some(&cfg), env_map(&[])).unwrap();
            assert_eq!(r.disable_thinking, expected);
            let snapshot = Snapshot::from_resolved(&r, false, "");
            let value = serde_json::to_value(&snapshot.provider).unwrap();
            assert_eq!(
                value.get("disable_thinking"),
                expected.then_some(&serde_json::Value::Bool(true))
            );
            assert_eq!(
                snapshot.provider_banner().contains("thinking=disabled"),
                expected
            );
        }
        let cli = CliInput {
            provider: Some("openai".into()),
            compactor: Some("progressive-summary".into()),
            ..Default::default()
        };
        let r = resolve(&cli, None, env_map(&[])).unwrap();
        assert!(!r.disable_thinking, "no implicit model behavior change");
    }

    #[test]
    fn disable_thinking_rejects_invalid_values_and_non_chat_routes() {
        for bad in ["null", "disabled", "{type: disabled}", "1"] {
            let yaml = format!("disable_thinking: {bad}");
            assert!(
                serde_yaml::from_str::<ProviderConfig>(&yaml).is_err(),
                "{yaml}"
            );
        }
        for (kind, auth, wire) in [
            ("mock", "api_key", "chat"),
            ("openai", "api_key", "responses"),
            ("openai", "siwc", "responses"),
        ] {
            let cfg = pa1b_cfg(ProviderConfig {
                kind: Some(kind.into()),
                auth: Some(auth.into()),
                wire: Some("chat".into()),
                disable_thinking: Some(true),
                ..Default::default()
            });
            assert!(matches!(
                resolve(&CliInput::default(), Some(&cfg), env_map(&[("OPENAI_WIRE_API", wire)])),
                Err(ConfigError::InvalidValue { name, .. }) if name == "provider.disable_thinking"
            ));
        }
    }

    // --- PA-1b: provider.stream (Chat-wire streaming opt-in) ---

    fn pa1b_cfg(provider: ProviderConfig) -> ConfigFile {
        cfg_with(
            Profile::default(),
            Profile {
                provider: Some(provider),
                ..Default::default()
            },
        )
    }

    #[test]
    fn pa1b_stream_defaults_false_and_snapshot_omits() {
        let cfg = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            ..Default::default()
        });
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        assert!(!r.stream, "streaming is opt-in, default false");
        let s = Snapshot::from_resolved(&r, false, "manifest-hash");
        assert!(!s.to_json().contains("\"stream\":true"), "{}", s.to_json());
        assert!(!s.provider_banner().contains("stream=true"), "{}", s.provider_banner());
    }

    #[test]
    fn pa1b_stream_true_chat_resolves_snapshot_and_banner() {
        let cfg = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            wire: Some("chat".into()),
            stream: Some(true),
            ..Default::default()
        });
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        assert!(r.stream);
        let s = Snapshot::from_resolved(&r, false, "manifest-hash");
        assert!(s.to_json().contains("\"stream\":true"), "{}", s.to_json());
        assert!(s.provider_banner().contains("stream=true"), "{}", s.provider_banner());
    }

    #[test]
    fn pa1b_stream_merges_from_default_profile() {
        let cfg = cfg_with(
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    stream: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            },
            Profile {
                provider: Some(ProviderConfig {
                    model: Some("m".into()),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        assert!(r.stream, "stream=true inherited from default profile via merge");
    }

    #[test]
    fn pa1b_stream_refusals() {
        let is_stream_refusal = |cfg: &ConfigFile| {
            matches!(
                resolve(&CliInput::default(), Some(cfg), env_map(&[])),
                Err(ConfigError::InvalidValue { ref name, .. }) if name == "provider.stream"
            )
        };
        // Responses wire + true: PA-1b streaming is Chat-only.
        assert!(is_stream_refusal(&pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            wire: Some("responses".into()),
            stream: Some(true),
            ..Default::default()
        })));
        // Mock + true: mock never streams.
        assert!(is_stream_refusal(&pa1b_cfg(ProviderConfig {
            kind: Some("mock".into()),
            stream: Some(true),
            ..Default::default()
        })));
        // SIWC: any explicit stream value refused (route always streams internally).
        for v in [true, false] {
            assert!(is_stream_refusal(&pa1b_cfg(ProviderConfig {
                auth: Some("siwc".into()),
                wire: Some("responses".into()),
                stream: Some(v),
                ..Default::default()
            })), "siwc stream={v} must refuse");
        }
        // Responses + explicit false is the harmless no-op default: allowed.
        let cfg = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            wire: Some("responses".into()),
            stream: Some(false),
            ..Default::default()
        });
        let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        assert!(!r.stream);
    }

    #[test]
    fn pc1_pricing_config_legacy_and_cache_rates() {
        // Legacy YAML without cache rates still loads with None defaults.
        let legacy_yaml = r#"
version: 1
profiles:
  default:
    provider:
      kind: mock
    pricing:
      input_per_1m_usd: 2.0
      output_per_1m_usd: 8.0
"#;
        let legacy_cfg: ConfigFile = serde_yaml::from_str(legacy_yaml).unwrap();
        let resolved_legacy = resolve(&CliInput::default(), Some(&legacy_cfg), env_map(&[])).unwrap();
        let p = resolved_legacy.pricing.expect("legacy pricing resolved");
        assert!((p.input_per_1m_usd - 2.0).abs() < 1e-12);
        assert!((p.output_per_1m_usd - 8.0).abs() < 1e-12);
        assert_eq!(p.cached_input_per_1m_usd, None);
        assert_eq!(p.cache_write_per_1m_usd, None);

        // YAML with cache rates resolves into ModelPricing and env assignments.
        let cache_yaml = r#"
version: 1
profiles:
  default:
    provider:
      kind: mock
    pricing:
      input_per_1m_usd: 3.0
      output_per_1m_usd: 15.0
      cached_input_per_1m_usd: 0.3
      cache_write_per_1m_usd: 3.75
"#;
        let cache_cfg: ConfigFile = serde_yaml::from_str(cache_yaml).unwrap();
        let resolved = resolve(&CliInput::default(), Some(&cache_cfg), env_map(&[])).unwrap();
        let cp = resolved.pricing.expect("cache pricing resolved");
        assert_eq!(cp.cached_input_per_1m_usd, Some(0.3));
        assert_eq!(cp.cache_write_per_1m_usd, Some(3.75));
        assert!(resolved
            .env
            .iter()
            .any(|(k, v)| k == "VB_PRICE_CACHED_INPUT_PER_1M" && v == "0.3"));
        assert!(resolved
            .env
            .iter()
            .any(|(k, v)| k == "VB_PRICE_CACHE_WRITE_PER_1M" && v == "3.75"));

        // Env vars override config cache rates.
        let resolved_env = resolve(
            &CliInput::default(),
            Some(&cache_cfg),
            env_map(&[
                ("VB_PRICE_CACHED_INPUT_PER_1M", "0.25"),
                ("VB_PRICE_CACHE_WRITE_PER_1M", "4.0"),
            ]),
        )
        .unwrap();
        let ep = resolved_env.pricing.expect("env-overridden pricing");
        assert_eq!(ep.cached_input_per_1m_usd, Some(0.25));
        assert_eq!(ep.cache_write_per_1m_usd, Some(4.0));
    }

    #[test]
    fn pc2_config_legacy_round_trip_unchanged() {
        let legacy_yaml = r#"
version: 1
profile: default
profiles:
  default:
    provider:
      kind: openai
      model: gpt-4o-mini
      wire: chat
"#;
        let cfg: ConfigFile = serde_yaml::from_str(legacy_yaml).expect("legacy parses");
        let p = cfg
            .profiles
            .as_ref()
            .unwrap()
            .get("default")
            .unwrap()
            .provider
            .as_ref()
            .unwrap();
        assert_eq!(p.cache_capability, None);

        // Round-trip serialization omits cache_capability completely.
        let serialized = serde_yaml::to_string(&cfg).expect("serializes");
        assert!(
            !serialized.contains("cache_capability"),
            "legacy round-trip must not emit cache_capability: {serialized}"
        );
        let reparsed: ConfigFile = serde_yaml::from_str(&serialized).expect("reparses");
        let r1 = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        let r2 = resolve(&CliInput::default(), Some(&reparsed), env_map(&[])).unwrap();
        assert_eq!(r1.cache_capability, None);
        assert_eq!(r2.cache_capability, None);
        let s1 = Snapshot::from_resolved(&r1, false, "manifest-hash");
        let s2 = Snapshot::from_resolved(&r2, false, "manifest-hash");
        assert_eq!(s1.to_json(), s2.to_json());
        assert_eq!(s1.hash(), s2.hash());

        // Empty cache_capability mapping deserializes with all-none defaults.
        let empty_cap_yaml = r#"
version: 1
profiles:
  default:
    provider:
      kind: openai
      model: gpt-5
      wire: responses
      cache_capability: {}
"#;
        let empty_cfg: ConfigFile = serde_yaml::from_str(empty_cap_yaml).expect("empty record parses");
        let r_empty = resolve(&CliInput::default(), Some(&empty_cfg), env_map(&[])).unwrap();
        assert_eq!(r_empty.cache_capability, Some(CacheCapabilityRecord::none()));
    }

    #[test]
    fn pc2_config_invalid_records_rejected_fail_closed() {
        // 1. Native Anthropic layout is deferred and MUST be rejected in PC-2.
        let native_layout = r#"
version: 1
profiles:
  default:
    provider:
      kind: openai
      model: claude-sonnet-4
      wire: chat
      cache_capability:
        breakpoint_layout: native
"#;
        assert!(
            serde_yaml::from_str::<ConfigFile>(native_layout).is_err(),
            "native breakpoint_layout must fail closed"
        );

        // 2. Invalid retention_form enum rejected fail-closed.
        let bad_retention = r#"
version: 1
profiles:
  default:
    provider:
      kind: openai
      model: gpt-5
      wire: responses
      cache_capability:
        retention_form: invalid_form
"#;
        assert!(
            serde_yaml::from_str::<ConfigFile>(bad_retention).is_err(),
            "invalid retention_form must fail closed"
        );

        // 3. Unknown field inside cache_capability rejected (deny_unknown_fields).
        let unknown_field = r#"
version: 1
profiles:
  default:
    provider:
      kind: openai
      model: gpt-5
      wire: responses
      cache_capability:
        cache_key_support: true
        bogus_extra_key: true
"#;
        assert!(
            serde_yaml::from_str::<ConfigFile>(unknown_field).is_err(),
            "unknown field in cache_capability must fail closed"
        );

        // 4. Unknown field inside counters_declared rejected (deny_unknown_fields).
        let unknown_counter_field = r#"
version: 1
profiles:
  default:
    provider:
      kind: openai
      model: gpt-5
      wire: responses
      cache_capability:
        counters_declared:
          cache_read: true
          cache_bogus: true
"#;
        assert!(
            serde_yaml::from_str::<ConfigFile>(unknown_counter_field).is_err(),
            "unknown field in counters_declared must fail closed"
        );

        // 5. Malformed affinity_header (empty, CRLF, or forbidden transport header) rejected by resolve().
        for bad_hdr in ["", "   ", "X-Bad Header", "X-Bad\r\nInject", "Authorization", "Host"] {
            let cfg = pa1b_cfg(ProviderConfig {
                kind: Some("openai".into()),
                model: Some("gpt-5".into()),
                wire: Some("responses".into()),
                cache_capability: Some(CacheCapabilityRecord {
                    affinity_header: Some(bad_hdr.into()),
                    ..Default::default()
                }),
                ..Default::default()
            });
            let err = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap_err();
            assert!(
                matches!(err, ConfigError::InvalidValue { ref name, .. } if name == "provider.cache_capability.affinity_header"),
                "bad affinity_header {bad_hdr:?} must fail with ConfigError::InvalidValue, got: {err:?}"
            );
        }

        // 6. Invalid wire / auth / empty model inside cache_capability rejected fail-closed by resolve().
        let bad_wire_cap = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            model: Some("gpt-5".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                wire: Some("grpc".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(matches!(
            resolve(&CliInput::default(), Some(&bad_wire_cap), env_map(&[])),
            Err(ConfigError::UnknownWireApi(_))
        ));

        let bad_auth_cap = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            model: Some("gpt-5".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                auth: Some("oauth".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(matches!(
            resolve(&CliInput::default(), Some(&bad_auth_cap), env_map(&[])),
            Err(ConfigError::InvalidValue { .. })
        ));

        let empty_model_cap = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            model: Some("gpt-5".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                model: Some("   ".into()),
                ..Default::default()
            }),
            ..Default::default()
        });
        assert!(matches!(
            resolve(&CliInput::default(), Some(&empty_model_cap), env_map(&[])),
            Err(ConfigError::InvalidValue { .. })
        ));
    }

    #[test]
    fn pc2_config_capability_resolution_tuple_and_siwc_clamping() {
        let yaml = r#"
version: 1
profile: openai_resp
profiles:
  default:
    provider:
      kind: openai
      model: gpt-5
      wire: responses
      cache_capability:
        wire: responses
        cache_key_support: true
        breakpoint_layout: none
        retention_form: prompt_cache_retention
        affinity_header: x-prompt-affinity
        counters_declared:
          cache_read: true
          cache_write: false
  openai_resp:
    provider:
      timeout_secs: 90
"#;
        let cfg: ConfigFile = serde_yaml::from_str(yaml).expect("valid config");
        // Profile inheritance via merge_provider + matching (model, wire, auth).
        let resolved = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
        let cap = resolved
            .cache_capability
            .as_ref()
            .expect("matching tuple must resolve capability record");
        assert!(cap.cache_key_support);
        assert_eq!(cap.breakpoint_layout, BreakpointLayout::None);
        assert_eq!(cap.retention_form, RetentionForm::PromptCacheRetention);
        assert_eq!(cap.affinity_header.as_deref(), Some("x-prompt-affinity"));
        assert!(cap.counters_declared.cache_read);
        assert!(!cap.counters_declared.cache_write);

        // CLI model override to an unknown model => None (all-none).
        let cli_other = CliInput {
            model: Some("other-unknown-model".into()),
            ..Default::default()
        };
        let resolved_other_model = resolve(&cli_other, Some(&cfg), env_map(&[])).unwrap();
        assert_eq!(
            resolved_other_model.cache_capability, None,
            "unknown model must resolve to None"
        );

        // Env wire override to mismatched wire => None (all-none).
        let resolved_other_wire = resolve(
            &CliInput::default(),
            Some(&cfg),
            env_map(&[("OPENAI_WIRE_API", "chat")]),
        )
        .unwrap();
        assert_eq!(
            resolved_other_wire.cache_capability, None,
            "mismatched wire must resolve to None"
        );

        // Direct resolver checks: unknown wire string, mismatched auth, unbound model.
        let pc = cfg.profiles.as_ref().unwrap().get("default").unwrap().provider.as_ref().unwrap();
        assert_eq!(
            resolve_cache_capability_for_wire_str(pc, "gpt-5", "anthropic_native", AuthKind::ApiKey),
            None
        );
        assert_eq!(
            resolve_cache_capability(pc, "gpt-5", WireApi::Responses, AuthKind::Siwc),
            None
        );
        let unbound_pc = ProviderConfig {
            kind: Some("openai".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                cache_key_support: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            resolve_cache_capability(&unbound_pc, "gpt-5", WireApi::Responses, AuthKind::ApiKey),
            None,
            "record with neither provider.model nor cache_capability.model must fail closed to None"
        );

        // SIWC profile with fully declaring record => request-emitting flags clamped off, counters preserved.
        let siwc_pc = ProviderConfig {
            auth: Some("siwc".into()),
            model: Some("gpt-5.4".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                cache_key_support: true,
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheRetention,
                affinity_header: Some("x-prompt-affinity".into()),
                counters_declared: CacheCountersDeclared {
                    cache_read: true,
                    cache_write: false,
                },
                ..Default::default()
            }),
            ..Default::default()
        };
        let siwc_cap = resolve_cache_capability(&siwc_pc, "gpt-5.4", WireApi::Responses, AuthKind::Siwc)
            .expect("matching SIWC record resolves for telemetry");
        assert!(!siwc_cap.cache_key_support);
        assert_eq!(siwc_cap.breakpoint_layout, BreakpointLayout::None);
        assert_eq!(siwc_cap.retention_form, RetentionForm::None);
        assert_eq!(siwc_cap.affinity_header, None);
        assert!(siwc_cap.counters_declared.cache_read);
        assert!(!siwc_cap.counters_declared.cache_write);
    }

    #[test]
    fn pc3_f1_chat_wire_retention_rejected_and_wire_unbound_valid() {
        // C2: wire == chat with retention_form == prompt_cache_retention is rejected fail-closed.
        let chat_ret_cfg = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            model: Some("gpt-5".into()),
            wire: Some("chat".into()),
            cache_capability: Some(CacheCapabilityRecord {
                wire: Some("chat".into()),
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheRetention,
                ..Default::default()
            }),
            ..Default::default()
        });
        let err = resolve(&CliInput::default(), Some(&chat_ret_cfg), env_map(&[])).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidValue { ref name, .. } if name == "provider.cache_capability.retention_form"),
            "wire=chat + prompt_cache_retention must fail closed with ConfigError::InvalidValue, got: {err:?}"
        );

        // C2: wire == None with retention_form == prompt_cache_retention remains valid on both wires.
        let unbound_ret_cfg = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            model: Some("gpt-5".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                wire: None,
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheRetention,
                ..Default::default()
            }),
            ..Default::default()
        });
        let r_resp = resolve(&CliInput::default(), Some(&unbound_ret_cfg), env_map(&[])).unwrap();
        assert_eq!(r_resp.wire, WireApi::Responses);
        assert!(r_resp.cache_capability.is_some());

        let r_chat = resolve(
            &CliInput::default(),
            Some(&unbound_ret_cfg),
            env_map(&[("OPENAI_WIRE_API", "chat")]),
        )
        .unwrap();
        assert_eq!(r_chat.wire, WireApi::Chat);
        assert!(
            r_chat.cache_capability.is_some(),
            "wire=None record must still resolve against effective Chat wire"
        );
    }

    #[test]
    fn pc3_f2_effective_wire_resolution_combos() {
        // (i) config wire=responses, env unset => effective Responses; Responses-declared record resolves.
        let resp_declared = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            model: Some("gpt-5".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                wire: Some("responses".into()),
                cache_key_support: true,
                retention_form: RetentionForm::PromptCacheRetention,
                counters_declared: CacheCountersDeclared {
                    cache_read: true,
                    cache_write: false,
                },
                ..Default::default()
            }),
            ..Default::default()
        });
        let r1 = resolve(&CliInput::default(), Some(&resp_declared), env_map(&[])).unwrap();
        assert_eq!(r1.wire, WireApi::Responses);
        assert!(r1.cache_capability.is_some());

        // (ii) config wire=responses, env=chat => effective Chat; Responses-only record does NOT resolve.
        let r2 = resolve(
            &CliInput::default(),
            Some(&resp_declared),
            env_map(&[("OPENAI_WIRE_API", "chat")]),
        )
        .unwrap();
        assert_eq!(r2.wire, WireApi::Chat);
        assert_eq!(r2.cache_capability, None);

        // (iii) wire=None record resolves against effective wire in both env states.
        let wire_none = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            model: Some("gpt-5".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                wire: None,
                cache_key_support: true,
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheRetention,
                counters_declared: CacheCountersDeclared {
                    cache_read: true,
                    cache_write: false,
                },
                ..Default::default()
            }),
            ..Default::default()
        });
        let r3_resp = resolve(&CliInput::default(), Some(&wire_none), env_map(&[])).unwrap();
        assert_eq!(r3_resp.wire, WireApi::Responses);
        assert!(r3_resp.cache_capability.is_some());

        let r3_chat = resolve(
            &CliInput::default(),
            Some(&wire_none),
            env_map(&[("OPENAI_WIRE_API", "chat")]),
        )
        .unwrap();
        assert_eq!(r3_chat.wire, WireApi::Chat);
        assert!(
            r3_chat.cache_capability.is_some(),
            "wire=None record must resolve against effective wire=chat too"
        );

        // (iv) SIWC route unchanged: always requires Responses and clamps request flags off.
        let siwc_cfg = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            auth: Some("siwc".into()),
            model: Some("gpt-5.4".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                wire: None,
                cache_key_support: true,
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheRetention,
                affinity_header: Some("x-affinity".into()),
                counters_declared: CacheCountersDeclared {
                    cache_read: true,
                    cache_write: false,
                },
                ..Default::default()
            }),
            ..Default::default()
        });
        let r_siwc = resolve(&CliInput::default(), Some(&siwc_cfg), env_map(&[])).unwrap();
        assert_eq!(r_siwc.wire, WireApi::Responses);
        let cap = r_siwc.cache_capability.expect("SIWC record resolves for telemetry");
        assert!(!cap.cache_key_support);
        assert_eq!(cap.breakpoint_layout, BreakpointLayout::None);
        assert_eq!(cap.retention_form, RetentionForm::None);
        assert_eq!(cap.affinity_header, None);
        assert!(cap.counters_declared.cache_read);
        // SIWC + env chat override still rejected fail-closed.
        assert!(resolve(
            &CliInput::default(),
            Some(&siwc_cfg),
            env_map(&[("OPENAI_WIRE_API", "chat")]),
        )
        .is_err());
    }

    #[test]
    fn pc4_config_effort_transition_form_validation_and_siwc_clamping() {
        // 1. Default effort_transition_form is None (legacy configs round-trip identically).
        let legacy_yaml = r#"
version: 1
profiles:
  default:
    provider:
      kind: openai
      model: gpt-5
      wire: responses
      cache_capability:
        cache_key_support: true
"#;
        let legacy: ConfigFile = serde_yaml::from_str(legacy_yaml).expect("legacy yaml valid");
        let r_legacy = resolve(&CliInput::default(), Some(&legacy), env_map(&[])).unwrap();
        let cap_legacy = r_legacy.cache_capability.expect("cap resolves");
        assert_eq!(cap_legacy.effort_transition_form, EffortTransitionForm::None);

        // 2. Valid effort_transition_form declarations parse and validate.
        for (wire, form_str, expected_form) in [
            ("responses", "open_ai_configuration_update", EffortTransitionForm::OpenAiConfigurationUpdate),
            ("chat", "anthropic_system_update", EffortTransitionForm::AnthropicSystemUpdate),
            ("chat", "open_router_in_history", EffortTransitionForm::OpenRouterInHistory),
            ("responses", "open_router_in_history", EffortTransitionForm::OpenRouterInHistory),
        ] {
            let yaml = format!(
                "version: 1\nprofiles:\n  default:\n    provider:\n      kind: openai\n      model: gpt-5\n      wire: {wire}\n      cache_capability:\n        wire: {wire}\n        effort_transition_form: {form_str}\n"
            );
            let cfg: ConfigFile = serde_yaml::from_str(&yaml).expect("valid effort form yaml");
            let r = resolve(&CliInput::default(), Some(&cfg), env_map(&[])).unwrap();
            let cap = r.cache_capability.expect("effort cap resolves");
            assert_eq!(cap.effort_transition_form, expected_form);
        }

        // 3. wire=chat + open_ai_configuration_update rejected fail-closed.
        let bad_chat_effort = r#"
version: 1
profiles:
  default:
    provider:
      kind: openai
      model: gpt-5
      wire: chat
      cache_capability:
        wire: chat
        effort_transition_form: open_ai_configuration_update
"#;
        let bad_cfg: ConfigFile = serde_yaml::from_str(bad_chat_effort).expect("yaml parses");
        assert!(
            resolve(&CliInput::default(), Some(&bad_cfg), env_map(&[])).is_err(),
            "wire=chat + open_ai_configuration_update must fail closed"
        );

        // 4. SIWC clamps effort_transition_form and all request-emitting cache flags off,
        //    and denylist refuses prompt_cache_retention & previous_response_id even when declared.
        let siwc_cfg = pa1b_cfg(ProviderConfig {
            kind: Some("openai".into()),
            auth: Some("siwc".into()),
            model: Some("gpt-5.4".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                wire: Some("responses".into()),
                cache_key_support: true,
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheRetention,
                affinity_header: Some("x-affinity".into()),
                effort_transition_form: EffortTransitionForm::OpenAiConfigurationUpdate,
                counters_declared: CacheCountersDeclared {
                    cache_read: true,
                    cache_write: false,
                },
                ..Default::default()
            }),
            ..Default::default()
        });
        let r_siwc = resolve(&CliInput::default(), Some(&siwc_cfg), env_map(&[])).unwrap();
        let cap_siwc = r_siwc.cache_capability.expect("SIWC telemetry record resolves");
        assert!(!cap_siwc.cache_key_support);
        assert_eq!(cap_siwc.breakpoint_layout, BreakpointLayout::None);
        assert_eq!(cap_siwc.retention_form, RetentionForm::None);
        assert_eq!(cap_siwc.affinity_header, None);
        assert_eq!(cap_siwc.effort_transition_form, EffortTransitionForm::None);
        assert!(cap_siwc.counters_declared.cache_read);

        for forbidden_key in ["prompt_cache_retention", "previous_response_id"] {
            let mut extra = BTreeMap::new();
            extra.insert(forbidden_key.to_string(), serde_json::json!("val"));
            let denied_cfg = pa1b_cfg(ProviderConfig {
                kind: Some("openai".into()),
                auth: Some("siwc".into()),
                model: Some("gpt-5.4".into()),
                wire: Some("responses".into()),
                extra,
                ..Default::default()
            });
            assert!(
                resolve(&CliInput::default(), Some(&denied_cfg), env_map(&[])).is_err(),
                "SIWC denylist must refuse {forbidden_key}"
            );
        }
    }
}
