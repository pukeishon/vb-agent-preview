//! Narrow model-provider trait + deterministic MockProvider (spec §6).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::siwc::{
    classify_responses_failed_event, classify_siwc_api_error, extract_request_id,
    siwc_error_to_provider_error, SiwcError, TokenSource,
};
use crate::types::{
    CancellationToken, CompletionRequest, CompletionResponse, ModelPricing, ProviderError, ToolCall,
    Usage,
};

mod timing;
pub use timing::RequestTiming;

#[doc(hidden)]
pub enum Dispatch<'a> {
    Main(&'a mut (dyn FnMut(&str) + Send)),
    Auxiliary,
    NoRetry,
}

pub trait ModelProvider {
    /// Backwards-compatible dispatch for providers without HTTP telemetry.
    #[doc(hidden)]
    fn dispatch_timed(
        &self, req: &CompletionRequest, hint: &CacheHint, cancel: &CancellationToken,
        mode: Dispatch<'_>, _timing: &mut RequestTiming,
    ) -> Result<CompletionResponse, ProviderError> {
        match mode {
            Dispatch::Main(sink) => self.stream_complete_with_cache_hint(req, Some(hint), cancel, sink),
            Dispatch::Auxiliary => self.complete_with_cache_hint(req, Some(hint), cancel),
            Dispatch::NoRetry => self.complete_with_cache_hint_no_retry(req, Some(hint), cancel),
        }
    }

    fn complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError>;

    /// Host-qualified capacity of the effective transport, not a model-name guess.
    fn context_capacity(&self) -> Option<crate::context::ContextCapacity> {
        None
    }

    /// Whether this route enforces `CompletionRequest::max_output_tokens` on
    /// the wire. Hosts that depend on a hard output cap must refuse routes that
    /// do not. Defaults to true; routes that cannot express the cap override it.
    fn enforces_output_cap(&self) -> bool {
        true
    }

    /// May progressive-summary omit plain assistant reasoning on Chat replay?
    /// Some Chat routes require even string reasoning on subsequent requests.
    fn allows_omitting_chat_reasoning(&self) -> bool {
        false
    }

    /// Auxiliary summary generation token ceiling (reasoning + visible output)
    /// for this route, before clamping to `MAX_SUMMARY_GENERATION_TOKENS` and
    /// remaining contract output budget.
    fn summary_generation_ceiling(&self) -> usize {
        crate::compactor::summary_generation_ceiling_for_route(&self.cache_route_identity())
    }

    /// Completion with a host-owned cache hint and no transport retries.
    /// Fails closed by default: only providers that can guarantee one attempt
    /// override it. Used for paid auxiliary calls whose contract forbids
    /// retrying after a failed dispatch.
    fn complete_with_cache_hint_no_retry(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        let _ = (req, hint, cancel);
        Err(ProviderError::InvalidResponse(
            "provider does not support no-retry completion".into(),
        ))
    }

    /// Streaming variant (PA-1b). Default: identical to `complete()`, and
    /// the sink is NEVER called. Contract for overrides: the sink is
    /// called once per non-empty incremental content delta, in arrival
    /// order, as stream chunks arrive; it is never called for
    /// reasoning/tool fragments; the sink must not block, panic, or call
    /// back into providers/runtimes. Sunk text is provisional
    /// presentation data only — the returned `CompletionResponse` is the
    /// sole authority, and errors after partial deltas still return `Err`
    /// with no partial response.
    fn stream_complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        let _ = sink;
        self.complete(req, cancel)
    }

    /// Resolved prompt-cache capability record for this provider route (PC-2 C1/C4).
    /// `None` means no capability record resolved (PC-1 presence-based telemetry applies).
    fn cache_capability(&self) -> Option<&crate::config::CacheCapabilityRecord> {
        None
    }

    /// Host-owned cache route metadata for cache-epoch derivation (PC-3 C4/D7).
    fn cache_route_identity(&self) -> CacheRouteIdentity {
        CacheRouteIdentity::default()
    }

    /// Execute one completion with a host-owned `CacheHint` (PC-3 C5).
    /// External callers cannot construct `CacheHint` (its fields are `pub(crate)`).
    #[doc(hidden)]
    fn complete_with_cache_hint(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        let _ = hint;
        self.complete(req, cancel)
    }

    /// Execute one streaming completion with a host-owned `CacheHint` (PC-3 C5).
    #[doc(hidden)]
    fn stream_complete_with_cache_hint(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        let _ = hint;
        self.stream_complete(req, cancel, sink)
    }
}

/// Host-owned provider route metadata consumed by `Runtime` cache-epoch derivation (PC-3 C4/D7).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CacheRouteIdentity {
    pub provider_profile: Option<String>,
    pub model: Option<String>,
    pub effective_wire: Option<WireApi>,
    pub auth_kind: Option<crate::config::AuthKind>,
    pub base_url: Option<String>,
    pub provider_order: Option<Vec<String>>,
    pub request_level_effort: Option<String>,
    /// Separate from effort: disabling thinking changes the request envelope.
    pub disable_thinking: bool,
}

/// Host-level prompt-cache breakpoint position class (PC-2 C2).
/// Lowered inside `provider.rs` per wire and resolved capability record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum BreakpointPosition {
    SystemEnd,
    ToolsEnd,
    LastMessage,
}

/// Host-level prompt-cache TTL / retention tier (PC-2 C2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum CacheTtlTier {
    Ephemeral5m,
    Ephemeral1h,
    Retention24h,
    InMemory,
    Custom(String),
}

impl CacheTtlTier {
    #[allow(dead_code)]
    pub(crate) fn as_str(&self) -> &str {
        match self {
            Self::Ephemeral5m => "5m",
            Self::Ephemeral1h => "1h",
            Self::Retention24h => "24h",
            Self::InMemory => "in_memory",
            Self::Custom(s) => s.as_str(),
        }
    }
}

/// One host-level prompt-cache breakpoint hint (PC-2 C2).
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct CacheBreakpoint {
    pub position: BreakpointPosition,
    pub ttl_tier: Option<CacheTtlTier>,
}

/// Canonical host metadata key for appended configuration updates (e.g. reasoning effort, PC-4 C2).
/// Never emitted raw onto any provider wire; lowered per F1 `EffortTransitionForm` or omitted.
pub const CONFIG_UPDATE_METADATA_KEY: &str = "vb_config_update";

/// Canonical host metadata key for message class tags (PC-4 C3).
/// Stripped before wire serialization; never emitted raw onto any provider wire.
pub const MESSAGE_CLASS_METADATA_KEY: &str = "vb_message_class";

/// Message class marking mid-session host-injected updates (e.g. memory updates, PC-4 C3)
/// that must never be selected as cache breakpoint markers.
pub const MESSAGE_CLASS_SYSTEM_INJECTED: &str = "system_injected";

pub(crate) fn parse_effort_config_update(msg: &Value) -> Option<&str> {
    let cfg = msg.get(CONFIG_UPDATE_METADATA_KEY)?;
    if cfg.get("kind").and_then(Value::as_str) != Some("reasoning_effort") {
        return None;
    }
    cfg.get("effort")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn is_non_marker_selectable_message(msg: &Value) -> bool {
    msg.get(MESSAGE_CLASS_METADATA_KEY).and_then(Value::as_str)
        == Some(MESSAGE_CLASS_SYSTEM_INJECTED)
        || msg.get(CONFIG_UPDATE_METADATA_KEY).is_some()
}

fn strip_wire_host_metadata(mut msg: Value) -> Value {
    msg = crate::trace_fold::strip_message_metadata(msg);
    if let Some(obj) = msg.as_object_mut() {
        obj.remove(CONFIG_UPDATE_METADATA_KEY);
        obj.remove(MESSAGE_CLASS_METADATA_KEY);
    }
    msg
}

/// Host-owned prompt-cache hint vocabulary (PC-2 C2 / PC-3 C5 / PC-4 C1/C3).
/// Constructed only on host/provider paths; fields remain `pub(crate)` so
/// external crates, loops, and plugins never see or construct provider cache fields (AP-1 / A6).
#[doc(hidden)]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(dead_code)]
pub struct CacheHint {
    pub(crate) breakpoints: Vec<CacheBreakpoint>,
    pub(crate) affinity_scope: Option<String>,
    pub(crate) retention_tier: Option<CacheTtlTier>,
    pub(crate) suppress_cache_writes: bool,
    pub(crate) allowed_tools: Option<Vec<String>>,
}

impl CacheHint {
    /// Construct a PC-3 bounded affinity-only hint (zero breakpoints, no retention tier).
    pub(crate) fn affinity_only(affinity_scope: String) -> Self {
        Self {
            breakpoints: Vec::new(),
            affinity_scope: Some(affinity_scope),
            retention_tier: None,
            suppress_cache_writes: false,
            allowed_tools: None,
        }
    }

    /// Construct a write-suppressed hint for one-shot auxiliary calls (PC-4 C1).
    /// Suppresses all paid cache writes (`prompt_cache_key`, breakpoints, retention, affinity headers).
    pub(crate) fn suppress_writes() -> Self {
        Self {
            breakpoints: Vec::new(),
            affinity_scope: None,
            retention_tier: None,
            suppress_cache_writes: true,
            allowed_tools: None,
        }
    }

    /// Attach a per-turn `allowed_tools` restriction mask without mutating the tool catalog (PC-4 C3).
    pub(crate) fn with_allowed_tools(mut self, allowed_tools: Option<Vec<String>>) -> Self {
        self.allowed_tools = allowed_tools;
        self
    }

    /// Suppress all paid cache write fields when a request has one-shot auxiliary shape (PC-4 C1).
    pub(crate) fn suppress_paid_cache_writes_for_one_shot(mut self, one_shot: bool) -> Self {
        if one_shot {
            self.breakpoints.clear();
            self.affinity_scope = None;
            self.retention_tier = None;
            self.suppress_cache_writes = true;
        }
        self
    }
}

/// Prepared wire request (URL, JSON body, extra HTTP headers) produced by
/// `OpenAiCompatProvider::prepare_request` immediately prior to HTTP dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedWireRequest {
    pub url: String,
    pub body: Value,
    pub extra_headers: Vec<(String, String)>,
}

/// Derive `"measured"` or `"unmeasured"` for `cache_telemetry` (PC-2 C4).
///
/// - When a capability record resolves (`Some(cap)`): `"measured"` iff at least
///   one counter is declared AND every declared counter is present (`Some`) in
///   `usage`. Declared-but-absent or undeclared-but-present yields `"unmeasured"`.
/// - When no capability record resolves (`None`): preserves PC-1 presence-based
///   derivation (`usage.cache_read_tokens.is_some()`).
pub fn derive_cache_telemetry(
    usage: &Usage,
    capability: Option<&crate::config::CacheCapabilityRecord>,
) -> &'static str {
    match capability {
        Some(cap) => {
            let c = cap.counters_declared;
            if !c.cache_read && !c.cache_write {
                return "unmeasured";
            }
            let read_ok = !c.cache_read || usage.cache_read_tokens.is_some();
            let write_ok = !c.cache_write || usage.cache_write_tokens.is_some();
            if read_ok && write_ok {
                "measured"
            } else {
                "unmeasured"
            }
        }
        None => {
            if usage.cache_read_tokens.is_some() {
                "measured"
            } else {
                "unmeasured"
            }
        }
    }
}

/// Scripted, deterministic provider — mandatory for golden-trace tests (§6).
/// Responses are popped in order; when the script is exhausted the provider
/// returns a benign final text "done".
pub struct MockProvider {
    script: Mutex<VecDeque<CompletionResponse>>,
    pub requests: Mutex<Vec<CompletionRequest>>,
    cache_hints: Mutex<Vec<Option<CacheHint>>>,
    cache_capability: Option<crate::config::CacheCapabilityRecord>,
    route_identity: CacheRouteIdentity,
}

impl MockProvider {
    pub fn new(script: Vec<CompletionResponse>) -> Self {
        Self {
            script: Mutex::new(script.into()),
            requests: Mutex::new(Vec::new()),
            cache_hints: Mutex::new(Vec::new()),
            cache_capability: None,
            route_identity: CacheRouteIdentity::default(),
        }
    }

    /// Attach a resolved cache capability record to this mock provider (PC-2 C4).
    pub fn with_cache_capability(mut self, cap: crate::config::CacheCapabilityRecord) -> Self {
        self.cache_capability = Some(cap);
        self
    }

    pub fn with_route_identity(mut self, route: CacheRouteIdentity) -> Self {
        self.route_identity = route;
        self
    }

    pub fn with_provider_profile(mut self, profile: impl Into<String>) -> Self {
        self.route_identity.provider_profile = Some(profile.into());
        self
    }

    pub fn with_model(mut self, model: impl Into<String>) -> Self {
        self.route_identity.model = Some(model.into());
        self
    }

    pub fn with_wire_api(mut self, wire: WireApi) -> Self {
        self.route_identity.effective_wire = Some(wire);
        self
    }

    pub fn with_auth_kind(mut self, auth: crate::config::AuthKind) -> Self {
        self.route_identity.auth_kind = Some(auth);
        self
    }

    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        self.route_identity.base_url = Some(crate::config::redact_base_url_for_epoch(&base_url.into()));
        self
    }

    pub fn with_provider_order(mut self, order: Vec<String>) -> Self {
        self.route_identity.provider_order = Some(order);
        self
    }

    pub fn with_request_level_effort(mut self, effort: impl Into<String>) -> Self {
        self.route_identity.request_level_effort = Some(effort.into());
        self
    }

    #[cfg(test)]
    pub(crate) fn recorded_cache_hints(&self) -> Vec<Option<CacheHint>> {
        self.cache_hints.lock().unwrap().clone()
    }

    pub fn text(s: &str) -> CompletionResponse {
        CompletionResponse {
            text: Some(s.to_string()),
            tool_calls: vec![],
            usage: Usage {
                prompt_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: None,
                cached_tokens: None,
                cache_read_tokens: None,
                cache_write_tokens: None,
                estimated: false,
                cost_usd: None,
                cost_origin: Some("unknown".to_string()),
            },
            reasoning: None,
            reasoning_key: None,
            reasoning_content: None,
            reasoning_details: None,
            codex_reasoning_items: None,
            responses_output: None,
            finish_reason: Some("stop".into()),
            returned_model: None,
            provider_raw: None,
        }
    }

    pub fn tool_call(id: &str, name: &str, args: Value) -> CompletionResponse {
        CompletionResponse {
            text: None,
            tool_calls: vec![ToolCall { extra_content: None, args_raw: String::new(),
                id: id.to_string(),
                name: name.to_string(),
                args,
            }],
            usage: Usage {
                prompt_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: None,
                cached_tokens: None,
                cache_read_tokens: None,
                cache_write_tokens: None,
                estimated: false,
                cost_usd: None,
                cost_origin: Some("unknown".to_string()),
            },
            reasoning: None,
            reasoning_key: None,
            reasoning_content: None,
            reasoning_details: None,
            codex_reasoning_items: None,
            responses_output: None,
            finish_reason: None,
            returned_model: None,
            provider_raw: None,
        }
    }

    pub fn tool_calls(calls: Vec<ToolCall>) -> CompletionResponse {
        CompletionResponse {
            text: None,
            tool_calls: calls,
            usage: Usage {
                prompt_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: None,
                cached_tokens: None,
                cache_read_tokens: None,
                cache_write_tokens: None,
                estimated: false,
                cost_usd: None,
                cost_origin: Some("unknown".to_string()),
            },
            reasoning: None,
            reasoning_key: None,
            reasoning_content: None,
            reasoning_details: None,
            codex_reasoning_items: None,
            responses_output: None,
            finish_reason: None,
            returned_model: None,
            provider_raw: None,
        }
    }

    /// Opt-in helper to attach cache-aware token usage to a scripted MockProvider response.
    pub fn with_cache_usage(
        mut resp: CompletionResponse,
        prompt_tokens: usize,
        completion_tokens: usize,
        cache_read_tokens: Option<usize>,
        cache_write_tokens: Option<usize>,
    ) -> CompletionResponse {
        resp.usage.prompt_tokens = prompt_tokens;
        resp.usage.completion_tokens = completion_tokens;
        resp.usage.cached_tokens = cache_read_tokens;
        resp.usage.cache_read_tokens = cache_read_tokens;
        resp.usage.cache_write_tokens = cache_write_tokens;
        resp.usage.estimated = false;
        resp
    }

    pub fn request_count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

impl ModelProvider for MockProvider {
    fn complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        if cancel.is_cancelled() {
            return Err(ProviderError::Cancelled);
        }
        self.requests.lock().unwrap().push(req.clone());
        match self.script.lock().unwrap().pop_front() {
            Some(r) => Ok(r),
            None => Ok(Self::text("done")),
        }
    }

    fn cache_capability(&self) -> Option<&crate::config::CacheCapabilityRecord> {
        self.cache_capability.as_ref()
    }

    fn cache_route_identity(&self) -> CacheRouteIdentity {
        self.route_identity.clone()
    }

    fn allows_omitting_chat_reasoning(&self) -> bool {
        self.route_identity.effective_wire.unwrap_or(WireApi::Chat) == WireApi::Chat
    }

    fn complete_with_cache_hint(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.cache_hints.lock().unwrap().push(hint.cloned());
        self.complete(req, cancel)
    }

    fn complete_with_cache_hint_no_retry(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        // MockProvider has no transport retry loop.
        self.complete_with_cache_hint(req, hint, cancel)
    }

    fn stream_complete_with_cache_hint(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        self.cache_hints.lock().unwrap().push(hint.cloned());
        self.stream_complete(req, cancel, sink)
    }
}

/// OpenAI-compatible chat-completions provider (spec §6, Phase 3).
///
/// POSTs `{base_url}/chat/completions` with function tools (`tool_choice:
/// "auto"` when tools are present). Retries 429/5xx and connection errors
/// with exponential backoff (honoring `Retry-After`); request timeouts are
/// not retried.
///
/// The sync trait is preserved: internally the provider runs the async
/// reqwest client on its own current-thread Tokio runtime and races the
/// in-flight request against the `CancellationToken`, so a hung request is
/// actually aborted (dropping the future closes the connection) instead of
/// waiting for the HTTP timeout.
///
/// The provider owns its model id — `CompletionRequest.model_id` is journal
/// metadata only. The API key is never included in error messages.
///
/// Cost accounting: when `pricing` is set, each response's usage carries a
/// priced `cost_usd`; otherwise `cost_usd` is `None` (unknown, never $0).
pub struct OpenAiCompatProvider {
    client: reqwest::Client,
    /// PC-5: summary-only transport. Redirects are disabled and transport
    /// retries are disabled, so one paid auxiliary dispatch cannot be replayed
    /// by a 307/308 redirect even though the application retry budget is zero.
    no_retry_client: reqwest::Client,
    runtime: tokio::runtime::Runtime,
    base_url: String,
    api_key: String,
    model: String,
    timeout: std::time::Duration,
    max_retries: usize,
    backoff_base: std::time::Duration,
    pricing: Option<ModelPricing>,
    wire_api: WireApi,
    /// Optional OpenRouter provider routing pin (Responses wire only):
    /// comma-separated provider slugs from OPENAI_PROVIDER_ORDER.
    provider_order: Option<Vec<String>>,
    /// Strict provider policy (OPENAI_PROVIDER_STRICT=1): when a response
    /// exposes its provider identity and it does not match the pinned
    /// provider segments, fail explicitly instead of silently continuing
    /// on an unpinned upstream.
    provider_strict: bool,
    /// Optional SIWC bearer token source (PA-1-S). When `Some`, requests use
    /// the SIWC streaming Responses route (`store=false`, `stream=true`,
    /// allowlisted body, `models[]` catalog) with redirects disabled.
    token_source: Option<Arc<dyn TokenSource>>,
    /// PA-1b: opt-in Chat-wire SSE streaming (`provider.stream`). Only
    /// consulted on the api-key Chat route; default false keeps the
    /// non-streaming request byte-identical.
    stream_chat: bool,
    disable_thinking: bool,
    effort: Option<String>,
    /// PC-2 C1/C3/C4: optional resolved prompt-cache capability record.
    cache_capability: Option<crate::config::CacheCapabilityRecord>,
    /// PC-2 C2/C3: optional host-owned default CacheHint for provider calls.
    default_cache_hint: Option<CacheHint>,
    /// PC-3 C4: optional resolved provider profile name for cache-epoch identity.
    provider_profile: Option<String>,
}

/// Provider wire format. Chat is the historical default; Responses is an
/// interchangeable adapter over the same ModelProvider trait.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireApi {
    Chat,
    Responses,
}

impl OpenAiCompatProvider {
    pub fn new(base_url: &str, api_key: &str, model: &str) -> Self {
        let timeout = std::time::Duration::from_secs(120);
        Self {
            client: build_client(),
            no_retry_client: build_no_retry_client(),
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .expect("tokio runtime"),
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: api_key.to_string(),
            model: model.to_string(),
            timeout,
            max_retries: 3,
            backoff_base: std::time::Duration::from_millis(500),
            pricing: None,
            wire_api: WireApi::Chat,
            provider_order: None,
            provider_strict: false,
            token_source: None,
            stream_chat: false,
            disable_thinking: false,
            effort: None,
            cache_capability: None,
            default_cache_hint: None,
            provider_profile: None,
        }
    }

    /// Construct a Sign in with ChatGPT (SIWC) provider backed solely by a
    /// `TokenSource` trait object. Redirects are disabled (`Policy::none()`)
    /// so bearer tokens can never be forwarded off-origin.
    pub fn from_siwc(
        base_url: &str,
        model: &str,
        token_source: Arc<dyn TokenSource>,
    ) -> Result<Self, ProviderError> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(std::time::Duration::from_secs(15))
            .pool_idle_timeout(std::time::Duration::from_secs(30))
            .tcp_keepalive(Some(std::time::Duration::from_secs(30)))
            .user_agent("vb-agent/0.2")
            .build()
            .map_err(|e| ProviderError::Transport(format!("SIWC client build failed: {e}")))?;
        Ok(Self {
            client,
            no_retry_client: build_no_retry_client(),
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .expect("tokio runtime"),
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key: String::new(),
            model: model.to_string(),
            timeout: std::time::Duration::from_secs(120),
            max_retries: 2,
            backoff_base: std::time::Duration::from_millis(500),
            pricing: None,
            wire_api: WireApi::Responses,
            provider_order: None,
            provider_strict: false,
            token_source: Some(token_source),
            stream_chat: false,
            disable_thinking: false,
            effort: None,
            cache_capability: None,
            default_cache_hint: None,
            provider_profile: None,
        })
    }

    pub fn with_timeout(mut self, d: std::time::Duration) -> Self {
        self.timeout = d;
        self
    }

    /// Build an auxiliary route (command review) that shares the endpoint and
    /// credential but none of the main model's identity: no provider-order
    /// pin, no strict-provider policy and no main-model pricing. Applying
    /// those to a different model misprices it or fails a healthy review.
    pub fn auxiliary_from_env(key_env: &str, model: &str) -> Result<Self, ProviderError> {
        let api_key = match std::env::var(key_env) {
            Ok(k) if !k.trim().is_empty() => k,
            _ => {
                return Err(ProviderError::Transport(format!(
                    "{} is not set",
                    key_env
                )))
            }
        };
        let base = std::env::var("OPENAI_BASE_URL")
            .unwrap_or_else(|_| "https://api.openai.com/v1".into());
        let mut p = Self::new(&base, &api_key, model.trim());
        p.wire_api = crate::config::resolve_wire_api(
            std::env::var("OPENAI_WIRE_API").ok().as_deref(),
        )
        .map_err(|e| ProviderError::Transport(e.to_string()))?;
        Ok(p)
    }

    /// Pinned provider segments for strict verification: first path
    /// segment of each pinned slug, lowercased at compare time.
    pub(crate) fn pinned_segments(&self) -> Option<Vec<String>> {
        if !self.provider_strict {
            return None;
        }
        self.provider_order.as_ref().map(|order| {
            order
                .iter()
                .map(|s| s.split('/').next().unwrap_or(s).to_string())
                .collect()
        })
    }

    /// Override the model id in place, preserving every other provider
    /// setting (wire API, provider pin, timeout, pricing). The --model
    /// CLI override must never rebuild-and-drop provider configuration.
    pub fn with_model(mut self, model: &str) -> Self {
        self.model = model.to_string();
        self
    }

    // Use an exact route allowlist. OpenAI-compatible does not imply effort support.
    fn request_effort(&self) -> Option<&str> {
        if self.disable_thinking || self.token_source.is_some() { return None; }
        match (self.base_url.as_str(), self.model.as_str()) {
            ("https://api.subq.ai/v1", "subq-savant-1.4")
            | ("https://api.openai.com/v1", "gpt-5" | "gpt-5-mini" | "gpt-5-nano" | "gpt-5.1" | "gpt-5.2" | "gpt-5.4" | "gpt-5.5" | "o3" | "o4-mini") => {
                Some(self.effort.as_deref().unwrap_or("low"))
            }
            _ => None,
        }
    }

    /// PA-1b: enable/disable opt-in Chat-wire SSE streaming. Only consulted
    /// for api-key Chat providers (see `stream_complete` dispatch).
    pub fn with_stream_chat(mut self, enabled: bool) -> Self {
        self.stream_chat = enabled;
        self
    }

    /// Opt in to the Chat `thinking` extension. This never edits replay history.
    pub fn with_thinking_disabled(mut self, disabled: bool) -> Self {
        self.disable_thinking = disabled;
        self
    }

    /// Select wire format for api-key providers (SIWC always uses SIWC Responses).
    pub fn with_wire_api(mut self, wire: WireApi) -> Self {
        if self.token_source.is_none() {
            self.wire_api = wire;
        }
        self
    }

    /// Attach the resolved provider profile name for cache-epoch identity (PC-3 C4).
    pub fn with_provider_profile(mut self, profile: impl Into<String>) -> Self {
        self.provider_profile = Some(profile.into());
        self
    }

    /// Effective wire format dispatched by this provider (single source of truth, PC-3 C1).
    pub fn effective_wire(&self) -> WireApi {
        if self.token_source.is_some() {
            WireApi::Responses
        } else {
            self.wire_api
        }
    }

    /// Effective auth kind for this provider route.
    pub fn auth_kind(&self) -> crate::config::AuthKind {
        if self.token_source.is_some() {
            crate::config::AuthKind::Siwc
        } else {
            crate::config::AuthKind::ApiKey
        }
    }

    pub fn provider_order(&self) -> Option<&[String]> {
        self.provider_order.as_deref()
    }

    /// Attach a declarative prompt-cache capability record (PC-2 C1/C3/C4).
    /// On SIWC providers, request-emitting flags are unconditionally clamped off.
    pub fn with_cache_capability(mut self, cap: crate::config::CacheCapabilityRecord) -> Self {
        let cap = if self.token_source.is_some() {
            cap.clamped_for_siwc()
        } else {
            cap
        };
        self.cache_capability = Some(cap);
        self
    }

    /// Attach an optional declarative prompt-cache capability record (PC-2 C1/C3/C4).
    /// On SIWC providers, request-emitting flags are unconditionally clamped off.
    pub fn with_cache_capability_opt(
        mut self,
        cap: Option<crate::config::CacheCapabilityRecord>,
    ) -> Self {
        self.cache_capability = cap.map(|c| {
            if self.token_source.is_some() {
                c.clamped_for_siwc()
            } else {
                c
            }
        });
        self
    }

    /// Attach a host-owned CacheHint on this provider (PC-2 C2/C3).
    #[allow(dead_code)]
    pub(crate) fn with_cache_hint(mut self, hint: CacheHint) -> Self {
        self.default_cache_hint = Some(hint);
        self
    }

    /// Return the effective resolved capability record for this provider's current
    /// `(model, wire, auth)` tuple, or `None` if unbound/mismatched/invalid.
    fn effective_cache_capability(&self) -> Option<&crate::config::CacheCapabilityRecord> {
        let cap = self.cache_capability.as_ref()?;
        if cap.validate().is_err() {
            return None;
        }
        let effective_auth = if self.token_source.is_some() {
            crate::config::AuthKind::Siwc
        } else {
            crate::config::AuthKind::ApiKey
        };
        let effective_wire = if self.token_source.is_some() {
            WireApi::Responses
        } else {
            self.wire_api
        };
        if let Some(ref m) = cap.model {
            if m.trim() != self.model.trim() {
                return None;
            }
        }
        if let Some(ref w) = cap.wire {
            if crate::config::resolve_wire_api(Some(w)).ok() != Some(effective_wire) {
                return None;
            }
        }
        if let Some(ref a) = cap.auth {
            if crate::config::AuthKind::parse(a).ok() != Some(effective_auth) {
                return None;
            }
        }
        Some(cap)
    }

    /// Execute one completion with an explicit host-owned CacheHint (PC-2 C2/C3).
    pub(crate) fn complete_with_hint(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.complete_with_hint_retries(req, hint, cancel, self.max_retries, &self.client, &mut RequestTiming::new(None))
    }

    fn complete_with_hint_retries(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
        max_retries: usize,
        client: &reqwest::Client,
        timing: &mut RequestTiming,
    ) -> Result<CompletionResponse, ProviderError> {
        if req.max_output_tokens == 0 {
            return Err(ProviderError::InvalidResponse("max_output_tokens is zero".into()));
        }
        let deadline = completion_deadline(req.deadline_secs)?;
        let mut prepared = self.prepare_request(req, hint, false)?;
        self.apply_effort_override(&mut prepared.body, timing)?;
        if self.token_source.is_some() {
            return self.runtime.block_on(self.complete_siwc_streaming_async(
                &prepared.url,
                &prepared.body,
                cancel,
                deadline,
                timing,
            ));
        }
        let is_responses = self.wire_api == WireApi::Responses;
        self.runtime.block_on(self.complete_async(
            &prepared.url,
            &prepared.body,
            &prepared.extra_headers,
            cancel,
            deadline,
            timing,
            is_responses,
            max_retries,
            client,
        ))
    }

    /// Execute one streaming completion with an explicit host-owned CacheHint (PC-2 C2/C3).
    pub(crate) fn stream_complete_with_hint(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        self.stream_timed(req, hint, cancel, sink, &mut RequestTiming::new(None))
    }

    fn stream_timed(
        &self, req: &CompletionRequest, hint: Option<&CacheHint>, cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send), timing: &mut RequestTiming,
    ) -> Result<CompletionResponse, ProviderError> {
        // PA-1b dispatch: only the api-key Chat route streams, and only
        // when explicitly opted in. Every other route delegates to the
        // untouched non-streaming/SIWC paths (sink uncalled).
        if self.token_source.is_some() || self.wire_api == WireApi::Responses || !self.stream_chat {
            return self.complete_with_hint_retries(req, hint, cancel, self.max_retries, &self.client, timing);
        }
        if req.max_output_tokens == 0 {
            return Err(ProviderError::InvalidResponse("max_output_tokens is zero".into()));
        }
        let deadline = completion_deadline(req.deadline_secs)?;
        let mut prepared = self.prepare_request(req, hint, true)?;
        self.apply_effort_override(&mut prepared.body, timing)?;
        self.runtime.block_on(self.complete_chat_streaming_async(
            &prepared.url,
            &prepared.body,
            cancel,
            deadline,
            timing,
            sink,
        ))
    }

    fn apply_effort_override(&self, body: &mut Value, timing: &RequestTiming) -> Result<(), ProviderError> {
        // The override only applies where the route actually supports effort.
        // Unsupported routes (SIWC token sources, non-allowlisted endpoints)
        // keep their body unchanged instead of failing the request; the cache
        // epoch still records the requested effort identity.
        if let Some(effort) = timing.effort.as_deref() {
            if self.request_effort().is_some() {
                match self.effective_wire() {
                    WireApi::Chat => body["reasoning_effort"] = json!(effort),
                    WireApi::Responses => body["reasoning"]["effort"] = json!(effort),
                }
            }
        }
        Ok(())
    }

    /// Build the exact wire URL, JSON body, and extra HTTP headers for this
    /// provider route and optional host-owned CacheHint (PC-2 C3).
    pub(crate) fn prepare_request(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        stream_chat: bool,
    ) -> Result<PreparedWireRequest, ProviderError> {
        // Backstop for direct, auxiliary, no-retry and streaming entry points.
        if let Some(cap) = self.context_capacity() {
            if !crate::context::fits(cap, req, hint.and_then(|h| h.allowed_tools.as_deref())) {
                return Err(ProviderError::InvalidResponse(
                    "host context refusal: request exceeds the estimated context envelope for this route (refused before dispatch; not a provider protocol error)".into(),
                ));
            }
        }
        if self.disable_thinking && self.effective_wire() != WireApi::Chat {
            return Err(ProviderError::InvalidResponse(
                "disable_thinking requires API-key Chat".into(),
            ));
        }
        if self.token_source.is_some() {
            // PC-2 C3: SIWC Responses MUST emit zero cache fields and zero affinity headers
            // regardless of any resolved capability record or CacheHint contents.
            return Ok(PreparedWireRequest {
                url: format!("{}/responses", self.base_url),
                body: build_siwc_responses_body(&self.model, &req.messages, &req.tools)?,
                extra_headers: Vec::new(),
            });
        }
        let cap = self.effective_cache_capability();
        // PC-4 C1: one-shot auxiliary calls suppress all paid cache writes (key, breakpoints,
        // retention, affinity header) regardless of declared capabilities or default hints.
        let cache_hint = hint.filter(|h| !h.suppress_cache_writes);
        let allowed_tools = hint.and_then(|h| h.allowed_tools.as_deref());
        if self.wire_api == WireApi::Responses {
            let mut body = build_responses_body_with_cache(
                &self.model,
                &req.messages,
                &req.tools,
                req.max_output_tokens,
                self.provider_order.as_deref(),
                cap,
                cache_hint,
                allowed_tools,
            );
            if let Some(effort) = self.request_effort() {
                body["reasoning"]["effort"] = json!(effort);
            }
            let mut extra_headers = Vec::new();
            if let Some((hdr_name, hdr_val)) = resolve_responses_affinity_header(cap, cache_hint)? {
                extra_headers.push((hdr_name, hdr_val));
            }
            return Ok(PreparedWireRequest {
                url: format!("{}/responses", self.base_url),
                body,
                extra_headers,
            });
        }
        let mut body = build_chat_body_with_cache(&self.model, req, cap, cache_hint, allowed_tools);
        if let Some(effort) = self.request_effort() {
            body["reasoning_effort"] = json!(effort);
            if self.base_url == "https://api.openai.com/v1" {
                body.as_object_mut().unwrap().remove("max_tokens");
                body["max_completion_tokens"] = json!(req.max_output_tokens);
            }
        }
        if self.disable_thinking {
            body["thinking"] = json!({"type": "disabled"});
        }
        if stream_chat && self.stream_chat {
            body["stream"] = json!(true);
            // include_usage is required for budget parity: without authoritative
            // usage the runtime charges the full remaining cap per step.
            body["stream_options"] = json!({ "include_usage": true });
        }
        Ok(PreparedWireRequest {
            url: format!("{}/chat/completions", self.base_url),
            body,
            extra_headers: Vec::new(),
        })
    }

    pub fn with_retries(mut self, n: usize) -> Self {
        self.max_retries = n;
        self
    }

    pub fn with_backoff_base(mut self, d: std::time::Duration) -> Self {
        self.backoff_base = d;
        self
    }

    /// Set per-model pricing (USD per 1M tokens). Without pricing, cost is
    /// reported as unknown (`None`) rather than a fabricated $0.
    pub fn with_pricing(mut self, p: ModelPricing) -> Self {
        self.pricing = Some(p);
        self
    }

    pub fn model(&self) -> &str {
        &self.model
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Build from environment: `OPENAI_API_KEY` (required), `OPENAI_BASE_URL`
    /// (default `https://api.openai.com/v1`), `OPENAI_MODEL` (default
    /// `gpt-4o-mini`). Any OpenAI-compatible endpoint works via those vars.
    /// Pricing is read from `VB_PRICE_INPUT_PER_1M` and
    /// `VB_PRICE_OUTPUT_PER_1M` (USD per 1M tokens); if either is missing or
    /// unparseable, pricing is unknown and costs report as `null`.
    pub fn from_env() -> Result<Self, ProviderError> {
        Self::from_env_with_key_name("OPENAI_API_KEY")
    }

    /// Build from environment, reading the API key from `key_env`. The
    /// remaining settings come from the same environment variables as
    /// [`from_env`](Self::from_env).
    pub fn from_env_with_key_name(key_env: &str) -> Result<Self, ProviderError> {
        let api_key = match std::env::var(key_env) {
            Ok(k) if !k.trim().is_empty() => k,
            _ => {
                return Err(ProviderError::Transport(format!(
                    "{} is not set",
                    key_env
                )))
            }
        };
        let base = std::env::var("OPENAI_BASE_URL")
            .unwrap_or_else(|_| "https://api.openai.com/v1".into());
        let model =
            std::env::var("OPENAI_MODEL").unwrap_or_else(|_| "gpt-4o-mini".into());
        let mut p = Self::new(&base, &api_key, &model).with_pricing_opt(pricing_from_env());
        // Per-request timeout is configurable (OPENAI_TIMEOUT_SECS);
        // default 120s preserves baseline behavior. Reasoning-heavy
        // Responses calls can exceed 120s non-streamed — raise it for
        // such runs instead of failing open on deadline clamp.
        // Request timeout: OPENAI_TIMEOUT_SECS > default (120s). Invalid values
        // are rejected, not silently defaulted.
        if let Some(secs) = std::env::var("OPENAI_TIMEOUT_SECS")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            let secs = crate::config::parse_positive_int("OPENAI_TIMEOUT_SECS", &secs)
                .map_err(|e| ProviderError::Transport(e.to_string()))?;
            p.timeout = std::time::Duration::from_secs(secs as u64);
        }
        if let Ok(effort) = std::env::var("VB_REASONING_EFFORT") {
            if !matches!(effort.as_str(), "low" | "medium" | "high") {
                return Err(ProviderError::InvalidResponse("invalid VB_REASONING_EFFORT".into()));
            }
            p.effort = Some(effort);
        }
        // Wire selection: OPENAI_WIRE_API > default chat. Invalid values are
        // rejected, not silently treated as chat.
        p.wire_api = crate::config::resolve_wire_api(std::env::var("OPENAI_WIRE_API").ok().as_deref())
            .map_err(|e| ProviderError::Transport(e.to_string()))?;
        // Provider order: OPENAI_PROVIDER_ORDER > none. Empty entries rejected.
        if let Some(order) = std::env::var("OPENAI_PROVIDER_ORDER")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            p.provider_order = crate::config::parse_provider_order(&order)
                .map_err(|e| ProviderError::Transport(e.to_string()))?;
        }
        // Strict provider policy: OPENAI_PROVIDER_STRICT > false. Invalid
        // values are rejected, not silently false.
        if let Some(v) = std::env::var("OPENAI_PROVIDER_STRICT")
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            p.provider_strict = crate::config::parse_bool("OPENAI_PROVIDER_STRICT", &v)
                .map_err(|e| ProviderError::Transport(e.to_string()))?;
        }
        Ok(p)
    }

    /// Set pricing from an optional value (e.g. parsed from the environment).
    pub fn with_pricing_opt(mut self, p: Option<ModelPricing>) -> Self {
        self.pricing = p;
        self
    }

    /// GET /models — used by the CLI `--list-models` smoke check.
    /// For SIWC providers, refreshes the token if needed and parses `models[]`
    /// keeping `visibility == "list"` in server order (returning `slug`).
    /// For `api_key` providers, preserves the existing `data[].id` behavior.
    pub fn list_models(&self) -> Result<Vec<String>, ProviderError> {
        let url = format!("{}/models", self.base_url);
        if let Some(ref ts) = self.token_source {
            let bearer = ts
                .access_token()
                .map_err(|e| siwc_error_to_provider_error(&e))?;
            return self.runtime.block_on(async {
                let fut = async {
                    let resp = self
                        .client
                        .get(&url)
                        .bearer_auth(&bearer)
                        .send()
                        .await;
                    match resp {
                        Err(e) => Err(map_reqwest_err(&e)),
                        Ok(resp) => {
                            let status = resp.status();
                            let request_id = extract_request_id(resp.headers());
                            let body = resp.text().await.unwrap_or_default();
                            if !status.is_success() {
                                let err = classify_siwc_api_error(
                                    status.as_u16(),
                                    &body,
                                    request_id,
                                );
                                return Err(siwc_error_to_provider_error(&err));
                            }
                            parse_siwc_models_catalog(&body)
                        }
                    }
                };
                match tokio::time::timeout(self.timeout, fut).await {
                    Err(_) => Err(ProviderError::Timeout),
                    Ok(r) => r,
                }
            });
        }
        self.runtime.block_on(async {
            let fut = async {
                let resp = self
                    .client
                    .get(&url)
                    .bearer_auth(&self.api_key)
                    .send()
                    .await;
                match resp {
                    Err(e) => Err(map_reqwest_err(&e)),
                    Ok(resp) => {
                        let status = resp.status();
                        let body = resp.text().await.unwrap_or_default();
                        if !status.is_success() {
                            return Err(ProviderError::Transport(format!(
                                "HTTP {}: {}",
                                status.as_u16(),
                                excerpt(&body)
                            )));
                        }
                        let v: Value = serde_json::from_str(&body).map_err(|e| {
                            ProviderError::InvalidResponse(e.to_string())
                        })?;
                        let ids = v
                            .get("data")
                            .and_then(|d| d.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|m| {
                                        m.get("id")
                                            .and_then(|i| i.as_str())
                                            .map(|s| s.to_string())
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        Ok(ids)
                    }
                }
            };
            match tokio::time::timeout(self.timeout, fut).await {
                Err(_) => Err(ProviderError::Timeout),
                Ok(r) => r,
            }
        })
    }
}

/// Read optional pricing from the environment. Both variables must parse as
/// f64; on any doubt the result is `None` (unknown), never a guessed price.
pub fn pricing_from_env() -> Option<ModelPricing> {
    let input = std::env::var("VB_PRICE_INPUT_PER_1M").ok()?;
    let output = std::env::var("VB_PRICE_OUTPUT_PER_1M").ok()?;
    let cached_input_per_1m_usd = match std::env::var("VB_PRICE_CACHED_INPUT_PER_1M") {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().parse().ok()?),
        _ => None,
    };
    let cache_write_per_1m_usd = match std::env::var("VB_PRICE_CACHE_WRITE_PER_1M") {
        Ok(v) if !v.trim().is_empty() => Some(v.trim().parse().ok()?),
        _ => None,
    };
    Some(ModelPricing {
        input_per_1m_usd: input.trim().parse().ok()?,
        output_per_1m_usd: output.trim().parse().ok()?,
        cached_input_per_1m_usd,
        cache_write_per_1m_usd,
    })
}

fn resolve_usage_cost(usage: &mut Usage, reported_cost: Option<f64>, pricing: Option<&ModelPricing>) {
    let (cost_usd, cost_origin) = if let Some(c) = reported_cost {
        (Some(c), "reported")
    } else if let Some(c) = pricing.and_then(|p| p.estimate_usage(usage)) {
        (Some(c), "estimated")
    } else {
        (None, "unknown")
    };
    usage.cost_usd = cost_usd;
    usage.cost_origin = Some(cost_origin.to_string());
}

fn build_client() -> reqwest::Client {
    reqwest::Client::builder()
        .retry(reqwest::retry::never())
        .connect_timeout(std::time::Duration::from_secs(15))
        .pool_idle_timeout(std::time::Duration::from_secs(30))
        .tcp_keepalive(Some(std::time::Duration::from_secs(30)))
        .user_agent("vb-agent/0.1")
        .build()
        .expect("reqwest client build")
}

/// True when a reqwest error represents a transient transport/socket failure
/// (connect error, stale keep-alive reset / broken pipe / EOF during `send()`,
/// or mid-body drop before completion) rather than a timeout, malformed request
/// builder, redirect error, or HTTP status error.
fn is_retryable_transport_error(e: &reqwest::Error) -> bool {
    !e.is_timeout()
        && !e.is_builder()
        && !e.is_redirect()
        && !e.is_status()
        && (e.is_connect() || e.is_request() || e.is_body())
}

/// PC-5 summary-only transport: never follow a redirect and never retry at the
/// transport layer. A 307/308 must surface as a terminal HTTP error instead of
/// replaying the paid JSON POST against a different endpoint.
fn build_no_retry_client() -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(std::time::Duration::from_secs(15))
        .user_agent("vb-agent/0.1")
        .build()
        .expect("reqwest no-retry client build")
}

fn map_reqwest_err(e: &reqwest::Error) -> ProviderError {
    if e.is_timeout() {
        ProviderError::Timeout
    } else {
        ProviderError::Transport(e.to_string())
    }
}

/// Cap an error body excerpt so diagnostics stay bounded and secret-free.
fn excerpt(body: &str) -> String {
    let t: String = body.chars().take(500).collect();
    t
}

/// Resolves when the cancellation token fires. Never resolves otherwise.
fn cancel_watch(cancel: &CancellationToken) -> impl std::future::Future<Output = ()> + '_ {
    async move {
        loop {
            if cancel.is_cancelled() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
}

/// Sleep for `d` unless the token fires first. Returns false if cancelled.
async fn sleep_cancellable(d: std::time::Duration, cancel: &CancellationToken) -> bool {
    tokio::select! {
        biased;
        _ = cancel_watch(cancel) => false,
        _ = tokio::time::sleep(d) => true,
    }
}

fn parse_deadline(seconds: f64) -> Result<Duration, ProviderError> {
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(ProviderError::InvalidResponse("deadline_secs must be finite and non-negative".into()));
    }
    Duration::try_from_secs_f64(seconds)
        .map_err(|_| ProviderError::InvalidResponse("deadline_secs is not representable".into()))
}

/// Absolute completion deadline from `deadline_secs`. A failed conversion
/// must be an explicit error, never a silently unbounded (None) deadline.
fn completion_deadline(deadline_secs: Option<f64>) -> Result<Option<Instant>, ProviderError> {
    deadline_secs
        .map(parse_deadline)
        .transpose()?
        .map(|d| {
            Instant::now().checked_add(d).ok_or_else(|| {
                ProviderError::InvalidResponse("deadline_secs is not representable".into())
            })
        })
        .transpose()
}

async fn sleep_retry(
    timing: &mut RequestTiming,
    reason: &'static str,
    requested: Duration,
    deadline: Option<Instant>,
    cancel: &CancellationToken,
) -> Result<(), ProviderError> {
    let (delay, clamped) = match deadline {
        Some(end) => {
            let remaining = end
                .checked_duration_since(Instant::now())
                .ok_or(ProviderError::Timeout)?;
            (requested.min(remaining), requested > remaining)
        }
        None => (requested, false),
    };
    timing.retry(reason, delay);
    if !sleep_cancellable(delay, cancel).await {
        return Err(ProviderError::Cancelled);
    }
    if clamped || deadline.is_some_and(|end| end.checked_duration_since(Instant::now()).is_none()) {
        return Err(ProviderError::Timeout);
    }
    Ok(())
}

fn backoff_delay(base: std::time::Duration, attempt: usize, retry_after: Option<std::time::Duration>) -> std::time::Duration {
    if let Some(ra) = retry_after {
        return ra.min(std::time::Duration::from_secs(30));
    }
    let mult = 1u32 << attempt.min(4); // 1,2,4,8,16
    base * mult
}

/// Parse one chat-completion response body into our CompletionResponse.
/// When `pricing` is provided the usage carries the priced cost; otherwise
/// `cost_usd` stays `None` (unknown, not $0).
fn check_strict_provider(
    provider_raw: Option<&Value>,
    pinned_segments: Option<Vec<String>>,
) -> Result<(), ProviderError> {
    let segments = match pinned_segments {
        Some(s) if !s.is_empty() => s,
        _ => return Ok(()),
    };
    let Some(raw) = provider_raw else { return Ok(()) };
    // Object-shaped telemetry carries its identity in a `name` field;
    // stringify only as a last resort (a stringified object could never
    // match a pinned segment — F4).
    let name = match raw {
        Value::String(s) => s.to_ascii_lowercase(),
        Value::Object(_) => raw
            .get("name")
            .and_then(Value::as_str)
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| raw.to_string().to_ascii_lowercase()),
        _ => raw.to_string().to_ascii_lowercase(),
    };
    // Exact or '/'-segment-boundary match only: unrestricted prefix
    // matching would accept a different provider ("RelaceOther" for a
    // "relace" pin — F4).
    let ok = segments.iter().any(|seg| {
        let seg = seg.to_ascii_lowercase();
        name == seg
            || name.starts_with(&format!("{}/", seg))
            || seg.starts_with(&format!("{}/", name))
    });
    if ok {
        Ok(())
    } else {
        Err(ProviderError::Transport(format!(
            "strict provider violation: response provider {:?} not in pinned {:?}",
            raw, segments
        )))
    }
}

pub(crate) fn parse_completion(
    body: &str,
    pricing: Option<&ModelPricing>,
    strict_check: Option<Vec<String>>,
) -> Result<CompletionResponse, ProviderError> {
    let v: Value = serde_json::from_str(body).map_err(|e| {
        ProviderError::InvalidResponse(format!("non-JSON response: {}", e))
    })?;
    let choice = v
        .pointer("/choices/0")
        .ok_or_else(|| ProviderError::InvalidResponse("response has no choices".into()))?;
    let msg = choice
        .get("message")
        .ok_or_else(|| ProviderError::InvalidResponse("choice has no message".into()))?;
    if !msg.is_object() {
        return Err(ProviderError::InvalidResponse("message is not an object".into()));
    }
    match msg.get("role") {
        Some(Value::String(r)) if r == "assistant" => {}
        _ => return Err(ProviderError::InvalidResponse("message role is not assistant".into())),
    }
    if let Some(tc) = msg.get("tool_calls") {
        if !tc.is_array() {
            return Err(ProviderError::InvalidResponse("tool_calls is not an array".into()));
        }
    }

    // D1/D2/F-D1: preserve EVERY populated reasoning alias (`reasoning` and
    // `reasoning_content`) under its native wire key without dropping one
    // when both are present, and preserve opaque replay fields even when
    // empty (`[]` / `{}`). Null and empty-string aliases remain absent so a
    // JSON null never shadows a populated sibling.
    fn usable_reasoning<'a>(v: Option<&'a Value>) -> Option<&'a Value> {
        match v {
            Some(x) if !x.is_null() && !(x.is_string() && x.as_str().unwrap().is_empty()) => Some(x),
            _ => None,
        }
    }
    let raw_reasoning = usable_reasoning(msg.get("reasoning")).cloned();
    let raw_reasoning_content = usable_reasoning(msg.get("reasoning_content")).cloned();
    let (reasoning, reasoning_key, reasoning_content) = match (raw_reasoning, raw_reasoning_content) {
        (Some(r), Some(rc)) => (Some(r), Some("reasoning".to_string()), Some(rc)),
        (Some(r), None) => (Some(r), Some("reasoning".to_string()), None),
        (None, Some(rc)) => (Some(rc.clone()), Some("reasoning_content".to_string()), Some(rc)),
        (None, None) => (None, None, None),
    };
    let reasoning_details = msg.get("reasoning_details").filter(|v| !v.is_null()).cloned();
    let codex_reasoning_items = msg.get("codex_reasoning_items").filter(|v| !v.is_null()).cloned();
    let finish_reason = choice.get("finish_reason").and_then(|f| f.as_str()).map(|s| s.to_string());
    let returned_model = v.get("model").and_then(|m| m.as_str()).map(|s| s.to_string());
    let provider_raw = v.get("provider").cloned();
    check_strict_provider(provider_raw.as_ref(), strict_check)?;
    if let Some(refusal) = msg.get("refusal") {
        if !refusal.is_null() {
            return Err(ProviderError::InvalidResponse("assistant refusal is unsupported".into()));
        }
    }
    let text = match msg.get("content") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Null) => None,
        Some(Value::Array(parts)) => {
            // C10: this adapter deliberately supports only text envelopes.
            // Validate the discriminator as well as the text member so an
            // image/audio block cannot masquerade as text and lose payload.
            for p in parts {
                let Some(obj) = p.as_object() else {
                    return Err(ProviderError::InvalidResponse("content array contains non-object part".into()));
                };
                if let Some(kind) = obj.get("type") {
                    if kind.as_str() != Some("text") {
                        return Err(ProviderError::InvalidResponse("content array contains unsupported part type".into()));
                    }
                }
                if obj.get("text").and_then(|t| t.as_str()).is_none() {
                    return Err(ProviderError::InvalidResponse("content array contains non-text part".into()));
                }
            }
            let joined: String = parts
                .iter()
                .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("");
            // A present text array, including an empty one, remains present.
            Some(joined)
        }
        Some(_) => {
            return Err(ProviderError::InvalidResponse("assistant content has unsupported shape".into()));
        }
        None => None,
    };

    let mut tool_calls = Vec::new();
    let mut seen_ids = std::collections::HashSet::new();
    if let Some(calls) = msg.get("tool_calls").and_then(|t| t.as_array()) {
        for c in calls {
            if !c.is_object() {
                return Err(ProviderError::InvalidResponse("tool_call is not an object".into()));
            }
            let id = c
                .get("id")
                .and_then(|i| i.as_str())
                .unwrap_or("")
                .to_string();
            if id.trim().is_empty() {
                return Err(ProviderError::InvalidResponse("tool_call missing id".into()));
            }
            if !seen_ids.insert(id.clone()) {
                return Err(ProviderError::InvalidResponse(format!("duplicate tool_call id {}", id)));
            }
            let f = c.get("function").ok_or_else(|| {
                ProviderError::InvalidResponse("tool_call missing function".into())
            })?;
            let name = f
                .get("name")
                .and_then(|n| n.as_str())
                .ok_or_else(|| {
                    ProviderError::InvalidResponse("tool_call missing name".into())
                })?
                .to_string();
            let args_raw = match f.get("arguments") {
                Some(Value::String(s)) => s.clone(),
                _ => return Err(ProviderError::InvalidResponse(format!(
                    "tool_call arguments missing or not a string for {}", name))),
            };
            let args: Value = if args_raw.trim().is_empty() {
                return Err(ProviderError::InvalidResponse(format!(
                    "tool_call arguments empty for {}", name)));
            } else {
                let parsed: Value = serde_json::from_str(&args_raw).map_err(|e| {
                    ProviderError::InvalidResponse(format!(
                        "tool_call arguments not JSON for {}: {}",
                        name, e
                    ))
                })?;
                if !parsed.is_object() {
                    return Err(ProviderError::InvalidResponse(format!(
                        "tool_call arguments not an object for {}", name)));
                }
                parsed
            };
            let extra_content = c
                .get("extra_content")
                .filter(|v| !v.is_null())
                .cloned();
            tool_calls.push(ToolCall { id, name, args, args_raw: args_raw.to_string(), extra_content });
        }
    }

    if let Some(u) = v.get("usage") {
        if !u.is_object() {
            return Err(ProviderError::InvalidResponse("usage is not an object".into()));
        }
    }
    let usage = match v.get("usage") {
        Some(u) if u.is_object() => {
            // C3: partial/invalid usage must not become authoritative zero.
            let pt = u.get("prompt_tokens").and_then(|x| x.as_u64());
            let ct = u.get("completion_tokens").and_then(|x| x.as_u64());
            if pt.is_none() || ct.is_none() {
                return Err(ProviderError::InvalidResponse("usage missing/invalid token counts".into()));
            }
            let prompt_tokens = pt.unwrap() as usize;
            let completion_tokens = ct.unwrap() as usize;
            // PC-1 C2: DeepSeek hit > prompt_tokens_details.cached_tokens > top-level cache_read_input_tokens.
            let cache_read_tokens = u
                .get("prompt_cache_hit_tokens")
                .and_then(Value::as_u64)
                .or_else(|| {
                    u.get("prompt_tokens_details")
                        .and_then(|d| d.get("cached_tokens"))
                        .and_then(Value::as_u64)
                })
                .or_else(|| u.get("cache_read_input_tokens").and_then(Value::as_u64))
                .map(|x| x as usize);
            let cache_write_tokens = u
                .get("prompt_tokens_details")
                .and_then(|d| d.get("cache_write_tokens"))
                .and_then(Value::as_u64)
                .or_else(|| u.get("cache_creation_input_tokens").and_then(Value::as_u64))
                .map(|x| x as usize);
            let mut usage = Usage {
                prompt_tokens,
                completion_tokens,
                reasoning_tokens: u.get("completion_tokens_details").and_then(|d| d.get("reasoning_tokens")).and_then(|x| x.as_u64()).map(|v| v as usize),
                cached_tokens: cache_read_tokens,
                cache_read_tokens,
                cache_write_tokens,
                estimated: false,
                cost_usd: None,
                cost_origin: None,
            };
            resolve_usage_cost(&mut usage, u.get("cost").and_then(Value::as_f64), pricing);
            usage
        }
        _ => Usage {
            prompt_tokens: 0,
            completion_tokens: 0,
            reasoning_tokens: None,
            cached_tokens: None,
            cache_read_tokens: None,
            cache_write_tokens: None,
            estimated: true,
            cost_usd: None,
            cost_origin: Some("unknown".to_string()),
        },
    };

    Ok(CompletionResponse {
        text,
        tool_calls,
        usage,
        reasoning,
        reasoning_key,
        reasoning_content,
        reasoning_details,
        codex_reasoning_items,
        responses_output: None,
        finish_reason,
        returned_model,
        provider_raw,
    })
}

impl ModelProvider for OpenAiCompatProvider {
    fn dispatch_timed(
        &self, req: &CompletionRequest, hint: &CacheHint, cancel: &CancellationToken,
        mode: Dispatch<'_>, timing: &mut RequestTiming,
    ) -> Result<CompletionResponse, ProviderError> {
        match mode {
            Dispatch::Main(sink) => self.stream_timed(req, Some(hint), cancel, sink, timing),
            Dispatch::NoRetry if self.token_source.is_some() => Err(ProviderError::InvalidResponse(
                "no-retry completion is not supported on the SIWC route".into(),
            )),
            Dispatch::NoRetry => self.complete_with_hint_retries(req, Some(hint), cancel, 0, &self.no_retry_client, timing),
            Dispatch::Auxiliary => self.complete_with_hint_retries(req, Some(hint), cancel, self.max_retries, &self.client, timing),
        }
    }

    fn complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.complete_with_hint(req, self.default_cache_hint.as_ref(), cancel)
    }

    fn context_capacity(&self) -> Option<crate::context::ContextCapacity> {
        crate::context::ContextCapacity::for_route(
            &self.base_url, &self.model, self.effective_wire(), self.auth_kind(),
        )
    }

    fn enforces_output_cap(&self) -> bool {
        // The SIWC Responses body is a strict allowlist and never emits
        // max_output_tokens, so a cap cannot be enforced on that route.
        self.token_source.is_none()
    }

    fn allows_omitting_chat_reasoning(&self) -> bool {
        // Content-only replay was verified on this route, not on arbitrary
        // OpenAI-compatible endpoints. This is independent of disable_thinking.
        self.effective_wire() == WireApi::Chat
            && self.base_url == "https://api.subq.ai/v1"
            && self.model == "subq-savant-1.4"
    }

    fn summary_generation_ceiling(&self) -> usize {
        if self.token_source.is_none()
            && self.effective_wire() == WireApi::Chat
            && self.base_url == "https://api.subq.ai/v1"
            && self.model == "subq-savant-1.4"
        {
            crate::compactor::SAVANT_SUMMARY_GENERATION_TOKENS
        } else {
            crate::compactor::DEFAULT_SUMMARY_GENERATION_TOKENS
        }
    }

    fn stream_complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        self.stream_complete_with_hint(req, self.default_cache_hint.as_ref(), cancel, sink)
    }

    fn cache_capability(&self) -> Option<&crate::config::CacheCapabilityRecord> {
        self.effective_cache_capability()
    }

    fn cache_route_identity(&self) -> CacheRouteIdentity {
        CacheRouteIdentity {
            provider_profile: self.provider_profile.clone(),
            model: Some(self.model.clone()),
            effective_wire: Some(self.effective_wire()),
            auth_kind: Some(self.auth_kind()),
            base_url: Some(crate::config::redact_base_url_for_epoch(&self.base_url)),
            provider_order: self.provider_order.clone(),
            request_level_effort: self.request_effort().map(str::to_owned),
            disable_thinking: self.disable_thinking,
        }
    }

    fn complete_with_cache_hint(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.complete_with_hint(req, hint.or(self.default_cache_hint.as_ref()), cancel)
    }

    fn complete_with_cache_hint_no_retry(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        if self.token_source.is_some() {
            return Err(ProviderError::InvalidResponse(
                "no-retry completion is not supported on the SIWC route".into(),
            ));
        }
        self.complete_with_hint_retries(
            req,
            hint.or(self.default_cache_hint.as_ref()),
            cancel,
            0,
            &self.no_retry_client,
            &mut RequestTiming::new(None),
        )
    }

    fn stream_complete_with_cache_hint(
        &self,
        req: &CompletionRequest,
        hint: Option<&CacheHint>,
        cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        self.stream_complete_with_hint(req, hint.or(self.default_cache_hint.as_ref()), cancel, sink)
    }
}

const MAX_CHAT_CACHE_MARKERS: usize = 4;

fn chat_msg_has_attachable_content(msg: &Value) -> bool {
    match msg.get("content") {
        Some(Value::String(_)) => true,
        Some(Value::Array(parts)) => parts.iter().any(Value::is_object),
        _ => false,
    }
}

fn count_existing_chat_cache_markers(messages: &[Value]) -> usize {
    let mut count = 0usize;
    for msg in messages {
        if let Some(parts) = msg.get("content").and_then(Value::as_array) {
            for part in parts {
                if part.get("cache_control").is_some() {
                    count += 1;
                }
            }
        }
    }
    count
}

fn attach_chat_cache_marker(msg: &mut Value, marker: Value) -> bool {
    let Some(obj) = msg.as_object_mut() else {
        return false;
    };
    match obj.get_mut("content") {
        Some(Value::String(s)) => {
            let text = s.clone();
            obj.insert(
                "content".into(),
                json!([{"type": "text", "text": text, "cache_control": marker}]),
            );
            true
        }
        Some(Value::Array(parts)) => {
            if let Some(last_part) = parts.iter_mut().rev().find_map(Value::as_object_mut) {
                if last_part.contains_key("cache_control") {
                    return false;
                }
                last_part.insert("cache_control".into(), marker);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

#[allow(dead_code)]
fn build_chat_body(model: &str, req: &CompletionRequest) -> Value {
    build_chat_body_with_cache(model, req, None, None, None)
}

fn build_chat_body_with_cache(
    model: &str,
    req: &CompletionRequest,
    cap: Option<&crate::config::CacheCapabilityRecord>,
    hint: Option<&CacheHint>,
    allowed_tools: Option<&[String]>,
) -> Value {
    let effort_form = cap
        .map(|c| c.effort_transition_form)
        .unwrap_or(crate::config::EffortTransitionForm::None);
    let mut messages: Vec<Value> = Vec::with_capacity(req.messages.len());
    let mut non_marker_selectable: Vec<bool> = Vec::with_capacity(req.messages.len());
    for msg in &req.messages {
        if let Some(effort) = parse_effort_config_update(msg) {
            match effort_form {
                crate::config::EffortTransitionForm::AnthropicSystemUpdate => {
                    messages.push(json!({
                        "role": "system",
                        "content": format!("Reasoning effort updated to: {effort}"),
                    }));
                    non_marker_selectable.push(true);
                }
                crate::config::EffortTransitionForm::OpenRouterInHistory => {
                    messages.push(json!({
                        "role": "user",
                        "content": format!("[reasoning_effort: {effort}]"),
                    }));
                    non_marker_selectable.push(true);
                }
                crate::config::EffortTransitionForm::None
                | crate::config::EffortTransitionForm::OpenAiConfigurationUpdate => {}
            }
            continue;
        }
        let non_selectable = is_non_marker_selectable_message(msg);
        messages.push(strip_wire_host_metadata(msg.clone()));
        non_marker_selectable.push(non_selectable);
    }

    if let (Some(cap), Some(hint)) = (cap, hint) {
        if !hint.suppress_cache_writes
            && cap.breakpoint_layout == crate::config::BreakpointLayout::Envelope
            && !hint.breakpoints.is_empty()
        {
            let mut total_markers = count_existing_chat_cache_markers(&messages);

            for bp in &hint.breakpoints {
                if total_markers >= MAX_CHAT_CACHE_MARKERS {
                    break;
                }
                let target_idx = match bp.position {
                    // PC-2 C3: ToolsEnd on Chat is a documented no-op (native Anthropic deferred).
                    BreakpointPosition::ToolsEnd => continue,
                    BreakpointPosition::SystemEnd => {
                        messages.iter().enumerate().rposition(|(idx, m)| {
                            !non_marker_selectable[idx]
                                && matches!(
                                    m.get("role").and_then(Value::as_str),
                                    Some("system") | Some("developer")
                                )
                                && chat_msg_has_attachable_content(m)
                        })
                    }
                    BreakpointPosition::LastMessage => {
                        messages.iter().enumerate().rposition(|(idx, m)| {
                            !non_marker_selectable[idx] && chat_msg_has_attachable_content(m)
                        })
                    }
                };
                let Some(idx) = target_idx else {
                    continue;
                };

                let mut marker = json!({ "type": "ephemeral" });
                match cap.retention_form {
                    // PC-3 C2 (D6): Chat NEVER emits top-level prompt_cache_retention.
                    // Only declared TTL on envelope cache_control markers is expressible on Chat.
                    crate::config::RetentionForm::None
                    | crate::config::RetentionForm::PromptCacheRetention => {}
                    crate::config::RetentionForm::PromptCacheOptionsTtl => {
                        if let Some(ref tier) = bp.ttl_tier {
                            let t = tier.as_str().trim();
                            if !t.is_empty() {
                                marker["ttl"] = Value::String(t.to_string());
                            }
                        }
                    }
                }
                if attach_chat_cache_marker(&mut messages[idx], marker) {
                    total_markers += 1;
                }
            }
        }
    }

    let mut body = json!({
        "model": model,
        "messages": messages,
        "max_tokens": req.max_output_tokens,
    });
    if !req.tools.is_empty() {
        body["tools"] = Value::Array(req.tools.clone());
        match allowed_tools {
            None => {
                body["tool_choice"] = Value::String("auto".into());
            }
            Some(names) if names.is_empty() => {
                body["tool_choice"] = Value::String("none".into());
            }
            Some(names) => {
                let allowed_entries: Vec<Value> = names
                    .iter()
                    .map(|n| json!({"type": "function", "function": {"name": n}}))
                    .collect();
                body["tool_choice"] = json!({
                    "type": "allowed_tools",
                    "allowed_tools": {
                        "mode": "auto",
                        "tools": allowed_entries,
                    }
                });
            }
        }
    }
    body
}

fn resolve_responses_affinity_header(
    cap: Option<&crate::config::CacheCapabilityRecord>,
    hint: Option<&CacheHint>,
) -> Result<Option<(String, String)>, ProviderError> {
    let (Some(cap), Some(hint)) = (cap, hint) else {
        return Ok(None);
    };
    let Some(hdr_name) = cap.affinity_header.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some(scope) = hint.affinity_scope.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    reqwest::header::HeaderName::from_bytes(hdr_name.as_bytes()).map_err(|e| {
        ProviderError::InvalidResponse(format!("invalid affinity header name {hdr_name:?}: {e}"))
    })?;
    reqwest::header::HeaderValue::from_str(scope).map_err(|e| {
        ProviderError::InvalidResponse(format!("invalid affinity header value: {e}"))
    })?;
    Ok(Some((hdr_name.to_string(), scope.to_string())))
}

impl OpenAiCompatProvider {
    async fn complete_async(
        &self,
        url: &str,
        body: &Value,
        extra_headers: &[(String, String)],
        cancel: &CancellationToken,
        deadline: Option<Instant>,
        timing: &mut RequestTiming,
        responses: bool,
        max_retries: usize,
        client: &reqwest::Client,
    ) -> Result<CompletionResponse, ProviderError> {
        let mut parsed_headers: Vec<(reqwest::header::HeaderName, reqwest::header::HeaderValue)> =
            Vec::with_capacity(extra_headers.len());
        for (name, val) in extra_headers {
            let hn = reqwest::header::HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
                ProviderError::InvalidResponse(format!("invalid header name {name:?}: {e}"))
            })?;
            let hv = reqwest::header::HeaderValue::from_str(val).map_err(|e| {
                ProviderError::InvalidResponse(format!("invalid header value: {e}"))
            })?;
            parsed_headers.push((hn, hv));
        }
        for attempt in 0..=max_retries {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            let attempt_timeout = match deadline {
                Some(end) => match end.checked_duration_since(Instant::now()) {
                    Some(remaining) if !remaining.is_zero() => self.timeout.min(remaining),
                    _ => return Err(ProviderError::Timeout),
                },
                None => self.timeout,
            };
            timing.start(attempt_timeout);
            // One abortable unit: connect + send + read body. Dropping it
            // (on cancellation) aborts the connection.
            let fut = async {
                let mut req_builder = client
                    .post(url)
                    .bearer_auth(&self.api_key);
                for (hn, hv) in &parsed_headers {
                    req_builder = req_builder.header(hn, hv);
                }
                let resp = req_builder
                    .json(body)
                    .send()
                    .await;
                match resp {
                    Err(e) => Err(e),
                    Ok(resp) => {
                        let status = resp.status();
                        timing.headers(status.as_u16());
                        let retry_after = resp
                            .headers()
                            .get(reqwest::header::RETRY_AFTER)
                            .and_then(|h| h.to_str().ok())
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .map(std::time::Duration::from_secs);
                        let text: String = if status.is_success() {
                            resp.text().await?
                        } else {
                            resp.text().await.unwrap_or_default()
                        };
                        Ok((status, retry_after, text))
                    }
                }
            };
            let outcome = tokio::select! {
                biased;
                _ = cancel_watch(cancel) => return Err(ProviderError::Cancelled),
                timed = tokio::time::timeout(attempt_timeout, fut) => match timed {
                    Err(_) => return Err(ProviderError::Timeout),
                    Ok(r) => r,
                },
            };
            match outcome {
                Err(e) => {
                    if e.is_timeout() {
                        return Err(ProviderError::Timeout);
                    }
                    if !timing.received_headers() && is_retryable_transport_error(&e) && attempt < max_retries {
                        match sleep_retry(
                            timing, "transport",
                            backoff_delay(self.backoff_base, attempt, None),
                            deadline,
                            cancel,
                        )
                        .await
                        {
                            Ok(()) => {}
                            Err(e) => return Err(e),
                        }
                        continue;
                    }
                    return Err(map_reqwest_err(&e));
                }
                Ok((status, retry_after, text)) => {
                    if status.is_success() {
                        if cancel.is_cancelled() {
                            return Err(ProviderError::Cancelled);
                        }
                        let result = if responses {
                            parse_completion_responses_strict(
                                &text,
                                self.pricing.as_ref(),
                                self.pinned_segments(),
                            )
                        } else {
                            parse_completion(
                                &text,
                                self.pricing.as_ref(),
                                self.pinned_segments(),
                            )
                        };
                        timing.parse();
                        return result;
                    }
                    let retryable = status.as_u16() == 429 || status.is_server_error();
                    if retryable && attempt < max_retries {
                        match sleep_retry(
                            timing, "http",
                            backoff_delay(self.backoff_base, attempt, retry_after),
                            deadline,
                            cancel,
                        )
                        .await
                        {
                            Ok(()) => {}
                            Err(e) => return Err(e),
                        }
                        continue;
                    }
                    if status.as_u16() == 429 {
                        return Err(ProviderError::RateLimited);
                    }
                    return Err(ProviderError::Transport(format!(
                        "HTTP {}: {}",
                        status.as_u16(),
                        excerpt(&text)
                    )));
                }
            }
        }
        Err(ProviderError::Transport("retry budget exhausted".into()))
    }

    async fn complete_siwc_streaming_async(
        &self,
        url: &str,
        body: &Value,
        cancel: &CancellationToken,
        deadline: Option<Instant>,
        timing: &mut RequestTiming,
    ) -> Result<CompletionResponse, ProviderError> {
        let ts = self
            .token_source
            .as_ref()
            .expect("SIWC streaming requires token_source");
        for attempt in 0..=self.max_retries {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            if deadline.is_some_and(|end| Instant::now() >= end) {
                return Err(ProviderError::Timeout);
            }
            let bearer = ts.access_token().map_err(|e| siwc_error_to_provider_error(&e))?;
            let attempt_timeout = match deadline {
                Some(end) => match end.checked_duration_since(Instant::now()) {
                    Some(remaining) if !remaining.is_zero() => self.timeout.min(remaining),
                    _ => return Err(ProviderError::Timeout),
                },
                None => self.timeout,
            };
            timing.start(attempt_timeout);

            let fut = async {
                let resp = self
                    .client
                    .post(url)
                    .bearer_auth(&bearer)
                    .header(reqwest::header::ACCEPT, "text/event-stream")
                    .json(body)
                    .send()
                    .await;
                match resp {
                    Err(e) => Err(e),
                    Ok(mut resp) => {
                        let status = resp.status();
                        timing.headers(status.as_u16());
                        let request_id = extract_request_id(resp.headers());
                        let retry_after = resp
                            .headers()
                            .get(reqwest::header::RETRY_AFTER)
                            .and_then(|h| h.to_str().ok())
                            .and_then(|s| s.trim().parse::<u64>().ok())
                            .map(std::time::Duration::from_secs);
                        let mut bytes = Vec::new();
                        let mut buffer = SseBuffer::default();
                        let mut idle = tokio::time::Instant::now() + timing::IDLE;
                        loop {
                            let Ok(next) = tokio::time::timeout_at(idle, resp.chunk()).await else {
                                return Ok(None);
                            };
                            let Some(chunk) = next? else { break };
                            if status.is_success() {
                                for block in buffer.push(&chunk) {
                                    if timing.responses_delta(&block) {
                                        idle = tokio::time::Instant::now() + timing::IDLE;
                                    }
                                }
                            }
                            bytes.extend_from_slice(&chunk);
                        }
                        let text = String::from_utf8_lossy(&bytes).into_owned();
                        Ok(Some((status, request_id, retry_after, text)))
                    }
                }
            };
            let outcome = tokio::select! {
                biased;
                _ = cancel_watch(cancel) => return Err(ProviderError::Cancelled),
                timed = tokio::time::timeout(attempt_timeout, fut) => match timed {
                    Err(_) => return Err(ProviderError::Timeout),
                    Ok(r) => r,
                },
            };
            match outcome {
                Err(e) => {
                    if e.is_timeout() {
                        return Err(ProviderError::Timeout);
                    }
                    if !timing.received_headers() && is_retryable_transport_error(&e) && attempt < self.max_retries {
                        sleep_retry(
                            timing, "transport",
                            backoff_delay(self.backoff_base, attempt, None),
                            deadline,
                            cancel,
                        )
                        .await?;
                        continue;
                    }
                    return Err(map_reqwest_err(&e));
                }
                Ok(None) => return Err(ProviderError::Timeout),
                Ok(Some((status, request_id, retry_after, text))) => {
                    if status.is_success() {
                        if cancel.is_cancelled() {
                            return Err(ProviderError::Cancelled);
                        }
                        let result = parse_siwc_sse_stream(&text, self.pricing.as_ref(), request_id);
                        timing.parse();
                        return result;
                    }
                    let siwc_err = classify_siwc_api_error(status.as_u16(), &text, request_id);
                    // Only 503 UsageUnavailable gets bounded backoff retry; 429 usage limit
                    // and 4xx errors fail immediately with their documented remedy.
                    if matches!(siwc_err, SiwcError::UsageUnavailable { .. })
                        && attempt < self.max_retries
                    {
                        sleep_retry(
                            timing, "http",
                            backoff_delay(self.backoff_base, attempt, retry_after),
                            deadline,
                            cancel,
                        )
                        .await?;
                        continue;
                    }
                    return Err(siwc_error_to_provider_error(&siwc_err));
                }
            }
        }
        Err(ProviderError::Transport("SIWC retry budget exhausted".into()))
    }

    /// PA-1b Chat SSE streaming attempt loop. Mirrors `complete_async`
    /// deadline/cancel/retry semantics, with one deliberate restriction:
    /// retries happen only before any delta has been sunk (pre-headers /
    /// error status); once a 200 stream starts, failures are terminal.
    async fn complete_chat_streaming_async(
        &self,
        url: &str,
        body: &Value,
        cancel: &CancellationToken,
        deadline: Option<Instant>,
        timing: &mut RequestTiming,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        enum ChatStreamAttempt {
            PreBody(reqwest::Error),
            HttpError {
                status: u16,
                retry_after: Option<Duration>,
                text: String,
            },
            Failed(ProviderError),
            Finished(ChatStreamAssembler),
        }

        for attempt in 0..=self.max_retries {
            if cancel.is_cancelled() {
                return Err(ProviderError::Cancelled);
            }
            let attempt_timeout = match deadline {
                Some(end) => match end.checked_duration_since(Instant::now()) {
                    Some(remaining) if !remaining.is_zero() => self.timeout.min(remaining),
                    _ => return Err(ProviderError::Timeout),
                },
                None => self.timeout,
            };
            timing.start(attempt_timeout);
            // One abortable unit: connect + send + stream chunks to [DONE].
            // Dropping it (on cancellation) aborts the connection.
            let fut = async {
                let resp = match self
                    .client
                    .post(url)
                    .bearer_auth(&self.api_key)
                    .header(reqwest::header::ACCEPT, "text/event-stream")
                    .json(body)
                    .send()
                    .await
                {
                    Err(e) => return ChatStreamAttempt::PreBody(e),
                    Ok(r) => r,
                };
                let status = resp.status();
                timing.headers(status.as_u16());
                let retry_after = resp
                    .headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|h| h.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .map(Duration::from_secs);
                if !status.is_success() {
                    let text = resp.text().await.unwrap_or_default();
                    return ChatStreamAttempt::HttpError {
                        status: status.as_u16(),
                        retry_after,
                        text,
                    };
                }
                let mut resp = resp;
                let mut assembler = ChatStreamAssembler::default();
                let mut buffer = SseBuffer::default();
                let mut idle = tokio::time::Instant::now() + timing::IDLE;
                loop {
                    let Ok(chunk) = tokio::time::timeout_at(idle, resp.chunk()).await else {
                        return ChatStreamAttempt::Failed(ProviderError::Timeout);
                    };
                    match chunk {
                        Ok(Some(chunk)) => {
                            for block in buffer.push(&chunk) {
                                match assembler.feed_timed(&block, Some(timing)) {
                                    Ok(Some(delta)) => sink(&delta),
                                    Ok(None) => {}
                                    Err(e) => return ChatStreamAttempt::Failed(e),
                                }
                                if assembler.progress {
                                    idle = tokio::time::Instant::now() + timing::IDLE;
                                }
                                if assembler.done {
                                    break;
                                }
                            }
                            if assembler.done {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(e) => return ChatStreamAttempt::Failed(map_reqwest_err(&e)),
                    }
                }
                ChatStreamAttempt::Finished(assembler)
            };
            let outcome = tokio::select! {
                biased;
                _ = cancel_watch(cancel) => return Err(ProviderError::Cancelled),
                timed = tokio::time::timeout(attempt_timeout, fut) => match timed {
                    Err(_) => return Err(ProviderError::Timeout),
                    Ok(r) => r,
                },
            };
            match outcome {
                ChatStreamAttempt::PreBody(e) => {
                    if e.is_timeout() {
                        return Err(ProviderError::Timeout);
                    }
                    if is_retryable_transport_error(&e) && attempt < self.max_retries {
                        match sleep_retry(
                            timing, "transport",
                            backoff_delay(self.backoff_base, attempt, None),
                            deadline,
                            cancel,
                        )
                        .await
                        {
                            Ok(()) => {}
                            Err(err) => return Err(err),
                        }
                        continue;
                    }
                    return Err(map_reqwest_err(&e));
                }
                ChatStreamAttempt::HttpError {
                    status,
                    retry_after,
                    text,
                } => {
                    let retryable = status == 429 || (500..=599).contains(&status);
                    if retryable && attempt < self.max_retries {
                        match sleep_retry(
                            timing, "http",
                            backoff_delay(self.backoff_base, attempt, retry_after),
                            deadline,
                            cancel,
                        )
                        .await
                        {
                            Ok(()) => {}
                            Err(err) => return Err(err),
                        }
                        continue;
                    }
                    if status == 429 {
                        return Err(ProviderError::RateLimited);
                    }
                    return Err(ProviderError::Transport(format!(
                        "HTTP {}: {}",
                        status,
                        excerpt(&text)
                    )));
                }
                ChatStreamAttempt::Failed(e) => return Err(e),
                ChatStreamAttempt::Finished(assembler) => {
                    if cancel.is_cancelled() {
                        return Err(ProviderError::Cancelled);
                    }
                    if !assembler.done {
                        return Err(ProviderError::InvalidResponse(
                            "stream ended before [DONE]".into(),
                        ));
                    }
                    let result = assembler.finish(self.pricing.as_ref(), self.pinned_segments());
                    timing.parse();
                    return result;
                }
            }
        }
        Err(ProviderError::Transport("retry budget exhausted".into()))
    }
}

// ---------------------------------------------------------------------------
// PA-1b: Chat-completions SSE assembler
//
// Accumulates streamed Chat chunks and, at `[DONE]`, replays them through
// the existing non-streaming `parse_completion` validator as a synthetic
// complete body — the same reuse pattern `parse_siwc_sse_stream` applies
// to Responses. All tool-call/reasoning/usage/refusal/strict validation
// therefore keeps identical semantics to the non-streaming path.
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ToolFragmentAccum {
    id: String,
    name: String,
    args: String,
    extra_content: Option<Value>,
}

#[derive(Default)]
enum ReasoningDeltaAccum {
    #[default]
    Empty,
    String(String),
    Value(Value),
}

impl ReasoningDeltaAccum {
    /// Accumulate a Chat reasoning alias (`reasoning` or `reasoning_content`).
    /// Preserves string concatenation, array concatenation (including empty
    /// `[]`), objects, and mixed string/structured deltas without dropping any
    /// non-null, non-empty-string payload.
    fn push_alias(&mut self, incoming: &Value) {
        self.push_inner(incoming, true);
    }

    /// Accumulate an opaque replay field (`reasoning_details` or
    /// `codex_reasoning_items`). Preserves any non-null value, including empty
    /// `[]`, `{}`, and `""`, and extends arrays across chunks without
    /// clobbering earlier fragments.
    fn push_opaque(&mut self, incoming: &Value) {
        self.push_inner(incoming, false);
    }

    fn push_inner(&mut self, incoming: &Value, ignore_empty_str: bool) {
        if incoming.is_null() {
            return;
        }
        match incoming {
            Value::String(s) => {
                if ignore_empty_str && s.is_empty() {
                    return;
                }
                match self {
                    Self::Empty => {
                        if ignore_empty_str {
                            *self = Self::String(s.clone());
                        } else if s.is_empty() {
                            *self = Self::Value(Value::String(String::new()));
                        } else {
                            *self = Self::String(s.clone());
                        }
                    }
                    Self::String(buf) => buf.push_str(s),
                    Self::Value(Value::Array(items)) => {
                        if !s.is_empty() {
                            items.push(Value::String(s.clone()));
                        }
                    }
                    Self::Value(prev) => {
                        if !s.is_empty() {
                            let first = std::mem::replace(prev, Value::Null);
                            *self = Self::Value(Value::Array(vec![first, Value::String(s.clone())]));
                        }
                    }
                }
            }
            Value::Array(in_items) => match self {
                Self::Empty => *self = Self::Value(Value::Array(in_items.clone())),
                Self::String(buf) => {
                    let mut combined = Vec::with_capacity(1 + in_items.len());
                    if !buf.is_empty() {
                        combined.push(Value::String(std::mem::take(buf)));
                    }
                    combined.extend(in_items.iter().cloned());
                    *self = Self::Value(Value::Array(combined));
                }
                Self::Value(Value::Array(items)) => {
                    items.extend(in_items.iter().cloned());
                }
                Self::Value(prev) => {
                    let first = std::mem::replace(prev, Value::Null);
                    let mut combined = Vec::with_capacity(1 + in_items.len());
                    combined.push(first);
                    combined.extend(in_items.iter().cloned());
                    *self = Self::Value(Value::Array(combined));
                }
            },
            other => match self {
                Self::Empty => *self = Self::Value(other.clone()),
                Self::String(buf) => {
                    if buf.is_empty() {
                        *self = Self::Value(other.clone());
                    } else {
                        let first = Value::String(std::mem::take(buf));
                        *self = Self::Value(Value::Array(vec![first, other.clone()]));
                    }
                }
                Self::Value(Value::Array(items)) => items.push(other.clone()),
                Self::Value(prev) => {
                    let first = std::mem::replace(prev, Value::Null);
                    *self = Self::Value(Value::Array(vec![first, other.clone()]));
                }
            },
        }
    }

    fn into_value(self) -> Option<Value> {
        match self {
            Self::Empty => None,
            Self::String(s) if s.is_empty() => None,
            Self::String(s) => Some(Value::String(s)),
            Self::Value(v) => Some(v),
        }
    }
}

#[derive(Default)]
struct ChatStreamAssembler {
    text: String,
    saw_content: bool,
    reasoning: ReasoningDeltaAccum,
    reasoning_content: ReasoningDeltaAccum,
    reasoning_details: ReasoningDeltaAccum,
    codex_reasoning_items: ReasoningDeltaAccum,
    refusal: String,
    saw_refusal: bool,
    tools: std::collections::BTreeMap<usize, ToolFragmentAccum>,
    finish_reason: Option<String>,
    model: Option<String>,
    provider: Option<Value>,
    usage: Option<Value>,
    done: bool,
    progress: bool,
}

impl ChatStreamAssembler {
    /// Feed one complete SSE block. Returns the content delta to sink, if any.
    #[cfg(test)]
    fn feed_block(&mut self, block: &str) -> Result<Option<String>, ProviderError> {
        self.feed_timed(block, None)
    }

    fn feed_timed(&mut self, block: &str, timing: Option<&mut RequestTiming>) -> Result<Option<String>, ProviderError> {
        self.progress = false;
        let Some((_, data_str)) = sse_block_data(block) else {
            return Ok(None);
        };
        if data_str.trim() == "[DONE]" {
            self.done = true;
            return Ok(None);
        }
        let payload: Value = serde_json::from_str(&data_str).map_err(|e| {
            ProviderError::InvalidResponse(format!("malformed JSON in SSE event: {e}"))
        })?;
        if let Some(err) = payload.get("error").filter(|e| !e.is_null()) {
            return Err(ProviderError::Transport(format!(
                "stream error: {}",
                excerpt(&err.to_string())
            )));
        }
        if let Some(timing) = timing {
            let choice = &payload["choices"][0];
            let delta = choice.get("delta").unwrap_or(&choice["message"]);
            self.progress = timing.delta(
                timing::nonempty(&delta["content"]),
                ["reasoning", "reasoning_content", "reasoning_details"].iter().any(|k| timing::nonempty(&delta[*k])),
                timing::nonempty(&delta["tool_calls"]),
            );
        }
        self.feed_payload(&payload)
    }

    fn feed_payload(&mut self, payload: &Value) -> Result<Option<String>, ProviderError> {
        if let Some(m) = payload.get("model").and_then(Value::as_str) {
            self.model = Some(m.to_string());
        }
        if let Some(p) = payload.get("provider").filter(|p| !p.is_null()) {
            self.provider = Some(p.clone());
        }
        if let Some(u) = payload.get("usage").filter(|u| !u.is_null()) {
            self.usage = Some(u.clone());
        }
        let Some(choices) = payload.get("choices") else {
            return Ok(None);
        };
        let Some(choices) = choices.as_array() else {
            return Err(ProviderError::InvalidResponse(
                "stream chunk choices is not an array".into(),
            ));
        };
        let Some(choice) = choices.first() else {
            return Ok(None); // usage-only final chunk
        };
        if !choice.is_object() {
            return Err(ProviderError::InvalidResponse(
                "stream chunk choice is not an object".into(),
            ));
        }
        if let Some(fr) = choice.get("finish_reason").and_then(Value::as_str) {
            self.finish_reason = Some(fr.to_string());
        }
        let Some(delta) = choice.get("delta").or_else(|| choice.get("message")) else {
            return Ok(None);
        };
        if !delta.is_object() {
            return Err(ProviderError::InvalidResponse(
                "stream chunk delta is not an object".into(),
            ));
        }
        let mut emitted: Option<String> = None;
        match delta.get("content") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => {
                self.saw_content = true;
                if !s.is_empty() {
                    self.text.push_str(s);
                    emitted = Some(s.clone());
                }
            }
            Some(_) => {
                return Err(ProviderError::InvalidResponse(
                    "assistant content has unsupported shape".into(),
                ))
            }
        }
        if let Some(v) = delta.get("reasoning") {
            self.reasoning.push_alias(v);
        }
        if let Some(v) = delta.get("reasoning_content") {
            self.reasoning_content.push_alias(v);
        }
        if let Some(v) = delta.get("reasoning_details") {
            self.reasoning_details.push_opaque(v);
        }
        if let Some(v) = delta.get("codex_reasoning_items") {
            self.codex_reasoning_items.push_opaque(v);
        }
        if let Some(s) = delta.get("refusal").and_then(Value::as_str) {
            if !s.is_empty() {
                self.saw_refusal = true;
                self.refusal.push_str(s);
            }
        }
        if let Some(calls) = delta.get("tool_calls") {
            let Some(calls) = calls.as_array() else {
                return Err(ProviderError::InvalidResponse(
                    "tool_calls is not an array".into(),
                ));
            };
            for (pos, frag) in calls.iter().enumerate() {
                let Some(frag) = frag.as_object() else {
                    return Err(ProviderError::InvalidResponse(
                        "tool_call is not an object".into(),
                    ));
                };
                let index = frag
                    .get("index")
                    .and_then(Value::as_u64)
                    .map(|i| i as usize)
                    .unwrap_or(pos);
                let acc = self.tools.entry(index).or_default();
                if acc.extra_content.is_none() {
                    if let Some(ec) = frag.get("extra_content").filter(|v| !v.is_null()) {
                        acc.extra_content = Some(ec.clone());
                    }
                }
                if let Some(id) = frag.get("id").and_then(Value::as_str) {
                    if !id.is_empty() && acc.id.is_empty() {
                        acc.id = id.to_string();
                    }
                }
                if let Some(f) = frag.get("function") {
                    let Some(f) = f.as_object() else {
                        return Err(ProviderError::InvalidResponse(
                            "tool_call function is not an object".into(),
                        ));
                    };
                    if let Some(name) = f.get("name").and_then(Value::as_str) {
                        if !name.is_empty() && acc.name.is_empty() {
                            acc.name = name.to_string();
                        }
                    }
                    match f.get("arguments") {
                        None | Some(Value::Null) => {}
                        Some(Value::String(a)) => acc.args.push_str(a),
                        Some(_) => {
                            return Err(ProviderError::InvalidResponse(format!(
                                "tool_call arguments is not a string for {}",
                                acc.name
                            )))
                        }
                    }
                }
            }
        }
        Ok(emitted)
    }

    /// Assemble the synthetic complete body and validate it through the
    /// non-streaming Chat parser (identical semantics, incl. strict
    /// provider pinning and estimated-usage fallback when no usage chunk
    /// arrived — conservative budget accounting upstream is preserved).
    fn finish(
        self,
        pricing: Option<&ModelPricing>,
        pinned: Option<Vec<String>>,
    ) -> Result<CompletionResponse, ProviderError> {
        let mut message = json!({ "role": "assistant" });
        message["content"] = if self.saw_content {
            json!(self.text)
        } else {
            Value::Null
        };
        if let Some(r) = self.reasoning.into_value() {
            message["reasoning"] = r;
        }
        if let Some(rc) = self.reasoning_content.into_value() {
            message["reasoning_content"] = rc;
        }
        if let Some(rd) = self.reasoning_details.into_value() {
            message["reasoning_details"] = rd;
        }
        if let Some(cri) = self.codex_reasoning_items.into_value() {
            message["codex_reasoning_items"] = cri;
        }
        if self.saw_refusal {
            message["refusal"] = json!(self.refusal);
        }
        if !self.tools.is_empty() {
            message["tool_calls"] = Value::Array(
                self.tools
                    .values()
                    .map(|t| {
                        let mut call = json!({
                            "id": t.id,
                            "type": "function",
                            "function": { "name": t.name, "arguments": t.args },
                        });
                        if let Some(ec) = &t.extra_content {
                            call["extra_content"] = ec.clone();
                        }
                        call
                    })
                    .collect(),
            );
        }
        let mut choice = json!({ "message": message });
        choice["finish_reason"] = match &self.finish_reason {
            Some(fr) => json!(fr),
            None => Value::Null,
        };
        let mut body = json!({ "choices": [choice] });
        if let Some(m) = &self.model {
            body["model"] = json!(m);
        }
        if let Some(p) = &self.provider {
            body["provider"] = p.clone();
        }
        if let Some(u) = &self.usage {
            body["usage"] = u.clone();
        }
        parse_completion(&body.to_string(), pricing, pinned)
    }
}

#[cfg(test)]
pub(crate) fn parse_chat_sse_for_test(blocks: &[&str]) -> Result<CompletionResponse, ProviderError> {
    let mut assembler = ChatStreamAssembler::default();
    for block in blocks {
        assembler.feed_block(block)?;
    }
    assembler.finish(None, None)
}

// ---------------------------------------------------------------------------
// Responses API adapter (WireApi::Responses)
//
// Translates the host's chat-format history to Responses `input` items and
// parses Responses `output` items back into CompletionResponse. The host
// replay contract is preserved: reasoning text, semantic reasoning state
// (reasoning items only), typed transport replay state (the full verbatim
// `output` array under `responses_output`), tool-call args_raw, usage, and
// cost all round-trip through build_assistant_message. Conversation
// continuity is stateless full-history replay (no previous_response_id
// chaining), which keeps provider history auditable in the journal like
// the chat path.
// ---------------------------------------------------------------------------

/// Build a Responses request body from host chat-format messages.
/// Assistant turns whose `reasoning_details` hold a Responses output
/// array are replayed verbatim (preserving reasoning/function_call items
/// and their order); other turns are translated field by field.
#[allow(dead_code)]
fn build_responses_body(
    model: &str,
    messages: &[Value],
    tools: &[Value],
    max_output_tokens: usize,
    provider_order: Option<&[String]>,
) -> Value {
    build_responses_body_with_cache(
        model,
        messages,
        tools,
        max_output_tokens,
        provider_order,
        None,
        None,
        None,
    )
}

fn build_responses_body_with_cache(
    model: &str,
    messages: &[Value],
    tools: &[Value],
    max_output_tokens: usize,
    provider_order: Option<&[String]>,
    cap: Option<&crate::config::CacheCapabilityRecord>,
    hint: Option<&CacheHint>,
    allowed_tools: Option<&[String]>,
) -> Value {
    let effort_form = cap
        .map(|c| c.effort_transition_form)
        .unwrap_or(crate::config::EffortTransitionForm::None);
    let mut input: Vec<Value> = Vec::new();
    for msg in messages {
        if let Some(effort) = parse_effort_config_update(msg) {
            match effort_form {
                crate::config::EffortTransitionForm::OpenAiConfigurationUpdate => {
                    input.push(json!({
                        "type": "configuration_update",
                        "reasoning": { "effort": effort },
                    }));
                }
                crate::config::EffortTransitionForm::AnthropicSystemUpdate => {
                    input.push(json!({
                        "role": "developer",
                        "content": [{"type": "input_text", "text": format!("Reasoning effort updated to: {effort}")}],
                    }));
                }
                crate::config::EffortTransitionForm::OpenRouterInHistory => {
                    input.push(json!({
                        "role": "user",
                        "content": [{"type": "input_text", "text": format!("[reasoning_effort: {effort}]")}],
                    }));
                }
                crate::config::EffortTransitionForm::None => {}
            }
            continue;
        }
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        match role {
            "system" | "developer" => {
                let text = chat_text_of(msg).unwrap_or_default();
                input.push(json!({
                    "role": "developer",
                    "content": [{"type": "input_text", "text": text}],
                }));
            }
            "user" => {
                let content = json!([{"type": "input_text", "text": chat_text_of(msg).unwrap_or_default()}]);
                input.push(json!({"role": "user", "content": content}));
            }
            "assistant" => {
                // F5: verbatim replay is keyed ONLY on typed transport
                // state (`responses_output`). Chat-origin
                // `reasoning_details` (structured blocks) go through
                // normal translation below, never verbatim replay.
                if let Some(Value::Array(items)) = msg.get("responses_output") {
                    for item in items {
                        input.push(item.clone());
                    }
                    continue;
                }
                if let Some(text) = chat_text_of(msg) {
                    if !text.is_empty() {
                        input.push(json!({
                            "role": "assistant",
                            "content": [{"type": "output_text", "text": text}],
                        }));
                    }
                }
                if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
                    for call in calls {
                        let func = call.get("function");
                        let name = func
                            .and_then(|f| f.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let arguments = func
                            .and_then(|f| f.get("arguments"))
                            .and_then(Value::as_str)
                            .unwrap_or("{}");
                        input.push(json!({
                            "type": "function_call",
                            "call_id": call.get("id").and_then(Value::as_str).unwrap_or(""),
                            "name": name,
                            "arguments": arguments,
                        }));
                    }
                }
            }
            "tool" => {
                let output = match msg.get("content") {
                    Some(Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                };
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": msg.get("tool_call_id").and_then(Value::as_str).unwrap_or(""),
                    "output": output,
                }));
            }
            _ => {}
        }
    }
    let mut body = json!({
        "model": model,
        "input": input,
        "max_output_tokens": max_output_tokens,
    });
    if let Some(order) = provider_order {
        body["provider"] = json!({"order": order, "allow_fallbacks": false});
    }
    if !tools.is_empty() {
        let responses_tools: Vec<Value> = tools
            .iter()
            .filter_map(|t| {
                let f = t.get("function")?;
                let mut tool = json!({
                    "type": "function",
                    "name": f.get("name")?,
                    "description": f.get("description").cloned().unwrap_or(Value::String(String::new())),
                    "parameters": f.get("parameters").cloned().unwrap_or(json!({"type": "object"})),
                });
                // F4: explicit tool-schema strictness survives translation.
                if let Some(strict) = f.get("strict") {
                    tool["strict"] = strict.clone();
                }
                Some(tool)
            })
            .collect();
        body["tools"] = Value::Array(responses_tools);
        if let Some(names) = allowed_tools {
            if names.is_empty() {
                body["tool_choice"] = Value::String("none".into());
            } else {
                let allowed_entries: Vec<Value> = names
                    .iter()
                    .map(|n| json!({"type": "function", "name": n}))
                    .collect();
                body["tool_choice"] = json!({
                    "type": "allowed_tools",
                    "mode": "auto",
                    "tools": allowed_entries,
                });
            }
        }
    }
    if let (Some(cap), Some(hint)) = (cap, hint) {
        if !hint.suppress_cache_writes {
            if cap.cache_key_support {
                if let Some(scope) = hint
                    .affinity_scope
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    body["prompt_cache_key"] = Value::String(scope.to_string());
                }
            }
            if let Some(tier) = hint
                .retention_tier
                .as_ref()
                .map(CacheTtlTier::as_str)
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                match cap.retention_form {
                    crate::config::RetentionForm::None => {}
                    crate::config::RetentionForm::PromptCacheRetention => {
                        body["prompt_cache_retention"] = Value::String(tier.to_string());
                    }
                    crate::config::RetentionForm::PromptCacheOptionsTtl => {
                        body["prompt_cache_options"] = json!({ "ttl": tier });
                    }
                }
            }
        }
    }
    body
}

/// Namespace name used for vb-agent function tools on the SIWC Responses route (C9).
pub const SIWC_TOOL_NAMESPACE: &str = "vb_agent";

/// Strict allowlist body builder for the SIWC Responses route (C9).
///
/// Emits ONLY `model`, `input` (with `system`/`developer` mapped to `developer`,
/// never `system`), `store: false`, `stream: true`, and (when non-empty) function
/// tools grouped inside the single `vb_agent` namespace. Rejects any hosted tool
/// type fail-closed and NEVER emits unsupported fields (`max_output_tokens`,
/// `previous_response_id`, `temperature`, `top_p`, `provider`, etc.).
pub fn build_siwc_responses_body(
    model: &str,
    messages: &[Value],
    tools: &[Value],
) -> Result<Value, ProviderError> {
    let mut input: Vec<Value> = Vec::new();
    for msg in messages {
        // PC-4 C4: no SIWC-eligible model/catalog declares appended effort-update support today => no-op.
        if parse_effort_config_update(msg).is_some() {
            continue;
        }
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        match role {
            "system" | "developer" => {
                let text = chat_text_of(msg).unwrap_or_default();
                input.push(json!({
                    "role": "developer",
                    "content": [{"type": "input_text", "text": text}],
                }));
            }
            "user" => {
                let content = json!([{"type": "input_text", "text": chat_text_of(msg).unwrap_or_default()}]);
                input.push(json!({"role": "user", "content": content}));
            }
            "assistant" => {
                if let Some(Value::Array(items)) = msg.get("responses_output") {
                    for item in items {
                        input.push(item.clone());
                    }
                    continue;
                }
                if let Some(text) = chat_text_of(msg) {
                    if !text.is_empty() {
                        input.push(json!({
                            "role": "assistant",
                            "content": [{"type": "output_text", "text": text}],
                        }));
                    }
                }
                if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
                    for call in calls {
                        let func = call.get("function");
                        let name = func
                            .and_then(|f| f.get("name"))
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let arguments = func
                            .and_then(|f| f.get("arguments"))
                            .and_then(Value::as_str)
                            .unwrap_or("{}");
                        input.push(json!({
                            "type": "function_call",
                            "call_id": call.get("id").and_then(Value::as_str).unwrap_or(""),
                            "namespace": SIWC_TOOL_NAMESPACE,
                            "name": name,
                            "arguments": arguments,
                        }));
                    }
                }
            }
            "tool" => {
                let output = match msg.get("content") {
                    Some(Value::String(s)) => s.clone(),
                    Some(other) => other.to_string(),
                    None => String::new(),
                };
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": msg.get("tool_call_id").and_then(Value::as_str).unwrap_or(""),
                    "output": output,
                }));
            }
            _ => {}
        }
    }

    let mut body = json!({
        "model": model,
        "input": input,
        "store": false,
        "stream": true,
    });

    if !tools.is_empty() {
        let mut fn_tools: Vec<Value> = Vec::with_capacity(tools.len());
        for t in tools {
            let kind = t.get("type").and_then(Value::as_str).unwrap_or("");
            if kind != "function" {
                return Err(ProviderError::InvalidResponse(format!(
                    "SIWC route forbids non-function/hosted tool type {kind:?}"
                )));
            }
            let f = t.get("function").ok_or_else(|| {
                ProviderError::InvalidResponse("function tool missing function object".into())
            })?;
            let name = f.get("name").and_then(Value::as_str).ok_or_else(|| {
                ProviderError::InvalidResponse("function tool missing name".into())
            })?;
            let mut tool = json!({
                "type": "function",
                "name": name,
                "description": f.get("description").cloned().unwrap_or(Value::String(String::new())),
                "parameters": f.get("parameters").cloned().unwrap_or(json!({"type": "object"})),
            });
            if let Some(strict) = f.get("strict") {
                tool["strict"] = strict.clone();
            }
            fn_tools.push(tool);
        }
        body["tools"] = json!([{
            "type": "namespace",
            "name": SIWC_TOOL_NAMESPACE,
            "description": "vb-agent local workspace and verification tools",
            "tools": fn_tools,
        }]);
    }
    Ok(body)
}

/// Parse SIWC `GET /v1/models` catalog (`models[]`, `visibility == "list"`, server order -> `slug`).
fn parse_siwc_models_catalog(body: &str) -> Result<Vec<String>, ProviderError> {
    let v: Value = serde_json::from_str(body)
        .map_err(|e| ProviderError::InvalidResponse(format!("non-JSON models catalog: {e}")))?;
    let arr = v
        .get("models")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ProviderError::InvalidResponse("SIWC /models response missing models[] array".into())
        })?;
    let mut slugs = Vec::new();
    for entry in arr {
        if entry.get("visibility").and_then(Value::as_str) == Some("list") {
            if let Some(slug) = entry
                .get("slug")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            {
                slugs.push(slug.to_string());
            }
        }
    }
    Ok(slugs)
}

/// Extract `(event_name, joined_data)` from one complete SSE block.
/// Comment/keep-alive-only blocks yield `None`. Shared by the whole-text
/// SIWC parser and the incremental Chat assembler (PA-1b).
fn sse_block_data(block: &str) -> Option<(Option<String>, String)> {
    let mut event_name: Option<String> = None;
    let mut data_lines: Vec<&str> = Vec::new();
    for line in block.lines() {
        if line.is_empty() || line.starts_with(':') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("event:") {
            event_name = Some(rest.trim().to_string());
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.trim_start_matches(' '));
        }
    }
    if data_lines.is_empty() {
        None
    } else {
        Some((event_name, data_lines.join("\n")))
    }
}

/// Index just past the first blank-line block terminator (`\n\n` or
/// `\n\r\n`, covering `\r\n\r\n`) in `bytes`, if complete. Scanning bytes
/// is UTF-8-safe: `\n` cannot occur inside a multi-byte sequence, and a
/// terminator split across chunks simply yields `None` until completed.
fn find_sse_block_end(bytes: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'\n' {
            if bytes[i + 1] == b'\n' {
                return Some(i + 2);
            }
            if bytes[i + 1] == b'\r' && i + 2 < bytes.len() && bytes[i + 2] == b'\n' {
                return Some(i + 3);
            }
        }
        i += 1;
    }
    None
}

/// Incremental SSE block splitter: push arbitrary transport chunks, get
/// back each newly completed block as text. Holds only the incomplete tail.
#[derive(Default)]
struct SseBuffer {
    bytes: Vec<u8>,
}

impl SseBuffer {
    fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.bytes.extend_from_slice(chunk);
        let mut blocks = Vec::new();
        while let Some(end) = find_sse_block_end(&self.bytes) {
            let drained: Vec<u8> = self.bytes.drain(..end).collect();
            blocks.push(String::from_utf8_lossy(&drained).into_owned());
        }
        blocks
    }
}

/// Parse a complete SIWC Responses SSE stream (C8).
/// Succeeds ONLY on `response.completed`; `response.failed`, `response.incomplete`,
/// and premature EOF / truncation are distinct typed errors.
pub fn parse_siwc_sse_stream(
    raw: &str,
    pricing: Option<&ModelPricing>,
    request_id: Option<String>,
) -> Result<CompletionResponse, ProviderError> {
    let normalized = raw.replace("\r\n", "\n");
    let mut streamed_text = String::new();
    let mut streamed_items: Vec<Value> = Vec::new();
    let mut completed_response: Option<Value> = None;

    for block in normalized.split("\n\n") {
        let Some((event_name, data_str)) = sse_block_data(block) else {
            continue;
        };
        if data_str.trim() == "[DONE]" {
            continue;
        }
        let payload: Value = serde_json::from_str(&data_str).map_err(|e| {
            siwc_error_to_provider_error(&SiwcError::StreamTruncated {
                detail: format!("malformed JSON in SSE event: {e}"),
                request_id: request_id.clone(),
            })
        })?;
        let ev_type = payload
            .get("type")
            .and_then(Value::as_str)
            .or(event_name.as_deref())
            .unwrap_or("");
        match ev_type {
            "response.output_text.delta" => {
                if let Some(d) = payload.get("delta").and_then(Value::as_str) {
                    streamed_text.push_str(d);
                }
            }
            "response.output_item.done" => {
                if let Some(item) = payload.get("item") {
                    streamed_items.push(item.clone());
                }
            }
            "response.completed" => {
                let resp_obj = payload
                    .get("response")
                    .cloned()
                    .unwrap_or_else(|| payload.clone());
                completed_response = Some(resp_obj);
            }
            "response.failed" => {
                let err_obj = payload
                    .get("response")
                    .and_then(|r| r.get("error"))
                    .or_else(|| payload.get("error"));
                let siwc_err = classify_responses_failed_event(err_obj, request_id);
                return Err(siwc_error_to_provider_error(&siwc_err));
            }
            "response.incomplete" => {
                let reason = payload
                    .get("response")
                    .and_then(|r| r.get("incomplete_details"))
                    .and_then(|d| d.get("reason"))
                    .and_then(Value::as_str)
                    .or_else(|| {
                        payload
                            .get("incomplete_details")
                            .and_then(|d| d.get("reason"))
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("unknown")
                    .to_string();
                return Err(siwc_error_to_provider_error(
                    &SiwcError::ResponseIncomplete { reason, request_id },
                ));
            }
            "error" => {
                let err_obj = payload.get("error").or(Some(&payload));
                let siwc_err = classify_responses_failed_event(err_obj, request_id);
                return Err(siwc_error_to_provider_error(&siwc_err));
            }
            _ => {}
        }
    }

    let Some(mut resp_obj) = completed_response else {
        return Err(siwc_error_to_provider_error(&SiwcError::StreamTruncated {
            detail: "stream ended before response.completed".into(),
            request_id,
        }));
    };

    // If response.completed omitted output items that were delivered via
    // response.output_item.done / output_text.delta, assemble them into output.
    let output_empty = resp_obj
        .get("output")
        .and_then(Value::as_array)
        .is_none_or(|a| a.is_empty());
    if output_empty {
        if !streamed_items.is_empty() {
            resp_obj["output"] = Value::Array(streamed_items);
        } else if !streamed_text.is_empty() {
            resp_obj["output"] = json!([{
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": streamed_text}],
            }]);
        }
    }

    let mut parsed =
        parse_completion_responses_strict(&resp_obj.to_string(), pricing, None)?;
    // Normalize `vb_agent.<name>` tool names back to bare host tool names while
    // keeping verbatim `responses_output` intact for stateless replay.
    let ns_prefix = format!("{SIWC_TOOL_NAMESPACE}.");
    for tc in &mut parsed.tool_calls {
        if let Some(stripped) = tc.name.strip_prefix(&ns_prefix) {
            if !stripped.is_empty() {
                tc.name = stripped.to_string();
            }
        }
    }
    Ok(parsed)
}

/// Joined text of a chat content envelope (string | text-part array
/// with `type` omitted or "text"), mirroring the host's history
/// validator. Host-accepted text envelopes must not be silently lost
/// in Responses translation (F4).
fn chat_text_of(msg: &Value) -> Option<String> {
    match msg.get("content") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(parts)) => {
            let mut out = String::new();
            for part in parts {
                let kind_ok = match part.get("type") {
                    None | Some(Value::Null) => true,
                    Some(Value::String(k)) => k == "text",
                    Some(_) => false,
                };
                if kind_ok {
                    if let Some(t) = part.get("text").and_then(Value::as_str) {
                        out.push_str(t);
                    }
                }
            }
            Some(out)
        }
        _ => None,
    }
}

/// Parse a Responses API response body into CompletionResponse.
/// Semantic reasoning state (reasoning items) goes to
/// `reasoning_details`; the full verbatim output array is typed
/// transport replay state (`responses_output`).
fn parse_completion_responses(
    body: &str,
    pricing: Option<&ModelPricing>,
) -> Result<CompletionResponse, ProviderError> {
    parse_completion_responses_strict(body, pricing, None)
}

fn parse_completion_responses_strict(
    body: &str,
    pricing: Option<&ModelPricing>,
    strict_check: Option<Vec<String>>,
) -> Result<CompletionResponse, ProviderError> {
    let v: Value = serde_json::from_str(body)
        .map_err(|e| ProviderError::InvalidResponse(format!("non-JSON response: {}", e)))?;
    if let Some(err) = v.get("error") {
        if !err.is_null() {
            return Err(ProviderError::Transport(format!(
                "responses error: {}",
                excerpt(&err.to_string())
            )));
        }
    }
    let status = v.get("status").and_then(Value::as_str).unwrap_or("");
    if status == "failed" {
        return Err(ProviderError::Transport(format!(
            "responses failed: {}",
            excerpt(&v.get("error").map(|e| e.to_string()).unwrap_or_default())
        )));
    }
    // F4: only "completed" is a usable generation. The Chat path rejects
    // refusals and propagates length/content_filter termination; an
    // "incomplete" (truncated/refused) Responses generation must fail
    // closed here instead of entering the final-answer path, and any
    // missing/unknown status cannot be certified either.
    if status == "incomplete" {
        let reason = v.get("incomplete_details")
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        return Err(ProviderError::InvalidResponse(format!(
            "responses incomplete: {}", reason
        )));
    }
    if status != "completed" {
        return Err(ProviderError::InvalidResponse(format!(
            "responses status missing/unsupported: {:?}", status
        )));
    }
    let output = v
        .get("output")
        .and_then(Value::as_array)
        .ok_or_else(|| ProviderError::InvalidResponse("response has no output".into()))?;
    let mut text_parts: Vec<String> = Vec::new();
    let mut tool_calls: Vec<ToolCall> = Vec::new();
    let mut seen_call_ids = std::collections::HashSet::new();
    let mut reasoning_text: Option<String> = None;
    // F5: semantic reasoning state = reasoning items only. The full
    // output array is transport replay state (responses_output), which
    // must not make plain turns truncation-protected.
    let mut reasoning_items: Vec<Value> = Vec::new();
    for item in output {
        match item.get("type").and_then(Value::as_str) {
            Some("message") => {
                if let Some(content) = item.get("content").and_then(Value::as_array) {
                    for part in content {
                        // F4: refusals fail closed (Chat parity).
                        if part.get("type").and_then(Value::as_str) == Some("refusal") {
                            return Err(ProviderError::InvalidResponse(
                                "assistant refusal is unsupported".into(),
                            ));
                        }
                        if part.get("type").and_then(Value::as_str) == Some("output_text") {
                            if let Some(t) = part.get("text").and_then(Value::as_str) {
                                text_parts.push(t.to_string());
                            }
                        }
                    }
                }
            }
            Some("function_call") => {
                let id = item
                    .get("call_id")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if id.trim().is_empty() {
                    return Err(ProviderError::InvalidResponse(
                        "function_call missing call_id".into(),
                    ));
                }
                // F4: duplicate ids fail closed before any dispatch
                // (Chat parity); ordered dispatch alone cannot catch
                // batch-internal duplicates before side effects.
                if !seen_call_ids.insert(id.to_string()) {
                    return Err(ProviderError::InvalidResponse(format!(
                        "duplicate tool_call id {}", id
                    )));
                }
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ProviderError::InvalidResponse("function_call missing name".into())
                    })?
                    .to_string();
                // F4: arguments must be a present string (Chat parity);
                // missing/null/non-string no longer defaults to {}.
                let args_raw = match item.get("arguments") {
                    Some(Value::String(s)) => s.clone(),
                    _ => {
                        return Err(ProviderError::InvalidResponse(format!(
                            "function_call arguments missing or not a string for {}", name
                        )));
                    }
                };
                if args_raw.trim().is_empty() {
                    return Err(ProviderError::InvalidResponse(format!(
                        "function_call arguments empty for {}",
                        name
                    )));
                }
                let args: Value = serde_json::from_str(&args_raw).map_err(|e| {
                    ProviderError::InvalidResponse(format!(
                        "function_call arguments not JSON for {}: {}",
                        name, e
                    ))
                })?;
                if !args.is_object() {
                    return Err(ProviderError::InvalidResponse(format!(
                        "function_call arguments not an object for {}",
                        name
                    )));
                }
                tool_calls.push(ToolCall { extra_content: None,
                    id: id.to_string(),
                    name,
                    args,
                    args_raw,
                });
            }
            Some("reasoning") => {
                reasoning_items.push(item.clone());
                // Prefer summary text; fall back to content text.
                let mut parts: Vec<String> = Vec::new();
                for key in ["summary", "content"] {
                    if let Some(arr) = item.get(key).and_then(Value::as_array) {
                        for part in arr {
                            if let Some(t) = part.get("text").and_then(Value::as_str) {
                                parts.push(t.to_string());
                            }
                        }
                    }
                }
                if !parts.is_empty() {
                    reasoning_text = Some(parts.join("\n"));
                }
            }
            _ => {}
        }
    }
    let returned_model = v.get("model").and_then(Value::as_str).map(|s| s.to_string());
    let provider_raw = v.get("provider").cloned();
    check_strict_provider(provider_raw.as_ref(), strict_check)?;
    let usage = match v.get("usage") {
        Some(u) if u.is_object() => {
            let pt = u.get("input_tokens").and_then(Value::as_u64);
            let ct = u.get("output_tokens").and_then(Value::as_u64);
            if pt.is_none() || ct.is_none() {
                // Responses usage uses input/output token names; a partial
                // usage object must not become authoritative zero.
                return Err(ProviderError::InvalidResponse(
                    "usage missing/invalid token counts".into(),
                ));
            }
            let prompt_tokens = pt.unwrap() as usize;
            let completion_tokens = ct.unwrap() as usize;
            let cache_read_tokens = u
                .get("input_tokens_details")
                .and_then(|d| d.get("cached_tokens"))
                .and_then(Value::as_u64)
                .map(|x| x as usize);
            let cache_write_tokens = u
                .get("input_tokens_details")
                .and_then(|d| d.get("cache_write_tokens"))
                .and_then(Value::as_u64)
                .map(|x| x as usize);
            let mut usage = Usage {
                prompt_tokens,
                completion_tokens,
                reasoning_tokens: u
                    .get("output_tokens_details")
                    .and_then(|d| d.get("reasoning_tokens"))
                    .and_then(Value::as_u64)
                    .map(|x| x as usize),
                cached_tokens: cache_read_tokens,
                cache_read_tokens,
                cache_write_tokens,
                estimated: false,
                cost_usd: None,
                cost_origin: None,
            };
            resolve_usage_cost(&mut usage, u.get("cost").and_then(Value::as_f64), pricing);
            usage
        }
        _ => Usage {
            prompt_tokens: 0,
            completion_tokens: 0,
            reasoning_tokens: None,
            cached_tokens: None,
            cache_read_tokens: None,
            cache_write_tokens: None,
            estimated: true,
            cost_usd: None,
            cost_origin: Some("unknown".to_string()),
        },
    };
    // F4: explicit normalized termination (Chat parity): loops can
    // rely on this instead of provider-specific status strings.
    let finish_reason = if tool_calls.is_empty() {
        "stop".to_string()
    } else {
        "tool_calls".to_string()
    };
    Ok(CompletionResponse {
        text: if text_parts.is_empty() {
            None
        } else {
            Some(text_parts.join(""))
        },
        tool_calls,
        usage,
        reasoning: reasoning_text.clone().map(Value::String),
        reasoning_key: if reasoning_text.is_some() {
            Some("reasoning".to_string())
        } else {
            None
        },
        reasoning_content: None,
        // F5: reasoning_details = semantic reasoning items only (or
        // None for plain turns); the full verbatim output array is
        // typed transport replay state.
        reasoning_details: if reasoning_items.is_empty() {
            None
        } else {
            Some(Value::Array(reasoning_items))
        },
        codex_reasoning_items: None,
        responses_output: Some(Value::Array(output.clone())),
        finish_reason: Some(finish_reason),
        returned_model,
        provider_raw,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stage1_wire_bodies_exclude_compactor_metadata() {
        let messages = vec![json!({"role":"user", "content":"[trace-fold: retained marker]", "trace_fold":{"digest":"internal"}}),
            json!({"role":"assistant", "content":"kept", "trace_fold_required_by_open_work":true})];
        let req = CompletionRequest { messages, model_id: "m".into(), max_output_tokens: 100, deadline_secs: None, tools: vec![] };
        let chat = build_chat_body("m", &req);
        let responses = build_responses_body("m", &req.messages, &req.tools, req.max_output_tokens, None);
        assert_eq!(responses["input"][0]["content"][0]["text"], "[trace-fold: retained marker]");
        assert_eq!(chat["messages"][0]["content"], "[trace-fold: retained marker]");
        for body in [&responses, &chat] {
            let bytes = body.to_string();
            assert!(!bytes.contains("\"trace_fold\":"), "{body}");
            assert!(!bytes.contains("\"trace_fold_required_by_open_work\":"), "{body}");
        }
    }

    const RESPONSES_FIXTURE: &str = r#"{
        "id": "resp_123",
        "object": "response",
        "status": "completed",
        "model": "deepseek/deepseek-v4-flash",
        "output": [
            {"type": "reasoning", "id": "rs_1",
             "summary": [{"type": "summary_text", "text": "thinking"}],
             "encrypted_content": "enc123"},
            {"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
             "content": [{"type": "output_text", "text": "hello"}]},
            {"type": "function_call", "call_id": "call_abc", "name": "read_file",
             "arguments": "{\"path\": \"src/lib.rs\"}", "status": "completed"}
        ],
        "usage": {"input_tokens": 100, "output_tokens": 50,
                  "output_tokens_details": {"reasoning_tokens": 20},
                  "input_tokens_details": {"cached_tokens": 80},
                  "cost": 0.0001}
    }"#;

    #[test]
    fn responses_parse_reasoning_toolcall_usage() {
        let resp = parse_completion_responses(RESPONSES_FIXTURE, None).unwrap();
        assert_eq!(resp.text.as_deref(), Some("hello"));
        assert_eq!(resp.tool_calls.len(), 1);
        assert_eq!(resp.tool_calls[0].id, "call_abc");
        assert_eq!(resp.tool_calls[0].name, "read_file");
        assert_eq!(resp.tool_calls[0].args["path"], "src/lib.rs");
        assert_eq!(resp.reasoning.as_ref().and_then(Value::as_str), Some("thinking"));
        assert_eq!(resp.usage.prompt_tokens, 100);
        assert_eq!(resp.usage.completion_tokens, 50);
        assert_eq!(resp.usage.reasoning_tokens, Some(20));
        assert_eq!(resp.usage.cached_tokens, Some(80));
        assert!((resp.usage.cost_usd.unwrap() - 0.0001).abs() < 1e-12);
        // F5: reasoning_details = semantic reasoning items only; the full
        // verbatim output array (incl. encrypted reasoning) is typed
        // transport replay state.
        let details = resp.reasoning_details.unwrap();
        assert_eq!(details.as_array().unwrap().len(), 1);
        assert_eq!(details[0]["encrypted_content"], "enc123");
        let output = resp.responses_output.unwrap();
        assert_eq!(output.as_array().unwrap().len(), 3);
        assert_eq!(output[0]["encrypted_content"], "enc123");
    }

    #[test]
    fn responses_replay_is_verbatim() {
        let resp = parse_completion_responses(RESPONSES_FIXTURE, None).unwrap();
        let assistant = crate::runtime::build_assistant_message(&resp);
        let body = build_responses_body("m", &[assistant], &[], 100, None);
        let input = body["input"].as_array().unwrap();
        // reasoning, message, function_call replayed in original order
        assert_eq!(input.len(), 3);
        assert_eq!(input[0]["type"], "reasoning");
        assert_eq!(input[0]["encrypted_content"], "enc123");
        assert_eq!(input[1]["type"], "message");
        assert_eq!(input[2]["type"], "function_call");
        assert_eq!(input[2]["call_id"], "call_abc");
    }

    #[test]
    fn responses_translate_chat_history() {
        let messages = vec![
            json!({"role": "system", "content": "sys"}),
            json!({"role": "user", "content": "hi"}),
            json!({"role": "assistant", "content": "working",
                   "tool_calls": [{"id": "c1", "type": "function",
                                   "function": {"name": "read_file", "arguments": "{\"path\":\"a\"}"}}]}),
            json!({"role": "tool", "tool_call_id": "c1", "content": "file bytes"}),
        ];
        let tools = vec![json!({"type": "function", "function": {
            "name": "read_file", "description": "read", "parameters": {"type": "object"}}})];
        let body = build_responses_body("m", &messages, &tools, 500, None);
        let input = body["input"].as_array().unwrap();
        assert_eq!(input[0]["role"], "developer");
        assert_eq!(input[1]["role"], "user");
        assert_eq!(input[2]["role"], "assistant");
        assert_eq!(input[3]["type"], "function_call");
        assert_eq!(input[4]["type"], "function_call_output");
        assert_eq!(input[4]["call_id"], "c1");
        assert_eq!(body["tools"][0]["name"], "read_file");
        assert_eq!(body["max_output_tokens"], 500);
    }

    #[test]
    fn responses_provider_pin_injected() {
        let order = vec!["relace/fp4".to_string()];
        let body = build_responses_body("m", &[], &[], 100, Some(&order));
        assert_eq!(body["provider"]["order"][0], "relace/fp4");
        assert_eq!(body["provider"]["allow_fallbacks"], false);
        let unpinned = build_responses_body("m", &[], &[], 100, None);
        assert!(unpinned.get("provider").is_none());
    }

    #[test]
    fn strict_provider_match_and_mismatch() {
        let pinned = vec!["relace".to_string()];
        assert!(check_strict_provider(Some(&json!("Relace")), Some(pinned.clone())).is_ok());
        assert!(check_strict_provider(Some(&json!("Wafer")), Some(pinned.clone())).is_err());
        // absent provider identity: server-side pin is the enforcement
        assert!(check_strict_provider(None, Some(pinned.clone())).is_ok());
        // unpinned: no verification
        assert!(check_strict_provider(Some(&json!("Wafer")), None).is_ok());
    }

    #[test]
    fn responses_failed_status_is_transport_error() {
        let err = parse_completion_responses(
            r#"{"status": "failed", "error": {"message": "boom"}, "output": []}"#, None)
            .unwrap_err();
        assert!(matches!(err, ProviderError::Transport(_)));
    }

    // --- Sol F4: Responses fail-closed validation parity with Chat ---

    #[test]
    fn responses_incomplete_status_is_not_success() {
        let body = r#"{"status": "incomplete",
            "incomplete_details": {"reason": "max_output_tokens"},
            "output": [{"type": "message", "role": "assistant",
                        "content": [{"type": "output_text", "text": "partial"}]}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}"#;
        let err = parse_completion_responses(body, None).unwrap_err();
        assert!(matches!(err, ProviderError::InvalidResponse(_)),
                "incomplete must fail closed, got: {:?}", err);
    }

    #[test]
    fn responses_refusal_is_invalid() {
        let body = r#"{"status": "completed",
            "output": [{"type": "message", "role": "assistant",
                        "content": [{"type": "refusal", "refusal": "no"}]}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}"#;
        let err = parse_completion_responses(body, None).unwrap_err();
        assert!(matches!(err, ProviderError::InvalidResponse(_)),
                "refusal must fail closed, got: {:?}", err);
    }

    #[test]
    fn whitespace_tool_call_ids_rejected_on_both_wires() {
        // Responses wire.
        let body = r#"{"status": "completed",
            "output": [{"type": "function_call", "call_id": "  ", "name": "read_file", "arguments": "{\"path\": \"a\"}"}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}"#;
        assert!(parse_completion_responses(body, None).is_err(),
                "Responses whitespace id must fail closed");
        // Chat wire.
        let body = r#"{"choices": [{"message": {"role": "assistant", "tool_calls": [
            {"id": "  ", "function": {"name": "read_file", "arguments": "{\"path\": \"a\"}"}}]},
            "finish_reason": "tool_calls"}],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5}}"#;
        assert!(parse_completion(body, None, None).is_err(),
                "Chat whitespace id must fail closed");
    }

    #[test]
    fn responses_duplicate_call_ids_rejected() {
        let body = r#"{"status": "completed",
            "output": [
              {"type": "function_call", "call_id": "c1", "name": "read_file", "arguments": "{\"path\": \"a\"}"},
              {"type": "function_call", "call_id": "c1", "name": "read_file", "arguments": "{\"path\": \"b\"}"}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}"#;
        let err = parse_completion_responses(body, None).unwrap_err();
        assert!(matches!(err, ProviderError::InvalidResponse(_)),
                "duplicate call_id must fail closed, got: {:?}", err);
    }

    #[test]
    fn responses_missing_or_nonstring_arguments_rejected() {
        for args in ["null", "42", "true", "\"\""] {
            let body = format!(r#"{{"status": "completed",
                "output": [{{"type": "function_call", "call_id": "c1", "name": "read_file", "arguments": {}}}],
                "usage": {{"input_tokens": 10, "output_tokens": 5}}}}"#, args);
            assert!(parse_completion_responses(&body, None).is_err(),
                    "arguments={} must fail closed", args);
        }
        // Absent key entirely (pre-fix defaulted to {}).
        let body = r#"{"status": "completed",
            "output": [{"type": "function_call", "call_id": "c1", "name": "read_file"}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}"#;
        assert!(parse_completion_responses(body, None).is_err(),
                "missing arguments must fail closed");
    }

    #[test]
    fn responses_completed_finish_reason_is_explicit() {
        let text_only = r#"{"status": "completed",
            "output": [{"type": "message", "role": "assistant",
                        "content": [{"type": "output_text", "text": "hi"}]}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}"#;
        let r = parse_completion_responses(text_only, None).unwrap();
        assert_eq!(r.finish_reason.as_deref(), Some("stop"));
        let with_tools = r#"{"status": "completed",
            "output": [{"type": "function_call", "call_id": "c1", "name": "read_file",
                        "arguments": "{\"path\": \"a\"}"}],
            "usage": {"input_tokens": 10, "output_tokens": 5}}"#;
        let r = parse_completion_responses(with_tools, None).unwrap();
        assert_eq!(r.finish_reason.as_deref(), Some("tool_calls"));
    }

    #[test]
    fn strict_provider_rejects_loose_prefix_and_accepts_object_name() {
        let pinned = vec!["relace".to_string()];
        // Unrestricted prefix must not accept a different provider name.
        assert!(check_strict_provider(Some(&json!("RelaceOther")), Some(pinned.clone())).is_err());
        // Object-shaped telemetry with a name field must be extracted.
        assert!(check_strict_provider(Some(&json!({"name": "Relace"})), Some(pinned.clone())).is_ok());
        assert!(check_strict_provider(Some(&json!({"name": "Wafer"})), Some(pinned.clone())).is_err());
        // Segment-boundary family still accepted (relace/fp4 under relace).
        assert!(check_strict_provider(Some(&json!("relace/fp4")), Some(pinned.clone())).is_ok());
    }

    #[test]
    fn responses_tool_schema_strict_is_preserved() {
        let tools = vec![json!({"type": "function", "function": {
            "name": "read_file", "description": "r",
            "parameters": {"type": "object"}, "strict": true}})];
        let body = build_responses_body("m", &[], &tools, 100, None);
        assert_eq!(body["tools"][0]["strict"], true);
    }

    #[test]
    fn responses_translate_text_part_arrays() {
        let messages = vec![
            json!({"role": "system", "content": [{"type": "text", "text": "sys-part"}]}),
            json!({"role": "user", "content": [{"text": "untyped-part"}]}),
            json!({"role": "assistant", "content": [{"type": "text", "text": "asst-part"}]}),
        ];
        let body = build_responses_body("m", &messages, &[], 100, None);
        let input = body["input"].as_array().unwrap();
        assert_eq!(input[0]["content"][0]["text"], "sys-part");
        assert_eq!(input[1]["content"][0]["text"], "untyped-part");
        assert_eq!(input[2]["content"][0]["text"], "asst-part");
    }

    // --- Sol F5: typed replay state vs semantic reasoning state ---

    const RESPONSES_TEXT_ONLY: &str = r#"{"status": "completed",
        "output": [{"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": "plain answer"}]}],
        "usage": {"input_tokens": 10, "output_tokens": 5}}"#;

    #[test]
    fn responses_text_only_turn_has_no_reasoning_details() {
        let resp = parse_completion_responses(RESPONSES_TEXT_ONLY, None).unwrap();
        assert!(resp.reasoning_details.is_none(),
                "plain output must not masquerade as reasoning state: {:?}",
                resp.reasoning_details);
    }

    #[test]
    fn responses_reasoning_details_contains_reasoning_items_only() {
        let resp = parse_completion_responses(RESPONSES_FIXTURE, None).unwrap();
        let details = resp.reasoning_details.as_ref().expect("reasoning state present");
        let arr = details.as_array().unwrap();
        assert_eq!(arr.len(), 1, "only reasoning items are semantic reasoning state: {arr:?}");
        assert_eq!(arr[0]["type"], "reasoning");
        assert_eq!(arr[0]["encrypted_content"], "enc123");
    }

    #[test]
    fn chat_origin_reasoning_details_are_not_replayed_verbatim() {
        // Chat-wire reasoning_details (structured blocks) must go through
        // normal content/tool-call translation, not verbatim replay.
        let messages = vec![
            json!({"role": "assistant", "content": "working",
                   "reasoning_details": [{"type": "reasoning.text", "id": "rs_9"}],
                   "tool_calls": [{"id": "c1", "type": "function",
                                   "function": {"name": "read_file", "arguments": "{\"path\":\"a\"}"}}]}),
        ];
        let body = build_responses_body("m", &messages, &[], 100, None);
        let input = body["input"].as_array().unwrap();
        assert!(input.iter().any(|i| i.get("type").and_then(|t| t.as_str()) == Some("function_call")),
                "tool call must survive translation: {input:?}");
        assert!(input.iter().any(|i| i.get("role").and_then(|r| r.as_str()) == Some("assistant")),
                "assistant text must survive translation: {input:?}");
        assert!(!input.iter().any(|i| i.get("id").and_then(|x| x.as_str()) == Some("rs_9")),
                "chat reasoning blocks must not be replayed verbatim: {input:?}");
    }

    #[test]
    fn responses_plain_turn_is_truncatable() {
        // A Responses plain-text turn carries no semantic reasoning
        // dependency, so context truncation may drop it like any plain
        // turn. Pre-F5 it was protected via reasoning_details.
        let resp = parse_completion_responses(RESPONSES_TEXT_ONLY, None).unwrap();
        let plain = crate::runtime::build_assistant_message(&resp);
        let mut msgs = vec![
            json!({"role": "system", "content": "sys"}),
            json!({"role": "user", "content": "task"}),
            plain,
            json!({"role": "user", "content": "next turn with some more words to make the budget real"}),
            json!({"role": "assistant", "content": "working on the next turn with more words"}),
        ];
        let total = crate::runtime::estimate_tokens(&msgs);
        let dropped = crate::runtime::truncate_context(&mut msgs, total / 2);
        assert!(dropped > 0, "plain Responses turn must be droppable");
        assert!(!msgs.iter().any(|m| m.get("content").and_then(|c| c.as_str()) == Some("plain answer")),
                "plain turn should have been truncated: {msgs:?}");
    }

    // --- PA-1b: arbitrary SSE/UTF-8 fragmentation ---

    #[test]
    fn pa1b_sse_buffer_every_split_point_and_bytewise() {
        // CRLF-framed blocks with multi-byte UTF-8 in content, a tool
        // fragment, and [DONE]. Every two-part split (incl. splits inside
        // multi-byte sequences and inside the \r\n\r\n terminator) plus
        // byte-at-a-time feeding must assemble identically.
        let wire: Vec<u8> = concat!(
            "data: {\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"café \"},\"finish_reason\":null}]}\r\n\r\n",
            "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"☕.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\r\n\r\n",
            "data: [DONE]\r\n\r\n",
        )
        .as_bytes()
        .to_vec();
        let run = |parts: Vec<&[u8]>| -> (Option<String>, Vec<String>) {
            let mut buffer = SseBuffer::default();
            let mut assembler = ChatStreamAssembler::default();
            let mut deltas = Vec::new();
            for part in parts {
                for block in buffer.push(part) {
                    if let Some(d) = assembler.feed_block(&block).unwrap() {
                        deltas.push(d);
                    }
                }
            }
            assert!(assembler.done, "stream must reach [DONE]");
            let r = assembler.finish(None, None).unwrap();
            assert_eq!(r.tool_calls.len(), 1);
            assert_eq!(r.tool_calls[0].args["path"], "☕.txt");
            (r.text, deltas)
        };
        let (want_text, want_deltas) = run(vec![&wire[..]]);
        assert_eq!(want_text.as_deref(), Some("café "));
        assert_eq!(want_deltas, vec!["café ".to_string()]);
        for split in 0..=wire.len() {
            let got = run(vec![&wire[..split], &wire[split..]]);
            assert_eq!(got, (want_text.clone(), want_deltas.clone()), "split at {split}");
        }
        let bytewise: Vec<&[u8]> = wire.chunks(1).collect();
        assert_eq!(run(bytewise), (want_text, want_deltas));
    }

    #[test]
    fn pa1b_assembler_incomplete_tool_stream_errors_at_finish() {
        // [DONE] arrived but the tool arguments are truncated JSON:
        // finish() must surface the same validation error as non-streaming.
        let mut assembler = ChatStreamAssembler::default();
        let block = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n";
        assembler.feed_block(block).unwrap();
        let err = assembler.finish(None, None).unwrap_err();
        assert!(
            matches!(err, ProviderError::InvalidResponse(ref m) if m.contains("arguments not JSON")),
            "got {err:?}"
        );
    }

    #[test]
    fn gemini_extra_content_captured_streamed_and_parsed() {
        // Gemini 3.x streamed tool fragments carry
        // extra_content.google.thought_signature; the assembler must
        // preserve it (first-non-empty wins) onto the ToolCall, and the
        // non-streaming parser must capture it identically.
        let mut assembler = ChatStreamAssembler::default();
        let b1 = "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"type\":\"function\",\"extra_content\":{\"google\":{\"thought_signature\":\"SIG-1\"}},\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"a.txt\\\"}\"}}]},\"finish_reason\":\"tool_calls\"}]}\n\n";
        assembler.feed_block(b1).unwrap();
        let r = assembler.finish(None, None).unwrap();
        assert_eq!(r.tool_calls.len(), 1);
        assert_eq!(
            r.tool_calls[0].extra_content,
            Some(json!({"google": {"thought_signature": "SIG-1"}}))
        );
        let body = r#"{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","extra_content":{"google":{"thought_signature":"SIG-2"}},"function":{"name":"read_file","arguments":"{\"path\":\"a.txt\"}"}}]},"finish_reason":"tool_calls"}]}"#;
        let r2 = parse_completion(body, None, None).unwrap();
        assert_eq!(
            r2.tool_calls[0].extra_content,
            Some(json!({"google": {"thought_signature": "SIG-2"}}))
        );
    }

    #[test]
    fn gemini_extra_content_never_emitted_on_responses_wires() {
        let messages = vec![json!({"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","extra_content":{"google":{"thought_signature":"SIG-1"}},"function":{"name":"read_file","arguments":"{}"}}]})];
        let resp_body = build_responses_body("m", &messages, &[], 128, None);
        let s = resp_body.to_string();
        assert!(!s.contains("extra_content") && !s.contains("SIG-1"), "responses body leaked extra_content: {s}");
        assert!(s.contains("\"function_call\""), "responses body must still carry the function_call item: {s}");
        let siwc_body = build_siwc_responses_body("m", &messages, &[]).unwrap();
        let s = siwc_body.to_string();
        assert!(!s.contains("extra_content") && !s.contains("SIG-1"), "siwc body leaked extra_content: {s}");
        assert!(s.contains("\"function_call\""), "siwc body must still carry the function_call item: {s}");
    }

    #[test]
    fn gemini_extra_content_survives_chat_body_serialization() {
        use crate::types::{CompletionRequest, CompletionResponse, ToolCall, Usage};
        let mut resp = CompletionResponse {
            text: None,
            tool_calls: vec![ToolCall {
                extra_content: Some(json!({"google": {"thought_signature": "SIG-1"}})),
                id: "c1".into(),
                name: "read_file".into(),
                args: json!({"path": "a.txt"}),
                args_raw: "{\"path\":\"a.txt\"}".into(),
            }],
            usage: Usage {
                prompt_tokens: 0,
                completion_tokens: 0,
                reasoning_tokens: None,
                cached_tokens: None,
                cache_read_tokens: None,
                cache_write_tokens: None,
                estimated: false,
                cost_usd: None,
                cost_origin: None,
            },
            finish_reason: None,
            provider_raw: None,
            returned_model: None,
            reasoning: None,
            reasoning_key: None,
            reasoning_content: None,
            reasoning_details: None,
            codex_reasoning_items: None,
            responses_output: None,
        };
        let msg = crate::runtime::build_assistant_message(&resp);
        let req = CompletionRequest {
            messages: vec![msg],
            model_id: "gemini-3.5-flash-lite".into(),
            max_output_tokens: 128,
            deadline_secs: None,
            tools: vec![],
        };
        let body = build_chat_body("gemini-3.5-flash-lite", &req);
        assert_eq!(
            body["messages"][0]["tool_calls"][0]["extra_content"],
            json!({"google": {"thought_signature": "SIG-1"}})
        );
        resp.tool_calls[0].extra_content = None;
        let req = CompletionRequest {
            messages: vec![crate::runtime::build_assistant_message(&resp)],
            model_id: "gemini-3.5-flash-lite".into(),
            max_output_tokens: 128,
            deadline_secs: None,
            tools: vec![],
        };
        let body = build_chat_body("gemini-3.5-flash-lite", &req);
        assert!(
            body["messages"][0]["tool_calls"][0].get("extra_content").is_none(),
            "extra_content must be absent from chat body when None: {body}"
        );
    }

    #[test]
    fn pc1_provider_chat_parsing_variants_and_precedence() {
        // 1. Inclusive prompt_tokens_details counters.
        let body = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 100,
                "prompt_tokens_details": {"cached_tokens": 600, "cache_write_tokens": 250}
            }
        })
        .to_string();
        let resp = parse_completion(&body, None, None).unwrap();
        assert_eq!(resp.usage.prompt_tokens, 1000, "prompt_tokens stays total");
        assert_eq!(resp.usage.cache_read_tokens, Some(600));
        assert_eq!(resp.usage.cache_write_tokens, Some(250));
        assert_eq!(resp.usage.cached_tokens, Some(600));
        assert_eq!(resp.usage.uncached_input_tokens(), Some(150));

        // 2. DeepSeek prompt_cache_hit_tokens.
        let ds_body = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 500,
                "completion_tokens": 40,
                "prompt_cache_hit_tokens": 350,
                "prompt_cache_miss_tokens": 150
            }
        })
        .to_string();
        let ds = parse_completion(&ds_body, None, None).unwrap();
        assert_eq!(ds.usage.prompt_tokens, 500);
        assert_eq!(ds.usage.cache_read_tokens, Some(350));
        assert_eq!(ds.usage.cached_tokens, Some(350));
        assert_eq!(ds.usage.cache_write_tokens, None);
        assert_eq!(ds.usage.uncached_input_tokens(), Some(150));

        // 3. Top-level proxy/emulation read + write counters.
        let proxy_body = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 100_000,
                "completion_tokens": 200,
                "cache_read_input_tokens": 50_000,
                "cache_creation_input_tokens": 50_000
            }
        })
        .to_string();
        let proxy = parse_completion(&proxy_body, None, None).unwrap();
        assert_eq!(proxy.usage.cache_read_tokens, Some(50_000));
        assert_eq!(proxy.usage.cached_tokens, Some(50_000));
        assert_eq!(proxy.usage.cache_write_tokens, Some(50_000));
        assert_eq!(proxy.usage.uncached_input_tokens(), Some(0));

        // 4. Precedence when several read sources coexist: DeepSeek > details.cached_tokens > top-level.
        let all_three = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 10,
                "prompt_cache_hit_tokens": 700,
                "prompt_tokens_details": {"cached_tokens": 600},
                "cache_read_input_tokens": 500
            }
        })
        .to_string();
        let r1 = parse_completion(&all_three, None, None).unwrap();
        assert_eq!(r1.usage.cache_read_tokens, Some(700));
        assert_eq!(r1.usage.cached_tokens, Some(700));

        let details_and_top = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 1000,
                "completion_tokens": 10,
                "prompt_tokens_details": {"cached_tokens": 600},
                "cache_read_input_tokens": 500
            }
        })
        .to_string();
        let r2 = parse_completion(&details_and_top, None, None).unwrap();
        assert_eq!(r2.usage.cache_read_tokens, Some(600));
        assert_eq!(r2.usage.cached_tokens, Some(600));

        // 5. Absent cache counters => None (never 0).
        let plain = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 20}
        })
        .to_string();
        let rp = parse_completion(&plain, None, None).unwrap();
        assert_eq!(rp.usage.cache_read_tokens, None);
        assert_eq!(rp.usage.cache_write_tokens, None);
        assert_eq!(rp.usage.cached_tokens, None);
        assert_eq!(rp.usage.uncached_input_tokens(), None);

        // 6. Inconsistent counters (read + write > prompt) => uncached helper None.
        let bad = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 100,
                "completion_tokens": 10,
                "prompt_tokens_details": {"cached_tokens": 70, "cache_write_tokens": 50}
            }
        })
        .to_string();
        let rb = parse_completion(&bad, None, None).unwrap();
        assert_eq!(rb.usage.cache_read_tokens, Some(70));
        assert_eq!(rb.usage.cache_write_tokens, Some(50));
        assert_eq!(rb.usage.uncached_input_tokens(), None);
    }

    #[test]
    fn pc1_provider_responses_and_siwc_parsing() {
        let resp_body = json!({
            "id": "resp_pc1",
            "status": "completed",
            "model": "gpt-5",
            "output": [{
                "type": "message",
                "id": "msg_1",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": "ok"}]
            }],
            "usage": {
                "input_tokens": 1000,
                "output_tokens": 50,
                "input_tokens_details": {"cached_tokens": 800, "cache_write_tokens": 100}
            }
        })
        .to_string();
        let resp = parse_completion_responses(&resp_body, None).unwrap();
        assert_eq!(resp.usage.prompt_tokens, 1000);
        assert_eq!(resp.usage.cache_read_tokens, Some(800));
        assert_eq!(resp.usage.cached_tokens, Some(800));
        assert_eq!(resp.usage.cache_write_tokens, Some(100));
        assert_eq!(resp.usage.uncached_input_tokens(), Some(100));

        // SIWC SSE stream uses the same Responses parser.
        let sse = format!("event: response.completed\ndata: {}\n\n", json!({
            "type": "response.completed",
            "response": serde_json::from_str::<Value>(&resp_body).unwrap()
        }));
        let siwc = parse_siwc_sse_stream(&sse, None, None).unwrap();
        assert_eq!(siwc.usage.cache_read_tokens, Some(800));
        assert_eq!(siwc.usage.cached_tokens, Some(800));
        assert_eq!(siwc.usage.cache_write_tokens, Some(100));

        // Absent details => None (never 0).
        let plain_resp = json!({
            "id": "resp_plain",
            "status": "completed",
            "model": "gpt-5",
            "output": [{
                "type": "message",
                "id": "msg_1",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": "ok"}]
            }],
            "usage": {"input_tokens": 100, "output_tokens": 20}
        })
        .to_string();
        let rp = parse_completion_responses(&plain_resp, None).unwrap();
        assert_eq!(rp.usage.cache_read_tokens, None);
        assert_eq!(rp.usage.cache_write_tokens, None);
        assert_eq!(rp.usage.cached_tokens, None);
    }

    #[test]
    fn pc1_provider_cache_aware_pricing_and_precedence() {
        let pricing_no_cache = ModelPricing {
            input_per_1m_usd: 3.0,
            output_per_1m_usd: 15.0,
            cached_input_per_1m_usd: None,
            cache_write_per_1m_usd: None,
        };
        let pricing_full = ModelPricing {
            input_per_1m_usd: 3.0,
            output_per_1m_usd: 15.0,
            cached_input_per_1m_usd: Some(0.30),
            cache_write_per_1m_usd: Some(3.75),
        };

        // Chat with cache tokens + missing cache rate => fail closed (cost_usd: None, origin: "unknown").
        let chat_cached = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 1_000_000,
                "completion_tokens": 100_000,
                "prompt_tokens_details": {"cached_tokens": 500_000, "cache_write_tokens": 200_000}
            }
        })
        .to_string();
        let failed = parse_completion(&chat_cached, Some(&pricing_no_cache), None).unwrap();
        assert_eq!(failed.usage.cost_usd, None);
        assert_eq!(failed.usage.cost_origin.as_deref(), Some("unknown"));

        // Same payload with full rates => split billing estimate.
        let priced = parse_completion(&chat_cached, Some(&pricing_full), None).unwrap();
        let expected = 0.3 * 3.0 + 0.5 * 0.30 + 0.2 * 3.75 + 0.1 * 15.0;
        assert!((priced.usage.cost_usd.unwrap() - expected).abs() < 1e-12);
        assert_eq!(priced.usage.cost_origin.as_deref(), Some("estimated"));

        // Provider-reported cost wins even when cache rates are missing.
        let chat_reported = json!({
            "choices": [{"message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
            "usage": {
                "prompt_tokens": 1_000_000,
                "completion_tokens": 100_000,
                "prompt_tokens_details": {"cached_tokens": 500_000},
                "cost": 0.42
            }
        })
        .to_string();
        let reported = parse_completion(&chat_reported, Some(&pricing_no_cache), None).unwrap();
        assert!((reported.usage.cost_usd.unwrap() - 0.42).abs() < 1e-12);
        assert_eq!(reported.usage.cost_origin.as_deref(), Some("reported"));

        // Responses with cache tokens + missing cache rate => fail closed.
        let resp_cached = json!({
            "id": "resp_price",
            "status": "completed",
            "model": "gpt-5",
            "output": [{
                "type": "message",
                "id": "msg_1",
                "role": "assistant",
                "status": "completed",
                "content": [{"type": "output_text", "text": "ok"}]
            }],
            "usage": {
                "input_tokens": 1_000_000,
                "output_tokens": 100_000,
                "input_tokens_details": {"cached_tokens": 800_000}
            }
        })
        .to_string();
        let resp_failed = parse_completion_responses(&resp_cached, Some(&pricing_no_cache)).unwrap();
        assert_eq!(resp_failed.usage.cost_usd, None);
        assert_eq!(resp_failed.usage.cost_origin.as_deref(), Some("unknown"));

        let resp_priced = parse_completion_responses(&resp_cached, Some(&pricing_full)).unwrap();
        let expected_resp = 0.2 * 3.0 + 0.8 * 0.30 + 0.1 * 15.0;
        assert!((resp_priced.usage.cost_usd.unwrap() - expected_resp).abs() < 1e-12);
        assert_eq!(resp_priced.usage.cost_origin.as_deref(), Some("estimated"));
    }

    // -----------------------------------------------------------------------
    // PC-2: Capability registry + CacheHint lowering + Telemetry refinement
    // -----------------------------------------------------------------------

    fn pc2_sample_req() -> CompletionRequest {
        CompletionRequest {
            messages: vec![
                json!({"role": "system", "content": "sys-1"}),
                json!({"role": "developer", "content": "sys-2"}),
                json!({"role": "user", "content": "turn-1"}),
                json!({"role": "assistant", "content": "reply-1"}),
                json!({"role": "user", "content": [{"type": "text", "text": "part-a"}, {"type": "text", "text": "part-b"}]}),
            ],
            model_id: "claude-sonnet-4".into(),
            max_output_tokens: 256,
            deadline_secs: None,
            tools: vec![json!({"type": "function", "function": {"name": "read_file", "description": "r", "parameters": {"type": "object"}}})],
        }
    }

    fn pc2_count_cache_control(body: &Value) -> usize {
        let mut count = 0usize;
        if let Some(msgs) = body.get("messages").and_then(Value::as_array) {
            for m in msgs {
                if let Some(parts) = m.get("content").and_then(Value::as_array) {
                    for p in parts {
                        if p.get("cache_control").is_some() {
                            count += 1;
                        }
                    }
                }
            }
        }
        count
    }

    fn pc2_find_header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn pc2_chat_declared_envelope_markers_cap_and_ttl_forms() {
        use crate::config::{BreakpointLayout, CacheCapabilityRecord, RetentionForm};

        let req = pc2_sample_req();

        // 1. Envelope + retention_form=none: SystemEnd (last system/developer) & LastMessage marked;
        //    ToolsEnd is no-op; TTL NOT serialized when retention_form=none.
        let cap_none_ttl = CacheCapabilityRecord {
            breakpoint_layout: BreakpointLayout::Envelope,
            retention_form: RetentionForm::None,
            ..Default::default()
        };
        let hint_with_ttl = CacheHint {
            breakpoints: vec![
                CacheBreakpoint {
                    position: BreakpointPosition::SystemEnd,
                    ttl_tier: Some(CacheTtlTier::Ephemeral1h),
                },
                CacheBreakpoint {
                    position: BreakpointPosition::ToolsEnd,
                    ttl_tier: Some(CacheTtlTier::Ephemeral1h),
                },
                CacheBreakpoint {
                    position: BreakpointPosition::LastMessage,
                    ttl_tier: Some(CacheTtlTier::Ephemeral5m),
                },
            ],
            affinity_scope: Some("scope-1".into()),
            retention_tier: Some(CacheTtlTier::Retention24h),
            ..Default::default()
        };
        let p1 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet-4")
            .with_cache_capability(cap_none_ttl);
        let w1 = p1.prepare_request(&req, Some(&hint_with_ttl), false).unwrap();
        assert_eq!(w1.url, "http://127.0.0.1:1/v1/chat/completions");
        assert!(w1.extra_headers.is_empty());
        let b1 = &w1.body;
        assert_eq!(b1["messages"][0]["content"], "sys-1", "earlier system untouched");
        assert_eq!(
            b1["messages"][1]["content"],
            json!([{"type": "text", "text": "sys-2", "cache_control": {"type": "ephemeral"}}]),
            "SystemEnd marks last system/developer part without ttl: {b1}"
        );
        assert_eq!(
            b1["messages"][4]["content"][0],
            json!({"type": "text", "text": "part-a"}),
            "earlier part of last message untouched"
        );
        assert_eq!(
            b1["messages"][4]["content"][1],
            json!({"type": "text", "text": "part-b", "cache_control": {"type": "ephemeral"}}),
            "LastMessage marks final content part without ttl: {b1}"
        );
        assert_eq!(pc2_count_cache_control(b1), 2);
        assert!(b1.get("prompt_cache_retention").is_none());
        assert!(b1.get("prompt_cache_options").is_none());
        assert!(b1["tools"][0].get("cache_control").is_none(), "ToolsEnd is no-op on Chat");

        // 2. Envelope + retention_form=prompt_cache_options_ttl: ttl serialized inside cache_control.
        let cap_ttl = CacheCapabilityRecord {
            breakpoint_layout: BreakpointLayout::Envelope,
            retention_form: RetentionForm::PromptCacheOptionsTtl,
            ..Default::default()
        };
        let hint_mixed_ttl = CacheHint {
            breakpoints: vec![
                CacheBreakpoint {
                    position: BreakpointPosition::SystemEnd,
                    ttl_tier: Some(CacheTtlTier::Ephemeral1h),
                },
                CacheBreakpoint {
                    position: BreakpointPosition::LastMessage,
                    ttl_tier: None,
                },
            ],
            affinity_scope: None,
            retention_tier: None,
            ..Default::default()
        };
        let p2 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet-4")
            .with_cache_capability(cap_ttl.clone());
        let w2 = p2.prepare_request(&req, Some(&hint_mixed_ttl), false).unwrap();
        assert_eq!(
            w2.body["messages"][1]["content"][0]["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );
        assert_eq!(
            w2.body["messages"][4]["content"][1]["cache_control"],
            json!({"type": "ephemeral"})
        );
        assert!(w2.body.get("prompt_cache_retention").is_none());

        // 3. Envelope + retention_form=prompt_cache_retention (wire=None): no ttl inside cache_control,
        //    and top-level prompt_cache_retention is NEVER emitted on Chat (PC-3 C2 / D6).
        let cap_ret = CacheCapabilityRecord {
            breakpoint_layout: BreakpointLayout::Envelope,
            retention_form: RetentionForm::PromptCacheRetention,
            ..Default::default()
        };
        let p3 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet-4")
            .with_cache_capability(cap_ret);
        let w3 = p3.prepare_request(&req, Some(&hint_with_ttl), false).unwrap();
        assert_eq!(
            w3.body["messages"][1]["content"][0]["cache_control"],
            json!({"type": "ephemeral"}),
            "prompt_cache_retention must not put ttl inside cache_control"
        );
        assert!(
            w3.body.get("prompt_cache_retention").is_none(),
            "PC-3 C2 (D6): Chat body must never emit top-level prompt_cache_retention"
        );
        assert!(w3.body.get("prompt_cache_options").is_none());

        // 4. <= 4 total marker cap: messages already carrying 3 markers + hint asking for 2 more => total capped at 4.
        let mut pre_marked_req = req.clone();
        pre_marked_req.messages = vec![
            json!({"role": "system", "content": [{"type": "text", "text": "s0", "cache_control": {"type": "ephemeral"}}]}),
            json!({"role": "developer", "content": "s1"}),
            json!({"role": "user", "content": [{"type": "text", "text": "u0", "cache_control": {"type": "ephemeral"}}]}),
            json!({"role": "assistant", "content": [{"type": "text", "text": "a0", "cache_control": {"type": "ephemeral"}}]}),
            json!({"role": "user", "content": "u1"}),
        ];
        let hint_many = CacheHint {
            breakpoints: vec![
                CacheBreakpoint { position: BreakpointPosition::SystemEnd, ttl_tier: None },
                CacheBreakpoint { position: BreakpointPosition::LastMessage, ttl_tier: None },
                CacheBreakpoint { position: BreakpointPosition::LastMessage, ttl_tier: None },
                CacheBreakpoint { position: BreakpointPosition::SystemEnd, ttl_tier: None },
                CacheBreakpoint { position: BreakpointPosition::LastMessage, ttl_tier: None },
            ],
            affinity_scope: None,
            retention_tier: None,
            ..Default::default()
        };
        let p4 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet-4")
            .with_cache_capability(cap_ttl.clone());
        let w4 = p4.prepare_request(&pre_marked_req, Some(&hint_many), false).unwrap();
        assert_eq!(pc2_count_cache_control(&w4.body), 4, "total markers capped at 4: {}", w4.body);
        assert!(w4.body["messages"][1]["content"].is_array(), "4th marker attached to SystemEnd");
        assert_eq!(w4.body["messages"][4]["content"], "u1", "5th marker refused to stay <= 4");

        // 5. Chat streaming also lowers envelope markers identically.
        let p5 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet-4")
            .with_stream_chat(true)
            .with_cache_capability(cap_ttl);
        let w5 = p5.prepare_request(&req, Some(&hint_mixed_ttl), true).unwrap();
        assert_eq!(w5.body["stream"], true);
        assert_eq!(w5.body["stream_options"], json!({"include_usage": true}));
        assert_eq!(
            w5.body["messages"][1]["content"][0]["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );
    }

    #[test]
    fn pace_effort_wire_and_epoch_agree_only_on_supported_routes() {
        let req = pc2_sample_req();
        for (url, model, key, effort) in [
            ("https://api.subq.ai/v1", "subq-savant-1.4", "max_tokens", Some("low")),
            ("https://api.openai.com/v1", "gpt-5", "max_completion_tokens", Some("low")),
            ("https://api.openai.com/v1", "gpt-4o", "max_tokens", None),
            ("https://example.org/v1", "subq-savant-1.4", "max_tokens", None),
        ] {
            let provider = OpenAiCompatProvider::new(url, "k", model).with_stream_chat(true);
            for stream in [false, true] {
                let body = provider.prepare_request(&req, None, stream).unwrap().body;
                assert_eq!(body["reasoning_effort"].as_str(), effort);
                assert_eq!(provider.cache_route_identity().request_level_effort.as_deref(), effort);
                assert_eq!(body[key], req.max_output_tokens);
            }
            let provider = provider.with_wire_api(WireApi::Responses);
            let body = provider.prepare_request(&req, None, false).unwrap().body;
            assert_eq!(body["reasoning"]["effort"].as_str(), effort);
            assert_eq!(provider.cache_route_identity().request_level_effort.as_deref(), effort);
            assert_eq!(body["max_output_tokens"], req.max_output_tokens);
        }
    }

    #[test]
    fn pace_effort_override_applies_only_on_supported_routes_and_allows_full_domain() {
        let req = pc2_sample_req();
        let mut timing = RequestTiming::new(None);
        timing.effort = Some("xhigh".into());

        // Supported route: the documented domain (including xhigh) passes through.
        let supported = OpenAiCompatProvider::new("https://api.subq.ai/v1", "k", "subq-savant-1.4");
        let mut body = supported.prepare_request(&req, None, false).unwrap().body;
        supported.apply_effort_override(&mut body, &timing).unwrap();
        assert_eq!(body["reasoning_effort"], "xhigh");

        // Unsupported route: body unchanged, no error.
        let unsupported = OpenAiCompatProvider::new("https://example.org/v1", "k", "subq-savant-1.4");
        let mut body = unsupported.prepare_request(&req, None, false).unwrap().body;
        let before = body.clone();
        unsupported.apply_effort_override(&mut body, &timing).unwrap();
        assert_eq!(body, before);

        // SIWC token-backed route: request_effort is None -> unchanged, no error.
        struct ConstTok;
        impl TokenSource for ConstTok {
            fn access_token(&self) -> Result<String, SiwcError> {
                Ok("tok".to_string())
            }
        }
        let siwc = OpenAiCompatProvider::from_siwc(
            "https://api.openai.com/v1",
            "gpt-5",
            std::sync::Arc::new(ConstTok),
        )
        .unwrap();
        let mut body = siwc.prepare_request(&req, None, false).unwrap().body;
        let before = body.clone();
        siwc.apply_effort_override(&mut body, &timing).unwrap();
        assert_eq!(body, before);
    }

    #[test]
    fn disable_thinking_changes_only_the_chat_envelope() {
        let req = pc2_sample_req();
        let provider = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", &req.model_id)
            .with_stream_chat(true);
        let baseline = provider.prepare_request(&req, None, false).unwrap();
        assert!(baseline.body.get("thinking").is_none());
        let streamed = provider.prepare_request(&req, None, true).unwrap();
        let provider = provider.with_thinking_disabled(true);
        let suppressed = CacheHint::suppress_writes();
        for (stream, hint, expected) in [
            (false, None, &baseline),
            (true, None, &streamed),
            (false, Some(&suppressed), &baseline),
        ] {
            let mut wire = provider.prepare_request(&req, hint, stream).unwrap();
            assert_eq!(
                wire.body.as_object_mut().unwrap().remove("thinking"),
                Some(json!({"type": "disabled"}))
            );
            assert_eq!(&wire, expected);
        }
        let provider = provider.with_thinking_disabled(false);
        assert_eq!(provider.prepare_request(&req, None, false).unwrap(), baseline);
        let responses = provider.with_thinking_disabled(true).with_wire_api(WireApi::Responses);
        assert!(responses.prepare_request(&req, None, false).is_err());
    }

    #[test]
    fn chat_reasoning_omission_requires_a_known_replay_contract() {
        let url = "https://api.subq.ai/v1";
        let model = "subq-savant-1.4";
        let chat = OpenAiCompatProvider::new(url, "k", model);
        assert!(chat.allows_omitting_chat_reasoning());
        assert_eq!(
            chat.summary_generation_ceiling(),
            crate::compactor::SAVANT_SUMMARY_GENERATION_TOKENS
        );
        assert!(!chat.with_wire_api(WireApi::Responses).allows_omitting_chat_reasoning());
        assert_eq!(
            OpenAiCompatProvider::new(url, "k", model)
                .with_wire_api(WireApi::Responses)
                .summary_generation_ceiling(),
            crate::compactor::DEFAULT_SUMMARY_GENERATION_TOKENS
        );
        assert!(!OpenAiCompatProvider::new(url, "k", "other").allows_omitting_chat_reasoning());
        assert_eq!(
            OpenAiCompatProvider::new(url, "k", "other").summary_generation_ceiling(),
            crate::compactor::DEFAULT_SUMMARY_GENERATION_TOKENS
        );
        assert!(!OpenAiCompatProvider::new("https://example.org/v1", "k", model)
            .with_thinking_disabled(true)
            .allows_omitting_chat_reasoning());
        assert_eq!(
            OpenAiCompatProvider::new("https://example.org/v1", "k", model)
                .with_thinking_disabled(true)
                .summary_generation_ceiling(),
            crate::compactor::DEFAULT_SUMMARY_GENERATION_TOKENS
        );
    }

    #[test]
    fn disable_thinking_does_not_filter_returned_reasoning_or_change_eligibility() {
        let mut req = pc2_sample_req();
        let provider = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", &req.model_id)
            .with_thinking_disabled(true);
        for (fields, eligible) in [
            (json!({"reasoning": null}), true),
            (json!({"reasoning": "opaque"}), true),
            (json!({"reasoning": null, "reasoning_content": "opaque"}), true),
            (json!({"reasoning_details": [{"signature": "opaque"}]}), false),
        ] {
            let mut msg = json!({"role":"assistant", "content":"answer"});
            msg.as_object_mut().unwrap().extend(fields.as_object().unwrap().clone());
            let body = json!({"choices":[{"message":msg}]}).to_string();
            let reply = parse_completion(&body, None, None).unwrap();
            let assistant = crate::runtime::build_assistant_message(&reply);
            for (key, value) in fields.as_object().unwrap() {
                if !value.is_null() {
                    assert_eq!(assistant.get(key), Some(value));
                }
            }
            req.messages = vec![
                json!({"role":"user", "content":"goal"}),
                assistant,
                json!({"role":"user", "content":"recent"}),
                json!({"role":"assistant", "content":"done"}),
                json!({"role":"user", "content":"current"}),
            ];
            let origins: Vec<_> = req
                .messages
                .iter()
                .map(|m| crate::session::legacy_default_origin_for_message(m).unwrap())
                .collect();
            let seg = crate::compactor::parse_logical_turns(&req.messages, &origins, 1, 0, &Default::default()).unwrap();
            assert_eq!(seg.turns[0].eligible, eligible, "{fields}");
            let wire = provider.prepare_request(&req, None, false).unwrap();
            assert_eq!(wire.body["messages"], json!(req.messages));
        }
    }

    #[test]
    fn f_d1_parse_and_stream_preserve_both_aliases_and_array_deltas_before_eligibility() {
        // 1. Non-streaming mixed reasoning + reasoning_content preserves BOTH native keys.
        let body = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "answer",
                    "reasoning": "PRIVATE-ALPHA",
                    "reasoning_content": "PRIVATE-BETA"
                },
                "finish_reason": "stop"
            }]
        })
        .to_string();
        let reply = parse_completion(&body, None, None).unwrap();
        let assistant = crate::runtime::build_assistant_message(&reply);
        assert_eq!(assistant.get("reasoning"), Some(&json!("PRIVATE-ALPHA")));
        assert_eq!(
            assistant.get("reasoning_content"),
            Some(&json!("PRIVATE-BETA"))
        );

        // 2. Non-streaming mixed plain reasoning + opaque array reasoning_content preserves both
        //    and vetoes summary eligibility.
        let mixed_opaque = json!({
            "choices": [{
                "message": {
                    "role": "assistant",
                    "content": "answer",
                    "reasoning": "plain string",
                    "reasoning_content": [{"type": "thinking", "text": "opaque block"}]
                },
                "finish_reason": "stop"
            }]
        })
        .to_string();
        let reply = parse_completion(&mixed_opaque, None, None).unwrap();
        let assistant = crate::runtime::build_assistant_message(&reply);
        assert_eq!(assistant.get("reasoning"), Some(&json!("plain string")));
        assert_eq!(
            assistant.get("reasoning_content"),
            Some(&json!([{"type": "thinking", "text": "opaque block"}]))
        );
        let messages = vec![
            json!({"role":"user", "content":"goal"}),
            assistant,
            json!({"role":"user", "content":"recent"}),
            json!({"role":"assistant", "content":"done"}),
            json!({"role":"user", "content":"current"}),
        ];
        let origins: Vec<_> = messages
            .iter()
            .map(|m| crate::session::legacy_default_origin_for_message(m).unwrap())
            .collect();
        let seg = crate::compactor::parse_logical_turns(&messages, &origins, 1, 0, &Default::default()).unwrap();
        assert!(!seg.turns[0].eligible, "opaque reasoning_content must veto eligibility");

        // 3. Streamed mixed aliases + streamed array reasoning delta survive assembly and veto when opaque.
        let mut assembler = ChatStreamAssembler::default();
        assembler
            .feed_block("data: {\"choices\":[{\"delta\":{\"reasoning\":\"STREAM-A\",\"reasoning_content\":\"STREAM-B\"}}]}\n\n")
            .unwrap();
        assembler
            .feed_block("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n")
            .unwrap();
        let streamed_mixed = assembler.finish(None, None).unwrap();
        let streamed_msg = crate::runtime::build_assistant_message(&streamed_mixed);
        assert_eq!(streamed_msg.get("reasoning"), Some(&json!("STREAM-A")));
        assert_eq!(streamed_msg.get("reasoning_content"), Some(&json!("STREAM-B")));

        let mut arr_asm = ChatStreamAssembler::default();
        arr_asm
            .feed_block("data: {\"choices\":[{\"delta\":{\"reasoning\":[{\"type\":\"thinking\",\"text\":\"s1\"}]}}]}\n\n")
            .unwrap();
        arr_asm
            .feed_block("data: {\"choices\":[{\"delta\":{\"reasoning\":[{\"type\":\"thinking\",\"text\":\"s2\"}],\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\n")
            .unwrap();
        let streamed_arr = arr_asm.finish(None, None).unwrap();
        let arr_msg = crate::runtime::build_assistant_message(&streamed_arr);
        assert_eq!(
            arr_msg.get("reasoning"),
            Some(&json!([{"type": "thinking", "text": "s1"}, {"type": "thinking", "text": "s2"}]))
        );
        let arr_messages = vec![
            json!({"role":"user", "content":"goal"}),
            arr_msg,
            json!({"role":"user", "content":"recent"}),
            json!({"role":"assistant", "content":"done"}),
            json!({"role":"user", "content":"current"}),
        ];
        let arr_origins: Vec<_> = arr_messages
            .iter()
            .map(|m| crate::session::legacy_default_origin_for_message(m).unwrap())
            .collect();
        let arr_seg = crate::compactor::parse_logical_turns(&arr_messages, &arr_origins, 1, 0, &Default::default()).unwrap();
        assert!(!arr_seg.turns[0].eligible, "streamed array reasoning must veto eligibility");

        // 4. Empty opaque forms (`[]` / `{}`) on reasoning_details, codex_reasoning_items, and
        //    tool_calls[*].extra_content all survive parse and veto summary eligibility.
        for (label, msg_json) in [
            ("reasoning_details_empty_arr", json!({"role":"assistant","content":"ok","reasoning_details":[]})),
            ("reasoning_details_empty_obj", json!({"role":"assistant","content":"ok","reasoning_details":{}})),
            ("codex_reasoning_items_empty_arr", json!({"role":"assistant","content":"ok","codex_reasoning_items":[]})),
            ("codex_reasoning_items_empty_obj", json!({"role":"assistant","content":"ok","codex_reasoning_items":{}})),
            ("extra_content_empty_obj", json!({"role":"assistant","content":"ok","tool_calls":[{"id":"c1","type":"function","extra_content":{},"function":{"name":"read_file","arguments":"{}"}}]})),
            ("extra_content_empty_arr", json!({"role":"assistant","content":"ok","tool_calls":[{"id":"c2","type":"function","extra_content":[],"function":{"name":"read_file","arguments":"{}"}}]})),
        ] {
            let body = json!({"choices":[{"message":msg_json,"finish_reason":"stop"}]}).to_string();
            let parsed = parse_completion(&body, None, None).unwrap();
            let built = crate::runtime::build_assistant_message(&parsed);
            let mut msgs = vec![json!({"role":"user", "content":"goal"}), built];
            if let Some(calls) = msg_json.get("tool_calls").and_then(Value::as_array) {
                for c in calls {
                    msgs.push(json!({"role":"tool","tool_call_id":c["id"],"content":"out"}));
                }
                msgs.push(json!({"role":"assistant","content":"done"}));
            }
            msgs.extend([
                json!({"role":"user", "content":"recent"}),
                json!({"role":"assistant", "content":"done"}),
                json!({"role":"user", "content":"current"}),
            ]);
            let origins: Vec<_> = msgs
                .iter()
                .map(|m| crate::session::legacy_default_origin_for_message(m).unwrap())
                .collect();
            let seg = crate::compactor::parse_logical_turns(&msgs, &origins, 1, 0, &Default::default()).unwrap();
            assert!(!seg.turns[0].eligible, "{label}: empty opaque field must veto eligibility");
        }
    }

    #[test]
    fn pc2_chat_undeclared_and_absent_hint_byte_identical() {
        use crate::config::{BreakpointLayout, CacheCapabilityRecord, RetentionForm};

        let req = pc2_sample_req();
        let baseline = build_chat_body("claude-sonnet-4", &req);

        let populated_hint = CacheHint {
            breakpoints: vec![
                CacheBreakpoint {
                    position: BreakpointPosition::SystemEnd,
                    ttl_tier: Some(CacheTtlTier::Ephemeral1h),
                },
                CacheBreakpoint {
                    position: BreakpointPosition::LastMessage,
                    ttl_tier: Some(CacheTtlTier::Ephemeral5m),
                },
            ],
            affinity_scope: Some("scope-x".into()),
            retention_tier: Some(CacheTtlTier::Retention24h),
            ..Default::default()
        };

        // 1. No capability record + populated hint => byte-identical to baseline.
        let p_none = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet-4");
        let w1 = p_none.prepare_request(&req, Some(&populated_hint), false).unwrap();
        assert_eq!(w1.body, baseline);
        assert!(w1.extra_headers.is_empty());

        // 2. Undeclared breakpoint_layout=none + populated hint => byte-identical to baseline.
        let p_undecl = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet-4")
            .with_cache_capability(CacheCapabilityRecord {
                breakpoint_layout: BreakpointLayout::None,
                retention_form: RetentionForm::PromptCacheRetention,
                cache_key_support: true,
                affinity_header: Some("x-affinity".into()),
                ..Default::default()
            });
        let w2 = p_undecl.prepare_request(&req, Some(&populated_hint), false).unwrap();
        assert_eq!(w2.body, baseline);
        assert!(w2.extra_headers.is_empty());

        // 3. Declared breakpoint_layout=envelope + absent hint (None and empty breakpoints) => byte-identical.
        let p_decl = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet-4")
            .with_cache_capability(CacheCapabilityRecord {
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheOptionsTtl,
                ..Default::default()
            });
        let w3 = p_decl.prepare_request(&req, None, false).unwrap();
        assert_eq!(w3.body, baseline);
        assert!(w3.extra_headers.is_empty());

        let w4 = p_decl.prepare_request(&req, Some(&CacheHint::default()), false).unwrap();
        assert_eq!(w4.body, baseline);
        assert!(w4.extra_headers.is_empty());
    }

    #[test]
    fn pc2_responses_key_retention_and_affinity_header_independent_gating() {
        use crate::config::{BreakpointLayout, CacheCapabilityRecord, RetentionForm};

        let req = pc2_sample_req();
        let baseline = build_responses_body("gpt-5", &req.messages, &req.tools, req.max_output_tokens, None);

        let full_hint = CacheHint {
            breakpoints: vec![CacheBreakpoint {
                position: BreakpointPosition::SystemEnd,
                ttl_tier: Some(CacheTtlTier::Ephemeral1h),
            }],
            affinity_scope: Some("scope-resp-42".into()),
            retention_tier: Some(CacheTtlTier::Retention24h),
            ..Default::default()
        };

        // 1. Full Responses declaration: cache_key_support + prompt_cache_retention + affinity_header.
        let p1 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(CacheCapabilityRecord {
                cache_key_support: true,
                breakpoint_layout: BreakpointLayout::Envelope, // must NOT emit cache_control on Responses
                retention_form: RetentionForm::PromptCacheRetention,
                affinity_header: Some("X-Prompt-Affinity".into()),
                ..Default::default()
            });
        let w1 = p1.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert_eq!(w1.url, "http://127.0.0.1:1/v1/responses");
        assert_eq!(w1.body["prompt_cache_key"], "scope-resp-42");
        assert_eq!(w1.body["prompt_cache_retention"], "24h");
        assert!(w1.body.get("prompt_cache_options").is_none());
        assert!(!w1.body.to_string().contains("cache_control"), "no cache_control on Responses: {}", w1.body);
        assert_eq!(pc2_find_header(&w1.extra_headers, "x-prompt-affinity"), Some("scope-resp-42"));

        // 2. prompt_cache_options_ttl form, cache_key_support=false, no affinity_header.
        let p2 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(CacheCapabilityRecord {
                cache_key_support: false,
                retention_form: RetentionForm::PromptCacheOptionsTtl,
                affinity_header: None,
                ..Default::default()
            });
        let ttl_hint = CacheHint {
            breakpoints: vec![],
            affinity_scope: Some("scope-ignored".into()),
            retention_tier: Some(CacheTtlTier::Ephemeral1h),
            ..Default::default()
        };
        let w2 = p2.prepare_request(&req, Some(&ttl_hint), false).unwrap();
        assert!(w2.body.get("prompt_cache_key").is_none(), "cache_key_support=false must omit key");
        assert!(w2.body.get("prompt_cache_retention").is_none());
        assert_eq!(w2.body["prompt_cache_options"], json!({"ttl": "1h"}));
        assert!(w2.extra_headers.is_empty());

        // 3. Independent gating: affinity_header declared, cache_key_support=false, retention=none.
        let p3 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(CacheCapabilityRecord {
                cache_key_support: false,
                retention_form: RetentionForm::None,
                affinity_header: Some("x-route-affinity".into()),
                ..Default::default()
            });
        let w3 = p3.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert_eq!(w3.body, baseline, "no body cache fields when key & retention undeclared");
        assert_eq!(pc2_find_header(&w3.extra_headers, "x-route-affinity"), Some("scope-resp-42"));

        // 4. Declared affinity_header + key + retention, but hint has NO scope and NO retention => all absent.
        let p4 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(CacheCapabilityRecord {
                cache_key_support: true,
                retention_form: RetentionForm::PromptCacheRetention,
                affinity_header: Some("x-route-affinity".into()),
                ..Default::default()
            });
        let w4 = p4.prepare_request(&req, Some(&CacheHint::default()), false).unwrap();
        assert_eq!(w4.body, baseline, "empty hint must leave Responses body unchanged");
        assert!(w4.extra_headers.is_empty(), "no affinity header without scope");

        // 5. All-none record + populated hint => byte-identical to baseline, zero headers.
        let p5 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(CacheCapabilityRecord::none());
        let w5 = p5.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert_eq!(w5.body, baseline);
        assert!(w5.extra_headers.is_empty());

        // 6. Declared record + absent hint (None) => byte-identical to baseline, zero headers.
        let w6 = p4.prepare_request(&req, None, false).unwrap();
        assert_eq!(w6.body, baseline);
        assert!(w6.extra_headers.is_empty());

        // 7. Malformed header value (CRLF in affinity_scope) fails closed.
        let bad_scope_hint = CacheHint {
            breakpoints: vec![],
            affinity_scope: Some("scope\r\nEvil: 1".into()),
            retention_tier: None,
            ..Default::default()
        };
        let err = p4.prepare_request(&req, Some(&bad_scope_hint), false).unwrap_err();
        assert!(matches!(err, ProviderError::InvalidResponse(_)), "got {err:?}");
    }

    #[test]
    fn pc2_siwc_zero_cache_fields_and_headers_always() {
        use crate::config::{BreakpointLayout, CacheCapabilityRecord, CacheCountersDeclared, RetentionForm};

        struct ConstTok(&'static str);
        impl TokenSource for ConstTok {
            fn access_token(&self) -> Result<String, SiwcError> {
                Ok(self.0.to_string())
            }
        }

        let req = pc2_sample_req();
        let expected_siwc_body = build_siwc_responses_body("gpt-5.4", &req.messages, &req.tools).unwrap();

        let full_hint = CacheHint {
            breakpoints: vec![
                CacheBreakpoint { position: BreakpointPosition::SystemEnd, ttl_tier: Some(CacheTtlTier::Ephemeral1h) },
                CacheBreakpoint { position: BreakpointPosition::LastMessage, ttl_tier: Some(CacheTtlTier::Ephemeral5m) },
            ],
            affinity_scope: Some("scope-siwc-secret".into()),
            retention_tier: Some(CacheTtlTier::Retention24h),
            ..Default::default()
        };

        for ret_form in [RetentionForm::PromptCacheRetention, RetentionForm::PromptCacheOptionsTtl] {
            let full_cap = CacheCapabilityRecord {
                cache_key_support: true,
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: ret_form,
                affinity_header: Some("x-siwc-affinity".into()),
                counters_declared: CacheCountersDeclared { cache_read: true, cache_write: true },
                ..Default::default()
            };
            let p = OpenAiCompatProvider::from_siwc("http://127.0.0.1:1/v1", "gpt-5.4", Arc::new(ConstTok("siwc-tok")))
                .unwrap()
                .with_cache_capability(full_cap)
                .with_cache_hint(full_hint.clone());
            // Provider capability accessor itself must expose request-side fields clamped off.
            let exposed = p.cache_capability().expect("SIWC record retained for telemetry");
            assert!(!exposed.cache_key_support);
            assert_eq!(exposed.breakpoint_layout, BreakpointLayout::None);
            assert_eq!(exposed.retention_form, RetentionForm::None);
            assert_eq!(exposed.affinity_header, None);

            let wire = p.prepare_request(&req, Some(&full_hint), false).expect("SIWC prepare_request");
            assert_eq!(wire.body, expected_siwc_body, "SIWC body must match strict-allowlist shape");
            assert!(wire.body.get("prompt_cache_key").is_none());
            assert!(wire.body.get("prompt_cache_retention").is_none());
            assert!(wire.body.get("prompt_cache_options").is_none());
            let body_str = wire.body.to_string();
            assert!(!body_str.contains("cache_control"), "SIWC body must never contain cache_control");
            assert!(wire.extra_headers.is_empty(), "SIWC must never emit affinity headers");
            assert!(!body_str.contains("scope-siwc-secret"), "SIWC must never emit hint scope");
        }
    }

    #[test]
    fn pc2_unknown_model_record_or_wire_zero_hints_chat_and_responses() {
        use crate::config::{
            resolve_cache_capability, resolve_cache_capability_for_wire_str, AuthKind,
            BreakpointLayout, CacheCapabilityRecord, ProviderConfig, RetentionForm,
        };

        let pc_chat = ProviderConfig {
            kind: Some("openai".into()),
            model: Some("known-chat-model".into()),
            wire: Some("chat".into()),
            cache_capability: Some(CacheCapabilityRecord {
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheOptionsTtl,
                ..Default::default()
            }),
            ..Default::default()
        };
        let pc_resp = ProviderConfig {
            kind: Some("openai".into()),
            model: Some("known-resp-model".into()),
            wire: Some("responses".into()),
            cache_capability: Some(CacheCapabilityRecord {
                wire: Some("responses".into()),
                cache_key_support: true,
                retention_form: RetentionForm::PromptCacheRetention,
                affinity_header: Some("x-affinity".into()),
                ..Default::default()
            }),
            ..Default::default()
        };

        // Unknown model, mismatched wire, unknown wire string, and missing record all yield None.
        let cap_chat_unknown_model = resolve_cache_capability(&pc_chat, "unknown-model", WireApi::Chat, AuthKind::ApiKey);
        let cap_chat_wrong_wire = resolve_cache_capability(&pc_resp, "known-resp-model", WireApi::Chat, AuthKind::ApiKey);
        let cap_resp_unknown_model = resolve_cache_capability(&pc_resp, "unknown-model", WireApi::Responses, AuthKind::ApiKey);
        let cap_resp_unknown_wire = resolve_cache_capability_for_wire_str(&pc_resp, "known-resp-model", "unknown_wire", AuthKind::ApiKey);
        assert_eq!(cap_chat_unknown_model, None);
        assert_eq!(cap_chat_wrong_wire, None);
        assert_eq!(cap_resp_unknown_model, None);
        assert_eq!(cap_resp_unknown_wire, None);

        let req = pc2_sample_req();
        let full_hint = CacheHint {
            breakpoints: vec![
                CacheBreakpoint { position: BreakpointPosition::SystemEnd, ttl_tier: Some(CacheTtlTier::Ephemeral1h) },
                CacheBreakpoint { position: BreakpointPosition::LastMessage, ttl_tier: Some(CacheTtlTier::Ephemeral5m) },
            ],
            affinity_scope: Some("scope-unknown".into()),
            retention_tier: Some(CacheTtlTier::Retention24h),
            ..Default::default()
        };

        // Chat with unresolved capability => zero hints.
        let p_chat = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "unknown-model")
            .with_cache_capability_opt(cap_chat_unknown_model);
        let w_chat = p_chat.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert_eq!(w_chat.body, build_chat_body("unknown-model", &req));
        assert!(w_chat.extra_headers.is_empty());

        // Responses with unresolved capability => zero hints.
        let p_resp = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "unknown-model")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability_opt(cap_resp_unknown_model);
        let w_r1 = p_resp.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert_eq!(w_r1.body, build_responses_body("unknown-model", &req.messages, &req.tools, req.max_output_tokens, None));
        assert!(w_r1.extra_headers.is_empty());

        // Responses with model-bound capability overridden via with_model("different") => zero hints.
        let p_resp_mismatch = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "known-resp-model")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(CacheCapabilityRecord {
                model: Some("known-resp-model".into()),
                cache_key_support: true,
                retention_form: RetentionForm::PromptCacheRetention,
                affinity_header: Some("x-affinity".into()),
                ..Default::default()
            })
            .with_model("different-model");
        let w_r2 = p_resp_mismatch.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert_eq!(w_r2.body, build_responses_body("different-model", &req.messages, &req.tools, req.max_output_tokens, None));
        assert!(w_r2.extra_headers.is_empty());
    }

    #[test]
    fn pc2_telemetry_refinement_matrix() {
        use crate::config::{CacheCapabilityRecord, CacheCountersDeclared};

        let mk_usage = |read: Option<usize>, write: Option<usize>| Usage {
            prompt_tokens: 1000,
            completion_tokens: 50,
            reasoning_tokens: None,
            cached_tokens: read,
            cache_read_tokens: read,
            cache_write_tokens: write,
            estimated: false,
            cost_usd: None,
            cost_origin: Some("unknown".into()),
        };

        let cap_read_only = CacheCapabilityRecord {
            counters_declared: CacheCountersDeclared { cache_read: true, cache_write: false },
            ..Default::default()
        };
        let cap_write_only = CacheCapabilityRecord {
            counters_declared: CacheCountersDeclared { cache_read: false, cache_write: true },
            ..Default::default()
        };
        let cap_both = CacheCapabilityRecord {
            counters_declared: CacheCountersDeclared { cache_read: true, cache_write: true },
            ..Default::default()
        };
        let cap_none_declared = CacheCapabilityRecord {
            counters_declared: CacheCountersDeclared { cache_read: false, cache_write: false },
            ..Default::default()
        };

        // 1. Declared + present => measured (including explicit Some(0)).
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(500), None), Some(&cap_read_only)), "measured");
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(0), None), Some(&cap_read_only)), "measured");
        assert_eq!(derive_cache_telemetry(&mk_usage(None, Some(200)), Some(&cap_write_only)), "measured");
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(500), Some(200)), Some(&cap_both)), "measured");
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(0), Some(0)), Some(&cap_both)), "measured");

        // 2. Declared + absent => unmeasured (declaration alone never claims measured).
        assert_eq!(derive_cache_telemetry(&mk_usage(None, None), Some(&cap_read_only)), "unmeasured");
        assert_eq!(derive_cache_telemetry(&mk_usage(None, Some(200)), Some(&cap_read_only)), "unmeasured");
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(500), None), Some(&cap_write_only)), "unmeasured");
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(500), None), Some(&cap_both)), "unmeasured");
        assert_eq!(derive_cache_telemetry(&mk_usage(None, Some(200)), Some(&cap_both)), "unmeasured");

        // 3. Undeclared + present (when a record resolves without counter declaration) => unmeasured.
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(500), Some(200)), Some(&cap_none_declared)), "unmeasured");
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(500), None), Some(&cap_none_declared)), "unmeasured");

        // 4. No record resolved (None) => PC-1 presence-based legacy behavior unchanged.
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(500), None), None), "measured");
        assert_eq!(derive_cache_telemetry(&mk_usage(Some(0), None), None), "measured");
        assert_eq!(derive_cache_telemetry(&mk_usage(None, None), None), "unmeasured");
        assert_eq!(derive_cache_telemetry(&mk_usage(None, Some(200)), None), "unmeasured");
    }

    #[test]
    fn pc3_f1_chat_never_emits_prompt_cache_retention_and_wire_none_chat_vs_responses() {
        use crate::config::{BreakpointLayout, CacheCapabilityRecord, CacheCountersDeclared, RetentionForm};

        let req = CompletionRequest {
            messages: vec![
                json!({"role": "system", "content": "sys"}),
                json!({"role": "user", "content": "hello"}),
            ],
            model_id: "gpt-5".into(),
            max_output_tokens: 128,
            deadline_secs: None,
            tools: vec![],
        };
        let full_hint = CacheHint {
            breakpoints: vec![
                CacheBreakpoint { position: BreakpointPosition::SystemEnd, ttl_tier: Some(CacheTtlTier::Ephemeral1h) },
                CacheBreakpoint { position: BreakpointPosition::LastMessage, ttl_tier: Some(CacheTtlTier::Ephemeral5m) },
            ],
            affinity_scope: Some("a".repeat(64)),
            retention_tier: Some(CacheTtlTier::Retention24h),
            ..Default::default()
        };

        // wire=None + prompt_cache_retention: valid; on Chat => markers apply, prompt_cache_retention ABSENT;
        // on Responses => prompt_cache_retention PRESENT.
        let wire_none_cap = CacheCapabilityRecord {
            wire: None,
            cache_key_support: true,
            breakpoint_layout: BreakpointLayout::Envelope,
            retention_form: RetentionForm::PromptCacheRetention,
            affinity_header: Some("x-affinity".into()),
            counters_declared: CacheCountersDeclared { cache_read: true, cache_write: false },
            ..Default::default()
        };
        let p_chat = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Chat)
            .with_cache_capability(wire_none_cap.clone());
        let w_chat = p_chat.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert!(w_chat.url.ends_with("/chat/completions"));
        assert!(
            w_chat.body.get("prompt_cache_retention").is_none(),
            "C2: Chat body must NEVER emit top-level prompt_cache_retention: {}",
            w_chat.body
        );
        assert_eq!(w_chat.body["messages"][0]["content"][0]["cache_control"], json!({"type": "ephemeral"}));
        assert_eq!(w_chat.body["messages"][1]["content"][0]["cache_control"], json!({"type": "ephemeral"}));
        assert!(w_chat.extra_headers.is_empty());

        let p_resp = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(wire_none_cap);
        let w_resp = p_resp.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert!(w_resp.url.ends_with("/responses"));
        assert_eq!(w_resp.body["prompt_cache_retention"], "24h");
        assert_eq!(w_resp.body["prompt_cache_key"], "a".repeat(64));

        // Explicit wire=chat + prompt_cache_retention: invalid => fails closed (zero hints, telemetry None).
        let bad_chat_cap = CacheCapabilityRecord {
            wire: Some("chat".into()),
            breakpoint_layout: BreakpointLayout::Envelope,
            retention_form: RetentionForm::PromptCacheRetention,
            ..Default::default()
        };
        let p_bad = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Chat)
            .with_cache_capability(bad_chat_cap);
        assert!(p_bad.cache_capability().is_none(), "invalid wire=chat retention record must not attach");
        let w_bad = p_bad.prepare_request(&req, Some(&full_hint), false).unwrap();
        assert_eq!(w_bad.body, build_chat_body("gpt-5", &req));
    }

    #[test]
    fn pc3_f2_provider_effective_wire_single_source_for_lowering_and_telemetry() {
        use crate::config::{resolve, BreakpointLayout, CacheCapabilityRecord, CacheCountersDeclared, CliInput, ConfigFile, Profile, ProviderConfig, RetentionForm};
        use std::collections::BTreeMap;

        let make_cfg = |cap_wire: Option<&str>| {
            let mut profiles = BTreeMap::new();
            profiles.insert(
                "default".into(),
                Profile {
                    provider: Some(ProviderConfig {
                        kind: Some("openai".into()),
                        model: Some("gpt-5".into()),
                        wire: Some("responses".into()),
                        cache_capability: Some(CacheCapabilityRecord {
                            wire: cap_wire.map(str::to_string),
                            cache_key_support: true,
                            breakpoint_layout: BreakpointLayout::Envelope,
                            retention_form: RetentionForm::PromptCacheRetention,
                            counters_declared: CacheCountersDeclared {
                                cache_read: true,
                                cache_write: true,
                            },
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
            ConfigFile {
                version: Some(1),
                profile: None,
                profiles: Some(profiles),
                ..Default::default()
            }
        };

        let req = CompletionRequest {
            messages: vec![
                json!({"role": "system", "content": "sys"}),
                json!({"role": "user", "content": "hi"}),
            ],
            model_id: "gpt-5".into(),
            max_output_tokens: 64,
            deadline_secs: None,
            tools: vec![],
        };
        let hint = CacheHint {
            breakpoints: vec![CacheBreakpoint { position: BreakpointPosition::SystemEnd, ttl_tier: None }],
            affinity_scope: Some("b".repeat(64)),
            retention_tier: Some(CacheTtlTier::Retention24h),
            ..Default::default()
        };
        // Usage with read present, write absent:
        // - If record resolves (declares read+write) => "unmeasured"
        // - If no record resolves => PC-1 presence fallback => "measured"
        let usage_read_only = Usage {
            prompt_tokens: 100,
            completion_tokens: 10,
            reasoning_tokens: None,
            cached_tokens: Some(80),
            cache_read_tokens: Some(80),
            cache_write_tokens: None,
            estimated: false,
            cost_usd: None,
            cost_origin: Some("unknown".into()),
        };

        // (i) config wire=responses, env unset => Responses dispatch, Responses record resolves.
        let r1 = resolve(&CliInput::default(), Some(&make_cfg(Some("responses"))), |_| None).unwrap();
        let p1 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(r1.wire)
            .with_cache_capability_opt(r1.cache_capability.clone());
        let w1 = p1.prepare_request(&req, Some(&hint), false).unwrap();
        assert!(w1.url.ends_with("/responses"));
        assert_eq!(w1.body["prompt_cache_key"], "b".repeat(64));
        assert_eq!(derive_cache_telemetry(&usage_read_only, p1.cache_capability()), "unmeasured");

        // (ii) config wire=responses, env=chat => Chat dispatch, Responses-only record does NOT resolve (zero hints + PC-1 fallback).
        let r2 = resolve(&CliInput::default(), Some(&make_cfg(Some("responses"))), |k| {
            (k == "OPENAI_WIRE_API").then(|| "chat".into())
        })
        .unwrap();
        let p2 = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(r2.wire)
            .with_cache_capability_opt(r2.cache_capability.clone());
        let w2 = p2.prepare_request(&req, Some(&hint), false).unwrap();
        assert!(w2.url.ends_with("/chat/completions"));
        assert_eq!(w2.body, build_chat_body("gpt-5", &req), "mismatched wire must emit zero hints");
        assert!(p2.cache_capability().is_none());
        assert_eq!(derive_cache_telemetry(&usage_read_only, p2.cache_capability()), "measured");

        // (iii) wire=None resolves against effective wire in both env states.
        let r3_chat = resolve(&CliInput::default(), Some(&make_cfg(None)), |k| {
            (k == "OPENAI_WIRE_API").then(|| "chat".into())
        })
        .unwrap();
        let p3_chat = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(r3_chat.wire)
            .with_cache_capability_opt(r3_chat.cache_capability.clone());
        assert!(p3_chat.cache_capability().is_some());
        let w3_chat = p3_chat.prepare_request(&req, Some(&hint), false).unwrap();
        assert!(w3_chat.url.ends_with("/chat/completions"));
        assert!(w3_chat.body.get("prompt_cache_retention").is_none());
        assert_eq!(w3_chat.body["messages"][0]["content"][0]["cache_control"], json!({"type": "ephemeral"}));
        assert_eq!(derive_cache_telemetry(&usage_read_only, p3_chat.cache_capability()), "unmeasured");
    }

    #[test]
    fn pc4_one_shot_aux_suppresses_all_cache_fields_across_wires() {
        use crate::config::{BreakpointLayout, CacheCapabilityRecord, CacheCountersDeclared, RetentionForm};

        struct ConstTok(&'static str);
        impl TokenSource for ConstTok {
            fn access_token(&self) -> Result<String, SiwcError> {
                Ok(self.0.to_string())
            }
        }

        let req = pc2_sample_req();
        let populated_hint = CacheHint {
            breakpoints: vec![
                CacheBreakpoint { position: BreakpointPosition::SystemEnd, ttl_tier: Some(CacheTtlTier::Ephemeral1h) },
                CacheBreakpoint { position: BreakpointPosition::LastMessage, ttl_tier: Some(CacheTtlTier::Ephemeral5m) },
            ],
            affinity_scope: Some("c".repeat(64)),
            retention_tier: Some(CacheTtlTier::Retention24h),
            suppress_cache_writes: false,
            allowed_tools: None,
        };
        let one_shot_hint = populated_hint.clone().suppress_paid_cache_writes_for_one_shot(true);
        assert!(one_shot_hint.suppress_cache_writes);
        assert!(one_shot_hint.breakpoints.is_empty());
        assert!(one_shot_hint.affinity_scope.is_none());
        assert!(one_shot_hint.retention_tier.is_none());

        let full_cap = CacheCapabilityRecord {
            wire: None,
            cache_key_support: true,
            breakpoint_layout: BreakpointLayout::Envelope,
            retention_form: RetentionForm::PromptCacheOptionsTtl,
            affinity_header: Some("x-prompt-affinity".into()),
            counters_declared: CacheCountersDeclared { cache_read: true, cache_write: true },
            ..Default::default()
        };

        // Chat wire: one-shot suppresses breakpoints and TTL even with full capability + default hint.
        let p_chat = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Chat)
            .with_cache_capability(full_cap.clone())
            .with_cache_hint(populated_hint.clone());
        let w_chat = p_chat.prepare_request(&req, Some(&one_shot_hint), false).unwrap();
        assert_eq!(w_chat.body, build_chat_body("gpt-5", &req));
        assert!(!w_chat.body.to_string().contains("cache_control"));
        assert!(w_chat.extra_headers.is_empty());

        // Responses wire: one-shot suppresses prompt_cache_key, retention, options, and affinity header.
        let resp_cap = CacheCapabilityRecord {
            wire: Some("responses".into()),
            cache_key_support: true,
            retention_form: RetentionForm::PromptCacheRetention,
            affinity_header: Some("x-prompt-affinity".into()),
            ..Default::default()
        };
        let p_resp = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(resp_cap)
            .with_cache_hint(populated_hint.clone());
        let w_resp = p_resp.prepare_request(&req, Some(&one_shot_hint), false).unwrap();
        assert_eq!(w_resp.body, build_responses_body("gpt-5", &req.messages, &req.tools, req.max_output_tokens, None));
        assert!(w_resp.body.get("prompt_cache_key").is_none());
        assert!(w_resp.body.get("prompt_cache_retention").is_none());
        assert!(w_resp.body.get("prompt_cache_options").is_none());
        assert!(w_resp.extra_headers.is_empty());

        // SIWC wire: zero cache fields always.
        let p_siwc = OpenAiCompatProvider::from_siwc("http://127.0.0.1:1/v1", "gpt-5.4", Arc::new(ConstTok("tok")))
            .unwrap()
            .with_cache_capability(full_cap);
        let w_siwc = p_siwc.prepare_request(&req, Some(&one_shot_hint), false).unwrap();
        assert_eq!(w_siwc.body, build_siwc_responses_body("gpt-5.4", &req.messages, &req.tools).unwrap());
        assert!(w_siwc.extra_headers.is_empty());
    }

    #[test]
    fn pc4_effort_transition_lowering_per_wire_and_noop_when_undeclared() {
        use crate::config::{CacheCapabilityRecord, EffortTransitionForm};

        struct ConstTok(&'static str);
        impl TokenSource for ConstTok {
            fn access_token(&self) -> Result<String, SiwcError> {
                Ok(self.0.to_string())
            }
        }

        let req = CompletionRequest {
            messages: vec![
                json!({"role": "system", "content": "sys"}),
                json!({"role": "user", "content": "turn 1"}),
                json!({"role": "assistant", "content": "ans 1"}),
                crate::runtime::build_effort_update_message("high"),
                json!({"role": "user", "content": "turn 2"}),
            ],
            model_id: "gpt-5".into(),
            max_output_tokens: 128,
            deadline_secs: None,
            tools: vec![],
        };

        // 1. OpenAI Responses with OpenAiConfigurationUpdate => configuration_update item at index 3.
        let p_resp = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses)
            .with_cache_capability(CacheCapabilityRecord {
                wire: Some("responses".into()),
                effort_transition_form: EffortTransitionForm::OpenAiConfigurationUpdate,
                ..Default::default()
            });
        let w_resp = p_resp.prepare_request(&req, None, false).unwrap();
        let input = w_resp.body["input"].as_array().unwrap();
        assert_eq!(input.len(), 5);
        assert_eq!(
            input[3],
            json!({"type": "configuration_update", "reasoning": {"effort": "high"}})
        );
        assert!(!w_resp.body.to_string().contains(CONFIG_UPDATE_METADATA_KEY));

        // 2. Chat with AnthropicSystemUpdate => mid-conversation system update at index 3.
        let p_anth = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet")
            .with_wire_api(WireApi::Chat)
            .with_cache_capability(CacheCapabilityRecord {
                wire: Some("chat".into()),
                effort_transition_form: EffortTransitionForm::AnthropicSystemUpdate,
                ..Default::default()
            });
        let w_anth = p_anth.prepare_request(&req, None, false).unwrap();
        let msgs_anth = w_anth.body["messages"].as_array().unwrap();
        assert_eq!(msgs_anth.len(), 5);
        assert_eq!(msgs_anth[3]["role"], "system");
        assert!(msgs_anth[3]["content"].as_str().unwrap().contains("high"));
        assert!(msgs_anth[3].get(CONFIG_UPDATE_METADATA_KEY).is_none());

        // 3. Chat with OpenRouterInHistory => in-history user form at index 3.
        let p_or = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "openrouter/model")
            .with_wire_api(WireApi::Chat)
            .with_cache_capability(CacheCapabilityRecord {
                wire: Some("chat".into()),
                effort_transition_form: EffortTransitionForm::OpenRouterInHistory,
                ..Default::default()
            });
        let w_or = p_or.prepare_request(&req, None, false).unwrap();
        let msgs_or = w_or.body["messages"].as_array().unwrap();
        assert_eq!(msgs_or.len(), 5);
        assert_eq!(msgs_or[3]["role"], "user");
        assert!(msgs_or[3]["content"].as_str().unwrap().contains("high"));
        assert!(msgs_or[3].get(CONFIG_UPDATE_METADATA_KEY).is_none());

        // 4. Undeclared (None) on Chat, Responses, and SIWC => no-op (omitted, zero metadata leak).
        let p_chat_none = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Chat);
        let w_chat_none = p_chat_none.prepare_request(&req, None, false).unwrap();
        assert_eq!(w_chat_none.body["messages"].as_array().unwrap().len(), 4);
        assert!(!w_chat_none.body.to_string().contains(CONFIG_UPDATE_METADATA_KEY));

        let p_resp_none = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses);
        let w_resp_none = p_resp_none.prepare_request(&req, None, false).unwrap();
        assert_eq!(w_resp_none.body["input"].as_array().unwrap().len(), 4);
        assert!(!w_resp_none.body.to_string().contains("configuration_update"));

        let p_siwc = OpenAiCompatProvider::from_siwc("http://127.0.0.1:1/v1", "gpt-5.4", Arc::new(ConstTok("tok")))
            .unwrap()
            .with_cache_capability(CacheCapabilityRecord {
                wire: Some("responses".into()),
                effort_transition_form: EffortTransitionForm::OpenAiConfigurationUpdate,
                ..Default::default()
            });
        let w_siwc = p_siwc.prepare_request(&req, None, false).unwrap();
        assert_eq!(w_siwc.body["input"].as_array().unwrap().len(), 4);
        assert!(!w_siwc.body.to_string().contains("configuration_update"));
        assert!(!w_siwc.body.to_string().contains(CONFIG_UPDATE_METADATA_KEY));
    }

    #[test]
    fn pc4_allowed_tools_masking_preserves_full_tool_catalog_on_chat_and_responses() {
        let tools = vec![
            json!({"type": "function", "function": {"name": "read_file", "description": "r", "parameters": {"type": "object"}}}),
            json!({"type": "function", "function": {"name": "write_file", "description": "w", "parameters": {"type": "object"}}}),
            json!({"type": "function", "function": {"name": "run_command", "description": "c", "parameters": {"type": "object"}}}),
        ];
        let req = CompletionRequest {
            messages: vec![
                json!({"role": "system", "content": "sys"}),
                json!({"role": "user", "content": "hi"}),
            ],
            model_id: "gpt-5".into(),
            max_output_tokens: 128,
            deadline_secs: None,
            tools: tools.clone(),
        };
        let mask_hint = CacheHint::default().with_allowed_tools(Some(vec!["read_file".into()]));

        // Chat wire: full 3-tool catalog preserved; tool_choice carries allowed_tools mask.
        let p_chat = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Chat);
        let w_chat = p_chat.prepare_request(&req, Some(&mask_hint), false).unwrap();
        assert_eq!(w_chat.body["tools"], Value::Array(tools.clone()));
        assert_eq!(
            w_chat.body["tool_choice"],
            json!({
                "type": "allowed_tools",
                "allowed_tools": {
                    "mode": "auto",
                    "tools": [{"type": "function", "function": {"name": "read_file"}}]
                }
            })
        );

        // Responses wire: full 3-tool catalog preserved; tool_choice carries allowed_tools mask.
        let p_resp = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "gpt-5")
            .with_wire_api(WireApi::Responses);
        let w_resp = p_resp.prepare_request(&req, Some(&mask_hint), false).unwrap();
        assert_eq!(w_resp.body["tools"].as_array().unwrap().len(), 3);
        assert_eq!(
            w_resp.body["tool_choice"],
            json!({
                "type": "allowed_tools",
                "mode": "auto",
                "tools": [{"type": "function", "name": "read_file"}]
            })
        );

        // Empty mask => tool_choice = "none", full catalog still preserved.
        let empty_mask = CacheHint::default().with_allowed_tools(Some(vec![]));
        let w_chat_none = p_chat.prepare_request(&req, Some(&empty_mask), false).unwrap();
        assert_eq!(w_chat_none.body["tools"].as_array().unwrap().len(), 3);
        assert_eq!(w_chat_none.body["tool_choice"], "none");
        let w_resp_none = p_resp.prepare_request(&req, Some(&empty_mask), false).unwrap();
        assert_eq!(w_resp_none.body["tools"].as_array().unwrap().len(), 3);
        assert_eq!(w_resp_none.body["tool_choice"], "none");
    }

    #[test]
    fn pc4_memory_system_injected_never_marker_selected_on_chat_breakpoints() {
        use crate::config::{BreakpointLayout, CacheCapabilityRecord, RetentionForm};

        let req = CompletionRequest {
            messages: vec![
                json!({"role": "system", "content": "stable system prompt"}),
                json!({"role": "user", "content": "goal"}),
                json!({"role": "assistant", "content": "working"}),
                json!({
                    "role": "system",
                    "content": "Memory update: user prefers concise output",
                    "vb_message_class": MESSAGE_CLASS_SYSTEM_INJECTED,
                }),
            ],
            model_id: "claude-sonnet".into(),
            max_output_tokens: 128,
            deadline_secs: None,
            tools: vec![],
        };
        let hint = CacheHint {
            breakpoints: vec![
                CacheBreakpoint { position: BreakpointPosition::SystemEnd, ttl_tier: Some(CacheTtlTier::Ephemeral1h) },
                CacheBreakpoint { position: BreakpointPosition::LastMessage, ttl_tier: Some(CacheTtlTier::Ephemeral5m) },
            ],
            affinity_scope: None,
            retention_tier: None,
            suppress_cache_writes: false,
            allowed_tools: None,
        };
        let p = OpenAiCompatProvider::new("http://127.0.0.1:1/v1", "k", "claude-sonnet")
            .with_wire_api(WireApi::Chat)
            .with_cache_capability(CacheCapabilityRecord {
                wire: Some("chat".into()),
                breakpoint_layout: BreakpointLayout::Envelope,
                retention_form: RetentionForm::PromptCacheOptionsTtl,
                ..Default::default()
            });
        let wire = p.prepare_request(&req, Some(&hint), false).unwrap();
        let msgs = wire.body["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 4);
        // SystemEnd selects index 0 (stable system), NOT index 3 (system_injected memory update).
        assert_eq!(
            msgs[0]["content"][0]["cache_control"],
            json!({"type": "ephemeral", "ttl": "1h"})
        );
        // LastMessage selects index 2 (assistant), NOT index 3 (system_injected memory update).
        assert_eq!(
            msgs[2]["content"][0]["cache_control"],
            json!({"type": "ephemeral", "ttl": "5m"})
        );
        // Index 3 has ZERO cache_control and ZERO leaked vb_message_class metadata.
        assert_eq!(msgs[3], json!({"role": "system", "content": "Memory update: user prefers concise output"}));
        assert!(!wire.body.to_string().contains(MESSAGE_CLASS_METADATA_KEY));
    }

    #[test]
    fn pace_header_wait_is_bounded_by_deadline_not_the_idle_constant() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        // Regression for the client-wide read timeout: a non-streaming response
        // whose headers arrive after timing::IDLE must still succeed when the
        // request deadline is larger.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            std::thread::sleep(super::timing::IDLE + Duration::from_millis(1500));
            let body = json!({
                "choices": [{"message": {"role": "assistant", "content": "slow headers"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5}
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        });

        let provider = OpenAiCompatProvider::new(&format!("http://{addr}/v1"), "k", "mock-model");
        let req = CompletionRequest {
            messages: vec![json!({"role": "user", "content": "hello"})],
            model_id: "mock-model".into(),
            max_output_tokens: 64,
            deadline_secs: Some(120.0),
            tools: vec![],
        };
        let resp = provider
            .complete(&req, &CancellationToken::new())
            .expect("a header delay past the idle constant but inside the deadline must succeed");
        assert_eq!(resp.text.as_deref(), Some("slow headers"));
        handle.join().unwrap();
    }

    #[test]
    fn transport_error_retry_succeeds_after_connection_drop() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        let handle = std::thread::spawn(move || {
            for attempt in 0..3 {
                let (mut stream, _) = listener.accept().unwrap();
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                if attempt < 2 {
                    // Immediately drop the accepted socket without writing a response,
                    // reproducing a mid-send/stale-keepalive reqwest transport error
                    // (`is_request() == true`, `is_connect() == false`).
                    drop(stream);
                    continue;
                }
                let body = json!({
                    "choices": [{"message": {"role": "assistant", "content": "recovered after drop"}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5}
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
                let _ = stream.flush();
            }
        });

        let provider = OpenAiCompatProvider::new(&format!("http://{addr}/v1"), "k", "mock-model")
            .with_retries(3)
            .with_backoff_base(Duration::from_millis(10));
        let req = CompletionRequest {
            messages: vec![json!({"role": "user", "content": "hello"})],
            model_id: "mock-model".into(),
            max_output_tokens: 64,
            deadline_secs: Some(15.0),
            tools: vec![],
        };
        let cancel = CancellationToken::new();
        let resp = provider
            .complete(&req, &cancel)
            .expect("transient connection drops must be retried until success");
        assert_eq!(resp.text.as_deref(), Some("recovered after drop"));
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        handle.join().unwrap();
    }

    #[test]
    fn transport_error_retry_exhausts_budget_and_honors_no_retry_and_cancel() {
        use std::io::Read;
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};

        // (1) Exhausts bounded retry budget on persistent connection drops (1 initial + 2 retries = 3).
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_bg = Arc::clone(&hits);
            let handle = std::thread::spawn(move || {
                for _ in 0..3 {
                    let (mut stream, _) = listener.accept().unwrap();
                    hits_bg.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf);
                    drop(stream);
                }
            });
            let provider =
                OpenAiCompatProvider::new(&format!("http://{addr}/v1"), "k", "mock-model")
                    .with_retries(2)
                    .with_backoff_base(Duration::from_millis(10));
            let req = CompletionRequest {
                messages: vec![json!({"role": "user", "content": "hello"})],
                model_id: "mock-model".into(),
                max_output_tokens: 64,
                deadline_secs: Some(15.0),
                tools: vec![],
            };
            let err = provider
                .complete(&req, &CancellationToken::new())
                .expect_err("persistent transport drops must exhaust budget");
            assert!(
                matches!(err, ProviderError::Transport(_)),
                "expected ProviderError::Transport, got: {err:?}"
            );
            assert_eq!(hits.load(Ordering::SeqCst), 3);
            handle.join().unwrap();
        }

        // (2) No-retry summary path (`complete_with_cache_hint_no_retry`) never retries on drop.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_bg = Arc::clone(&hits);
            let handle = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                drop(stream);
            });
            let provider =
                OpenAiCompatProvider::new(&format!("http://{addr}/v1"), "k", "mock-model")
                    .with_retries(3)
                    .with_backoff_base(Duration::from_millis(10));
            let req = CompletionRequest {
                messages: vec![json!({"role": "user", "content": "summarize"})],
                model_id: "mock-model".into(),
                max_output_tokens: 64,
                deadline_secs: Some(15.0),
                tools: vec![],
            };
            let err = provider
                .complete_with_cache_hint_no_retry(&req, None, &CancellationToken::new())
                .expect_err("no-retry path must fail on first transport drop");
            assert!(matches!(err, ProviderError::Transport(_)));
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            handle.join().unwrap();
        }

        // (3) Cancellation fired during backoff aborts immediately without another attempt.
        {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_bg = Arc::clone(&hits);
            let cancel = CancellationToken::new();
            let cancel_bg = cancel.clone();
            let handle = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                drop(stream);
                std::thread::sleep(Duration::from_millis(30));
                cancel_bg.cancel();
            });
            let provider =
                OpenAiCompatProvider::new(&format!("http://{addr}/v1"), "k", "mock-model")
                    .with_retries(3)
                    .with_backoff_base(Duration::from_secs(5));
            let req = CompletionRequest {
                messages: vec![json!({"role": "user", "content": "cancel me"})],
                model_id: "mock-model".into(),
                max_output_tokens: 64,
                deadline_secs: Some(15.0),
                tools: vec![],
            };
            let err = provider
                .complete(&req, &cancel)
                .expect_err("cancellation during transport retry backoff must abort");
            assert!(
                matches!(err, ProviderError::Cancelled),
                "expected Cancelled, got: {err:?}"
            );
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            handle.join().unwrap();
        }
    }
}
