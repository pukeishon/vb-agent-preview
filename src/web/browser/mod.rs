//! Host-owned discrete browser capability subsystem (Increment W4 —
//! BASE-DESIGN.md, Correction 01, and frozen A04 specification).
//!
//! Owns the 7 discrete `browser_*` tools, provisional session reservation and
//! pre-admission cleanup (F-1, F-4, F-5, N-1), signed relative `resize_viewport`
//! with bounded 2-attempt CAS verification (F-2, F-3, B-1, N-3..N-5),
//! escalation-only T0–T3 tier gating (R5), synchronous pre-dispatch durable
//! journaling (R1), panic-free timeout re-sampling (F1/B1/RC-1), isolated
//! profile locking, and deterministic owned-vs-attached C6 settlement.

pub mod policy;
pub mod profile;
pub mod qualification;
pub mod session;
pub mod snapshot;
pub mod tiers;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::plugin::{web_plugin::TransportError, LifecycleOutcome, LoadedPlugin};
use crate::tools::ToolResult;
use crate::types::{now_ms, sha256_hex, CancellationToken, ToolCall};
use crate::web::artifacts::ArtifactStore;
use crate::web::citations::CitationRegistry;
use crate::web::guard::{redact_url_for_journal, DnsResolver};
use crate::web::policy::{
    BrowserDownloadPolicy, BrowserInteractionPolicy, BrowserJsEvalPolicy, EgressMode, WebPolicy,
};
use crate::web::{JournalEventSink, WebJournalEvent};

use policy::{
    check_browser_origin, clamp_eval_timeout_ms, clamp_max_nodes, clamp_open_viewport,
    clamp_rpc_timeout_ms, clamp_scroll_delta, clamp_wait_ms, compute_resize_viewport,
    validate_viewport_observation, BrowserCapabilities, EnforcementLabel, ViewportValidationError,
    DEFAULT_OWNED_VIEWPORT_HEIGHT, DEFAULT_OWNED_VIEWPORT_WIDTH, HARD_MAX_VIEWPORT_HEIGHT,
    HARD_MAX_VIEWPORT_WIDTH, MIN_VIEWPORT_HEIGHT, MIN_VIEWPORT_WIDTH,
};
use profile::{
    ensure_named_profile_metadata, resolve_profile_dir, resolve_quarantine_dir,
    validate_upload_file, verify_quarantined_download, BrowserProfileLock,
};
use session::{
    BrowserTabState, CumulativeNetworkCounts, ProvisionalBrowserSpawn, WebBrowserSession,
};
use snapshot::{
    apply_snapshot_spillover, format_untrusted_browser_result, normalize_nodes, BoundSnapshotRefs,
    BrowserSnapshot, SnapshotEnforcement, SnapshotViewport, SNAPSHOT_SCHEMA,
};
use tiers::{
    classify_action_tier, evaluate_tier_policy, ActionKind, BrowserConfirmAnswer,
    BrowserConfirmCallback, BrowserConfirmRequest, InteractionTier, TierDecision,
};

pub const BROWSER_TOOL_NAMES: [&str; 7] = [
    "browser_open",
    "browser_navigate",
    "browser_snapshot",
    "browser_act",
    "browser_screenshot",
    "browser_close",
    "browser_eval",
];

const MAX_EVAL_EXPRESSION_BYTES: usize = 8_192;
const MAX_EVAL_RESULT_BYTES: usize = 65_536;
const MAX_EVAL_TIMEOUT_SCHEMA_MS: u64 = 5_000;

/// Test-only deterministic remaining-wall-ms sampler for Correction 01 §2.1 Steps 1/3/5.
pub type RemainingWallSampler = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Test-only hook invoked strictly after `JournalEventSink::append_durable` returns `Ok(())`
/// for `phase: "attempt"` and strictly before Step 5 `rem_dispatch` / `write_frame`.
pub type AfterAttemptDurableHook = Box<dyn FnMut(&str) + Send>;

pub struct BrowserSubsystem {
    policy: WebPolicy,
    worktree: PathBuf,
    run_id: String,
    secret_envs: Vec<String>,
    plugin_dir: Option<PathBuf>,
    loaded_plugin: Option<LoadedPlugin>,
    sessions: HashMap<String, WebBrowserSession>,
    next_session_seq: u64,
    next_snapshot_seq: u64,
    next_effect_seq: u64,
    next_screenshot_seq: u64,
    confirm_callback: Option<Box<dyn BrowserConfirmCallback>>,
    wall_sampler_override: Option<RemainingWallSampler>,
    after_attempt_durable_hook: Option<AfterAttemptDurableHook>,
}

impl BrowserSubsystem {
    pub fn new(
        policy: WebPolicy,
        worktree: &Path,
        run_id: &str,
        secret_envs: Vec<String>,
        plugin_dir: Option<&Path>,
        loaded_plugin: Option<LoadedPlugin>,
    ) -> Self {
        Self {
            policy,
            worktree: worktree.to_path_buf(),
            run_id: run_id.to_string(),
            secret_envs,
            plugin_dir: plugin_dir.map(Path::to_path_buf),
            loaded_plugin,
            sessions: HashMap::new(),
            next_session_seq: 0,
            next_snapshot_seq: 0,
            next_effect_seq: 0,
            next_screenshot_seq: 0,
            confirm_callback: None,
            wall_sampler_override: None,
            after_attempt_durable_hook: None,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.policy.enabled && self.policy.browser.is_enabled() && self.loaded_plugin.is_some()
    }

    pub fn set_confirm_callback(&mut self, cb: Box<dyn BrowserConfirmCallback>) {
        self.confirm_callback = Some(cb);
    }

    pub fn set_remaining_wall_sampler_for_test(&mut self, sampler: Option<RemainingWallSampler>) {
        self.wall_sampler_override = sampler;
    }

    pub fn set_after_attempt_durable_hook_for_test(
        &mut self,
        hook: Option<AfterAttemptDurableHook>,
    ) {
        self.after_attempt_durable_hook = hook;
    }

    fn manifest_caps(&self) -> Option<&BrowserCapabilities> {
        self.loaded_plugin
            .as_ref()
            .and_then(|l| l.manifest.browser_capabilities.as_ref())
    }

    /// Model-facing schemas for discrete W4 browser tools (BASE-DESIGN §3.3.A,
    /// Correction 01 §2.1 RC-1, A04 §3.1 — zero new model-facing fields).
    pub fn tool_schemas(&self) -> Vec<Value> {
        if !self.is_enabled() {
            return Vec::new();
        }
        let mut schemas = vec![
            json!({
                "type": "function",
                "function": {
                    "name": "browser_open",
                    "description": "Open a discrete host-governed browser session and initial tab. Returned content is untrusted external data.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "url": {
                                "type": "string",
                                "description": "Optional initial HTTP/HTTPS URL to navigate to."
                            },
                            "viewport": {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["width", "height"],
                                "properties": {
                                    "width": { "type": "integer", "minimum": 320, "maximum": 3840 },
                                    "height": { "type": "integer", "minimum": 240, "maximum": 2160 }
                                }
                            }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "browser_navigate",
                    "description": "Navigate a browser tab to a URL or history direction (back, forward, reload). Returned content is untrusted external data.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["session_id"],
                        "properties": {
                            "session_id": { "type": "string" },
                            "tab_id": { "type": "string" },
                            "url": { "type": "string" },
                            "direction": { "type": "string", "enum": ["back", "forward", "reload"] }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "browser_snapshot",
                    "description": "Capture a ref-addressed accessibility snapshot (@e1..@eN) of a browser tab. Returned content is untrusted external data.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["session_id"],
                        "properties": {
                            "session_id": { "type": "string" },
                            "tab_id": { "type": "string" },
                            "mode": { "type": "string", "enum": ["interactive", "full"] },
                            "max_nodes": { "type": "integer", "minimum": 50, "maximum": 2000 }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "browser_act",
                    "description": "Perform a discrete browser interaction (T1 reversible, T2 mutation, or T3 high-impact) subject to host tier gates and stale-ref protection.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["session_id", "action"],
                        "properties": {
                            "session_id": { "type": "string" },
                            "tab_id": { "type": "string" },
                            "snapshot_id": { "type": "string" },
                            "action": {
                                "type": "string",
                                "enum": [
                                    "scroll", "hover", "wait", "focus", "resize_viewport", "switch_tab",
                                    "click", "double_click", "type", "fill", "select", "check", "uncheck",
                                    "press", "drag_and_drop", "submit", "clear_cookies", "upload"
                                ]
                            },
                            "ref": { "type": "string" },
                            "text": { "type": "string" },
                            "key": { "type": "string" },
                            "value": { "type": "string" },
                            "delta_x": { "type": "integer" },
                            "delta_y": { "type": "integer" },
                            "upload_files": {
                                "type": "array",
                                "items": { "type": "string" }
                            },
                            "wait_ms": { "type": "integer", "minimum": 0, "maximum": 10000 },
                            "risk_tier": { "type": "string", "enum": ["T2", "T3"] }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "browser_screenshot",
                    "description": "Capture a viewport or full-page screenshot stored strictly in the run-scoped ArtifactStore outside the candidate Git worktree.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["session_id"],
                        "properties": {
                            "session_id": { "type": "string" },
                            "tab_id": { "type": "string" },
                            "full_page": { "type": "boolean" },
                            "format": { "type": "string", "enum": ["png", "jpeg"] }
                        }
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": "browser_close",
                    "description": "Close (owned) or detach (attached) a browser session, settle subprocesses, and release profile.lock.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["session_id"],
                        "properties": {
                            "session_id": { "type": "string" }
                        }
                    }
                }
            }),
        ];

        // Expose `browser_eval` ONLY when js_eval != disabled AND interaction_policy != read_only
        // AND adapter declares supports_js_eval == true (BASE-DESIGN §3.3.A L277).
        let expose_eval = self.policy.browser.js_eval != BrowserJsEvalPolicy::Disabled
            && self.policy.browser.interaction_policy != BrowserInteractionPolicy::ReadOnly
            && self.manifest_caps().is_some_and(|c| c.supports_js_eval);
        if expose_eval {
            schemas.push(json!({
                "type": "function",
                "function": {
                    "name": "browser_eval",
                    "description": "Evaluate a bounded pure JavaScript expression in the active page context (T2 policy-gated). Returned content is untrusted external data.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["session_id", "expression"],
                        "properties": {
                            "session_id": { "type": "string" },
                            "tab_id": { "type": "string" },
                            "expression": { "type": "string", "maxLength": 8192 },
                            "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 5000 }
                        }
                    }
                }
            }));
        }

        schemas
    }

    /// Deterministically shut down all active browser sessions under one shared
    /// teardown deadline (BASE-DESIGN §3.6.C).
    pub fn shutdown_sessions(
        &mut self,
        deadline: Instant,
    ) -> (Vec<WebJournalEvent>, Vec<LifecycleOutcome>) {
        let cancel = CancellationToken::new();
        let mut keys: Vec<String> = self.sessions.keys().cloned().collect();
        keys.sort();
        let total = keys.len();
        let mut events = Vec::new();
        let mut outcomes = Vec::new();
        for (pos, key) in keys.into_iter().rev().enumerate() {
            let remaining = (total - pos).max(1) as u32;
            let now = Instant::now();
            let slice = deadline.saturating_duration_since(now) / remaining;
            let per_sess_deadline = now + slice;
            if let Some(sess) = self.sessions.get_mut(&key) {
                if !sess.is_terminated() {
                    let (info, evs) =
                        sess.close_gracefully("run_shutdown", per_sess_deadline, &cancel);
                    for payload in evs {
                        events.push(WebJournalEvent { payload });
                    }
                    outcomes.push(info.lifecycle_outcome);
                }
            }
        }
        (events, outcomes)
    }

    fn sample_remaining_wall_ms(&self, run_deadline: Option<Instant>) -> u64 {
        if let Some(ref sampler) = self.wall_sampler_override {
            return sampler();
        }
        match run_deadline {
            Some(dl) => dl.saturating_duration_since(Instant::now()).as_millis() as u64,
            None => u64::MAX,
        }
    }

    fn next_session_id(&mut self) -> String {
        self.next_session_seq += 1;
        format!("bsess_{:02}", self.next_session_seq)
    }

    fn next_snapshot_id(&mut self, epoch: u64) -> String {
        self.next_snapshot_seq += 1;
        format!("snap_{:04}_e{}", self.next_snapshot_seq, epoch)
    }

    fn next_effect_id(&mut self) -> String {
        self.next_effect_seq += 1;
        format!("beff_{:04}", self.next_effect_seq)
    }

    fn egress_enforcement_for(
        &self,
        caps: &BrowserCapabilities,
    ) -> (EnforcementLabel, Vec<String>) {
        egress_enforcement_for_policy(&self.policy, caps)
    }

    /// Execute one of the 7 `browser_*` tools.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_tool(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
        resolver: &dyn DnsResolver,
        citations: &mut CitationRegistry,
        artifacts: &mut ArtifactStore,
        sink: &mut dyn JournalEventSink,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        if !self.is_enabled() {
            return (
                err_result(
                    0.0,
                    "WEB_BROWSER_DISABLED",
                    "WEB_BROWSER_DISABLED: browser capability is not enabled in web.browser.backend",
                ),
                Vec::new(),
            );
        }
        let run_deadline =
            remaining_seconds.map(|s| Instant::now() + Duration::from_secs_f64(s.max(0.0)));

        match call.name.as_str() {
            "browser_open" => self.execute_open(call, cancel, run_deadline, resolver, citations),
            "browser_navigate" => {
                self.execute_navigate(call, cancel, run_deadline, resolver, citations)
            }
            "browser_snapshot" => {
                self.execute_snapshot(call, cancel, run_deadline, resolver, artifacts)
            }
            "browser_act" => {
                self.execute_act(call, cancel, run_deadline, resolver, citations, sink)
            }
            "browser_screenshot" => {
                self.execute_screenshot(call, cancel, run_deadline, resolver, artifacts)
            }
            "browser_eval" => self.execute_eval(call, cancel, run_deadline, resolver, sink),
            "browser_close" => self.execute_close(call, cancel, run_deadline),
            other => (
                err_result(0.0, "ERROR", &format!("TOOL_UNKNOWN: {}", other)),
                Vec::new(),
            ),
        }
    }

    // -----------------------------------------------------------------------
    // 1. browser_open (A04 §3.2.A, F-1, F-4, F-5, N-1, N-4)
    // -----------------------------------------------------------------------
    fn execute_open(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        run_deadline: Option<Instant>,
        resolver: &dyn DnsResolver,
        citations: &mut CitationRegistry,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events: Vec<WebJournalEvent> = Vec::new();

        // Reserve one unique, monotonically allocated provisional session_id (never exposed/reused on failure).
        let provisional_id = self.next_session_id();
        let has_url = call.args.get("url").is_some_and(|v| !v.is_null());
        let tier = if has_url { "T1" } else { "T0" };

        let fail_open = |events: &mut Vec<WebJournalEvent>,
                         tab_id: Option<&str>,
                         outcome: &str,
                         degraded_reasons: &[String],
                         code: &str,
                         msg: &str|
         -> (ToolResult, Vec<WebJournalEvent>) {
            // Exact BASE §3.5 L567 field set with A04 F-4 mandatory JSON nulls!
            events.push(WebJournalEvent {
                payload: failed_open_browser_call_event(
                    &provisional_id,
                    tab_id,
                    tier,
                    outcome,
                    start.elapsed().as_millis() as u64,
                    degraded_reasons,
                ),
            });
            (
                err_result(start.elapsed().as_secs_f64(), code, msg),
                std::mem::take(events),
            )
        };

        // Step 1: Admission deadline gate
        let rem_admission = self.sample_remaining_wall_ms(run_deadline);
        if rem_admission == 0 {
            return fail_open(
                &mut events,
                None,
                "deadline_expired",
                &[],
                "WEB_BROWSER_TIMEOUT",
                "WEB_BROWSER_TIMEOUT: run wall budget exhausted before browser_open",
            );
        }

        // Strict argument validation (additionalProperties: false)
        let Some(args_obj) = call.args.as_object() else {
            return fail_open(
                &mut events,
                None,
                "invalid_args",
                &[],
                "WEB_INVALID_ARGS",
                "WEB_INVALID_ARGS: browser_open arguments must be a JSON object",
            );
        };
        for k in args_obj.keys() {
            if !matches!(k.as_str(), "url" | "viewport") {
                return fail_open(
                    &mut events,
                    None,
                    "invalid_args",
                    &[],
                    "WEB_INVALID_ARGS",
                    &format!("WEB_INVALID_ARGS: unknown browser_open argument {:?}", k),
                );
            }
        }

        // Strict `viewport` validation (A04 §3.2.A.1): key present (including null) must be
        // exact `{width, height}` object with exact integers in 320..=3840 and 240..=2160.
        let explicit_viewport: Option<(u64, u64)> = if let Some(vp_val) = args_obj.get("viewport") {
            match parse_open_viewport_arg(vp_val) {
                Ok((rw, rh)) => Some(clamp_open_viewport(
                    rw,
                    rh,
                    self.policy.browser.max_viewport_width,
                    self.policy.browser.max_viewport_height,
                )),
                Err(msg) => {
                    return fail_open(
                        &mut events,
                        None,
                        "invalid_args",
                        &[],
                        "WEB_INVALID_ARGS",
                        &msg,
                    );
                }
            }
        } else {
            None
        };

        // Optional `url` validation
        let checked_url = if let Some(uval) = args_obj.get("url") {
            let Some(raw_u) = uval.as_str() else {
                return fail_open(
                    &mut events,
                    None,
                    "invalid_args",
                    &[],
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_open.url must be a string",
                );
            };
            match check_browser_origin(&self.policy, raw_u, &self.secret_envs, resolver, false) {
                Ok(c) => Some(c),
                Err(ge) => {
                    events.push(WebJournalEvent {
                        payload: json!({
                            "event": "browser_policy_denied",
                            "session_id": provisional_id,
                            "tool": "browser_open",
                            "tier": tier,
                            "tier_classification_basis": "HOST-ENFORCED:url_admission",
                            "model_declared_risk_tier": Value::Null,
                            "deescalation_ignored": false,
                            "action": "open",
                            "url": redact_url_for_journal(raw_u),
                            "reason": ge.message(),
                            "enforcement": EnforcementLabel::HostEnforced.as_str(),
                        }),
                    });
                    return fail_open(
                        &mut events,
                        None,
                        "policy_denied",
                        &[],
                        ge.code(),
                        ge.message(),
                    );
                }
            }
        } else {
            None
        };

        // Enforce max_open_tabs across currently live sessions
        let open_tabs: usize = self
            .sessions
            .values()
            .filter(|s| !s.is_terminated())
            .map(|s| s.tabs.len())
            .sum();
        if open_tabs >= self.policy.browser.max_open_tabs {
            return fail_open(
                &mut events,
                None,
                "policy_denied",
                &[],
                "WEB_BROWSER_POLICY_DENIED",
                &format!(
                    "WEB_BROWSER_POLICY_DENIED: max_open_tabs ({}) reached",
                    self.policy.browser.max_open_tabs
                ),
            );
        }

        // Re-verify plugin hash drift before spawning (BASE-DESIGN §3.1)
        let loaded = self.loaded_plugin.clone().expect("is_enabled checked");
        let plugin_id = loaded.manifest.id.clone();
        match crate::plugin::load_plugin(&plugin_id, self.plugin_dir.as_deref(), "web_browser") {
            Ok(fresh) => {
                if fresh.manifest_sha256 != loaded.manifest_sha256
                    || fresh.code_sha256 != loaded.code_sha256
                {
                    return fail_open(
                        &mut events,
                        None,
                        "policy_denied",
                        &[],
                        "WEB_POLICY_DENIED",
                        &format!(
                            "WEB_POLICY_DENIED: web_browser plugin {:?} files drifted after config resolution",
                            plugin_id
                        ),
                    );
                }
            }
            Err(e) => {
                return fail_open(
                    &mut events,
                    None,
                    "error",
                    &[],
                    "WEB_POLICY_DENIED",
                    &format!(
                        "WEB_POLICY_DENIED: failed to re-verify web_browser plugin {:?}: {}",
                        plugin_id, e
                    ),
                );
            }
        }

        let ownership = self.policy.browser.ownership().to_string();
        let is_ephemeral = self.policy.browser.is_ephemeral();
        let profile_id = if is_ephemeral {
            format!("ephemeral-{}-{}", self.run_id, provisional_id)
        } else {
            self.policy.browser.effective_profile_id().to_string()
        };
        let backend = self
            .policy
            .browser
            .backend_trimmed()
            .unwrap_or("plugin:unknown")
            .to_string();

        // Resolve profile directory outside worktree and acquire OS-kernel exclusive lock.
        // F-5 negative control: if lock acquisition fails, do NOT release foreign lock or emit plugin_settlement!
        let profile_dir = match resolve_profile_dir(
            &self.worktree,
            self.policy.browser.profile_root.as_deref(),
            &profile_id,
            is_ephemeral,
            &self.run_id,
            &provisional_id,
        ) {
            Ok(d) => d,
            Err(e) => {
                return fail_open(
                    &mut events,
                    None,
                    "profile_error",
                    &[],
                    "WEB_BROWSER_PROFILE_ERROR",
                    &e,
                )
            }
        };

        let mut profile_lock = match BrowserProfileLock::acquire(
            &profile_dir,
            &profile_id,
            &self.run_id,
            &provisional_id,
            &backend,
            &ownership,
            &self.worktree,
        ) {
            Ok(l) => l,
            Err(e) => {
                let code = if e.contains("WEB_BROWSER_PROFILE_LOCKED") {
                    "WEB_BROWSER_PROFILE_LOCKED"
                } else {
                    "WEB_BROWSER_PROFILE_ERROR"
                };
                return fail_open(&mut events, None, "profile_locked", &[], code, &e);
            }
        };

        let stale_lock_recovered = profile_lock.stale_lock_recovered;

        // Named profile engine pinning check (before spawning adapter).
        let manifest_engine = loaded
            .manifest
            .browser_capabilities
            .as_ref()
            .map(|c| c.engine.as_str())
            .unwrap_or("fixture");
        if !is_ephemeral {
            if let Err(e) = ensure_named_profile_metadata(
                &profile_dir,
                &profile_id,
                manifest_engine,
                &self.policy.browser.allowed_origins,
            ) {
                profile_lock.release();
                let code = if e.contains("WEB_BROWSER_PROFILE_ENGINE_MISMATCH") {
                    "WEB_BROWSER_PROFILE_ENGINE_MISMATCH"
                } else {
                    "WEB_BROWSER_PROFILE_ERROR"
                };
                return fail_open(&mut events, None, "profile_error", &[], code, &e);
            }
        }

        let quarantine_dir = if self.policy.browser.downloads == BrowserDownloadPolicy::Quarantine {
            match resolve_quarantine_dir(&self.worktree, &self.run_id) {
                Ok(q) => Some(q),
                Err(e) => {
                    profile_lock.release();
                    if ownership == "owned" && is_ephemeral {
                        let _ = fs::remove_dir_all(&profile_dir);
                    }
                    return fail_open(
                        &mut events,
                        None,
                        "profile_error",
                        &[],
                        "WEB_BROWSER_PROFILE_ERROR",
                        &e,
                    );
                }
            }
        } else {
            None
        };

        // Spawn adapter subprocess (provisional — not yet admitted!).
        let mut provisional = match ProvisionalBrowserSpawn::spawn(
            provisional_id.clone(),
            backend.clone(),
            &loaded,
            &self.secret_envs,
            ownership.clone(),
            is_ephemeral,
            profile_id.clone(),
            profile_dir.clone(),
            profile_lock,
        ) {
            Ok(p) => p,
            Err((e, mut lock)) => {
                lock.release();
                if ownership == "owned" && is_ephemeral {
                    let _ = fs::remove_dir_all(&profile_dir);
                }
                return fail_open(
                    &mut events,
                    None,
                    "spawn_failed",
                    &[],
                    "WEB_BROWSER_ADAPTER_ERROR",
                    &format!("WEB_BROWSER_ADAPTER_ERROR: failed to spawn adapter: {}", e),
                );
            }
        };

        // Record plugin_start for spawned adapter subprocess (enables spawn_count == 1 auditing).
        events.push(WebJournalEvent {
            payload: json!({
                "event": "plugin_start",
                "role": "web_browser",
                "session_id": provisional_id,
                "plugin_id": loaded.manifest.id,
                "version": loaded.manifest.version,
                "manifest_sha256": loaded.manifest_sha256,
                "code_sha256": loaded.code_sha256,
                "stale_lock_recovered": stale_lock_recovered,
            }),
        });

        let rem_handshake = self.sample_remaining_wall_ms(run_deadline);
        if rem_handshake == 0 {
            let disp = provisional.dispose_pre_admission(false, cancel);
            if !disp.settlement_event.is_null() {
                events.push(WebJournalEvent {
                    payload: disp.settlement_event,
                });
            }
            return fail_open(
                &mut events,
                None,
                "deadline_expired",
                &[],
                "WEB_BROWSER_TIMEOUT",
                "WEB_BROWSER_TIMEOUT: deadline expired before init handshake",
            );
        }
        let hs_deadline = Instant::now() + Duration::from_millis(rem_handshake.min(5_000));

        // Perform init handshake + capability consistency check.
        let runtime_caps =
            match provisional.handshake(&self.policy, quarantine_dir.as_ref(), hs_deadline, cancel)
            {
                Ok(caps) => caps,
                Err((code, msg)) => {
                    // If init reply was received and channel is live, dispose_pre_admission sends
                    // one bounded idempotent browser.close before settlement (F-1 / F-5).
                    let channel_live = provisional.initialized;
                    let disp = provisional.dispose_pre_admission(channel_live, cancel);
                    if !disp.settlement_event.is_null() {
                        events.push(WebJournalEvent {
                            payload: disp.settlement_event,
                        });
                    }
                    return fail_open(&mut events, None, "capability_mismatch", &[], &code, &msg);
                }
            };

        // Decision 1 runtime allowlist_only gate
        if self.policy.egress_mode == EgressMode::AllowlistOnly
            && !runtime_caps.has_strict_request_interception()
            && !self.policy.browser.allow_delegated_browser_egress
        {
            let disp = provisional.dispose_pre_admission(true, cancel);
            if !disp.settlement_event.is_null() {
                events.push(WebJournalEvent {
                    payload: disp.settlement_event,
                });
            }
            events.push(WebJournalEvent {
                payload: json!({
                    "event": "browser_policy_denied",
                    "session_id": provisional_id,
                    "tool": "browser_open",
                    "tier": tier,
                    "tier_classification_basis": "HOST-ENFORCED:allowlist_interception",
                    "model_declared_risk_tier": Value::Null,
                    "deescalation_ignored": false,
                    "action": "open",
                    "url": Value::Null,
                    "reason": "allowlist_only_requires_request_interception",
                    "enforcement": EnforcementLabel::HostEnforced.as_str(),
                }),
            });
            return fail_open(
                &mut events,
                None,
                "policy_denied",
                &[],
                "WEB_POLICY_DENIED",
                "WEB_POLICY_DENIED: allowlist_only_requires_request_interception",
            );
        }

        // Compute wire viewport params per A04 §3.2.A.2:
        // - owned: ALWAYS send clamped default 1280x720 or explicit clamped viewport
        // - attached without viewport: OMIT "viewport" (never force resize onto external browser)
        // - attached with explicit viewport: send clamped viewport
        let expected_open_viewport: Option<(u64, u64)> = if ownership == "owned" {
            Some(explicit_viewport.unwrap_or_else(|| {
                clamp_open_viewport(
                    DEFAULT_OWNED_VIEWPORT_WIDTH,
                    DEFAULT_OWNED_VIEWPORT_HEIGHT,
                    self.policy.browser.max_viewport_width,
                    self.policy.browser.max_viewport_height,
                )
            }))
        } else {
            explicit_viewport
        };

        // Step 5: Pre-write deadline re-sample
        let rem_dispatch = self.sample_remaining_wall_ms(run_deadline);
        if rem_dispatch == 0 {
            let disp = provisional.dispose_pre_admission(true, cancel);
            if !disp.settlement_event.is_null() {
                events.push(WebJournalEvent {
                    payload: disp.settlement_event,
                });
            }
            return fail_open(
                &mut events,
                None,
                "deadline_expired",
                &[],
                "WEB_BROWSER_TIMEOUT",
                "WEB_BROWSER_TIMEOUT: deadline expired before browser.open dispatch",
            );
        }
        let rpc_timeout_ms =
            clamp_rpc_timeout_ms(self.policy.browser.action_timeout_ms, rem_dispatch);
        let rpc_deadline = Instant::now() + Duration::from_millis(rpc_timeout_ms);

        let mut open_params = json!({
            "timeout_ms": rpc_timeout_ms,
        });
        if let Some(ref cu) = checked_url {
            open_params["url"] = json!(cu.url);
        }
        if let Some((iw, ih)) = expected_open_viewport {
            open_params["viewport"] = json!({"width": iw, "height": ih});
        }

        let resp = match provisional.exchange_open(open_params, rpc_deadline, cancel) {
            Ok(v) => v,
            Err(te) => {
                let disp = provisional.dispose_pre_admission(false, cancel);
                if !disp.settlement_event.is_null() {
                    events.push(WebJournalEvent {
                        payload: disp.settlement_event,
                    });
                }
                let code = match te {
                    TransportError::Timeout(_) => "WEB_BROWSER_TIMEOUT",
                    TransportError::Cancelled(_) => "WEB_CANCELLED",
                    _ => "WEB_BROWSER_ADAPTER_ERROR",
                };
                return fail_open(
                    &mut events,
                    None,
                    "transport_error",
                    &[],
                    code,
                    te.message(),
                );
            }
        };

        // Adapter returned well-formed `ok: false` on live channel (F-1, F-4, F-5, N-4).
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let err_code = resp
                .pointer("/error/code")
                .and_then(Value::as_str)
                .unwrap_or("adapter_unavailable");
            let err_msg = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("browser.open failed");
            let disp = provisional.dispose_pre_admission(true, cancel);
            if !disp.settlement_event.is_null() {
                events.push(WebJournalEvent {
                    payload: disp.settlement_event,
                });
            }
            if err_code == "viewport_outside_observation_domain" {
                let degraded = vec!["browser:viewport_outside_observation_domain".to_string()];
                return fail_open(
                    &mut events,
                    None,
                    "viewport_invalid",
                    &degraded,
                    "WEB_BROWSER_VIEWPORT_INVALID",
                    &format!(
                        "WEB_BROWSER_VIEWPORT_INVALID (browser:viewport_outside_observation_domain): {}",
                        err_msg
                    ),
                );
            }
            let host_code = map_adapter_error_code(err_code);
            return fail_open(
                &mut events,
                None,
                err_code,
                &[],
                host_code,
                &format!("{}: {} ({})", host_code, err_msg, err_code),
            );
        }

        // Extract `result` and adapter-returned `tab_id` (carried in failed `browser_call` if later checks fail).
        let Some(result_obj) = resp.get("result").and_then(Value::as_object) else {
            let disp = provisional.dispose_pre_admission(true, cancel);
            if !disp.settlement_event.is_null() {
                events.push(WebJournalEvent {
                    payload: disp.settlement_event,
                });
            }
            return fail_open(
                &mut events,
                None,
                "protocol_error",
                &[],
                "WEB_BROWSER_ADAPTER_ERROR",
                "WEB_BROWSER_ADAPTER_ERROR: browser.open response missing result object",
            );
        };

        let adapter_tab_id = result_obj
            .get("tab_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let Some(tab_id) = adapter_tab_id.clone() else {
            let disp = provisional.dispose_pre_admission(true, cancel);
            if !disp.settlement_event.is_null() {
                events.push(WebJournalEvent {
                    payload: disp.settlement_event,
                });
            }
            return fail_open(
                &mut events,
                None,
                "protocol_error",
                &[],
                "WEB_BROWSER_ADAPTER_ERROR",
                "WEB_BROWSER_ADAPTER_ERROR: browser.open response missing result.tab_id",
            );
        };

        // Post-call `final_url` verification (BASE-DESIGN §2 D1 & W3 F3 parity)
        let (final_url, final_origin, final_url_verification, mut degraded_reasons) = match self
            .verify_post_call_final_url(
                result_obj.get("final_url").and_then(Value::as_str),
                checked_url.as_ref().map(|c| c.url.as_str()),
                checked_url.is_none(),
                resolver,
                &loaded.manifest.id,
            ) {
            Ok(v) => v,
            Err((code, msg)) => {
                let disp = provisional.dispose_pre_admission(true, cancel);
                if !disp.settlement_event.is_null() {
                    events.push(WebJournalEvent {
                        payload: disp.settlement_event,
                    });
                }
                return fail_open(&mut events, Some(&tab_id), "policy_denied", &[], code, &msg);
            }
        };

        // Strict `result.viewport` validation (A04 §3.2.A & N-4)
        let (actual_w, actual_h) = match validate_viewport_observation(result_obj.get("viewport")) {
            Ok(dims) => dims,
            Err(ViewportValidationError::OutsideObservationDomain { width, height }) => {
                let disp = provisional.dispose_pre_admission(true, cancel);
                if !disp.settlement_event.is_null() {
                    events.push(WebJournalEvent {
                        payload: disp.settlement_event,
                    });
                }
                let degraded = vec!["browser:viewport_outside_observation_domain".to_string()];
                return fail_open(
                    &mut events,
                    Some(&tab_id),
                    "viewport_invalid",
                    &degraded,
                    "WEB_BROWSER_VIEWPORT_INVALID",
                    &format!(
                        "WEB_BROWSER_VIEWPORT_INVALID (browser:viewport_outside_observation_domain): browser.open returned out-of-domain viewport {}x{}",
                        width, height
                    ),
                );
            }
            Err(ViewportValidationError::Malformed(reason)) => {
                let disp = provisional.dispose_pre_admission(true, cancel);
                if !disp.settlement_event.is_null() {
                    events.push(WebJournalEvent {
                        payload: disp.settlement_event,
                    });
                }
                return fail_open(
                    &mut events,
                    Some(&tab_id),
                    "viewport_invalid",
                    &[],
                    "WEB_BROWSER_VIEWPORT_INVALID",
                    &format!(
                        "WEB_BROWSER_VIEWPORT_INVALID: browser.open returned malformed viewport: {}",
                        reason
                    ),
                );
            }
        };

        // Check expected viewport match (owned mode OR attached-with-explicit-viewport, N-1)
        if let Some((exp_w, exp_h)) = expected_open_viewport {
            if (actual_w, actual_h) != (exp_w, exp_h) {
                let disp = provisional.dispose_pre_admission(true, cancel);
                if !disp.settlement_event.is_null() {
                    events.push(WebJournalEvent {
                        payload: disp.settlement_event,
                    });
                }
                return fail_open(
                    &mut events,
                    Some(&tab_id),
                    "viewport_mismatch",
                    &[],
                    "WEB_BROWSER_VIEWPORT_MISMATCH",
                    &format!(
                        "WEB_BROWSER_VIEWPORT_MISMATCH: expected initial viewport {}x{}, adapter reported {}x{}",
                        exp_w, exp_h, actual_w, actual_h
                    ),
                );
            }
        } else if actual_w < MIN_VIEWPORT_WIDTH
            || actual_w > self.policy.browser.max_viewport_width
            || actual_h < MIN_VIEWPORT_HEIGHT
            || actual_h > self.policy.browser.max_viewport_height
        {
            // Attached mode without explicit viewport: accept honestly unclamped and tag degraded_reasons!
            degraded_reasons.push("browser:viewport_outside_policy_bounds".to_string());
        }

        // Everything validated -> ADMIT session under exact reserved provisional_id!
        let (egress_enforcement, egress_degraded) = self.egress_enforcement_for(&runtime_caps);
        for d in egress_degraded {
            if !degraded_reasons.contains(&d) {
                degraded_reasons.push(d);
            }
        }
        if self.policy.browser.downloads == BrowserDownloadPolicy::Deny
            && !runtime_caps.supports_download_control
        {
            degraded_reasons.push("browser:download_control_delegated".to_string());
        }

        let mut cumulative = CumulativeNetworkCounts::new(runtime_caps.supports_network_telemetry);
        let (req_delta, blk_delta) =
            cumulative.fold_summary(result_obj.get("network_events_summary"));

        let title = result_obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let navigation_epoch = result_obj
            .get("navigation_epoch")
            .and_then(Value::as_u64)
            .unwrap_or(1);

        let ref_id = if final_url != "about:blank" {
            let cit = citations.register(
                checked_url
                    .as_ref()
                    .map(|c| c.url.as_str())
                    .unwrap_or(&final_url),
                &final_url,
                if title.is_empty() {
                    None
                } else {
                    Some(title.clone())
                },
                &backend,
                None,
            );
            Some(cit.ref_id)
        } else {
            None
        };

        let initial_tab = BrowserTabState {
            tab_id: tab_id.clone(),
            url: final_url.clone(),
            origin: final_origin.clone(),
            title,
            navigation_epoch,
            final_url_verification: final_url_verification.clone(),
            observed_viewport: Some((actual_w, actual_h)),
            latest_refs: None,
        };

        let counts_json = cumulative.to_json();
        let admitted = provisional.into_admitted(egress_enforcement, initial_tab, cumulative);

        // Emit browser_risk_acceptance_recorded if configured
        if let Some(ref ra) = self.policy.browser.risk_acceptance {
            events.push(WebJournalEvent {
                payload: json!({
                    "event": "browser_risk_acceptance_recorded",
                    "operator_id": ra.operator_id,
                    "reason": ra.reason,
                    "accepted_tiers": ra.accepted_tiers,
                    "profile_id": ra.profile_id,
                    "allowed_origins": ra.allowed_origins,
                    "expires_at_utc": ra.expires_at_utc,
                    "acceptance_sha256": ra.sha256(),
                }),
            });
        }

        let profile_kind = if is_ephemeral { "ephemeral" } else { "named" };
        // Emit browser_session_start strictly on admission (BASE-DESIGN §3.5 L565)
        events.push(WebJournalEvent {
            payload: json!({
                "event": "browser_session_start",
                "session_id": admitted.session_id,
                "backend": admitted.backend,
                "version": admitted.loaded.manifest.version,
                "manifest_sha256": admitted.loaded.manifest_sha256,
                "code_sha256": admitted.loaded.code_sha256,
                "ownership": admitted.ownership,
                "profile_id": admitted.profile_id,
                "profile_kind": profile_kind,
                "allowed_origins": self.policy.browser.allowed_origins,
                "capabilities": admitted.capabilities,
                "egress_enforcement": egress_enforcement.as_str(),
                "degraded_reasons": degraded_reasons,
                "stale_lock_recovered": stale_lock_recovered,
            }),
        });

        events.push(WebJournalEvent {
            payload: json!({
                "event": "browser_call",
                "session_id": admitted.session_id,
                "tab_id": tab_id,
                "tool": "browser_open",
                "tier": tier,
                "origin": final_origin,
                "url": if final_url == "about:blank" { json!("about:blank") } else { json!(redact_url_for_journal(&final_url)) },
                "final_url_verification": final_url_verification,
                "outcome": "ok",
                "latency_ms": start.elapsed().as_millis() as u64,
                "network_requests_delta": req_delta,
                "blocked_requests_delta": blk_delta,
                "degraded_reasons": degraded_reasons,
            }),
        });

        let payload = json!({
            "session_id": admitted.session_id,
            "backend": admitted.backend,
            "ownership": admitted.ownership,
            "profile_id": admitted.profile_id,
            "profile_kind": profile_kind,
            "tab_id": tab_id,
            "url": final_url,
            "final_url_verification": final_url_verification,
            "origin": final_origin,
            "viewport": {"width": actual_w, "height": actual_h},
            "ref_id": ref_id,
            "enforcement": {
                "url_admission": EnforcementLabel::HostEnforced.as_str(),
                "egress_enforcement": egress_enforcement.as_str(),
            },
            "egress_enforcement": egress_enforcement.as_str(),
            "degraded_reasons": degraded_reasons,
            "network_counts": counts_json,
        });

        self.sessions.insert(provisional_id, admitted);
        (
            ok_result(
                start.elapsed().as_secs_f64(),
                format_untrusted_browser_result("browser_open", &payload),
            ),
            events,
        )
    }

    // -----------------------------------------------------------------------
    // 2. browser_navigate
    // -----------------------------------------------------------------------
    fn execute_navigate(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        run_deadline: Option<Instant>,
        resolver: &dyn DnsResolver,
        citations: &mut CitationRegistry,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events = Vec::new();

        if self.sample_remaining_wall_ms(run_deadline) == 0 {
            let sid = call
                .args
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    sid,
                    None,
                    "browser_navigate",
                    "T1",
                    None,
                    None,
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: run wall budget exhausted before browser_navigate",
                ),
                events,
            );
        }

        let Some(args_obj) = call.args.as_object() else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_navigate arguments must be an object",
                ),
                events,
            );
        };
        for k in args_obj.keys() {
            if !matches!(k.as_str(), "session_id" | "tab_id" | "url" | "direction") {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_INVALID_ARGS",
                        &format!("WEB_INVALID_ARGS: unknown argument {:?}", k),
                    ),
                    events,
                );
            }
        }
        let Some(session_id) = args_obj.get("session_id").and_then(Value::as_str) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_navigate requires session_id",
                ),
                events,
            );
        };

        // R4 terminal session check before dispatch
        let Some(sess) = self.sessions.get_mut(session_id) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    &format!("WEB_INVALID_ARGS: unknown session_id {:?}", session_id),
                ),
                events,
            );
        };
        if let Err((tinfo, tevs)) = sess.check_liveness_or_terminate(cancel) {
            for payload in tevs {
                events.push(WebJournalEvent { payload });
            }
            events.push(WebJournalEvent {
                payload: terminated_browser_call_event(
                    session_id,
                    "browser_navigate",
                    "T1",
                    start.elapsed().as_millis() as u64,
                    &tinfo,
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_SESSION_TERMINATED",
                    "WEB_BROWSER_SESSION_TERMINATED: browser session is permanently terminated",
                ),
                events,
            );
        }

        let req_url = args_obj.get("url").and_then(Value::as_str);
        let direction = args_obj.get("direction").and_then(Value::as_str);
        if req_url.is_some() == direction.is_some() {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_navigate requires exactly one of url or direction",
                ),
                events,
            );
        }
        if let Some(d) = direction {
            if !matches!(d, "back" | "forward" | "reload") {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_INVALID_ARGS",
                        &format!("WEB_INVALID_ARGS: invalid direction {:?}", d),
                    ),
                    events,
                );
            }
        }

        let tab_id = match sess.resolve_tab_id(args_obj.get("tab_id").and_then(Value::as_str)) {
            Ok(t) => t,
            Err(e) => {
                return (
                    err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", &e),
                    events,
                )
            }
        };
        let plugin_id = sess.loaded.manifest.id.clone();
        let backend = sess.backend.clone();
        let egress_enforcement = sess.egress_enforcement;
        let base_degraded = egress_enforcement_for_policy(&self.policy, &sess.capabilities).1;

        let checked_url = if let Some(raw_u) = req_url {
            match check_browser_origin(&self.policy, raw_u, &self.secret_envs, resolver, false) {
                Ok(c) => Some(c),
                Err(ge) => {
                    events.push(WebJournalEvent {
                        payload: json!({
                            "event": "browser_policy_denied",
                            "session_id": session_id,
                            "tool": "browser_navigate",
                            "tier": "T1",
                            "tier_classification_basis": "HOST-ENFORCED:url_admission",
                            "model_declared_risk_tier": Value::Null,
                            "deescalation_ignored": false,
                            "action": "navigate",
                            "url": redact_url_for_journal(raw_u),
                            "reason": ge.message(),
                            "enforcement": EnforcementLabel::HostEnforced.as_str(),
                        }),
                    });
                    events.push(WebJournalEvent {
                        payload: simple_browser_call_event(
                            session_id,
                            Some(&tab_id),
                            "browser_navigate",
                            "T1",
                            None,
                            Some(&redact_url_for_journal(raw_u)),
                            None,
                            "policy_denied",
                            start.elapsed().as_millis() as u64,
                            None,
                            None,
                            &[],
                        ),
                    });
                    return (
                        err_result(start.elapsed().as_secs_f64(), ge.code(), ge.message()),
                        events,
                    );
                }
            }
        } else {
            None
        };

        let rem_dispatch = self.sample_remaining_wall_ms(run_deadline);
        if rem_dispatch == 0 {
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_navigate",
                    "T1",
                    None,
                    None,
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired before dispatch",
                ),
                events,
            );
        }
        let rpc_timeout_ms =
            clamp_rpc_timeout_ms(self.policy.browser.action_timeout_ms, rem_dispatch);
        let rpc_deadline = Instant::now() + Duration::from_millis(rpc_timeout_ms);

        let mut params = json!({
            "tab_id": tab_id,
            "timeout_ms": rpc_timeout_ms,
        });
        if let Some(ref cu) = checked_url {
            params["url"] = json!(cu.url);
        }
        if let Some(d) = direction {
            params["direction"] = json!(d);
        }

        let sess = self.sessions.get_mut(session_id).unwrap();
        let resp = match sess.exchange("browser.navigate", params, rpc_deadline, cancel, None) {
            Ok(v) => v,
            Err((te, _tinfo, tevs)) => {
                for payload in tevs {
                    events.push(WebJournalEvent { payload });
                }
                let code = transport_error_to_host_code(&te);
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(&tab_id),
                        "browser_navigate",
                        "T1",
                        None,
                        None,
                        None,
                        te.termination_reason(),
                        start.elapsed().as_millis() as u64,
                        None,
                        None,
                        &[],
                    ),
                });
                return (
                    err_result(start.elapsed().as_secs_f64(), code, te.message()),
                    events,
                );
            }
        };

        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let (req_d, blk_d) = sess
                .cumulative_network
                .fold_summary(resp.pointer("/error/network_events_summary"));
            let ecode = resp
                .pointer("/error/code")
                .and_then(Value::as_str)
                .unwrap_or("navigation_failed");
            let emsg = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("navigation failed");
            let host_code = map_adapter_error_code(ecode);
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_navigate",
                    "T1",
                    None,
                    None,
                    None,
                    ecode,
                    start.elapsed().as_millis() as u64,
                    req_d,
                    blk_d,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    host_code,
                    &format!("{}: {}", host_code, emsg),
                ),
                events,
            );
        }

        let Some(result_obj) = resp.get("result").and_then(Value::as_object) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_ADAPTER_ERROR",
                    "WEB_BROWSER_ADAPTER_ERROR: browser.navigate missing result object",
                ),
                events,
            );
        };
        let (req_d, blk_d) = sess
            .cumulative_network
            .fold_summary(result_obj.get("network_events_summary"));
        let counts_json = sess.cumulative_network.to_json();

        let (final_url, final_origin, final_url_verification, mut degraded_reasons) = match self
            .verify_post_call_final_url(
                result_obj.get("final_url").and_then(Value::as_str),
                checked_url.as_ref().map(|c| c.url.as_str()),
                false,
                resolver,
                &plugin_id,
            ) {
            Ok(v) => v,
            Err((code, msg)) => {
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(&tab_id),
                        "browser_navigate",
                        "T1",
                        None,
                        None,
                        Some("unverifiable"),
                        "policy_denied",
                        start.elapsed().as_millis() as u64,
                        req_d,
                        blk_d,
                        &[],
                    ),
                });
                return (
                    err_result(start.elapsed().as_secs_f64(), code, &msg),
                    events,
                );
            }
        };
        for d in base_degraded {
            if !degraded_reasons.contains(&d) {
                degraded_reasons.push(d);
            }
        }

        let title = result_obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let status_code = result_obj.get("status_code").and_then(Value::as_u64);
        let sess = self.sessions.get_mut(session_id).unwrap();
        let tab = sess.tabs.get_mut(&tab_id).unwrap();
        let new_epoch = result_obj
            .get("navigation_epoch")
            .and_then(Value::as_u64)
            .unwrap_or(tab.navigation_epoch + 1)
            .max(tab.navigation_epoch + 1);
        tab.url = final_url.clone();
        tab.origin = final_origin.clone();
        tab.title = title.clone();
        tab.navigation_epoch = new_epoch;
        tab.final_url_verification = final_url_verification.clone();
        // Navigation invalidates previous snapshot refs (stale-ref protection)!
        tab.latest_refs = None;

        let requested_url_str = checked_url
            .as_ref()
            .map(|c| c.url.clone())
            .unwrap_or_else(|| final_url.clone());
        let cit = citations.register(
            &requested_url_str,
            &final_url,
            if title.is_empty() {
                None
            } else {
                Some(title.clone())
            },
            &backend,
            None,
        );

        events.push(WebJournalEvent {
            payload: simple_browser_call_event(
                session_id,
                Some(&tab_id),
                "browser_navigate",
                "T1",
                final_origin.as_deref(),
                Some(&redact_url_for_journal(&final_url)),
                Some(&final_url_verification),
                "ok",
                start.elapsed().as_millis() as u64,
                req_d,
                blk_d,
                &degraded_reasons,
            ),
        });

        let payload = json!({
            "session_id": session_id,
            "tab_id": tab_id,
            "requested_url": requested_url_str,
            "final_url": final_url,
            "final_url_verification": final_url_verification,
            "status_code": status_code,
            "title": title,
            "origin": final_origin,
            "navigation_epoch": new_epoch,
            "ref_id": cit.ref_id,
            "enforcement": {
                "url_admission": EnforcementLabel::HostEnforced.as_str(),
                "egress_enforcement": egress_enforcement.as_str(),
            },
            "egress_enforcement": egress_enforcement.as_str(),
            "degraded_reasons": degraded_reasons,
            "network_counts": counts_json,
        });

        (
            ok_result(
                start.elapsed().as_secs_f64(),
                format_untrusted_browser_result("browser_navigate", &payload),
            ),
            events,
        )
    }

    // -----------------------------------------------------------------------
    // 3. browser_snapshot (A04 §3.2.B, N-4, R5 node clamping)
    // -----------------------------------------------------------------------
    fn execute_snapshot(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        run_deadline: Option<Instant>,
        resolver: &dyn DnsResolver,
        artifacts: &mut ArtifactStore,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events = Vec::new();

        if self.sample_remaining_wall_ms(run_deadline) == 0 {
            let sid = call
                .args
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    sid,
                    None,
                    "browser_snapshot",
                    "T0",
                    None,
                    None,
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired before browser_snapshot",
                ),
                events,
            );
        }

        let Some(args_obj) = call.args.as_object() else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_snapshot arguments must be an object",
                ),
                events,
            );
        };
        for k in args_obj.keys() {
            if !matches!(k.as_str(), "session_id" | "tab_id" | "mode" | "max_nodes") {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_INVALID_ARGS",
                        &format!("WEB_INVALID_ARGS: unknown argument {:?}", k),
                    ),
                    events,
                );
            }
        }
        let Some(session_id) = args_obj.get("session_id").and_then(Value::as_str) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_snapshot requires session_id",
                ),
                events,
            );
        };
        let mode = match args_obj.get("mode") {
            None => "interactive",
            Some(v) => match v.as_str() {
                Some("interactive") => "interactive",
                Some("full") => "full",
                _ => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: mode must be \"interactive\" or \"full\"",
                        ),
                        events,
                    );
                }
            },
        };
        let requested_max_nodes = match args_obj.get("max_nodes") {
            None => None,
            Some(v) => match v.as_u64() {
                Some(n) if (50..=2_000).contains(&n) => Some(n as usize),
                _ => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: max_nodes must be an integer in 50..=2000",
                        ),
                        events,
                    );
                }
            },
        };
        let effective_max_nodes =
            clamp_max_nodes(requested_max_nodes, self.policy.browser.max_snapshot_nodes);

        let Some(sess) = self.sessions.get_mut(session_id) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    &format!("WEB_INVALID_ARGS: unknown session_id {:?}", session_id),
                ),
                events,
            );
        };
        if let Err((tinfo, tevs)) = sess.check_liveness_or_terminate(cancel) {
            for payload in tevs {
                events.push(WebJournalEvent { payload });
            }
            events.push(WebJournalEvent {
                payload: terminated_browser_call_event(
                    session_id,
                    "browser_snapshot",
                    "T0",
                    start.elapsed().as_millis() as u64,
                    &tinfo,
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_SESSION_TERMINATED",
                    "WEB_BROWSER_SESSION_TERMINATED: browser session is permanently terminated",
                ),
                events,
            );
        }

        let tab_id = match sess.resolve_tab_id(args_obj.get("tab_id").and_then(Value::as_str)) {
            Ok(t) => t,
            Err(e) => {
                return (
                    err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", &e),
                    events,
                )
            }
        };
        let plugin_id = sess.loaded.manifest.id.clone();
        let egress_enforcement = sess.egress_enforcement;
        let base_degraded = egress_enforcement_for_policy(&self.policy, &sess.capabilities).1;
        let prior_url = sess
            .tabs
            .get(&tab_id)
            .map(|t| t.url.clone())
            .unwrap_or_else(|| "about:blank".into());

        let rem_dispatch = self.sample_remaining_wall_ms(run_deadline);
        if rem_dispatch == 0 {
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_snapshot",
                    "T0",
                    None,
                    None,
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired before dispatch",
                ),
                events,
            );
        }
        let rpc_timeout_ms =
            clamp_rpc_timeout_ms(self.policy.browser.action_timeout_ms, rem_dispatch);
        let rpc_deadline = Instant::now() + Duration::from_millis(rpc_timeout_ms);

        let params = json!({
            "tab_id": tab_id,
            "mode": mode,
            "max_nodes": effective_max_nodes,
            "timeout_ms": rpc_timeout_ms,
        });

        let sess = self.sessions.get_mut(session_id).unwrap();
        let resp = match sess.exchange("browser.snapshot", params, rpc_deadline, cancel, None) {
            Ok(v) => v,
            Err((te, _tinfo, tevs)) => {
                for payload in tevs {
                    events.push(WebJournalEvent { payload });
                }
                let code = transport_error_to_host_code(&te);
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(&tab_id),
                        "browser_snapshot",
                        "T0",
                        None,
                        None,
                        None,
                        te.termination_reason(),
                        start.elapsed().as_millis() as u64,
                        None,
                        None,
                        &[],
                    ),
                });
                return (
                    err_result(start.elapsed().as_secs_f64(), code, te.message()),
                    events,
                );
            }
        };

        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let (req_d, blk_d) = sess
                .cumulative_network
                .fold_summary(resp.pointer("/error/network_events_summary"));
            let ecode = resp
                .pointer("/error/code")
                .and_then(Value::as_str)
                .unwrap_or("adapter_unavailable");
            let emsg = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("snapshot failed");
            if ecode == "viewport_outside_observation_domain" {
                if let Some(tab) = sess.tabs.get_mut(&tab_id) {
                    tab.observed_viewport = None;
                }
                let degraded = vec!["browser:viewport_outside_observation_domain".to_string()];
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(&tab_id),
                        "browser_snapshot",
                        "T0",
                        None,
                        None,
                        None,
                        "viewport_invalid",
                        start.elapsed().as_millis() as u64,
                        req_d,
                        blk_d,
                        &degraded,
                    ),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_VIEWPORT_INVALID",
                        &format!(
                            "WEB_BROWSER_VIEWPORT_INVALID (browser:viewport_outside_observation_domain): {}",
                            emsg
                        ),
                    ),
                    events,
                );
            }
            let host_code = map_adapter_error_code(ecode);
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_snapshot",
                    "T0",
                    None,
                    None,
                    None,
                    ecode,
                    start.elapsed().as_millis() as u64,
                    req_d,
                    blk_d,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    host_code,
                    &format!("{}: {}", host_code, emsg),
                ),
                events,
            );
        }

        let Some(result_obj) = resp.get("result").and_then(Value::as_object) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_ADAPTER_ERROR",
                    "WEB_BROWSER_ADAPTER_ERROR: browser.snapshot missing result",
                ),
                events,
            );
        };
        let (req_d, blk_d) = sess
            .cumulative_network
            .fold_summary(result_obj.get("network_events_summary"));

        // Strict `result.viewport` validation (A04 §3.2.B & N-4)
        let (actual_w, actual_h) = match validate_viewport_observation(result_obj.get("viewport")) {
            Ok(dims) => dims,
            Err(ViewportValidationError::OutsideObservationDomain { width, height }) => {
                if let Some(tab) = sess.tabs.get_mut(&tab_id) {
                    tab.observed_viewport = None;
                }
                let degraded = vec!["browser:viewport_outside_observation_domain".to_string()];
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(&tab_id),
                        "browser_snapshot",
                        "T0",
                        None,
                        None,
                        None,
                        "viewport_invalid",
                        start.elapsed().as_millis() as u64,
                        req_d,
                        blk_d,
                        &degraded,
                    ),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_VIEWPORT_INVALID",
                        &format!(
                            "WEB_BROWSER_VIEWPORT_INVALID (browser:viewport_outside_observation_domain): browser.snapshot reported out-of-domain viewport {}x{}",
                            width, height
                        ),
                    ),
                    events,
                );
            }
            Err(ViewportValidationError::Malformed(reason)) => {
                if let Some(tab) = sess.tabs.get_mut(&tab_id) {
                    tab.observed_viewport = None;
                }
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(&tab_id),
                        "browser_snapshot",
                        "T0",
                        None,
                        None,
                        None,
                        "viewport_invalid",
                        start.elapsed().as_millis() as u64,
                        req_d,
                        blk_d,
                        &[],
                    ),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_VIEWPORT_INVALID",
                        &format!(
                            "WEB_BROWSER_VIEWPORT_INVALID: browser.snapshot reported malformed viewport: {}",
                            reason
                        ),
                    ),
                    events,
                );
            }
        };

        // Post-call `final_url` verification
        let allow_blank = prior_url == "about:blank";
        let (final_url, final_origin, final_url_verification, mut degraded_reasons) = match self
            .verify_post_call_final_url(
                result_obj.get("final_url").and_then(Value::as_str),
                Some(&prior_url),
                allow_blank,
                resolver,
                &plugin_id,
            ) {
            Ok(v) => v,
            Err((code, msg)) => {
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(&tab_id),
                        "browser_snapshot",
                        "T0",
                        None,
                        None,
                        Some("unverifiable"),
                        "policy_denied",
                        start.elapsed().as_millis() as u64,
                        req_d,
                        blk_d,
                        &[],
                    ),
                });
                return (
                    err_result(start.elapsed().as_secs_f64(), code, &msg),
                    events,
                );
            }
        };
        for d in base_degraded {
            if !degraded_reasons.contains(&d) {
                degraded_reasons.push(d);
            }
        }
        if actual_w < MIN_VIEWPORT_WIDTH
            || actual_w > self.policy.browser.max_viewport_width
            || actual_h < MIN_VIEWPORT_HEIGHT
            || actual_h > self.policy.browser.max_viewport_height
        {
            degraded_reasons.push("browser:viewport_outside_policy_bounds".to_string());
        }

        let raw_nodes = result_obj
            .get("nodes")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let adapter_truncated = result_obj
            .get("truncated")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let (nodes, truncated) = normalize_nodes(
            raw_nodes,
            effective_max_nodes,
            adapter_truncated,
            &final_url,
            &self.secret_envs,
        );

        let title = result_obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let epoch = result_obj
            .get("navigation_epoch")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| {
                self.sessions
                    .get(session_id)
                    .and_then(|s| s.tabs.get(&tab_id))
                    .map(|t| t.navigation_epoch)
                    .unwrap_or(1)
            });
        let snapshot_id = self.next_snapshot_id(epoch);

        let mut snap = BrowserSnapshot {
            schema: SNAPSHOT_SCHEMA.to_string(),
            snapshot_id: snapshot_id.clone(),
            session_id: session_id.to_string(),
            tab_id: tab_id.clone(),
            navigation_epoch: epoch,
            url: final_url.clone(),
            final_url_verification: final_url_verification.clone(),
            origin: final_origin.clone(),
            title: title.clone(),
            viewport: SnapshotViewport {
                width: actual_w,
                height: actual_h,
            },
            mode: mode.to_string(),
            truncated,
            artifact_id: None,
            node_count: nodes.len(),
            nodes,
            enforcement: SnapshotEnforcement {
                url_admission: EnforcementLabel::HostEnforced,
                subresource_egress: egress_enforcement,
                t3_classification: EnforcementLabel::Partial,
            },
            degraded_reasons: degraded_reasons.clone(),
        };

        // Store full normalized ref table BEFORE spillover head-truncation so all admitted
        // `@e1..@eN` refs in the snapshot remain resolvable!
        let bound_refs = BoundSnapshotRefs::from_snapshot(&snap);

        if let Err(e) = apply_snapshot_spillover(
            &mut snap,
            self.policy.default_char_limit,
            artifacts,
            &snapshot_id,
        ) {
            return (
                err_result(start.elapsed().as_secs_f64(), "WEB_ARTIFACT_ERROR", &e),
                events,
            );
        }

        let sess = self.sessions.get_mut(session_id).unwrap();
        if let Some(tab) = sess.tabs.get_mut(&tab_id) {
            tab.url = final_url.clone();
            tab.origin = final_origin.clone();
            tab.title = title;
            tab.navigation_epoch = epoch;
            tab.final_url_verification = final_url_verification.clone();
            tab.observed_viewport = Some((actual_w, actual_h));
            tab.latest_refs = Some(bound_refs);
        }

        events.push(WebJournalEvent {
            payload: simple_browser_call_event(
                session_id,
                Some(&tab_id),
                "browser_snapshot",
                "T0",
                final_origin.as_deref(),
                Some(&if final_url == "about:blank" {
                    "about:blank".into()
                } else {
                    redact_url_for_journal(&final_url)
                }),
                Some(&final_url_verification),
                "ok",
                start.elapsed().as_millis() as u64,
                req_d,
                blk_d,
                &degraded_reasons,
            ),
        });

        let payload = serde_json::to_value(&snap).unwrap_or_else(|_| json!({}));
        (
            ok_result(
                start.elapsed().as_secs_f64(),
                format_untrusted_browser_result("browser_snapshot", &payload),
            ),
            events,
        )
    }

    // -----------------------------------------------------------------------
    // 4. browser_act (T1/T2/T3 + resize_viewport A04 CAS + R1 + R5 + F1/B1)
    // -----------------------------------------------------------------------
    #[allow(clippy::too_many_arguments)]
    fn execute_act(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        run_deadline: Option<Instant>,
        resolver: &dyn DnsResolver,
        _citations: &mut CitationRegistry,
        sink: &mut dyn JournalEventSink,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events = Vec::new();

        // Step 1: Admission deadline gate (Sample 1)
        if self.sample_remaining_wall_ms(run_deadline) == 0 {
            let sid = call
                .args
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    sid,
                    None,
                    "browser_act",
                    "T1",
                    None,
                    None,
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: run wall budget exhausted before browser_act",
                ),
                events,
            );
        }

        let Some(args_obj) = call.args.as_object() else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_act arguments must be a JSON object",
                ),
                events,
            );
        };
        for k in args_obj.keys() {
            if !matches!(
                k.as_str(),
                "session_id"
                    | "tab_id"
                    | "snapshot_id"
                    | "action"
                    | "ref"
                    | "text"
                    | "key"
                    | "value"
                    | "delta_x"
                    | "delta_y"
                    | "upload_files"
                    | "wait_ms"
                    | "risk_tier"
            ) {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_INVALID_ARGS",
                        &format!("WEB_INVALID_ARGS: unknown browser_act argument {:?}", k),
                    ),
                    events,
                );
            }
        }
        let Some(session_id) = args_obj.get("session_id").and_then(Value::as_str) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_act requires session_id",
                ),
                events,
            );
        };
        let Some(action_raw) = args_obj.get("action").and_then(Value::as_str) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_act requires action",
                ),
                events,
            );
        };
        let action = match ActionKind::parse(action_raw) {
            Ok(a) => a,
            Err(e) => {
                return (
                    err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", &e),
                    events,
                )
            }
        };

        // Step 2: R4 terminal session check BEFORE any further validation/dispatch
        let Some(sess) = self.sessions.get_mut(session_id) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    &format!("WEB_INVALID_ARGS: unknown session_id {:?}", session_id),
                ),
                events,
            );
        };
        if let Err((tinfo, tevs)) = sess.check_liveness_or_terminate(cancel) {
            for payload in tevs {
                events.push(WebJournalEvent { payload });
            }
            events.push(WebJournalEvent {
                payload: terminated_browser_call_event(
                    session_id,
                    "browser_act",
                    action.base_tier().as_str(),
                    start.elapsed().as_millis() as u64,
                    &tinfo,
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_SESSION_TERMINATED",
                    "WEB_BROWSER_SESSION_TERMINATED: browser session is permanently terminated",
                ),
                events,
            );
        }

        let tab_id = match sess.resolve_tab_id(args_obj.get("tab_id").and_then(Value::as_str)) {
            Ok(t) => t,
            Err(e) => {
                return (
                    err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", &e),
                    events,
                )
            }
        };

        // Dedicated path for `resize_viewport` (A04 §§3.3–3.4: base T1, non-ref-targeted,
        // strict i64 validation, CAS precondition + bounded 2-attempt check-act-verify;
        // escalation-only `risk_tier` T2/T3 enforces tier gate + R1 durable side-effect journal).
        if action == ActionKind::ResizeViewport {
            let model_declared = match args_obj.get("risk_tier") {
                None => None,
                Some(v) => match v.as_str().map(InteractionTier::parse_model_declared) {
                    Some(Ok(t)) => Some(t),
                    Some(Err(e)) => {
                        return (
                            err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", &e),
                            events,
                        )
                    }
                    None => {
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_INVALID_ARGS",
                                "WEB_INVALID_ARGS: risk_tier must be \"T2\" or \"T3\"",
                            ),
                            events,
                        )
                    }
                },
            };
            let cls = classify_action_tier(action, None, None, model_declared);
            return self.execute_resize_viewport(
                session_id,
                &tab_id,
                args_obj,
                &cls,
                cancel,
                run_deadline,
                start,
                events,
                sink,
            );
        }

        // Parse optional model-declared `risk_tier`
        let model_declared = match args_obj.get("risk_tier") {
            None => None,
            Some(v) => match v.as_str().map(InteractionTier::parse_model_declared) {
                Some(Ok(t)) => Some(t),
                Some(Err(e)) => {
                    return (
                        err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", &e),
                        events,
                    )
                }
                None => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: risk_tier must be \"T2\" or \"T3\"",
                        ),
                        events,
                    )
                }
            },
        };

        // Parse optional `wait_ms` (0..=10_000)
        let requested_wait_ms: Option<u64> = match args_obj.get("wait_ms") {
            None => None,
            Some(v) => match v.as_u64() {
                Some(n) if n <= 10_000 => Some(n),
                _ => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: wait_ms must be an integer in 0..=10000",
                        ),
                        events,
                    );
                }
            },
        };
        if action == ActionKind::Wait && requested_wait_ms.is_none() {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: action=\"wait\" requires wait_ms",
                ),
                events,
            );
        }

        // Parse optional scroll deltas (strict i64, clamped to [-10_000, 10_000])
        let scroll_dx = match args_obj.get("delta_x") {
            None => None,
            Some(v) => match v.as_i64() {
                Some(n) => Some(clamp_scroll_delta(n)),
                None => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: delta_x must be an i64 integer",
                        ),
                        events,
                    )
                }
            },
        };
        let scroll_dy = match args_obj.get("delta_y") {
            None => None,
            Some(v) => match v.as_i64() {
                Some(n) => Some(clamp_scroll_delta(n)),
                None => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: delta_y must be an i64 integer",
                        ),
                        events,
                    )
                }
            },
        };

        // Stale-ref resolution for ref-targeted actions (BASE-DESIGN §3.3.A L299)
        let snapshot_id_arg = args_obj.get("snapshot_id").and_then(Value::as_str);
        let ref_arg = args_obj.get("ref").and_then(Value::as_str);
        let target_node = if action.requires_ref() {
            let Some(snap_id) = snapshot_id_arg else {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_STALE_REF",
                        "WEB_BROWSER_STALE_REF: ref-targeted browser_act requires snapshot_id",
                    ),
                    events,
                );
            };
            let Some(r) = ref_arg else {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_INVALID_ARGS",
                        "WEB_INVALID_ARGS: ref-targeted browser_act requires ref",
                    ),
                    events,
                );
            };
            let sess = self.sessions.get(session_id).unwrap();
            let tab = sess.tabs.get(&tab_id).unwrap();
            let Some(ref bound) = tab.latest_refs else {
                return (
                    err_result(start.elapsed().as_secs_f64(), "WEB_BROWSER_STALE_REF", "WEB_BROWSER_STALE_REF: no current snapshot for tab; call browser_snapshot first"),
                    events,
                );
            };
            match bound.resolve_ref(snap_id, tab.navigation_epoch, r) {
                Ok(node) => Some(node.clone()),
                Err(e) => {
                    return (
                        err_result(start.elapsed().as_secs_f64(), "WEB_BROWSER_STALE_REF", &e),
                        events,
                    )
                }
            }
        } else {
            None
        };

        // Validate upload files pre-dispatch if action == Upload
        let mut validated_upload_paths: Vec<String> = Vec::new();
        if action == ActionKind::Upload {
            if !self.policy.browser.allow_uploads {
                // Will be denied cleanly by tier policy below too, but fail closed early if staging missing
                // Let tier classification run first so audit event records T3 properly!
            } else {
                let Some(arr) = args_obj.get("upload_files").and_then(Value::as_array) else {
                    return (
                        err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", "WEB_INVALID_ARGS: action=\"upload\" requires non-empty upload_files array"),
                        events,
                    );
                };
                if arr.is_empty() {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: upload_files must not be empty",
                        ),
                        events,
                    );
                }
                let Some(staging) = self.policy.browser.upload_staging_dir.as_deref() else {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_BROWSER_POLICY_DENIED",
                            "WEB_BROWSER_POLICY_DENIED: upload_staging_dir is not configured",
                        ),
                        events,
                    );
                };
                for item in arr {
                    let Some(raw_p) = item.as_str() else {
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_INVALID_ARGS",
                                "WEB_INVALID_ARGS: upload_files entries must be strings",
                            ),
                            events,
                        );
                    };
                    match validate_upload_file(raw_p, Path::new(staging), &self.worktree) {
                        Ok(canon) => {
                            validated_upload_paths.push(canon.to_string_lossy().into_owned())
                        }
                        Err(e) => {
                            return (
                                err_result(
                                    start.elapsed().as_secs_f64(),
                                    "WEB_BROWSER_UPLOAD_DENIED",
                                    &e,
                                ),
                                events,
                            );
                        }
                    }
                }
            }
        }

        // Gather current tab metadata for tier classification & journaling
        let (
            tab_url,
            tab_origin,
            profile_id,
            is_ephemeral,
            backend,
            plugin_id,
            egress_enforcement,
            base_degraded,
        ) = {
            let sess = self.sessions.get(session_id).unwrap();
            let tab = sess.tabs.get(&tab_id).unwrap();
            (
                tab.url.clone(),
                tab.origin.clone(),
                sess.profile_id.clone(),
                sess.is_ephemeral,
                sess.backend.clone(),
                sess.loaded.manifest.id.clone(),
                sess.egress_enforcement,
                egress_enforcement_for_policy(&self.policy, &sess.capabilities).1,
            )
        };
        let redacted_tab_url = if tab_url == "about:blank" {
            "about:blank".to_string()
        } else {
            redact_url_for_journal(&tab_url)
        };

        // Escalation-only tier classification (R5)
        let cls =
            classify_action_tier(action, target_node.as_ref(), Some(&tab_url), model_declared);
        let decision = evaluate_tier_policy(
            &self.policy.browser,
            self.policy.egress_mode,
            cls.effective_tier,
            false,
            action == ActionKind::Upload,
        );

        let (approval_source, risk_acceptance_sha256) = match decision {
            TierDecision::Allow {
                approval_source,
                risk_acceptance_sha256,
            } => (approval_source, risk_acceptance_sha256),
            TierDecision::Deny { error_code, reason } => {
                events.push(WebJournalEvent {
                    payload: json!({
                        "event": "browser_policy_denied",
                        "session_id": session_id,
                        "tool": "browser_act",
                        "tier": cls.effective_tier.as_str(),
                        "tier_classification_basis": cls.tier_classification_basis,
                        "model_declared_risk_tier": cls.model_declared_risk_tier.map(InteractionTier::as_str),
                        "deescalation_ignored": cls.deescalation_ignored,
                        "action": action.as_str(),
                        "url": redacted_tab_url,
                        "reason": reason,
                        "enforcement": cls.classification_enforcement.as_str(),
                    }),
                });
                let err_payload = json!({
                    "error_code": error_code,
                    "tier": cls.effective_tier.as_str(),
                    "tier_classification_basis": cls.tier_classification_basis,
                    "deescalation_ignored": cls.deescalation_ignored,
                    "reason": reason,
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        error_code,
                        &format!("{}: {}", error_code, err_payload),
                    ),
                    events,
                );
            }
            TierDecision::Confirm => {
                let req = BrowserConfirmRequest {
                    effective_tier: cls.effective_tier,
                    tier_classification_basis: cls.tier_classification_basis.clone(),
                    action: action.as_str().to_string(),
                    origin: tab_origin.clone(),
                    redacted_url: redacted_tab_url.clone(),
                    profile_id: profile_id.clone(),
                    profile_kind: if is_ephemeral {
                        "ephemeral".into()
                    } else {
                        "named".into()
                    },
                    ref_id: ref_arg.map(ToOwned::to_owned),
                    target_role: target_node.as_ref().map(|n| n.role.clone()),
                    target_name: target_node.as_ref().map(|n| n.name.clone()),
                    script_preview: None,
                    enforcement_level: cls.classification_enforcement,
                };
                let answer = self
                    .confirm_callback
                    .as_mut()
                    .map(|cb| cb.confirm(&req))
                    .unwrap_or(BrowserConfirmAnswer::Unavailable);
                match answer {
                    BrowserConfirmAnswer::Approve => ("interactive_confirm", None),
                    BrowserConfirmAnswer::Deny => {
                        events.push(WebJournalEvent {
                            payload: json!({
                                "event": "browser_policy_denied",
                                "session_id": session_id,
                                "tool": "browser_act",
                                "tier": cls.effective_tier.as_str(),
                                "tier_classification_basis": cls.tier_classification_basis,
                                "model_declared_risk_tier": cls.model_declared_risk_tier.map(InteractionTier::as_str),
                                "deescalation_ignored": cls.deescalation_ignored,
                                "action": action.as_str(),
                                "url": redacted_tab_url,
                                "reason": "operator denied interactive confirmation",
                                "enforcement": cls.classification_enforcement.as_str(),
                            }),
                        });
                        let err_payload = json!({
                            "error_code": "WEB_BROWSER_POLICY_DENIED",
                            "tier": cls.effective_tier.as_str(),
                            "tier_classification_basis": cls.tier_classification_basis,
                            "deescalation_ignored": cls.deescalation_ignored,
                            "reason": "operator denied interactive confirmation",
                        });
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_BROWSER_POLICY_DENIED",
                                &format!("WEB_BROWSER_POLICY_DENIED: {}", err_payload),
                            ),
                            events,
                        );
                    }
                    BrowserConfirmAnswer::Unavailable => {
                        events.push(WebJournalEvent {
                            payload: json!({
                                "event": "browser_policy_denied",
                                "session_id": session_id,
                                "tool": "browser_act",
                                "tier": cls.effective_tier.as_str(),
                                "tier_classification_basis": cls.tier_classification_basis,
                                "model_declared_risk_tier": cls.model_declared_risk_tier.map(InteractionTier::as_str),
                                "deescalation_ignored": cls.deescalation_ignored,
                                "action": action.as_str(),
                                "url": redacted_tab_url,
                                "reason": "interactive confirmation required but unavailable",
                                "enforcement": cls.classification_enforcement.as_str(),
                            }),
                        });
                        let err_payload = json!({
                            "error_code": "WEB_BROWSER_CONFIRMATION_REQUIRED",
                            "tier": cls.effective_tier.as_str(),
                            "tier_classification_basis": cls.tier_classification_basis,
                            "deescalation_ignored": cls.deescalation_ignored,
                            "reason": "interactive confirmation required but unavailable",
                        });
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_BROWSER_CONFIRMATION_REQUIRED",
                                &format!("WEB_BROWSER_CONFIRMATION_REQUIRED: {}", err_payload),
                            ),
                            events,
                        );
                    }
                }
            }
        };

        // Step 3: Post-confirmation / pre-journal deadline check (Sample 2 — Correction 01 B1)
        if self.sample_remaining_wall_ms(run_deadline) == 0 {
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_act",
                    cls.effective_tier.as_str(),
                    tab_origin.as_deref(),
                    Some(&redacted_tab_url),
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired after confirmation before journaling",
                ),
                events,
            );
        }

        // Step 4: R1 Pre-dispatch durable attempt record for T2/T3
        let is_side_effect = cls.effective_tier >= InteractionTier::T2;
        let effect_id = if is_side_effect {
            let eid = self.next_effect_id();
            let text_len = args_obj
                .get("text")
                .or_else(|| args_obj.get("value"))
                .and_then(Value::as_str)
                .map(|s| s.len());
            let attempt_ev = WebJournalEvent {
                payload: json!({
                    "event": "browser_external_side_effect",
                    "schema": "vb-agent-browser-side-effect/1",
                    "effect_id": eid,
                    "phase": "attempt",
                    "session_id": session_id,
                    "tab_id": tab_id,
                    "backend": backend,
                    "tier": cls.effective_tier.as_str(),
                    "tier_classification_basis": cls.tier_classification_basis,
                    "model_declared_risk_tier": cls.model_declared_risk_tier.map(InteractionTier::as_str),
                    "deescalation_ignored": cls.deescalation_ignored,
                    "action": action.as_str(),
                    "origin": tab_origin,
                    "url": redacted_tab_url,
                    "profile_id": profile_id,
                    "profile_kind": if is_ephemeral { "ephemeral" } else { "named" },
                    "snapshot_id": snapshot_id_arg,
                    "ref": ref_arg,
                    "target_role": target_node.as_ref().map(|n| n.role.as_str()),
                    "target_name_excerpt": target_node.as_ref().map(|n| n.name.chars().take(80).collect::<String>()),
                    "arg_summary": {
                        "text_len": text_len,
                        "upload_count": validated_upload_paths.len(),
                        "eval_sha256": Value::Null,
                    },
                    "approval_source": approval_source,
                    "risk_acceptance_sha256": risk_acceptance_sha256,
                    "egress_enforcement": egress_enforcement.as_str(),
                    "timestamp_ms": now_ms(),
                }),
            };
            if let Err(e) = sink.append_durable(&attempt_ev) {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_JOURNAL_WRITE_FAILED",
                        &format!("WEB_BROWSER_JOURNAL_WRITE_FAILED: {}", e),
                    ),
                    events,
                );
            }
            if let Some(ref mut hook) = self.after_attempt_durable_hook {
                hook(&eid);
            }
            Some(eid)
        } else {
            None
        };

        // Step 5: Pre-write dispatch deadline re-sample (Sample 3 — Correction 01 B1)
        let rem_dispatch = self.sample_remaining_wall_ms(run_deadline);
        if rem_dispatch == 0 {
            if let Some(ref eid) = effect_id {
                let paired = WebJournalEvent {
                    payload: json!({
                        "event": "browser_external_side_effect",
                        "schema": "vb-agent-browser-side-effect/1",
                        "effect_id": eid,
                        "phase": "failed",
                        "session_id": session_id,
                        "tab_id": tab_id,
                        "backend": backend,
                        "tier": cls.effective_tier.as_str(),
                        "action": action.as_str(),
                        "reason": "deadline_expired_before_dispatch",
                        "outcome": "deadline_expired_before_dispatch",
                        "error_code": "WEB_BROWSER_TIMEOUT",
                        "post_url": Value::Null,
                        "final_url_verification": Value::Null,
                        "network_requests_delta": Value::Null,
                        "blocked_requests_delta": Value::Null,
                        "elapsed_ms": start.elapsed().as_millis() as u64,
                        "timestamp_ms": now_ms(),
                    }),
                };
                let _ = sink.append_durable(&paired);
            }
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_act",
                    cls.effective_tier.as_str(),
                    tab_origin.as_deref(),
                    Some(&redacted_tab_url),
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired after attempt journal before dispatch",
                ),
                events,
            );
        }

        // Step 6: Compute wire timeout_ms and wait_ms strictly from `rem_dispatch`
        let rpc_timeout_ms =
            clamp_rpc_timeout_ms(self.policy.browser.action_timeout_ms, rem_dispatch);
        let rpc_deadline = Instant::now() + Duration::from_millis(rpc_timeout_ms);

        let mut params = json!({
            "tab_id": tab_id,
            "action": action.as_str(),
            "timeout_ms": rpc_timeout_ms,
        });
        if let Some(r) = ref_arg {
            params["ref"] = json!(r);
        }
        if let Some(t) = args_obj.get("text").and_then(Value::as_str) {
            params["text"] = json!(t);
        }
        if let Some(k) = args_obj.get("key").and_then(Value::as_str) {
            params["key"] = json!(k);
        }
        if let Some(v) = args_obj.get("value").and_then(Value::as_str) {
            params["value"] = json!(v);
        }
        if let Some(dx) = scroll_dx {
            params["delta_x"] = json!(dx);
        }
        if let Some(dy) = scroll_dy {
            params["delta_y"] = json!(dy);
        }
        if !validated_upload_paths.is_empty() {
            params["upload_paths"] = json!(validated_upload_paths);
        }
        if let Some(w) = requested_wait_ms {
            let eff_wait = clamp_wait_ms(
                w,
                self.policy.browser.max_wait_ms,
                self.policy.browser.action_timeout_ms,
                rem_dispatch,
            );
            params["wait_ms"] = json!(eff_wait);
        }

        let sess = self.sessions.get_mut(session_id).unwrap();
        let resp = match sess.exchange(
            "browser.act",
            params,
            rpc_deadline,
            cancel,
            effect_id.as_deref(),
        ) {
            Ok(v) => v,
            Err((te, _tinfo, tevs)) => {
                for payload in tevs {
                    events.push(WebJournalEvent { payload });
                }
                let host_code = transport_error_to_host_code(&te);
                let outcome_str = match te {
                    TransportError::UnexpectedExit { .. } => "adapter_died_in_flight",
                    TransportError::Timeout(_) => "timeout",
                    TransportError::Cancelled(_) => "cancelled",
                    _ => "protocol_error",
                };
                if let Some(ref eid) = effect_id {
                    let completion = WebJournalEvent {
                        payload: json!({
                            "event": "browser_external_side_effect",
                            "schema": "vb-agent-browser-side-effect/1",
                            "effect_id": eid,
                            "phase": "unknown",
                            "session_id": session_id,
                            "tab_id": tab_id,
                            "backend": backend,
                            "tier": cls.effective_tier.as_str(),
                            "action": action.as_str(),
                            "post_url": Value::Null,
                            "final_url_verification": Value::Null,
                            "outcome": outcome_str,
                            "error_code": host_code,
                            "network_requests_delta": Value::Null,
                            "blocked_requests_delta": Value::Null,
                            "elapsed_ms": start.elapsed().as_millis() as u64,
                            "timestamp_ms": now_ms(),
                        }),
                    };
                    let _ = sink.append_durable(&completion);
                }
                return (
                    err_result(start.elapsed().as_secs_f64(), host_code, te.message()),
                    events,
                );
            }
        };

        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let (req_d, blk_d) = sess
                .cumulative_network
                .fold_summary(resp.pointer("/error/network_events_summary"));
            let ecode = resp
                .pointer("/error/code")
                .and_then(Value::as_str)
                .unwrap_or("adapter_unavailable");
            let emsg = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("browser.act failed");
            let host_code = map_adapter_error_code(ecode);
            if let Some(ref eid) = effect_id {
                let completion = WebJournalEvent {
                    payload: json!({
                        "event": "browser_external_side_effect",
                        "schema": "vb-agent-browser-side-effect/1",
                        "effect_id": eid,
                        "phase": "failed",
                        "session_id": session_id,
                        "tab_id": tab_id,
                        "backend": backend,
                        "tier": cls.effective_tier.as_str(),
                        "action": action.as_str(),
                        "post_url": Value::Null,
                        "final_url_verification": Value::Null,
                        "outcome": ecode,
                        "error_code": host_code,
                        "network_requests_delta": req_d,
                        "blocked_requests_delta": blk_d,
                        "elapsed_ms": start.elapsed().as_millis() as u64,
                        "timestamp_ms": now_ms(),
                    }),
                };
                let _ = sink.append_durable(&completion);
            }
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_act",
                    cls.effective_tier.as_str(),
                    tab_origin.as_deref(),
                    Some(&redacted_tab_url),
                    None,
                    ecode,
                    start.elapsed().as_millis() as u64,
                    req_d,
                    blk_d,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    host_code,
                    &format!("{}: {}", host_code, emsg),
                ),
                events,
            );
        }

        let Some(result_obj) = resp.get("result").and_then(Value::as_object) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_ADAPTER_ERROR",
                    "WEB_BROWSER_ADAPTER_ERROR: browser.act missing result",
                ),
                events,
            );
        };
        let (req_d, blk_d) = sess
            .cumulative_network
            .fold_summary(result_obj.get("network_events_summary"));
        let counts_json = sess.cumulative_network.to_json();

        // Post-call final_url verification
        let allow_blank = tab_url == "about:blank";
        let (final_url, final_origin, final_url_verification, mut degraded_reasons) = match self
            .verify_post_call_final_url(
                result_obj.get("final_url").and_then(Value::as_str),
                Some(&tab_url),
                allow_blank,
                resolver,
                &plugin_id,
            ) {
            Ok(v) => v,
            Err((code, msg)) => {
                if let Some(ref eid) = effect_id {
                    let completion = WebJournalEvent {
                        payload: json!({
                            "event": "browser_external_side_effect",
                            "schema": "vb-agent-browser-side-effect/1",
                            "effect_id": eid,
                            "phase": "failed",
                            "session_id": session_id,
                            "tab_id": tab_id,
                            "backend": backend,
                            "tier": cls.effective_tier.as_str(),
                            "action": action.as_str(),
                            "post_url": Value::Null,
                            "final_url_verification": "unverifiable",
                            "outcome": "policy_denied",
                            "error_code": code,
                            "network_requests_delta": req_d,
                            "blocked_requests_delta": blk_d,
                            "elapsed_ms": start.elapsed().as_millis() as u64,
                            "timestamp_ms": now_ms(),
                        }),
                    };
                    let _ = sink.append_durable(&completion);
                }
                return (
                    err_result(start.elapsed().as_secs_f64(), code, &msg),
                    events,
                );
            }
        };
        for d in base_degraded {
            if !degraded_reasons.contains(&d) {
                degraded_reasons.push(d);
            }
        }

        // Verify any quarantined downloads reported by the adapter
        let mut downloads_quarantined: Vec<Value> = Vec::new();
        if let Some(raw_dls) = result_obj.get("downloads").and_then(Value::as_array) {
            if !raw_dls.is_empty() {
                if self.policy.browser.downloads == BrowserDownloadPolicy::Quarantine {
                    let qdir = resolve_quarantine_dir(&self.worktree, &self.run_id);
                    if let Ok(qdir_path) = qdir {
                        for dl in raw_dls {
                            if let Some(qp) = dl.get("quarantine_path").and_then(Value::as_str) {
                                match verify_quarantined_download(
                                    Path::new(qp),
                                    &qdir_path,
                                    &self.worktree,
                                    self.policy.browser.max_download_bytes,
                                ) {
                                    Ok((fname, canon, bytes, sha)) => {
                                        let rec = json!({
                                            "filename_sanitized": fname,
                                            "quarantine_path": canon.to_string_lossy(),
                                            "bytes": bytes,
                                            "sha256": sha,
                                        });
                                        events.push(WebJournalEvent {
                                            payload: json!({
                                                "event": "browser_download_quarantined",
                                                "session_id": session_id,
                                                "tab_id": tab_id,
                                                "origin": final_origin,
                                                "filename_sanitized": fname,
                                                "quarantine_path": canon.to_string_lossy(),
                                                "bytes": bytes,
                                                "sha256": sha,
                                            }),
                                        });
                                        downloads_quarantined.push(rec);
                                    }
                                    Err(e) => {
                                        return (
                                            err_result(
                                                start.elapsed().as_secs_f64(),
                                                "WEB_BROWSER_DOWNLOAD_BLOCKED",
                                                &e,
                                            ),
                                            events,
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let nav_epoch = result_obj
            .get("navigation_epoch")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let sess = self.sessions.get_mut(session_id).unwrap();
        if let Some(tab) = sess.tabs.get_mut(&tab_id) {
            if nav_epoch != tab.navigation_epoch {
                tab.latest_refs = None;
            }
            tab.navigation_epoch = nav_epoch;
            tab.url = final_url.clone();
            tab.origin = final_origin.clone();
            tab.final_url_verification = final_url_verification.clone();
        }

        let redacted_post = if final_url == "about:blank" {
            "about:blank".to_string()
        } else {
            redact_url_for_journal(&final_url)
        };

        if let Some(ref eid) = effect_id {
            let completion = WebJournalEvent {
                payload: json!({
                    "event": "browser_external_side_effect",
                    "schema": "vb-agent-browser-side-effect/1",
                    "effect_id": eid,
                    "phase": "settled",
                    "session_id": session_id,
                    "tab_id": tab_id,
                    "backend": backend,
                    "tier": cls.effective_tier.as_str(),
                    "action": action.as_str(),
                    "post_url": redacted_post,
                    "final_url_verification": final_url_verification,
                    "outcome": "ok",
                    "error_code": Value::Null,
                    "network_requests_delta": req_d,
                    "blocked_requests_delta": blk_d,
                    "elapsed_ms": start.elapsed().as_millis() as u64,
                    "timestamp_ms": now_ms(),
                }),
            };
            let _ = sink.append_durable(&completion);
        }

        events.push(WebJournalEvent {
            payload: simple_browser_call_event(
                session_id,
                Some(&tab_id),
                "browser_act",
                cls.effective_tier.as_str(),
                final_origin.as_deref(),
                Some(&redacted_post),
                Some(&final_url_verification),
                "ok",
                start.elapsed().as_millis() as u64,
                req_d,
                blk_d,
                &degraded_reasons,
            ),
        });

        let payload = json!({
            "session_id": session_id,
            "tab_id": tab_id,
            "effect_id": effect_id,
            "tier": cls.effective_tier.as_str(),
            "tier_classification_basis": cls.tier_classification_basis,
            "action": action.as_str(),
            "url": final_url,
            "final_url_verification": final_url_verification,
            "navigation_epoch": nav_epoch,
            "outcome": result_obj.get("outcome").and_then(Value::as_str).unwrap_or("ok"),
            "downloads_quarantined": downloads_quarantined,
            "enforcement": {
                "url_admission": EnforcementLabel::HostEnforced.as_str(),
                "egress_enforcement": egress_enforcement.as_str(),
                "tier_classification": cls.classification_enforcement.as_str(),
            },
            "egress_enforcement": egress_enforcement.as_str(),
            "degraded_reasons": degraded_reasons,
            "network_counts": counts_json,
        });

        (
            ok_result(
                start.elapsed().as_secs_f64(),
                format_untrusted_browser_result("browser_act", &payload),
            ),
            events,
        )
    }

    // -----------------------------------------------------------------------
    // 4b. browser_act(action="resize_viewport") — A04 §§3.3–3.4 (F-2, F-3, B-1, N-3..N-5)
    //     + BASE §3.3 / R1 durable side-effect journaling when model-escalated to T2/T3.
    // -----------------------------------------------------------------------
    #[allow(clippy::too_many_arguments)]
    fn execute_resize_viewport(
        &mut self,
        session_id: &str,
        tab_id: &str,
        args_obj: &serde_json::Map<String, Value>,
        cls: &tiers::TierClassification,
        cancel: &CancellationToken,
        run_deadline: Option<Instant>,
        start: Instant,
        mut events: Vec<WebJournalEvent>,
        sink: &mut dyn JournalEventSink,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let tier_str = cls.effective_tier.as_str();

        // Strict `i64` parsing; JSON `null` and `u64 > i64::MAX` MUST be rejected (A04 §3.3).
        let requested_dx: Option<i64> = match args_obj.get("delta_x") {
            None => None,
            Some(v) => match v.as_i64() {
                Some(n) => Some(n),
                None => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: resize_viewport delta_x must be an exact i64 integer (null and out-of-range values rejected)",
                        ),
                        events,
                    );
                }
            },
        };
        let requested_dy: Option<i64> = match args_obj.get("delta_y") {
            None => None,
            Some(v) => match v.as_i64() {
                Some(n) => Some(n),
                None => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: resize_viewport delta_y must be an exact i64 integer (null and out-of-range values rejected)",
                        ),
                        events,
                    );
                }
            },
        };
        if requested_dx.is_none() && requested_dy.is_none() {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: resize_viewport requires at least one of delta_x or delta_y",
                ),
                events,
            );
        }

        // Known-base precondition on live session (A04 §3.3 #3)
        let (
            tab_url,
            tab_origin,
            backend,
            profile_id,
            is_ephemeral,
            egress_enforcement,
            base_degraded,
        ) = {
            let sess = self.sessions.get(session_id).unwrap();
            let tab = sess.tabs.get(tab_id).unwrap();
            if tab.observed_viewport.is_none() {
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(tab_id),
                        "browser_act",
                        tier_str,
                        tab.origin.as_deref(),
                        Some(&if tab.url == "about:blank" {
                            "about:blank".into()
                        } else {
                            redact_url_for_journal(&tab.url)
                        }),
                        None,
                        "viewport_unknown",
                        start.elapsed().as_millis() as u64,
                        None,
                        None,
                        &[],
                    ),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_VIEWPORT_UNKNOWN",
                        "WEB_BROWSER_VIEWPORT_UNKNOWN: observed_viewport is unknown; call browser_snapshot to resynchronize (or browser_close to exit)",
                    ),
                    events,
                );
            }
            (
                tab.url.clone(),
                tab.origin.clone(),
                sess.backend.clone(),
                sess.profile_id.clone(),
                sess.is_ephemeral,
                sess.egress_enforcement,
                egress_enforcement_for_policy(&self.policy, &sess.capabilities).1,
            )
        };
        let redacted_url = if tab_url == "about:blank" {
            "about:blank".to_string()
        } else {
            redact_url_for_journal(&tab_url)
        };

        // Evaluate tier policy & interactive confirmation gate (preserves escalation-only semantics
        // for T2/T3; ordinary T1 always resolves to Allow without prompting or journaling).
        let decision = evaluate_tier_policy(
            &self.policy.browser,
            self.policy.egress_mode,
            cls.effective_tier,
            false,
            false,
        );
        let (approval_source, risk_acceptance_sha256) = match decision {
            TierDecision::Allow {
                approval_source,
                risk_acceptance_sha256,
            } => (approval_source, risk_acceptance_sha256),
            TierDecision::Deny { error_code, reason } => {
                events.push(WebJournalEvent {
                    payload: json!({
                        "event": "browser_policy_denied",
                        "session_id": session_id,
                        "tool": "browser_act",
                        "tier": tier_str,
                        "tier_classification_basis": cls.tier_classification_basis,
                        "model_declared_risk_tier": cls.model_declared_risk_tier.map(InteractionTier::as_str),
                        "deescalation_ignored": cls.deescalation_ignored,
                        "action": "resize_viewport",
                        "url": redacted_url,
                        "reason": reason,
                        "enforcement": cls.classification_enforcement.as_str(),
                    }),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        error_code,
                        &format!("{}: {}", error_code, reason),
                    ),
                    events,
                );
            }
            TierDecision::Confirm => {
                let req = BrowserConfirmRequest {
                    effective_tier: cls.effective_tier,
                    tier_classification_basis: cls.tier_classification_basis.clone(),
                    action: "resize_viewport".to_string(),
                    origin: tab_origin.clone(),
                    redacted_url: redacted_url.clone(),
                    profile_id: profile_id.clone(),
                    profile_kind: if is_ephemeral {
                        "ephemeral".into()
                    } else {
                        "named".into()
                    },
                    ref_id: None,
                    target_role: None,
                    target_name: None,
                    script_preview: None,
                    enforcement_level: cls.classification_enforcement,
                };
                let answer = self
                    .confirm_callback
                    .as_mut()
                    .map(|cb| cb.confirm(&req))
                    .unwrap_or(BrowserConfirmAnswer::Unavailable);
                match answer {
                    BrowserConfirmAnswer::Approve => ("interactive_confirm", None),
                    BrowserConfirmAnswer::Deny => {
                        events.push(WebJournalEvent {
                            payload: json!({
                                "event": "browser_policy_denied",
                                "session_id": session_id,
                                "tool": "browser_act",
                                "tier": tier_str,
                                "tier_classification_basis": cls.tier_classification_basis,
                                "model_declared_risk_tier": cls.model_declared_risk_tier.map(InteractionTier::as_str),
                                "deescalation_ignored": cls.deescalation_ignored,
                                "action": "resize_viewport",
                                "url": redacted_url,
                                "reason": "operator denied interactive confirmation",
                                "enforcement": cls.classification_enforcement.as_str(),
                            }),
                        });
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_BROWSER_POLICY_DENIED",
                                "WEB_BROWSER_POLICY_DENIED: operator denied interactive confirmation",
                            ),
                            events,
                        );
                    }
                    BrowserConfirmAnswer::Unavailable => {
                        events.push(WebJournalEvent {
                            payload: json!({
                                "event": "browser_policy_denied",
                                "session_id": session_id,
                                "tool": "browser_act",
                                "tier": tier_str,
                                "tier_classification_basis": cls.tier_classification_basis,
                                "model_declared_risk_tier": cls.model_declared_risk_tier.map(InteractionTier::as_str),
                                "deescalation_ignored": cls.deescalation_ignored,
                                "action": "resize_viewport",
                                "url": redacted_url,
                                "reason": "interactive confirmation required but unavailable",
                                "enforcement": cls.classification_enforcement.as_str(),
                            }),
                        });
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_BROWSER_CONFIRMATION_REQUIRED",
                                "WEB_BROWSER_CONFIRMATION_REQUIRED: interactive confirmation required but unavailable",
                            ),
                            events,
                        );
                    }
                }
            }
        };

        // Step 3 (Correction 01 B1) & Step 4 (BASE §3.5 / R1):
        // When model-escalated to T2/T3, re-sample deadline before journaling, then synchronously
        // persist durable `browser_external_side_effect` `phase: "attempt"` BEFORE any adapter RPC.
        let effect_id = if cls.effective_tier >= InteractionTier::T2 {
            if self.sample_remaining_wall_ms(run_deadline) == 0 {
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(tab_id),
                        "browser_act",
                        tier_str,
                        tab_origin.as_deref(),
                        Some(&redacted_url),
                        None,
                        "deadline_expired",
                        start.elapsed().as_millis() as u64,
                        None,
                        None,
                        &[],
                    ),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_TIMEOUT",
                        "WEB_BROWSER_TIMEOUT: deadline expired after confirmation before journaling",
                    ),
                    events,
                );
            }
            let eid = self.next_effect_id();
            let attempt_ev = WebJournalEvent {
                payload: json!({
                    "event": "browser_external_side_effect",
                    "schema": "vb-agent-browser-side-effect/1",
                    "effect_id": eid,
                    "phase": "attempt",
                    "session_id": session_id,
                    "tab_id": tab_id,
                    "backend": backend,
                    "tier": tier_str,
                    "tier_classification_basis": cls.tier_classification_basis,
                    "model_declared_risk_tier": cls.model_declared_risk_tier.map(InteractionTier::as_str),
                    "deescalation_ignored": cls.deescalation_ignored,
                    "action": "resize_viewport",
                    "origin": tab_origin,
                    "url": redacted_url,
                    "profile_id": profile_id,
                    "profile_kind": if is_ephemeral { "ephemeral" } else { "named" },
                    "snapshot_id": Value::Null,
                    "ref": Value::Null,
                    "target_role": Value::Null,
                    "target_name_excerpt": Value::Null,
                    "arg_summary": {
                        "text_len": Value::Null,
                        "upload_count": 0,
                        "eval_sha256": Value::Null,
                    },
                    "approval_source": approval_source,
                    "risk_acceptance_sha256": risk_acceptance_sha256,
                    "egress_enforcement": egress_enforcement.as_str(),
                    "timestamp_ms": now_ms(),
                }),
            };
            if let Err(e) = sink.append_durable(&attempt_ev) {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_JOURNAL_WRITE_FAILED",
                        &format!("WEB_BROWSER_JOURNAL_WRITE_FAILED: {}", e),
                    ),
                    events,
                );
            }
            if let Some(ref mut hook) = self.after_attempt_durable_hook {
                hook(&eid);
            }
            Some(eid)
        } else {
            None
        };

        let emit_completion = |sink: &mut dyn JournalEventSink,
                               phase: &str,
                               post_url: Value,
                               final_url_verif: Value,
                               outcome: &str,
                               error_code: Value,
                               reason: Option<&str>,
                               req_d: Option<u64>,
                               blk_d: Option<u64>| {
            if let Some(ref eid) = effect_id {
                let mut payload = json!({
                    "event": "browser_external_side_effect",
                    "schema": "vb-agent-browser-side-effect/1",
                    "effect_id": eid,
                    "phase": phase,
                    "session_id": session_id,
                    "tab_id": tab_id,
                    "backend": backend,
                    "tier": tier_str,
                    "action": "resize_viewport",
                    "post_url": post_url,
                    "final_url_verification": final_url_verif,
                    "outcome": outcome,
                    "error_code": error_code,
                    "network_requests_delta": req_d,
                    "blocked_requests_delta": blk_d,
                    "elapsed_ms": start.elapsed().as_millis() as u64,
                    "timestamp_ms": now_ms(),
                });
                if let Some(r) = reason {
                    payload["reason"] = json!(r);
                }
                let _ = sink.append_durable(&WebJournalEvent { payload });
            }
        };

        // Bounded Check-Act-Verify loop: max 2 attempts (at most 1 retry on valid in-domain `viewport_changed`).
        for attempt in 1..=2u8 {
            let (obs_w, obs_h) = {
                let sess = self.sessions.get(session_id).unwrap();
                let tab = sess.tabs.get(tab_id).unwrap();
                match tab.observed_viewport {
                    Some(v) => v,
                    None => {
                        emit_completion(
                            sink,
                            "failed",
                            Value::Null,
                            Value::Null,
                            "viewport_unknown",
                            json!("WEB_BROWSER_VIEWPORT_UNKNOWN"),
                            None,
                            None,
                            None,
                        );
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_BROWSER_VIEWPORT_UNKNOWN",
                                "WEB_BROWSER_VIEWPORT_UNKNOWN: observed_viewport unavailable",
                            ),
                            events,
                        );
                    }
                }
            };

            let plan = compute_resize_viewport(
                obs_w,
                obs_h,
                requested_dx,
                requested_dy,
                self.policy.browser.max_viewport_width,
                self.policy.browser.max_viewport_height,
            );

            // Re-sample run deadline before each wire write (A04 §3.4 #2 + Correction 01 §2.1 Step 5)
            let rem_dispatch = self.sample_remaining_wall_ms(run_deadline);
            if rem_dispatch == 0 {
                emit_completion(
                    sink,
                    "failed",
                    Value::Null,
                    Value::Null,
                    "deadline_expired_before_dispatch",
                    json!("WEB_BROWSER_TIMEOUT"),
                    Some("deadline_expired_before_dispatch"),
                    None,
                    None,
                );
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(tab_id),
                        "browser_act",
                        tier_str,
                        tab_origin.as_deref(),
                        Some(&redacted_url),
                        None,
                        "deadline_expired",
                        start.elapsed().as_millis() as u64,
                        None,
                        None,
                        &[],
                    ),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_TIMEOUT",
                        "WEB_BROWSER_TIMEOUT: deadline expired before resize_viewport dispatch",
                    ),
                    events,
                );
            }

            let rpc_timeout_ms =
                clamp_rpc_timeout_ms(self.policy.browser.action_timeout_ms, rem_dispatch);
            let rpc_deadline = Instant::now() + Duration::from_millis(rpc_timeout_ms);

            // Unconditionally include `expected_viewport`, `delta_x`, `delta_y` (zero legacy bypass).
            let params = json!({
                "tab_id": tab_id,
                "action": "resize_viewport",
                "expected_viewport": { "width": obs_w, "height": obs_h },
                "delta_x": plan.effective_dx,
                "delta_y": plan.effective_dy,
                "timeout_ms": rpc_timeout_ms,
            });

            let sess = self.sessions.get_mut(session_id).unwrap();
            let resp = match sess.exchange(
                "browser.act",
                params,
                rpc_deadline,
                cancel,
                effect_id.as_deref(),
            ) {
                Ok(v) => v,
                Err((te, _tinfo, tevs)) => {
                    // 4e. Terminal transport/timeout/cancel/death -> BASE §3.6.C permanent Terminated (B-1)
                    for payload in tevs {
                        events.push(WebJournalEvent { payload });
                    }
                    let host_code = transport_error_to_host_code(&te);
                    let outcome_str = match te {
                        TransportError::UnexpectedExit { .. } => "adapter_died_in_flight",
                        TransportError::Timeout(_) => "timeout",
                        TransportError::Cancelled(_) => "cancelled",
                        _ => "protocol_error",
                    };
                    emit_completion(
                        sink,
                        "unknown",
                        Value::Null,
                        Value::Null,
                        outcome_str,
                        json!(host_code),
                        None,
                        None,
                        None,
                    );
                    events.push(WebJournalEvent {
                        payload: simple_browser_call_event(
                            session_id,
                            Some(tab_id),
                            "browser_act",
                            tier_str,
                            tab_origin.as_deref(),
                            Some(&redacted_url),
                            None,
                            te.termination_reason(),
                            start.elapsed().as_millis() as u64,
                            None,
                            None,
                            &[],
                        ),
                    });
                    return (
                        err_result(start.elapsed().as_secs_f64(), host_code, te.message()),
                        events,
                    );
                }
            };

            if resp.get("ok").and_then(Value::as_bool) != Some(true) {
                let (req_d, blk_d) = sess
                    .cumulative_network
                    .fold_summary(resp.pointer("/error/network_events_summary"));
                let ecode = resp
                    .pointer("/error/code")
                    .and_then(Value::as_str)
                    .unwrap_or("adapter_unavailable");
                let emsg = resp
                    .pointer("/error/message")
                    .and_then(Value::as_str)
                    .unwrap_or("resize_viewport failed");

                match ecode {
                    // 4b. Proven pre-mutation errors: retain observed_viewport unchanged (N-5)
                    "invalid_args" | "policy_denied" => {
                        let host_code = map_adapter_error_code(ecode);
                        emit_completion(
                            sink,
                            "failed",
                            Value::Null,
                            Value::Null,
                            ecode,
                            json!(host_code),
                            None,
                            req_d,
                            blk_d,
                        );
                        events.push(WebJournalEvent {
                            payload: simple_browser_call_event(
                                session_id,
                                Some(tab_id),
                                "browser_act",
                                tier_str,
                                tab_origin.as_deref(),
                                Some(&redacted_url),
                                None,
                                ecode,
                                start.elapsed().as_millis() as u64,
                                req_d,
                                blk_d,
                                &[],
                            ),
                        });
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                host_code,
                                &format!("{}: {} ({})", host_code, emsg, ecode),
                            ),
                            events,
                        );
                    }
                    // 4c. Compliant out-of-observation-domain wire error: zero retry, clear obs = None (N-4)
                    "viewport_outside_observation_domain" => {
                        if let Some(tab) = sess.tabs.get_mut(tab_id) {
                            tab.observed_viewport = None;
                        }
                        let degraded =
                            vec!["browser:viewport_outside_observation_domain".to_string()];
                        emit_completion(
                            sink,
                            "failed",
                            Value::Null,
                            Value::Null,
                            "viewport_invalid",
                            json!("WEB_BROWSER_VIEWPORT_INVALID"),
                            None,
                            req_d,
                            blk_d,
                        );
                        events.push(WebJournalEvent {
                            payload: simple_browser_call_event(
                                session_id,
                                Some(tab_id),
                                "browser_act",
                                tier_str,
                                tab_origin.as_deref(),
                                Some(&redacted_url),
                                None,
                                "viewport_invalid",
                                start.elapsed().as_millis() as u64,
                                req_d,
                                blk_d,
                                &degraded,
                            ),
                        });
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_BROWSER_VIEWPORT_INVALID",
                                &format!(
                                    "WEB_BROWSER_VIEWPORT_INVALID (browser:viewport_outside_observation_domain): {}",
                                    emsg
                                ),
                            ),
                            events,
                        );
                    }
                    // CAS precondition mismatch: validate actual_viewport strictly on BOTH attempt 1 and attempt 2 (F-3)!
                    "viewport_changed" => {
                        match validate_viewport_observation(resp.pointer("/error/actual_viewport"))
                        {
                            Ok((fresh_w, fresh_h)) => {
                                if let Some(tab) = sess.tabs.get_mut(tab_id) {
                                    tab.observed_viewport = Some((fresh_w, fresh_h));
                                }
                                if attempt == 1 {
                                    // Retry once with refreshed observation (Attempt 2)
                                    continue;
                                }
                                // Attempt 2 valid viewport_changed -> zero further retries, WEB_BROWSER_VIEWPORT_MISMATCH
                                emit_completion(
                                    sink,
                                    "failed",
                                    Value::Null,
                                    Value::Null,
                                    "viewport_mismatch",
                                    json!("WEB_BROWSER_VIEWPORT_MISMATCH"),
                                    None,
                                    req_d,
                                    blk_d,
                                );
                                events.push(WebJournalEvent {
                                    payload: simple_browser_call_event(
                                        session_id,
                                        Some(tab_id),
                                        "browser_act",
                                        tier_str,
                                        tab_origin.as_deref(),
                                        Some(&redacted_url),
                                        None,
                                        "viewport_mismatch",
                                        start.elapsed().as_millis() as u64,
                                        req_d,
                                        blk_d,
                                        &[],
                                    ),
                                });
                                return (
                                    err_result(
                                        start.elapsed().as_secs_f64(),
                                        "WEB_BROWSER_VIEWPORT_MISMATCH",
                                        &format!(
                                            "WEB_BROWSER_VIEWPORT_MISMATCH: concurrent viewport changes exhausted 2 attempts (expected {}x{}, observed {}x{})",
                                            plan.target_w, plan.target_h, fresh_w, fresh_h
                                        ),
                                    ),
                                    events,
                                );
                            }
                            Err(ViewportValidationError::OutsideObservationDomain {
                                width,
                                height,
                            }) => {
                                // F-3: malformed over-range actual_viewport on attempt 1 OR attempt 2 ->
                                // WEB_BROWSER_VIEWPORT_INVALID ONLY (never MISMATCH), clear obs = None, zero retry!
                                if let Some(tab) = sess.tabs.get_mut(tab_id) {
                                    tab.observed_viewport = None;
                                }
                                let degraded =
                                    vec!["browser:viewport_outside_observation_domain".to_string()];
                                emit_completion(
                                    sink,
                                    "failed",
                                    Value::Null,
                                    Value::Null,
                                    "viewport_invalid",
                                    json!("WEB_BROWSER_VIEWPORT_INVALID"),
                                    None,
                                    req_d,
                                    blk_d,
                                );
                                events.push(WebJournalEvent {
                                    payload: simple_browser_call_event(
                                        session_id,
                                        Some(tab_id),
                                        "browser_act",
                                        tier_str,
                                        tab_origin.as_deref(),
                                        Some(&redacted_url),
                                        None,
                                        "viewport_invalid",
                                        start.elapsed().as_millis() as u64,
                                        req_d,
                                        blk_d,
                                        &degraded,
                                    ),
                                });
                                return (
                                    err_result(
                                        start.elapsed().as_secs_f64(),
                                        "WEB_BROWSER_VIEWPORT_INVALID",
                                        &format!(
                                            "WEB_BROWSER_VIEWPORT_INVALID (browser:viewport_outside_observation_domain): viewport_changed returned out-of-domain actual_viewport {}x{}",
                                            width, height
                                        ),
                                    ),
                                    events,
                                );
                            }
                            Err(ViewportValidationError::Malformed(reason)) => {
                                // F-3: structurally malformed actual_viewport on attempt 1 OR attempt 2 ->
                                // WEB_BROWSER_VIEWPORT_INVALID ONLY without over-range tag, clear obs = None, zero retry!
                                if let Some(tab) = sess.tabs.get_mut(tab_id) {
                                    tab.observed_viewport = None;
                                }
                                emit_completion(
                                    sink,
                                    "failed",
                                    Value::Null,
                                    Value::Null,
                                    "viewport_invalid",
                                    json!("WEB_BROWSER_VIEWPORT_INVALID"),
                                    None,
                                    req_d,
                                    blk_d,
                                );
                                events.push(WebJournalEvent {
                                    payload: simple_browser_call_event(
                                        session_id,
                                        Some(tab_id),
                                        "browser_act",
                                        tier_str,
                                        tab_origin.as_deref(),
                                        Some(&redacted_url),
                                        None,
                                        "viewport_invalid",
                                        start.elapsed().as_millis() as u64,
                                        req_d,
                                        blk_d,
                                        &[],
                                    ),
                                });
                                return (
                                    err_result(
                                        start.elapsed().as_secs_f64(),
                                        "WEB_BROWSER_VIEWPORT_INVALID",
                                        &format!(
                                            "WEB_BROWSER_VIEWPORT_INVALID: viewport_changed returned malformed actual_viewport: {}",
                                            reason
                                        ),
                                    ),
                                    events,
                                );
                            }
                        }
                    }
                    // 4d. Uncertain-mutation adapter ok:false on live channel -> clear obs = None (B-1 & N-3)
                    other => {
                        if let Some(tab) = sess.tabs.get_mut(tab_id) {
                            tab.observed_viewport = None;
                        }
                        let host_code = map_adapter_error_code(other);
                        emit_completion(
                            sink,
                            "failed",
                            Value::Null,
                            Value::Null,
                            other,
                            json!(host_code),
                            None,
                            req_d,
                            blk_d,
                        );
                        events.push(WebJournalEvent {
                            payload: simple_browser_call_event(
                                session_id,
                                Some(tab_id),
                                "browser_act",
                                tier_str,
                                tab_origin.as_deref(),
                                Some(&redacted_url),
                                None,
                                other,
                                start.elapsed().as_millis() as u64,
                                req_d,
                                blk_d,
                                &[],
                            ),
                        });
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                host_code,
                                &format!("{}: {} ({})", host_code, emsg, other),
                            ),
                            events,
                        );
                    }
                }
            }

            // Well-formed `ok: true` -> mandatory post-action verification (A04 §3.4 #3)
            let Some(result_obj) = resp.get("result").and_then(Value::as_object) else {
                if let Some(tab) = sess.tabs.get_mut(tab_id) {
                    tab.observed_viewport = None;
                }
                emit_completion(
                    sink,
                    "failed",
                    Value::Null,
                    Value::Null,
                    "viewport_invalid",
                    json!("WEB_BROWSER_VIEWPORT_INVALID"),
                    None,
                    None,
                    None,
                );
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_VIEWPORT_INVALID",
                        "WEB_BROWSER_VIEWPORT_INVALID: resize_viewport response missing result object",
                    ),
                    events,
                );
            };
            let (req_d, blk_d) = sess
                .cumulative_network
                .fold_summary(result_obj.get("network_events_summary"));
            let counts_json = sess.cumulative_network.to_json();

            let (actual_w, actual_h) = match validate_viewport_observation(
                result_obj.get("viewport"),
            ) {
                Ok(dims) => dims,
                Err(ViewportValidationError::OutsideObservationDomain { width, height }) => {
                    if let Some(tab) = sess.tabs.get_mut(tab_id) {
                        tab.observed_viewport = None;
                    }
                    let degraded = vec!["browser:viewport_outside_observation_domain".to_string()];
                    emit_completion(
                        sink,
                        "failed",
                        Value::Null,
                        Value::Null,
                        "viewport_invalid",
                        json!("WEB_BROWSER_VIEWPORT_INVALID"),
                        None,
                        req_d,
                        blk_d,
                    );
                    events.push(WebJournalEvent {
                        payload: simple_browser_call_event(
                            session_id,
                            Some(tab_id),
                            "browser_act",
                            tier_str,
                            tab_origin.as_deref(),
                            Some(&redacted_url),
                            None,
                            "viewport_invalid",
                            start.elapsed().as_millis() as u64,
                            req_d,
                            blk_d,
                            &degraded,
                        ),
                    });
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_BROWSER_VIEWPORT_INVALID",
                            &format!(
                                "WEB_BROWSER_VIEWPORT_INVALID (browser:viewport_outside_observation_domain): resize_viewport returned out-of-domain viewport {}x{}",
                                width, height
                            ),
                        ),
                        events,
                    );
                }
                Err(ViewportValidationError::Malformed(reason)) => {
                    if let Some(tab) = sess.tabs.get_mut(tab_id) {
                        tab.observed_viewport = None;
                    }
                    emit_completion(
                        sink,
                        "failed",
                        Value::Null,
                        Value::Null,
                        "viewport_invalid",
                        json!("WEB_BROWSER_VIEWPORT_INVALID"),
                        None,
                        req_d,
                        blk_d,
                    );
                    events.push(WebJournalEvent {
                        payload: simple_browser_call_event(
                            session_id,
                            Some(tab_id),
                            "browser_act",
                            tier_str,
                            tab_origin.as_deref(),
                            Some(&redacted_url),
                            None,
                            "viewport_invalid",
                            start.elapsed().as_millis() as u64,
                            req_d,
                            blk_d,
                            &[],
                        ),
                    });
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_BROWSER_VIEWPORT_INVALID",
                            &format!(
                                "WEB_BROWSER_VIEWPORT_INVALID: resize_viewport returned malformed viewport: {}",
                                reason
                            ),
                        ),
                        events,
                    );
                }
            };

            // Store actual post-action viewport honestly (never overwrite with synthetic target!)
            let (nav_epoch, final_url_verification) = {
                let tab = sess.tabs.get_mut(tab_id).unwrap();
                tab.observed_viewport = Some((actual_w, actual_h));
                (tab.navigation_epoch, tab.final_url_verification.clone())
            };

            if (actual_w, actual_h) != (plan.target_w, plan.target_h) {
                emit_completion(
                    sink,
                    "failed",
                    json!(redacted_url),
                    json!(final_url_verification),
                    "viewport_mismatch",
                    json!("WEB_BROWSER_VIEWPORT_MISMATCH"),
                    None,
                    req_d,
                    blk_d,
                );
                events.push(WebJournalEvent {
                    payload: simple_browser_call_event(
                        session_id,
                        Some(tab_id),
                        "browser_act",
                        tier_str,
                        tab_origin.as_deref(),
                        Some(&redacted_url),
                        Some(&final_url_verification),
                        "viewport_mismatch",
                        start.elapsed().as_millis() as u64,
                        req_d,
                        blk_d,
                        &[],
                    ),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_VIEWPORT_MISMATCH",
                        &format!(
                            "WEB_BROWSER_VIEWPORT_MISMATCH: expected target viewport {}x{}, adapter reported actual viewport {}x{}",
                            plan.target_w, plan.target_h, actual_w, actual_h
                        ),
                    ),
                    events,
                );
            }

            emit_completion(
                sink,
                "settled",
                json!(redacted_url),
                json!(final_url_verification),
                "ok",
                Value::Null,
                None,
                req_d,
                blk_d,
            );
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(tab_id),
                    "browser_act",
                    tier_str,
                    tab_origin.as_deref(),
                    Some(&redacted_url),
                    Some(&final_url_verification),
                    "ok",
                    start.elapsed().as_millis() as u64,
                    req_d,
                    blk_d,
                    &base_degraded,
                ),
            });

            let payload = json!({
                "session_id": session_id,
                "tab_id": tab_id,
                "effect_id": effect_id,
                "tier": tier_str,
                "tier_classification_basis": cls.tier_classification_basis,
                "action": "resize_viewport",
                "url": tab_url,
                "final_url_verification": final_url_verification,
                "navigation_epoch": nav_epoch,
                "outcome": "ok",
                "downloads_quarantined": [],
                "enforcement": {
                    "url_admission": EnforcementLabel::HostEnforced.as_str(),
                    "egress_enforcement": egress_enforcement.as_str(),
                },
                "egress_enforcement": egress_enforcement.as_str(),
                "degraded_reasons": base_degraded,
                "network_counts": counts_json,
            });
            return (
                ok_result(
                    start.elapsed().as_secs_f64(),
                    format_untrusted_browser_result("browser_act", &payload),
                ),
                events,
            );
        }

        unreachable!("bounded 2-attempt loop always returns on attempt 1 or 2")
    }

    // -----------------------------------------------------------------------
    // 5. browser_screenshot
    // -----------------------------------------------------------------------
    fn execute_screenshot(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        run_deadline: Option<Instant>,
        resolver: &dyn DnsResolver,
        artifacts: &mut ArtifactStore,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events = Vec::new();

        if self.sample_remaining_wall_ms(run_deadline) == 0 {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired before browser_screenshot",
                ),
                events,
            );
        }
        let Some(args_obj) = call.args.as_object() else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_screenshot arguments must be an object",
                ),
                events,
            );
        };
        for k in args_obj.keys() {
            if !matches!(k.as_str(), "session_id" | "tab_id" | "full_page" | "format") {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_INVALID_ARGS",
                        &format!("WEB_INVALID_ARGS: unknown argument {:?}", k),
                    ),
                    events,
                );
            }
        }
        let Some(session_id) = args_obj.get("session_id").and_then(Value::as_str) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_screenshot requires session_id",
                ),
                events,
            );
        };
        let full_page = match args_obj.get("full_page") {
            None => false,
            Some(v) => match v.as_bool() {
                Some(b) => b,
                None => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: full_page must be boolean",
                        ),
                        events,
                    )
                }
            },
        };
        let format = match args_obj.get("format") {
            None => "png",
            Some(v) => match v.as_str() {
                Some("png") => "png",
                Some("jpeg") => "jpeg",
                _ => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: format must be \"png\" or \"jpeg\"",
                        ),
                        events,
                    )
                }
            },
        };

        let Some(sess) = self.sessions.get_mut(session_id) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    &format!("WEB_INVALID_ARGS: unknown session_id {:?}", session_id),
                ),
                events,
            );
        };
        if let Err((tinfo, tevs)) = sess.check_liveness_or_terminate(cancel) {
            for payload in tevs {
                events.push(WebJournalEvent { payload });
            }
            events.push(WebJournalEvent {
                payload: terminated_browser_call_event(
                    session_id,
                    "browser_screenshot",
                    "T0",
                    start.elapsed().as_millis() as u64,
                    &tinfo,
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_SESSION_TERMINATED",
                    "WEB_BROWSER_SESSION_TERMINATED: browser session is permanently terminated",
                ),
                events,
            );
        }
        if !sess.capabilities.supports_screenshot {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_ADAPTER_CAPABILITY_UNSUPPORTED",
                    "WEB_ADAPTER_CAPABILITY_UNSUPPORTED: adapter does not support screenshots",
                ),
                events,
            );
        }
        let tab_id = match sess.resolve_tab_id(args_obj.get("tab_id").and_then(Value::as_str)) {
            Ok(t) => t,
            Err(e) => {
                return (
                    err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", &e),
                    events,
                )
            }
        };
        let plugin_id = sess.loaded.manifest.id.clone();
        let egress_enforcement = sess.egress_enforcement;
        let prior_url = sess
            .tabs
            .get(&tab_id)
            .map(|t| t.url.clone())
            .unwrap_or_else(|| "about:blank".into());

        self.next_screenshot_seq += 1;
        let artifact_id = format!("bshot_{}_{:04}", session_id, self.next_screenshot_seq);
        let ext = if format == "jpeg" { "jpg" } else { "png" };
        let out_dir = artifacts.run_dir().to_path_buf();
        if let Err(e) = fs::create_dir_all(&out_dir) {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_ARTIFACT_ERROR",
                    &format!("failed to create artifact dir: {}", e),
                ),
                events,
            );
        }
        let out_path = out_dir.join(format!("{}.{}", artifact_id, ext));
        if let Err(e) = profile::ensure_path_outside_worktree_and_git(
            &out_path,
            &self.worktree,
            "screenshot output_path",
        ) {
            return (
                err_result(start.elapsed().as_secs_f64(), "WEB_ARTIFACT_ERROR", &e),
                events,
            );
        }

        let rem_dispatch = self.sample_remaining_wall_ms(run_deadline);
        if rem_dispatch == 0 {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired",
                ),
                events,
            );
        }
        let rpc_timeout_ms =
            clamp_rpc_timeout_ms(self.policy.browser.action_timeout_ms, rem_dispatch);
        let rpc_deadline = Instant::now() + Duration::from_millis(rpc_timeout_ms);

        let params = json!({
            "tab_id": tab_id,
            "full_page": full_page,
            "format": format,
            "output_path": out_path.to_string_lossy(),
            "max_bytes": self.policy.browser.max_screenshot_bytes,
            "timeout_ms": rpc_timeout_ms,
        });

        let sess = self.sessions.get_mut(session_id).unwrap();
        let resp = match sess.exchange("browser.screenshot", params, rpc_deadline, cancel, None) {
            Ok(v) => v,
            Err((te, _tinfo, tevs)) => {
                for payload in tevs {
                    events.push(WebJournalEvent { payload });
                }
                let code = transport_error_to_host_code(&te);
                return (
                    err_result(start.elapsed().as_secs_f64(), code, te.message()),
                    events,
                );
            }
        };

        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let _ = fs::remove_file(&out_path);
            let (req_d, blk_d) = sess
                .cumulative_network
                .fold_summary(resp.pointer("/error/network_events_summary"));
            let ecode = resp
                .pointer("/error/code")
                .and_then(Value::as_str)
                .unwrap_or("adapter_unavailable");
            let emsg = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("screenshot failed");
            let host_code = map_adapter_error_code(ecode);
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_screenshot",
                    "T0",
                    None,
                    None,
                    None,
                    ecode,
                    start.elapsed().as_millis() as u64,
                    req_d,
                    blk_d,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    host_code,
                    &format!("{}: {}", host_code, emsg),
                ),
                events,
            );
        }

        let Some(result_obj) = resp.get("result").and_then(Value::as_object) else {
            let _ = fs::remove_file(&out_path);
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_ADAPTER_ERROR",
                    "WEB_BROWSER_ADAPTER_ERROR: browser.screenshot missing result",
                ),
                events,
            );
        };
        let (req_d, blk_d) = sess
            .cumulative_network
            .fold_summary(result_obj.get("network_events_summary"));

        let allow_blank = prior_url == "about:blank";
        let (final_url, final_origin, final_url_verification, degraded_reasons) = match self
            .verify_post_call_final_url(
                result_obj.get("final_url").and_then(Value::as_str),
                Some(&prior_url),
                allow_blank,
                resolver,
                &plugin_id,
            ) {
            Ok(v) => v,
            Err((code, msg)) => {
                let _ = fs::remove_file(&out_path);
                return (
                    err_result(start.elapsed().as_secs_f64(), code, &msg),
                    events,
                );
            }
        };

        // Host readback verification: regular non-symlink, size cap, magic bytes, SHA-256!
        let raw_bytes = match fs::symlink_metadata(&out_path) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                match fs::read(&out_path) {
                    Ok(b) => b,
                    Err(e) => {
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_ARTIFACT_ERROR",
                                &format!("failed to read screenshot: {}", e),
                            ),
                            events,
                        );
                    }
                }
            }
            _ => {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_ARTIFACT_ERROR",
                        "screenshot file missing or invalid",
                    ),
                    events,
                );
            }
        };
        if raw_bytes.len() > self.policy.browser.max_screenshot_bytes {
            let _ = fs::remove_file(&out_path);
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_ARTIFACT_ERROR",
                    "screenshot exceeded max_screenshot_bytes",
                ),
                events,
            );
        }
        let magic_ok = match format {
            "png" => raw_bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]),
            "jpeg" => raw_bytes.starts_with(&[0xFF, 0xD8, 0xFF]),
            _ => false,
        };
        if !magic_ok {
            let _ = fs::remove_file(&out_path);
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_ADAPTER_ERROR",
                    "WEB_BROWSER_ADAPTER_ERROR: screenshot magic bytes do not match declared format",
                ),
                events,
            );
        }
        let actual_sha = sha256_hex(&raw_bytes);
        if let Some(reported_sha) = result_obj.get("sha256").and_then(Value::as_str) {
            if !reported_sha.eq_ignore_ascii_case(&actual_sha) {
                let _ = fs::remove_file(&out_path);
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_BROWSER_ADAPTER_ERROR",
                        "WEB_BROWSER_ADAPTER_ERROR: screenshot SHA-256 readback mismatch",
                    ),
                    events,
                );
            }
        }

        let mime_type = if format == "jpeg" {
            "image/jpeg"
        } else {
            "image/png"
        };
        let width = result_obj.get("width").and_then(Value::as_u64).unwrap_or(0);
        let height = result_obj
            .get("height")
            .and_then(Value::as_u64)
            .unwrap_or(0);

        events.push(WebJournalEvent {
            payload: simple_browser_call_event(
                session_id,
                Some(&tab_id),
                "browser_screenshot",
                "T0",
                final_origin.as_deref(),
                Some(&if final_url == "about:blank" {
                    "about:blank".into()
                } else {
                    redact_url_for_journal(&final_url)
                }),
                Some(&final_url_verification),
                "ok",
                start.elapsed().as_millis() as u64,
                req_d,
                blk_d,
                &degraded_reasons,
            ),
        });

        let payload = json!({
            "session_id": session_id,
            "tab_id": tab_id,
            "url": final_url,
            "final_url_verification": final_url_verification,
            "artifact_id": artifact_id,
            "artifact_path": out_path.to_string_lossy(),
            "sha256": actual_sha,
            "mime_type": mime_type,
            "bytes": raw_bytes.len(),
            "width": width,
            "height": height,
            "enforcement": {
                "url_admission": EnforcementLabel::HostEnforced.as_str(),
                "egress_enforcement": egress_enforcement.as_str(),
            },
            "degraded_reasons": degraded_reasons,
        });
        (
            ok_result(
                start.elapsed().as_secs_f64(),
                format_untrusted_browser_result("browser_screenshot", &payload),
            ),
            events,
        )
    }

    // -----------------------------------------------------------------------
    // 6. browser_eval (Correction 01 F1/B1/RC-1 + BASE-DESIGN R1/D3)
    // -----------------------------------------------------------------------
    fn execute_eval(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        run_deadline: Option<Instant>,
        resolver: &dyn DnsResolver,
        sink: &mut dyn JournalEventSink,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events = Vec::new();

        // Step 1: Admission deadline gate (Sample 1)
        if self.sample_remaining_wall_ms(run_deadline) == 0 {
            let sid = call
                .args
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    sid,
                    None,
                    "browser_eval",
                    "T2",
                    None,
                    None,
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: run wall budget exhausted before browser_eval",
                ),
                events,
            );
        }

        // Step 2: Argument validation (RC-1: timeout_ms integer in 1..=5000)
        let Some(args_obj) = call.args.as_object() else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_eval arguments must be an object",
                ),
                events,
            );
        };
        for k in args_obj.keys() {
            if !matches!(
                k.as_str(),
                "session_id" | "tab_id" | "expression" | "timeout_ms"
            ) {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_INVALID_ARGS",
                        &format!("WEB_INVALID_ARGS: unknown browser_eval argument {:?}", k),
                    ),
                    events,
                );
            }
        }
        let Some(session_id) = args_obj.get("session_id").and_then(Value::as_str) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_eval requires session_id",
                ),
                events,
            );
        };
        let Some(expression) = args_obj.get("expression").and_then(Value::as_str) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_eval requires expression",
                ),
                events,
            );
        };
        if expression.is_empty() || expression.len() > MAX_EVAL_EXPRESSION_BYTES {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: expression must be 1..=8192 bytes",
                ),
                events,
            );
        }
        let requested_timeout_ms: Option<u64> = match args_obj.get("timeout_ms") {
            None => None,
            Some(v) => match v.as_u64() {
                Some(n) if (1..=MAX_EVAL_TIMEOUT_SCHEMA_MS).contains(&n) => Some(n),
                _ => {
                    return (
                        err_result(
                            start.elapsed().as_secs_f64(),
                            "WEB_INVALID_ARGS",
                            "WEB_INVALID_ARGS: browser_eval.timeout_ms must be an integer in 1..=5000",
                        ),
                        events,
                    );
                }
            },
        };

        // R4 terminal session check
        let Some(sess) = self.sessions.get_mut(session_id) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    &format!("WEB_INVALID_ARGS: unknown session_id {:?}", session_id),
                ),
                events,
            );
        };
        if let Err((tinfo, tevs)) = sess.check_liveness_or_terminate(cancel) {
            for payload in tevs {
                events.push(WebJournalEvent { payload });
            }
            events.push(WebJournalEvent {
                payload: terminated_browser_call_event(
                    session_id,
                    "browser_eval",
                    "T2",
                    start.elapsed().as_millis() as u64,
                    &tinfo,
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_SESSION_TERMINATED",
                    "WEB_BROWSER_SESSION_TERMINATED: browser session is permanently terminated",
                ),
                events,
            );
        }
        if !sess.capabilities.supports_js_eval {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_ADAPTER_CAPABILITY_UNSUPPORTED",
                    "WEB_ADAPTER_CAPABILITY_UNSUPPORTED: adapter does not support browser_eval",
                ),
                events,
            );
        }

        let tab_id = match sess.resolve_tab_id(args_obj.get("tab_id").and_then(Value::as_str)) {
            Ok(t) => t,
            Err(e) => {
                return (
                    err_result(start.elapsed().as_secs_f64(), "WEB_INVALID_ARGS", &e),
                    events,
                )
            }
        };
        let (
            tab_url,
            tab_origin,
            profile_id,
            is_ephemeral,
            backend,
            plugin_id,
            egress_enforcement,
            base_degraded,
        ) = {
            let tab = sess.tabs.get(&tab_id).unwrap();
            (
                tab.url.clone(),
                tab.origin.clone(),
                sess.profile_id.clone(),
                sess.is_ephemeral,
                sess.backend.clone(),
                sess.loaded.manifest.id.clone(),
                sess.egress_enforcement,
                egress_enforcement_for_policy(&self.policy, &sess.capabilities).1,
            )
        };
        let redacted_url = if tab_url == "about:blank" {
            "about:blank".to_string()
        } else {
            redact_url_for_journal(&tab_url)
        };

        // Evaluate tier + js_eval gate
        let decision = evaluate_tier_policy(
            &self.policy.browser,
            self.policy.egress_mode,
            InteractionTier::T2,
            true,
            false,
        );
        let (approval_source, risk_acceptance_sha256) = match decision {
            TierDecision::Allow {
                approval_source,
                risk_acceptance_sha256,
            } => (approval_source, risk_acceptance_sha256),
            TierDecision::Deny { error_code, reason } => {
                events.push(WebJournalEvent {
                    payload: json!({
                        "event": "browser_policy_denied",
                        "session_id": session_id,
                        "tool": "browser_eval",
                        "tier": "T2",
                        "tier_classification_basis": "HOST-ENFORCED:js_eval",
                        "model_declared_risk_tier": Value::Null,
                        "deescalation_ignored": false,
                        "action": "eval",
                        "url": redacted_url,
                        "reason": reason,
                        "enforcement": EnforcementLabel::HostEnforced.as_str(),
                    }),
                });
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        error_code,
                        &format!("{}: {}", error_code, reason),
                    ),
                    events,
                );
            }
            TierDecision::Confirm => {
                let req = BrowserConfirmRequest {
                    effective_tier: InteractionTier::T2,
                    tier_classification_basis: "HOST-ENFORCED:js_eval".into(),
                    action: "eval".into(),
                    origin: tab_origin.clone(),
                    redacted_url: redacted_url.clone(),
                    profile_id: profile_id.clone(),
                    profile_kind: if is_ephemeral {
                        "ephemeral".into()
                    } else {
                        "named".into()
                    },
                    ref_id: None,
                    target_role: None,
                    target_name: None,
                    script_preview: Some(expression.chars().take(120).collect()),
                    enforcement_level: EnforcementLabel::HostEnforced,
                };
                let ans = self
                    .confirm_callback
                    .as_mut()
                    .map(|cb| cb.confirm(&req))
                    .unwrap_or(BrowserConfirmAnswer::Unavailable);
                match ans {
                    BrowserConfirmAnswer::Approve => ("interactive_confirm", None),
                    BrowserConfirmAnswer::Deny => {
                        events.push(WebJournalEvent {
                            payload: json!({
                                "event": "browser_policy_denied",
                                "session_id": session_id,
                                "tool": "browser_eval",
                                "tier": "T2",
                                "tier_classification_basis": "HOST-ENFORCED:js_eval",
                                "model_declared_risk_tier": Value::Null,
                                "deescalation_ignored": false,
                                "action": "eval",
                                "url": redacted_url,
                                "reason": "operator denied browser_eval confirmation",
                                "enforcement": EnforcementLabel::HostEnforced.as_str(),
                            }),
                        });
                        return (
                            err_result(
                                start.elapsed().as_secs_f64(),
                                "WEB_BROWSER_POLICY_DENIED",
                                "WEB_BROWSER_POLICY_DENIED: operator denied browser_eval",
                            ),
                            events,
                        );
                    }
                    BrowserConfirmAnswer::Unavailable => {
                        events.push(WebJournalEvent {
                            payload: json!({
                                "event": "browser_policy_denied",
                                "session_id": session_id,
                                "tool": "browser_eval",
                                "tier": "T2",
                                "tier_classification_basis": "HOST-ENFORCED:js_eval",
                                "model_declared_risk_tier": Value::Null,
                                "deescalation_ignored": false,
                                "action": "eval",
                                "url": redacted_url,
                                "reason": "interactive confirmation required for browser_eval",
                                "enforcement": EnforcementLabel::HostEnforced.as_str(),
                            }),
                        });
                        return (err_result(start.elapsed().as_secs_f64(), "WEB_BROWSER_CONFIRMATION_REQUIRED", "WEB_BROWSER_CONFIRMATION_REQUIRED: confirmation unavailable for browser_eval"), events);
                    }
                }
            }
        };

        // Step 3: Post-confirmation / pre-journal deadline check (Sample 2)
        if self.sample_remaining_wall_ms(run_deadline) == 0 {
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_eval",
                    "T2",
                    tab_origin.as_deref(),
                    Some(&redacted_url),
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired before journaling",
                ),
                events,
            );
        }

        // Step 4: R1 Pre-dispatch durable attempt record
        let effect_id = self.next_effect_id();
        let eval_sha = sha256_hex(expression.as_bytes());
        let attempt_ev = WebJournalEvent {
            payload: json!({
                "event": "browser_external_side_effect",
                "schema": "vb-agent-browser-side-effect/1",
                "effect_id": effect_id,
                "phase": "attempt",
                "session_id": session_id,
                "tab_id": tab_id,
                "backend": backend,
                "tier": "T2",
                "tier_classification_basis": "HOST-ENFORCED:js_eval",
                "model_declared_risk_tier": Value::Null,
                "deescalation_ignored": false,
                "action": "eval",
                "origin": tab_origin,
                "url": redacted_url,
                "profile_id": profile_id,
                "profile_kind": if is_ephemeral { "ephemeral" } else { "named" },
                "snapshot_id": Value::Null,
                "ref": Value::Null,
                "target_role": Value::Null,
                "target_name_excerpt": Value::Null,
                "arg_summary": {
                    "text_len": expression.len(),
                    "upload_count": 0,
                    "eval_sha256": eval_sha,
                },
                "approval_source": approval_source,
                "risk_acceptance_sha256": risk_acceptance_sha256,
                "egress_enforcement": egress_enforcement.as_str(),
                "timestamp_ms": now_ms(),
            }),
        };
        if let Err(e) = sink.append_durable(&attempt_ev) {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_JOURNAL_WRITE_FAILED",
                    &format!("WEB_BROWSER_JOURNAL_WRITE_FAILED: {}", e),
                ),
                events,
            );
        }
        if let Some(ref mut hook) = self.after_attempt_durable_hook {
            hook(&effect_id);
        }

        // Step 5: Pre-write dispatch deadline re-sample (Sample 3 — Correction 01 B1)
        let rem_dispatch = self.sample_remaining_wall_ms(run_deadline);
        if rem_dispatch == 0 {
            let paired = WebJournalEvent {
                payload: json!({
                    "event": "browser_external_side_effect",
                    "schema": "vb-agent-browser-side-effect/1",
                    "effect_id": effect_id,
                    "phase": "failed",
                    "session_id": session_id,
                    "tab_id": tab_id,
                    "backend": backend,
                    "tier": "T2",
                    "action": "eval",
                    "reason": "deadline_expired_before_dispatch",
                    "outcome": "deadline_expired_before_dispatch",
                    "error_code": "WEB_BROWSER_TIMEOUT",
                    "post_url": Value::Null,
                    "final_url_verification": Value::Null,
                    "network_requests_delta": Value::Null,
                    "blocked_requests_delta": Value::Null,
                    "elapsed_ms": start.elapsed().as_millis() as u64,
                    "timestamp_ms": now_ms(),
                }),
            };
            let _ = sink.append_durable(&paired);
            events.push(WebJournalEvent {
                payload: simple_browser_call_event(
                    session_id,
                    Some(&tab_id),
                    "browser_eval",
                    "T2",
                    tab_origin.as_deref(),
                    Some(&redacted_url),
                    None,
                    "deadline_expired",
                    start.elapsed().as_millis() as u64,
                    None,
                    None,
                    &[],
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_TIMEOUT",
                    "WEB_BROWSER_TIMEOUT: deadline expired before dispatch",
                ),
                events,
            );
        }

        // Step 6: Panic-free eval timeout clamping strictly from `rem_dispatch`
        let effective_eval_timeout_ms = clamp_eval_timeout_ms(
            requested_timeout_ms,
            self.policy.browser.max_eval_timeout_ms,
            self.policy.browser.action_timeout_ms,
            rem_dispatch,
        );
        let rpc_deadline = Instant::now() + Duration::from_millis(effective_eval_timeout_ms);

        let params = json!({
            "tab_id": tab_id,
            "expression": expression,
            "timeout_ms": effective_eval_timeout_ms,
            "max_result_bytes": MAX_EVAL_RESULT_BYTES,
        });

        let sess = self.sessions.get_mut(session_id).unwrap();
        let resp = match sess.exchange(
            "browser.eval",
            params,
            rpc_deadline,
            cancel,
            Some(&effect_id),
        ) {
            Ok(v) => v,
            Err((te, _tinfo, tevs)) => {
                for payload in tevs {
                    events.push(WebJournalEvent { payload });
                }
                let host_code = transport_error_to_host_code(&te);
                let outcome_str = match te {
                    TransportError::UnexpectedExit { .. } => "adapter_died_in_flight",
                    TransportError::Timeout(_) => "timeout",
                    TransportError::Cancelled(_) => "cancelled",
                    _ => "protocol_error",
                };
                let completion = WebJournalEvent {
                    payload: json!({
                        "event": "browser_external_side_effect",
                        "schema": "vb-agent-browser-side-effect/1",
                        "effect_id": effect_id,
                        "phase": "unknown",
                        "session_id": session_id,
                        "tab_id": tab_id,
                        "backend": backend,
                        "tier": "T2",
                        "action": "eval",
                        "post_url": Value::Null,
                        "final_url_verification": Value::Null,
                        "outcome": outcome_str,
                        "error_code": host_code,
                        "network_requests_delta": Value::Null,
                        "blocked_requests_delta": Value::Null,
                        "elapsed_ms": start.elapsed().as_millis() as u64,
                        "timestamp_ms": now_ms(),
                    }),
                };
                let _ = sink.append_durable(&completion);
                return (
                    err_result(start.elapsed().as_secs_f64(), host_code, te.message()),
                    events,
                );
            }
        };

        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            let (req_d, blk_d) = sess
                .cumulative_network
                .fold_summary(resp.pointer("/error/network_events_summary"));
            let ecode = resp
                .pointer("/error/code")
                .and_then(Value::as_str)
                .unwrap_or("eval_error");
            let emsg = resp
                .pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("eval failed");
            let host_code = map_adapter_error_code(ecode);
            let completion = WebJournalEvent {
                payload: json!({
                    "event": "browser_external_side_effect",
                    "schema": "vb-agent-browser-side-effect/1",
                    "effect_id": effect_id,
                    "phase": "failed",
                    "session_id": session_id,
                    "tab_id": tab_id,
                    "backend": backend,
                    "tier": "T2",
                    "action": "eval",
                    "post_url": Value::Null,
                    "final_url_verification": Value::Null,
                    "outcome": ecode,
                    "error_code": host_code,
                    "network_requests_delta": req_d,
                    "blocked_requests_delta": blk_d,
                    "elapsed_ms": start.elapsed().as_millis() as u64,
                    "timestamp_ms": now_ms(),
                }),
            };
            let _ = sink.append_durable(&completion);
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    host_code,
                    &format!("{}: {}", host_code, emsg),
                ),
                events,
            );
        }

        let Some(result_obj) = resp.get("result").and_then(Value::as_object) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_ADAPTER_ERROR",
                    "WEB_BROWSER_ADAPTER_ERROR: browser.eval missing result",
                ),
                events,
            );
        };
        let (req_d, blk_d) = sess
            .cumulative_network
            .fold_summary(result_obj.get("network_events_summary"));
        let counts_json = sess.cumulative_network.to_json();

        let allow_blank = tab_url == "about:blank";
        let (final_url, final_origin, final_url_verification, mut degraded_reasons) = match self
            .verify_post_call_final_url(
                result_obj.get("final_url").and_then(Value::as_str),
                Some(&tab_url),
                allow_blank,
                resolver,
                &plugin_id,
            ) {
            Ok(v) => v,
            Err((code, msg)) => {
                let completion = WebJournalEvent {
                    payload: json!({
                        "event": "browser_external_side_effect",
                        "schema": "vb-agent-browser-side-effect/1",
                        "effect_id": effect_id,
                        "phase": "failed",
                        "session_id": session_id,
                        "tab_id": tab_id,
                        "backend": backend,
                        "tier": "T2",
                        "action": "eval",
                        "post_url": Value::Null,
                        "final_url_verification": "unverifiable",
                        "outcome": "policy_denied",
                        "error_code": code,
                        "network_requests_delta": req_d,
                        "blocked_requests_delta": blk_d,
                        "elapsed_ms": start.elapsed().as_millis() as u64,
                        "timestamp_ms": now_ms(),
                    }),
                };
                let _ = sink.append_durable(&completion);
                return (
                    err_result(start.elapsed().as_secs_f64(), code, &msg),
                    events,
                );
            }
        };
        for d in base_degraded {
            if !degraded_reasons.contains(&d) {
                degraded_reasons.push(d);
            }
        }

        let redacted_post = if final_url == "about:blank" {
            "about:blank".to_string()
        } else {
            redact_url_for_journal(&final_url)
        };
        let completion = WebJournalEvent {
            payload: json!({
                "event": "browser_external_side_effect",
                "schema": "vb-agent-browser-side-effect/1",
                "effect_id": effect_id,
                "phase": "settled",
                "session_id": session_id,
                "tab_id": tab_id,
                "backend": backend,
                "tier": "T2",
                "action": "eval",
                "post_url": redacted_post,
                "final_url_verification": final_url_verification,
                "outcome": "ok",
                "error_code": Value::Null,
                "network_requests_delta": req_d,
                "blocked_requests_delta": blk_d,
                "elapsed_ms": start.elapsed().as_millis() as u64,
                "timestamp_ms": now_ms(),
            }),
        };
        let _ = sink.append_durable(&completion);

        events.push(WebJournalEvent {
            payload: simple_browser_call_event(
                session_id,
                Some(&tab_id),
                "browser_eval",
                "T2",
                final_origin.as_deref(),
                Some(&redacted_post),
                Some(&final_url_verification),
                "ok",
                start.elapsed().as_millis() as u64,
                req_d,
                blk_d,
                &degraded_reasons,
            ),
        });

        let payload = json!({
            "session_id": session_id,
            "tab_id": tab_id,
            "effect_id": effect_id,
            "result_json": result_obj.get("result_json").cloned().unwrap_or(Value::Null),
            "truncated": result_obj.get("truncated").and_then(Value::as_bool).unwrap_or(false),
            "artifact_id": Value::Null,
            "url": final_url,
            "final_url_verification": final_url_verification,
            "enforcement": {
                "url_admission": EnforcementLabel::HostEnforced.as_str(),
                "egress_enforcement": egress_enforcement.as_str(),
            },
            "egress_enforcement": egress_enforcement.as_str(),
            "degraded_reasons": degraded_reasons,
            "network_counts": counts_json,
        });
        (
            ok_result(
                start.elapsed().as_secs_f64(),
                format_untrusted_browser_result("browser_eval", &payload),
            ),
            events,
        )
    }

    // -----------------------------------------------------------------------
    // 7. browser_close
    // -----------------------------------------------------------------------
    fn execute_close(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        _run_deadline: Option<Instant>,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events = Vec::new();
        let Some(args_obj) = call.args.as_object() else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_close arguments must be an object",
                ),
                events,
            );
        };
        for k in args_obj.keys() {
            if k != "session_id" {
                return (
                    err_result(
                        start.elapsed().as_secs_f64(),
                        "WEB_INVALID_ARGS",
                        &format!("WEB_INVALID_ARGS: unknown argument {:?}", k),
                    ),
                    events,
                );
            }
        }
        let Some(session_id) = args_obj.get("session_id").and_then(Value::as_str) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    "WEB_INVALID_ARGS: browser_close requires session_id",
                ),
                events,
            );
        };

        let Some(sess) = self.sessions.get_mut(session_id) else {
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_INVALID_ARGS",
                    &format!("WEB_INVALID_ARGS: unknown session_id {:?}", session_id),
                ),
                events,
            );
        };

        // R4: if already terminated (or adapter died before explicit close), fail closed with WEB_BROWSER_SESSION_TERMINATED
        if let Err((tinfo, tevs)) = sess.check_liveness_or_terminate(cancel) {
            for payload in tevs {
                events.push(WebJournalEvent { payload });
            }
            events.push(WebJournalEvent {
                payload: terminated_browser_call_event(
                    session_id,
                    "browser_close",
                    "T0",
                    start.elapsed().as_millis() as u64,
                    &tinfo,
                ),
            });
            return (
                err_result(
                    start.elapsed().as_secs_f64(),
                    "WEB_BROWSER_SESSION_TERMINATED",
                    "WEB_BROWSER_SESSION_TERMINATED: browser session is already terminated",
                ),
                events,
            );
        }

        let close_deadline = Instant::now() + crate::plugin::DEFAULT_CLEANUP_WINDOW;
        let (info, tevs) = sess.close_gracefully("explicit_close", close_deadline, cancel);
        for payload in tevs {
            events.push(WebJournalEvent { payload });
        }

        let ownership = sess.ownership.clone();
        let cumulative = sess.cumulative_network.to_json();
        events.push(WebJournalEvent {
            payload: simple_browser_call_event(
                session_id,
                None,
                "browser_close",
                "T0",
                None,
                None,
                None,
                "ok",
                start.elapsed().as_millis() as u64,
                None,
                None,
                &[],
            ),
        });

        let payload = json!({
            "session_id": session_id,
            "ownership": ownership,
            "settlement_outcome": info.settlement_outcome,
            "profile_lock_released": info.profile_lock_released,
            "cumulative_network_counts": cumulative,
        });
        (
            ok_result(
                start.elapsed().as_secs_f64(),
                format_untrusted_browser_result("browser_close", &payload),
            ),
            events,
        )
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------
    fn verify_post_call_final_url(
        &self,
        reported: Option<&str>,
        fallback_requested: Option<&str>,
        allow_about_blank: bool,
        resolver: &dyn DnsResolver,
        plugin_id: &str,
    ) -> Result<(String, Option<String>, String, Vec<String>), (&'static str, String)> {
        let mut degraded = Vec::new();
        let strict_policy = self.policy.egress_mode == EgressMode::AllowlistOnly
            || !self.policy.browser.browser_deny.is_empty()
            || !self.policy.browser.allowed_origins.is_empty();

        match reported.map(str::trim).filter(|s| !s.is_empty()) {
            Some(rep) => {
                let checked = check_browser_origin(
                    &self.policy,
                    rep,
                    &self.secret_envs,
                    resolver,
                    allow_about_blank,
                )
                .map_err(|ge| (ge.code(), ge.message().to_string()))?;
                if !checked.is_about_blank {
                    degraded.push(format!("plugin:{}:final_url_delegated", plugin_id));
                }
                Ok((
                    checked.url,
                    checked.origin,
                    "delegated_reported".to_string(),
                    degraded,
                ))
            }
            None => {
                if allow_about_blank && fallback_requested.is_none() {
                    return Ok((
                        "about:blank".to_string(),
                        None,
                        "delegated_reported".to_string(),
                        degraded,
                    ));
                }
                if strict_policy {
                    return Err((
                        "WEB_POLICY_DENIED",
                        format!(
                            "WEB_POLICY_DENIED: plugin:{} omitted final_url under strict policy",
                            plugin_id
                        ),
                    ));
                }
                degraded.push("final_url_unverifiable".to_string());
                let fallback = fallback_requested.unwrap_or("about:blank").to_string();
                let origin = reqwest::Url::parse(&fallback)
                    .ok()
                    .and_then(|u| policy::normalize_origin(&u));
                Ok((fallback, origin, "unverifiable".to_string(), degraded))
            }
        }
    }
}

fn egress_enforcement_for_policy(
    policy: &WebPolicy,
    caps: &BrowserCapabilities,
) -> (EnforcementLabel, Vec<String>) {
    let mut degraded = Vec::new();
    if caps.has_strict_request_interception() {
        (EnforcementLabel::Partial, degraded)
    } else {
        if policy.egress_mode == EgressMode::AllowlistOnly {
            degraded.push("browser:delegated_egress_unintercepted".to_string());
        }
        (EnforcementLabel::Delegated, degraded)
    }
}

fn parse_open_viewport_arg(val: &Value) -> Result<(u64, u64), String> {
    let Some(map) = val.as_object() else {
        return Err(
            "WEB_INVALID_ARGS: browser_open.viewport must be a JSON object with width and height"
                .into(),
        );
    };
    if map.len() != 2 || !map.contains_key("width") || !map.contains_key("height") {
        return Err(
            "WEB_INVALID_ARGS: browser_open.viewport must contain exact keys \"width\" and \"height\" (no partial objects or extra keys)"
                .into(),
        );
    }
    let Some(w) = map.get("width").and_then(Value::as_u64) else {
        return Err(
            "WEB_INVALID_ARGS: browser_open.viewport.width must be an exact integer".into(),
        );
    };
    let Some(h) = map.get("height").and_then(Value::as_u64) else {
        return Err(
            "WEB_INVALID_ARGS: browser_open.viewport.height must be an exact integer".into(),
        );
    };
    if w < MIN_VIEWPORT_WIDTH || w > HARD_MAX_VIEWPORT_WIDTH {
        return Err(format!(
            "WEB_INVALID_ARGS: browser_open.viewport.width {} out of range {}..={}",
            w, MIN_VIEWPORT_WIDTH, HARD_MAX_VIEWPORT_WIDTH
        ));
    }
    if h < MIN_VIEWPORT_HEIGHT || h > HARD_MAX_VIEWPORT_HEIGHT {
        return Err(format!(
            "WEB_INVALID_ARGS: browser_open.viewport.height {} out of range {}..={}",
            h, MIN_VIEWPORT_HEIGHT, HARD_MAX_VIEWPORT_HEIGHT
        ));
    }
    Ok((w, h))
}

fn map_adapter_error_code(code: &str) -> &'static str {
    match code {
        "policy_denied" => "WEB_POLICY_DENIED",
        "ssrf_blocked" => "WEB_SSRF_BLOCKED",
        "origin_http_error" => "WEB_ORIGIN_HTTP_ERROR",
        "invalid_args" => "WEB_INVALID_ARGS",
        "stale_ref" => "WEB_BROWSER_STALE_REF",
        "element_not_found" => "WEB_BROWSER_ELEMENT_NOT_FOUND",
        "navigation_failed" => "WEB_BROWSER_NAVIGATION_FAILED",
        "download_blocked" => "WEB_BROWSER_DOWNLOAD_BLOCKED",
        "eval_error" => "WEB_BROWSER_EVAL_ERROR",
        "timeout" => "WEB_BROWSER_TIMEOUT",
        "cancelled" => "WEB_CANCELLED",
        "attach_failed" => "WEB_BROWSER_ATTACH_FAILED",
        "viewport_outside_observation_domain" => "WEB_BROWSER_VIEWPORT_INVALID",
        _ => "WEB_BROWSER_ADAPTER_ERROR",
    }
}

fn transport_error_to_host_code(err: &TransportError) -> &'static str {
    match err {
        TransportError::Timeout(_) => "WEB_BROWSER_TIMEOUT",
        TransportError::Cancelled(_) => "WEB_CANCELLED",
        TransportError::UnexpectedExit { .. } => "WEB_BROWSER_SESSION_TERMINATED",
        TransportError::ProtocolError(_) => "WEB_BROWSER_SESSION_TERMINATED",
        TransportError::InvalidArgs(_) => "WEB_INVALID_ARGS",
    }
}

/// Exact BASE §3.5 L567 failed-open `browser_call` record adhering to A04 F-4:
/// `origin`, `url`, `final_url_verification`, `network_requests_delta`, and
/// `blocked_requests_delta` are ALL JSON `null`.
fn failed_open_browser_call_event(
    provisional_session_id: &str,
    tab_id: Option<&str>,
    tier: &str,
    outcome: &str,
    latency_ms: u64,
    degraded_reasons: &[String],
) -> Value {
    json!({
        "event": "browser_call",
        "session_id": provisional_session_id,
        "tab_id": tab_id,
        "tool": "browser_open",
        "tier": tier,
        "origin": Value::Null,
        "url": Value::Null,
        "final_url_verification": Value::Null,
        "outcome": outcome,
        "latency_ms": latency_ms,
        "network_requests_delta": Value::Null,
        "blocked_requests_delta": Value::Null,
        "degraded_reasons": degraded_reasons,
    })
}

#[allow(clippy::too_many_arguments)]
fn simple_browser_call_event(
    session_id: &str,
    tab_id: Option<&str>,
    tool: &str,
    tier: &str,
    origin: Option<&str>,
    url: Option<&str>,
    final_url_verification: Option<&str>,
    outcome: &str,
    latency_ms: u64,
    network_requests_delta: Option<u64>,
    blocked_requests_delta: Option<u64>,
    degraded_reasons: &[String],
) -> Value {
    json!({
        "event": "browser_call",
        "session_id": session_id,
        "tab_id": tab_id,
        "tool": tool,
        "tier": tier,
        "origin": origin,
        "url": url,
        "final_url_verification": final_url_verification,
        "outcome": outcome,
        "latency_ms": latency_ms,
        "network_requests_delta": network_requests_delta,
        "blocked_requests_delta": blocked_requests_delta,
        "degraded_reasons": degraded_reasons,
    })
}

fn terminated_browser_call_event(
    session_id: &str,
    tool: &str,
    tier: &str,
    latency_ms: u64,
    tinfo: &session::TerminatedInfo,
) -> Value {
    json!({
        "event": "browser_call",
        "session_id": session_id,
        "tab_id": Value::Null,
        "tool": tool,
        "tier": tier,
        "origin": Value::Null,
        "url": Value::Null,
        "final_url_verification": Value::Null,
        "outcome": "session_terminated",
        "settlement_outcome": tinfo.settlement_outcome,
        "profile_lock_released": tinfo.profile_lock_released,
        "latency_ms": latency_ms,
        "network_requests_delta": Value::Null,
        "blocked_requests_delta": Value::Null,
        "degraded_reasons": [],
    })
}

fn ok_result(wall: f64, output: String) -> ToolResult {
    ToolResult {
        ok: true,
        output,
        truncated: false,
        coverage_complete: false,
        read_window: None,
        tool_wall_seconds: wall,
        policy: "ALLOW".into(),
        command_status: None,
    }
}

fn err_result(wall: f64, policy_tag: &str, output: &str) -> ToolResult {
    let formatted = if policy_tag.starts_with("WEB_") && !output.contains(policy_tag) {
        format!("{}: {}", policy_tag, output)
    } else {
        output.to_string()
    };
    ToolResult {
        ok: false,
        output: formatted,
        truncated: false,
        coverage_complete: false,
        read_window: None,
        tool_wall_seconds: wall,
        policy: policy_tag.to_string(),
        command_status: None,
    }
}
