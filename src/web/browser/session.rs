//! Stateful W4 `WebBrowserSession` built over the shared `WebPluginTransport`
//! NDJSON v1 core, implementing provisional pre-admission disposal (F-1/F-5/N-1),
//! owned-vs-attached teardown, C6 settlement before `profile.lock` release, and
//! fail-closed permanent termination on timeout/cancel/protocol-error/adapter-death
//! (BASE-DESIGN §3.3.B.4, §3.6.C, R4, A04 B-1).

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::plugin::{
    web_plugin::{TransportError, WebPluginTransport},
    LifecycleOutcome, LoadedPlugin, DEFAULT_CLEANUP_WINDOW, PROTOCOL_VERSION,
};
use crate::types::CancellationToken;
use crate::web::browser::policy::{BrowserCapabilities, EnforcementLabel, IMDS_BLOCKED_HOSTS};
use crate::web::browser::profile::BrowserProfileLock;
use crate::web::browser::qualification::NetworkCountsByType;
use crate::web::browser::snapshot::BoundSnapshotRefs;
use crate::web::policy::WebPolicy;

const INIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CumulativeNetworkCounts {
    pub telemetry_available: bool,
    pub requests_total: Option<u64>,
    pub by_type: Option<NetworkCountsByType>,
    pub blocked_by_policy: Option<u64>,
}

impl CumulativeNetworkCounts {
    pub fn new(telemetry_available: bool) -> Self {
        if telemetry_available {
            Self {
                telemetry_available: true,
                requests_total: Some(0),
                by_type: Some(NetworkCountsByType::default()),
                blocked_by_policy: Some(0),
            }
        } else {
            Self {
                telemetry_available: false,
                requests_total: None,
                by_type: None,
                blocked_by_policy: None,
            }
        }
    }

    /// Fold one RPC's `network_events_summary` into the session cumulative totals
    /// and return `(requests_delta, blocked_delta)` (both `None` when telemetry unavailable).
    pub fn fold_summary(&mut self, summary: Option<&Value>) -> (Option<u64>, Option<u64>) {
        let Some(val) = summary else {
            return (None, None);
        };
        let Some((delta_total, delta_by_type, delta_blocked)) =
            NetworkCountsByType::from_summary_value(val)
        else {
            return (None, None);
        };
        self.telemetry_available = true;
        *self.requests_total.get_or_insert(0) += delta_total;
        self.by_type
            .get_or_insert_with(NetworkCountsByType::default)
            .add_assign(&delta_by_type);
        *self.blocked_by_policy.get_or_insert(0) += delta_blocked;
        (Some(delta_total), Some(delta_blocked))
    }

    pub fn to_json(&self) -> Value {
        if !self.telemetry_available {
            return json!({
                "telemetry_available": false,
                "requests_total": Value::Null,
                "by_type": {
                    "document": Value::Null,
                    "redirect": Value::Null,
                    "subresource": Value::Null,
                    "xhr_fetch": Value::Null,
                    "form_post": Value::Null,
                    "websocket_handshake": Value::Null,
                },
                "blocked_by_policy": Value::Null,
            });
        }
        let bt = self.by_type.clone().unwrap_or_default();
        json!({
            "telemetry_available": true,
            "requests_total": self.requests_total.unwrap_or(0),
            "by_type": {
                "document": bt.document,
                "redirect": bt.redirect,
                "subresource": bt.subresource,
                "xhr_fetch": bt.xhr_fetch,
                "form_post": bt.form_post,
                "websocket_handshake": bt.websocket_handshake,
            },
            "blocked_by_policy": self.blocked_by_policy.unwrap_or(0),
        })
    }
}

/// Per-tab host-tracked state inside a live `WebBrowserSession`.
#[derive(Debug, Clone)]
pub struct BrowserTabState {
    pub tab_id: String,
    pub url: String,
    pub origin: Option<String>,
    pub title: String,
    pub navigation_epoch: u64,
    pub final_url_verification: String,
    /// Strictly the last validated actual viewport reported by the adapter (`1..=10_000`),
    /// never a synthetic clamped substitute (A04 §3.2.B).
    pub observed_viewport: Option<(u64, u64)>,
    pub latest_refs: Option<BoundSnapshotRefs>,
}

/// Terminal state recorded once a session ends (normal close, shutdown, timeout,
/// cancel, protocol error, or mid-session adapter death).
#[derive(Debug, Clone)]
pub struct TerminatedInfo {
    pub termination_reason: String,
    pub terminal_error_code: Option<String>,
    pub settlement_outcome: String,
    pub lifecycle_outcome: LifecycleOutcome,
    pub exit_code: Option<i32>,
    pub profile_lock_released: bool,
    pub ephemeral_dir_cleaned: bool,
    pub cleanup_error: Option<String>,
}

#[derive(Debug, Clone)]
pub enum SessionState {
    Live,
    Terminated(TerminatedInfo),
}

/// Result of F-1 / F-5 pre-admission failed-open disposal.
pub struct PreAdmissionDisposal {
    pub settlement_event: Value,
    pub lifecycle_outcome: LifecycleOutcome,
    pub profile_lock_released: bool,
    pub ephemeral_dir_cleaned: bool,
}

/// Provisional spawned adapter + acquired lock before `browser_open` admission.
/// Guarantees ordered cleanup (`browser.close` if initialized -> `TreeGuard` + C6
/// `observe_settlement` -> release `BrowserProfileLock` -> remove owned ephemeral
/// dir iff settled `Closed`) on every pre-admission failure (A04 F-1, F-5, N-1).
pub struct ProvisionalBrowserSpawn {
    pub session_id: String,
    pub backend: String,
    pub loaded: LoadedPlugin,
    pub ownership: String,
    pub is_ephemeral: bool,
    pub profile_id: String,
    pub profile_dir: PathBuf,
    pub(crate) transport: Option<WebPluginTransport>,
    pub profile_lock: Option<BrowserProfileLock>,
    pub initialized: bool,
    pub runtime_capabilities: Option<BrowserCapabilities>,
    pub browser_pid: Option<u32>,
    pub started_at: Instant,
    disposed: bool,
}

impl ProvisionalBrowserSpawn {
    #[allow(clippy::too_many_arguments)]
    pub fn spawn(
        session_id: String,
        backend: String,
        loaded: &LoadedPlugin,
        secret_envs: &[String],
        ownership: String,
        is_ephemeral: bool,
        profile_id: String,
        profile_dir: PathBuf,
        profile_lock: BrowserProfileLock,
    ) -> Result<Self, (String, BrowserProfileLock)> {
        let transport = match WebPluginTransport::spawn(loaded, secret_envs, false) {
            Ok(t) => t,
            Err(e) => return Err((e, profile_lock)),
        };
        Ok(Self {
            session_id,
            backend,
            loaded: loaded.clone(),
            ownership,
            is_ephemeral,
            profile_id,
            profile_dir,
            transport: Some(transport),
            profile_lock: Some(profile_lock),
            initialized: false,
            runtime_capabilities: None,
            browser_pid: None,
            started_at: Instant::now(),
            disposed: false,
        })
    }

    /// Execute the `init` handshake and verify runtime capability consistency.
    #[allow(clippy::too_many_arguments)]
    pub fn handshake(
        &mut self,
        policy: &WebPolicy,
        quarantine_dir: Option<&PathBuf>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<BrowserCapabilities, (String, String)> {
        let manifest_caps = self
            .loaded
            .manifest
            .browser_capabilities
            .as_ref()
            .ok_or_else(|| {
                (
                    "WEB_ADAPTER_CAPABILITY_MISMATCH".to_string(),
                    "plugin manifest missing browser_capabilities".to_string(),
                )
            })?
            .clone();

        let user_data_dir = self
            .profile_lock
            .as_ref()
            .map(|l| l.user_data_dir.to_string_lossy().into_owned())
            .unwrap_or_else(|| {
                self.profile_dir
                    .join("user-data")
                    .to_string_lossy()
                    .into_owned()
            });

        let init_params = json!({
            "protocol_version": PROTOCOL_VERSION,
            "roles": self.loaded.manifest.roles,
            "probe_mode": false,
            "allow_loopback_override": false,
            "plugin": {
                "id": self.loaded.manifest.id,
                "version": self.loaded.manifest.version,
            },
            "ownership": self.ownership,
            "attach_cdp_url": policy.browser.attach_cdp_url_trimmed(),
            "profile": {
                "profile_id": self.profile_id,
                "kind": if self.is_ephemeral { "ephemeral" } else { "named" },
                "profile_dir": user_data_dir,
                "allowed_origins": policy.browser.allowed_origins,
            },
            "download_policy": {
                "mode": match policy.browser.downloads {
                    crate::web::policy::BrowserDownloadPolicy::Deny => "deny",
                    crate::web::policy::BrowserDownloadPolicy::Quarantine => "quarantine",
                },
                "quarantine_dir": quarantine_dir.map(|p| p.to_string_lossy().into_owned()),
                "max_download_bytes": policy.browser.max_download_bytes,
            },
            "policy": {
                "egress_mode": policy.egress_mode.as_str(),
                "browser_allow": policy.browser.browser_allow,
                "browser_deny": policy.browser.browser_deny,
                "allow_private_urls": policy.allow_private_urls,
                "imds_blocked_hosts": IMDS_BLOCKED_HOSTS,
            }
        });

        let init_deadline = deadline.min(Instant::now() + INIT_TIMEOUT);
        let resp = self
            .transport
            .as_mut()
            .expect("transport present")
            .exchange_init(init_params, init_deadline, cancel)
            .map_err(|e| {
                let code = match e {
                    TransportError::Timeout(_) => "WEB_BROWSER_TIMEOUT",
                    TransportError::Cancelled(_) => "WEB_CANCELLED",
                    _ => "WEB_BROWSER_ADAPTER_ERROR",
                };
                (code.to_string(), e.message().to_string())
            })?;

        // Channel is now live & initialized (so subsequent capability mismatch or open
        // failure will issue one bounded idempotent browser.close before settlement per F-1/F-5).
        self.initialized = true;

        self.browser_pid = resp
            .pointer("/result/browser_pid")
            .and_then(Value::as_u64)
            .map(|n| n as u32);

        let runtime_caps: BrowserCapabilities = resp
            .pointer("/result/capabilities")
            .ok_or_else(|| {
                (
                    "WEB_ADAPTER_CAPABILITY_MISMATCH".to_string(),
                    "WEB_ADAPTER_CAPABILITY_MISMATCH: init response missing result.capabilities"
                        .to_string(),
                )
            })
            .and_then(|v| {
                serde_json::from_value(v.clone()).map_err(|e| {
                    (
                        "WEB_ADAPTER_CAPABILITY_MISMATCH".to_string(),
                        format!(
                            "WEB_ADAPTER_CAPABILITY_MISMATCH: invalid init capabilities: {}",
                            e
                        ),
                    )
                })
            })?;

        manifest_caps
            .verify_runtime_consistency(&runtime_caps)
            .map_err(|e| ("WEB_ADAPTER_CAPABILITY_MISMATCH".to_string(), e))?;

        self.runtime_capabilities = Some(runtime_caps.clone());
        Ok(runtime_caps)
    }

    pub(crate) fn exchange_open(
        &mut self,
        params: Value,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Value, TransportError> {
        self.transport
            .as_mut()
            .expect("transport present")
            .exchange("browser.open", params, deadline, cancel)
    }

    /// Execute mandatory F-1 / F-5 / N-1 pre-admission failed-open disposal:
    /// 1. If channel is live/initialized, send one bounded idempotent `browser.close`
    ///    (`detach_only: true` in attached mode, `false` in owned mode).
    /// 2. Close stdin, terminate `TreeGuard` (adapter tree only in attached mode),
    ///    run C6 `observe_settlement(SettlementProbe::Real)`, join stdio threads.
    /// 3. Release `BrowserProfileLock` strictly AFTER settlement completes.
    /// 4. Remove owned ephemeral `profile_dir` iff settled `Closed`.
    pub fn dispose_pre_admission(
        mut self,
        channel_live: bool,
        cancel: &CancellationToken,
    ) -> PreAdmissionDisposal {
        self.disposed = true;
        let cleanup_deadline = Instant::now() + DEFAULT_CLEANUP_WINDOW;
        let detach_only = self.ownership == "attached";

        if self.initialized && channel_live {
            if let Some(ref mut transport) = self.transport {
                let close_deadline =
                    cleanup_deadline.min(Instant::now() + Duration::from_millis(1000));
                let close_params = json!({
                    "reason": "pre_admission_cleanup",
                    "detach_only": detach_only,
                    "timeout_ms": 800,
                });
                // A close error never skips remaining process/lock settlement (F-1/F-5).
                let _ = transport.exchange("browser.close", close_params, close_deadline, cancel);
            }
        }

        let settled = self
            .transport
            .take()
            .map(|mut t| t.settle_and_close("web_browser", cleanup_deadline, !channel_live))
            .unwrap_or(crate::plugin::web_plugin::TransportSettlement {
                outcome: LifecycleOutcome::Closed,
                settlement_event: Value::Null,
                exit_code: None,
                reason: String::new(),
                cleanup_error: None,
                stderr_tail: String::new(),
                elapsed_ms: self.started_at.elapsed().as_millis() as u64,
            });

        // Release profile lock strictly AFTER process-tree settlement completes!
        let profile_lock_released = self
            .profile_lock
            .take()
            .map(|mut l| l.release())
            .unwrap_or(false);

        let ephemeral_dir_cleaned = if self.ownership == "owned"
            && self.is_ephemeral
            && settled.outcome == LifecycleOutcome::Closed
        {
            fs::remove_dir_all(&self.profile_dir).is_ok()
        } else {
            false
        };

        PreAdmissionDisposal {
            settlement_event: settled.settlement_event,
            lifecycle_outcome: settled.outcome,
            profile_lock_released,
            ephemeral_dir_cleaned,
        }
    }

    /// Admit this provisional spawn as a live `WebBrowserSession`.
    pub fn into_admitted(
        mut self,
        egress_enforcement: EnforcementLabel,
        initial_tab: BrowserTabState,
        initial_counts: CumulativeNetworkCounts,
    ) -> WebBrowserSession {
        self.disposed = true;
        let tab_id = initial_tab.tab_id.clone();
        let mut tabs = HashMap::new();
        tabs.insert(tab_id.clone(), initial_tab);
        let capabilities = self
            .runtime_capabilities
            .take()
            .or_else(|| self.loaded.manifest.browser_capabilities.clone())
            .expect("capabilities validated before admission");
        WebBrowserSession {
            session_id: self.session_id.clone(),
            backend: self.backend.clone(),
            loaded: self.loaded.clone(),
            ownership: self.ownership.clone(),
            is_ephemeral: self.is_ephemeral,
            profile_id: self.profile_id.clone(),
            profile_dir: self.profile_dir.clone(),
            capabilities,
            egress_enforcement,
            transport: self.transport.take(),
            profile_lock: self.profile_lock.take(),
            tabs,
            default_tab_id: Some(tab_id),
            cumulative_network: initial_counts,
            state: SessionState::Live,
            session_end_emitted: false,
            started_at: self.started_at,
        }
    }
}

impl Drop for ProvisionalBrowserSpawn {
    fn drop(&mut self) {
        if !self.disposed {
            let deadline = Instant::now() + DEFAULT_CLEANUP_WINDOW;
            if let Some(mut t) = self.transport.take() {
                let _ = t.settle_and_close("web_browser", deadline, true);
            }
            if let Some(mut l) = self.profile_lock.take() {
                let _ = l.release();
            }
        }
    }
}

/// Admitted per-session browser host bound 1:1 to a single spawned adapter subprocess
/// (`spawn_count == 1`, zero implicit respawn — BASE-DESIGN R4).
pub struct WebBrowserSession {
    pub session_id: String,
    pub backend: String,
    pub loaded: LoadedPlugin,
    pub ownership: String,
    pub is_ephemeral: bool,
    pub profile_id: String,
    pub profile_dir: PathBuf,
    pub capabilities: BrowserCapabilities,
    pub egress_enforcement: EnforcementLabel,
    transport: Option<WebPluginTransport>,
    profile_lock: Option<BrowserProfileLock>,
    pub tabs: HashMap<String, BrowserTabState>,
    pub default_tab_id: Option<String>,
    pub cumulative_network: CumulativeNetworkCounts,
    pub state: SessionState,
    session_end_emitted: bool,
    started_at: Instant,
}

impl WebBrowserSession {
    pub fn is_terminated(&self) -> bool {
        matches!(self.state, SessionState::Terminated(_))
    }

    pub fn terminated_info(&self) -> Option<&TerminatedInfo> {
        match &self.state {
            SessionState::Terminated(info) => Some(info),
            SessionState::Live => None,
        }
    }

    /// Resolve a target `tab_id` (defaulting to the session's active/first tab).
    pub fn resolve_tab_id(&self, requested: Option<&str>) -> Result<String, String> {
        if let Some(tid) = requested {
            if self.tabs.contains_key(tid) {
                Ok(tid.to_string())
            } else {
                Err(format!(
                    "WEB_INVALID_ARGS: unknown tab_id {:?} in session {:?}",
                    tid, self.session_id
                ))
            }
        } else if let Some(ref tid) = self.default_tab_id {
            if self.tabs.contains_key(tid) {
                Ok(tid.clone())
            } else {
                self.tabs
                    .keys()
                    .next()
                    .cloned()
                    .ok_or_else(|| "WEB_INVALID_ARGS: session has no open tabs".into())
            }
        } else {
            Err("WEB_INVALID_ARGS: session has no open tabs".into())
        }
    }

    /// Check R4 liveness BEFORE dispatching any RPC. If already terminal or if
    /// the adapter exited between calls, transitions permanently to `Terminated`,
    /// settles strictly before releasing `profile.lock`, emits `plugin_settlement`
    /// + `browser_session_end` once, and returns `Err((info, events))`.
    pub fn check_liveness_or_terminate(
        &mut self,
        cancel: &CancellationToken,
    ) -> Result<(), (TerminatedInfo, Vec<Value>)> {
        if let SessionState::Terminated(ref info) = self.state {
            return Err((info.clone(), Vec::new()));
        }
        let exited = self
            .transport
            .as_mut()
            .and_then(WebPluginTransport::poll_child_exited);
        if let Some(exit_code) = exited {
            let (info, events) = self.terminate_inner(
                "adapter_exited_unexpectedly",
                Some("WEB_BROWSER_SESSION_TERMINATED"),
                None,
                exit_code,
                false,
                Instant::now() + DEFAULT_CLEANUP_WINDOW,
                cancel,
            );
            return Err((info, events));
        }
        Ok(())
    }

    /// Send one NDJSON v1 RPC on the live channel. On transport-level failure
    /// (timeout, cancellation, framing/protocol error, EOF/unexpected exit),
    /// executes BASE-DESIGN §3.6.C permanent termination immediately.
    pub(crate) fn exchange(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        cancel: &CancellationToken,
        in_flight_effect_id: Option<&str>,
    ) -> Result<Value, (TransportError, TerminatedInfo, Vec<Value>)> {
        let res = self
            .transport
            .as_mut()
            .expect("live session has transport")
            .exchange(method, params, deadline, cancel);
        match res {
            Ok(v) => Ok(v),
            Err(err) => {
                let reason = err.termination_reason();
                let observed_exit = match &err {
                    TransportError::UnexpectedExit { exit_code, .. } => *exit_code,
                    _ => None,
                };
                // On attached-mode timeout/cancel where channel may still be alive,
                // never send extra RPCs on desynced framing (BASE §3.6.C & A04 §3.2.C):
                // terminate only the adapter TreeGuard, leaving external browser alive.
                let (info, events) = self.terminate_inner(
                    reason,
                    Some("WEB_BROWSER_SESSION_TERMINATED"),
                    in_flight_effect_id,
                    observed_exit,
                    false,
                    Instant::now() + DEFAULT_CLEANUP_WINDOW,
                    cancel,
                );
                Err((err, info, events))
            }
        }
    }

    /// Graceful close (`browser_close` or `run_shutdown`) sending `browser.close`
    /// with `detach_only` matching ownership, then settling before `profile.lock` release.
    pub fn close_gracefully(
        &mut self,
        termination_reason: &str,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> (TerminatedInfo, Vec<Value>) {
        if let SessionState::Terminated(ref info) = self.state {
            return (info.clone(), Vec::new());
        }
        self.terminate_inner(termination_reason, None, None, None, true, deadline, cancel)
    }

    #[allow(clippy::too_many_arguments)]
    fn terminate_inner(
        &mut self,
        termination_reason: &str,
        terminal_error_code: Option<&str>,
        in_flight_effect_id: Option<&str>,
        prior_exit_code: Option<i32>,
        send_close_rpc: bool,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> (TerminatedInfo, Vec<Value>) {
        if let SessionState::Terminated(ref info) = self.state {
            return (info.clone(), Vec::new());
        }

        // Invalidate all cached refs and observed viewports immediately (R4 & B-1).
        for tab in self.tabs.values_mut() {
            tab.latest_refs = None;
            tab.observed_viewport = None;
        }

        let mut close_acked = false;
        let detach_only = self.ownership == "attached";
        if send_close_rpc {
            if let Some(ref mut transport) = self.transport {
                let close_deadline = deadline.min(Instant::now() + Duration::from_millis(1_500));
                let close_params = json!({
                    "reason": termination_reason,
                    "detach_only": detach_only,
                    "timeout_ms": close_deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .max(1) as u64,
                });
                if let Ok(resp) =
                    transport.exchange("browser.close", close_params, close_deadline, cancel)
                {
                    if resp.get("ok").and_then(Value::as_bool) == Some(true) {
                        close_acked = true;
                        self.cumulative_network
                            .fold_summary(resp.pointer("/result/network_events_summary"));
                    }
                }
            }
        }

        let settled = self
            .transport
            .take()
            .map(|mut t| t.settle_and_close("web_browser", deadline, !send_close_rpc))
            .unwrap_or(crate::plugin::web_plugin::TransportSettlement {
                outcome: LifecycleOutcome::Closed,
                settlement_event: Value::Null,
                exit_code: prior_exit_code,
                reason: String::new(),
                cleanup_error: None,
                stderr_tail: String::new(),
                elapsed_ms: self.started_at.elapsed().as_millis() as u64,
            });

        // Strictly AFTER settlement completes, release profile.lock (BASE-DESIGN §3.6.B).
        let profile_lock_released = self
            .profile_lock
            .take()
            .map(|mut l| l.release())
            .unwrap_or(false);

        // Delete owned ephemeral directory ONLY if settled Closed (never touch attached profiles!).
        let ephemeral_dir_cleaned = if self.ownership == "owned"
            && self.is_ephemeral
            && settled.outcome == LifecycleOutcome::Closed
        {
            fs::remove_dir_all(&self.profile_dir).is_ok()
        } else {
            false
        };

        let settlement_outcome_str = if self.ownership == "attached" {
            match settled.outcome {
                LifecycleOutcome::Closed => {
                    if close_acked || !send_close_rpc {
                        "Detached"
                    } else {
                        "Unknown"
                    }
                }
                LifecycleOutcome::Failed => "Failed",
                LifecycleOutcome::Unknown => "Unknown",
            }
        } else {
            settled.outcome.as_str()
        };

        let exit_code = prior_exit_code.or(settled.exit_code);
        let info = TerminatedInfo {
            termination_reason: termination_reason.to_string(),
            terminal_error_code: terminal_error_code.map(ToOwned::to_owned),
            settlement_outcome: settlement_outcome_str.to_string(),
            lifecycle_outcome: settled.outcome,
            exit_code,
            profile_lock_released,
            ephemeral_dir_cleaned,
            cleanup_error: settled.cleanup_error.clone(),
        };

        let mut events = Vec::new();
        if !settled.settlement_event.is_null() {
            events.push(settled.settlement_event);
        }
        if !self.session_end_emitted {
            self.session_end_emitted = true;
            // Exact BASE-DESIGN §3.5 L570 schema!
            events.push(json!({
                "event": "browser_session_end",
                "schema": "vb-agent-browser-session-end/1",
                "session_id": self.session_id,
                "backend": self.backend,
                "ownership": self.ownership,
                "termination_reason": info.termination_reason,
                "terminal_error_code": info.terminal_error_code,
                "settlement_outcome": info.settlement_outcome,
                "exit_code": info.exit_code,
                "profile_lock_released": info.profile_lock_released,
                "ephemeral_dir_cleaned": info.ephemeral_dir_cleaned,
                "in_flight_effect_id": in_flight_effect_id,
                "cumulative_network_counts": self.cumulative_network.to_json(),
                "elapsed_ms": self.started_at.elapsed().as_millis() as u64,
                "cleanup_error": info.cleanup_error,
            }));
        }

        self.state = SessionState::Terminated(info.clone());
        (info, events)
    }
}

impl Drop for WebBrowserSession {
    fn drop(&mut self) {
        if !self.is_terminated() {
            let cancel = CancellationToken::new();
            let _ = self.terminate_inner(
                "run_shutdown",
                None,
                None,
                None,
                false,
                Instant::now() + DEFAULT_CLEANUP_WINDOW,
                &cancel,
            );
        }
    }
}
