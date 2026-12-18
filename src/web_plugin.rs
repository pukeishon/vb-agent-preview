//! Typed subprocess host for W3 `web_search` and `web_extract` capability plugins.
//!
//! Reuses VB-Agent's existing plugin process lifecycle (`spawn_plugin_with_allowed_envs`,
//! `TreeGuard` / Windows `win_job::Job`, `kill_child_bounded`, `observe_settlement`,
//! `StdinWriter`, `read_rpc_lines`, `MAX_RPC_LINE_BYTES`).
//!
//! Security boundary (explicit, REV1 §5):
//! - Subprocess + Windows Job Object / Unix process group provides lifecycle
//!   containment and deterministic descendant cleanup, NOT an OS filesystem or
//!   network sandbox. Plugins run with this user's privileges and must be trusted.
//! - Selected-plugin-only `api_key_env` pass-through grants ONLY env vars declared
//!   in the selected plugin's `plugin.json` `api_key_env` list, while NEVER passing
//!   the host LLM provider's `secret_envs`.
//! - Host retains full authority over `WebPolicy` admission, pre-dispatch and
//!   post-call `final_url` SSRF/IMDS/allow/deny checks, argument caps, deadlines,
//!   cancellation, truthful `served_by` attribution, spillover artifacts, and
//!   journaling.

use std::thread::{self, JoinHandle};

use reqwest::Url;

use super::*;
use crate::process::{observe_settlement, SettlementProbe};
use crate::web::chain::BackendFailure;
use crate::web::extract::OutputFormat;
use crate::web::guard::GuardError;
use crate::web::policy::WebPolicy;
use crate::web::search::{SearchHit, SearchRecency};

const POLL: Duration = Duration::from_millis(15);
const INIT_TIMEOUT: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) enum FrameEvent {
    Line(Vec<u8>),
    Eof,
    Invalid(&'static str),
}

pub(crate) fn spawn_frame_reader(
    mut stdout: std::process::ChildStdout,
) -> (mpsc::Receiver<FrameEvent>, JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel::<FrameEvent>(16);
    let join = thread::spawn(move || {
        let mut ok = true;
        let read = read_rpc_lines(&mut stdout, |line, newline| {
            let ev = match (line, newline) {
                (Some(bytes), true) => FrameEvent::Line(bytes.to_vec()),
                (None, _) => FrameEvent::Invalid("plugin stdout line exceeded 4 MiB protocol cap"),
                _ => FrameEvent::Invalid("unterminated JSON frame before EOF"),
            };
            if tx.send(ev).is_err() || !newline {
                ok = false;
            }
            ok
        });
        if ok {
            let _ = tx.send(if read.is_ok() {
                FrameEvent::Eof
            } else {
                FrameEvent::Invalid("plugin stdout read failed")
            });
        }
    });
    (rx, join)
}

pub(crate) fn join_until<T>(join: JoinHandle<T>, deadline: Instant) -> Option<T> {
    while !join.is_finished() {
        let rem = deadline.checked_duration_since(Instant::now())?;
        thread::sleep(rem.min(POLL));
    }
    join.join().ok()
}

/// Typed transport-level failure distinguishing timeout, cancel, framing/protocol
/// error, and unexpected subprocess exit for strict BASE-DESIGN §3.6.C lifecycle
/// classification (`web_browser` and shared transport callers).
#[derive(Debug, Clone)]
pub(crate) enum TransportError {
    Timeout(String),
    Cancelled(String),
    ProtocolError(String),
    UnexpectedExit {
        message: String,
        exit_code: Option<i32>,
    },
    InvalidArgs(String),
}

impl TransportError {
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Timeout(m)
            | Self::Cancelled(m)
            | Self::ProtocolError(m)
            | Self::UnexpectedExit { message: m, .. }
            | Self::InvalidArgs(m) => m,
        }
    }

    pub(crate) fn termination_reason(&self) -> &'static str {
        match self {
            Self::Timeout(_) => "timeout",
            Self::Cancelled(_) => "cancelled",
            Self::ProtocolError(_) => "protocol_error",
            Self::UnexpectedExit { .. } => "adapter_exited_unexpectedly",
            Self::InvalidArgs(_) => "protocol_error",
        }
    }
}

/// Result of settling a `WebPluginTransport` subprocess + `TreeGuard`.
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(crate) struct TransportSettlement {
    pub outcome: LifecycleOutcome,
    pub settlement_event: Value,
    pub exit_code: Option<i32>,
    pub reason: String,
    pub cleanup_error: Option<String>,
    pub stderr_tail: String,
    pub elapsed_ms: u64,
}

/// Shared audited NDJSON v1 stdio transport and Windows Job Object / Unix
/// process-group settlement core reused by W4 `WebBrowserSession` and
/// `probe_web_browser` (BASE-DESIGN §2 D4, §5.1).
pub(crate) struct WebPluginTransport {
    pub loaded: LoadedPlugin,
    child: Option<Child>,
    stdin: Option<StdinWriter>,
    stdout_rx: Option<mpsc::Receiver<FrameEvent>>,
    stdout_join: Option<JoinHandle<()>>,
    stderr_rx: Option<mpsc::Receiver<String>>,
    guard: crate::process::TreeGuard,
    next_id: u64,
    started_at: Instant,
    ended: bool,
    last_outcome: Option<LifecycleOutcome>,
}

impl WebPluginTransport {
    pub(crate) fn spawn(
        loaded: &LoadedPlugin,
        secret_envs: &[String],
        allow_loopback_override: bool,
    ) -> Result<Self, String> {
        let spawned = spawn_plugin_with_allowed_envs(
            loaded,
            secret_envs,
            &loaded.manifest.api_key_env,
            allow_loopback_override,
        )
        .map_err(|e| e.to_string())?;
        let SpawnedPlugin {
            mut child,
            start,
            guard,
        } = spawned;
        let stdin = spawn_stdin_writer(child.stdin.take().expect("plugin stdin"));
        let (stdout_rx, stdout_join) =
            spawn_frame_reader(child.stdout.take().expect("plugin stdout"));
        let stderr_rx = spawn_stderr_tail(child.stderr.take().expect("plugin stderr"));
        Ok(Self {
            loaded: loaded.clone(),
            child: Some(child),
            stdin: Some(stdin),
            stdout_rx: Some(stdout_rx),
            stdout_join: Some(stdout_join),
            stderr_rx: Some(stderr_rx),
            guard,
            next_id: 1,
            started_at: start,
            ended: false,
            last_outcome: None,
        })
    }

    /// Non-blocking check for unexpected mid-session adapter exit between RPCs (R4).
    pub(crate) fn poll_child_exited(&mut self) -> Option<Option<i32>> {
        if self.ended {
            return Some(None);
        }
        let child = self.child.as_mut()?;
        match child.try_wait() {
            Ok(Some(st)) => Some(st.code()),
            Ok(None) => None,
            Err(_) => Some(None),
        }
    }

    pub(crate) fn write_frame(
        &mut self,
        frame: &Value,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        let Some(writer) = self.stdin.as_ref() else {
            return Err(TransportError::UnexpectedExit {
                message: format!("plugin:{} stdin already closed", self.loaded.manifest.id),
                exit_code: self.poll_child_exited().flatten(),
            });
        };
        let payload = serde_json::to_string(frame).unwrap_or_else(|_| "{}".into());
        if payload.len() >= MAX_RPC_LINE_BYTES {
            return Err(TransportError::InvalidArgs(format!(
                "plugin:{} request exceeds protocol line cap",
                self.loaded.manifest.id
            )));
        }
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        if writer.tx.send((payload, tx)).is_err() {
            return Err(TransportError::UnexpectedExit {
                message: format!(
                    "plugin:{} stdin writer disconnected",
                    self.loaded.manifest.id
                ),
                exit_code: self.poll_child_exited().flatten(),
            });
        }
        loop {
            if cancel.is_cancelled() {
                return Err(TransportError::Cancelled(
                    "WEB_CANCELLED: cancelled while writing plugin request".into(),
                ));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(TransportError::Timeout(format!(
                    "plugin:{} timed out writing request",
                    self.loaded.manifest.id
                )));
            };
            match rx.recv_timeout(rem.min(POLL)) {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    let exit_code = self.poll_child_exited().flatten();
                    return Err(TransportError::UnexpectedExit {
                        message: format!(
                            "plugin:{} stdin write error: {}",
                            self.loaded.manifest.id, e
                        ),
                        exit_code,
                    });
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    let exit_code = self.poll_child_exited().flatten();
                    return Err(TransportError::UnexpectedExit {
                        message: format!("plugin:{} stdin writer exited", self.loaded.manifest.id),
                        exit_code,
                    });
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    }

    pub(crate) fn read_json_frame(
        &mut self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Value, TransportError> {
        let Some(rx) = self.stdout_rx.as_ref() else {
            return Err(TransportError::UnexpectedExit {
                message: format!("plugin:{} stdout already closed", self.loaded.manifest.id),
                exit_code: self.poll_child_exited().flatten(),
            });
        };
        loop {
            if cancel.is_cancelled() {
                return Err(TransportError::Cancelled(
                    "WEB_CANCELLED: cancelled while waiting for plugin response".into(),
                ));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(TransportError::Timeout(format!(
                    "plugin:{} timed out waiting for response",
                    self.loaded.manifest.id
                )));
            };
            match rx.recv_timeout(rem.min(POLL)) {
                Ok(FrameEvent::Line(bytes)) => {
                    return serde_json::from_slice::<Value>(&bytes).map_err(|e| {
                        TransportError::ProtocolError(format!(
                            "plugin:{} malformed JSON response: {}",
                            self.loaded.manifest.id, e
                        ))
                    });
                }
                Ok(FrameEvent::Eof) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    // Brief poll for child exit code after stdout EOF
                    let exit_code = if let Some(c) = self.child.as_mut() {
                        reap_until(c, Instant::now() + Duration::from_millis(100)).flatten()
                    } else {
                        None
                    };
                    return Err(TransportError::UnexpectedExit {
                        message: format!(
                            "plugin:{} closed stdout unexpectedly",
                            self.loaded.manifest.id
                        ),
                        exit_code,
                    });
                }
                Ok(FrameEvent::Invalid(reason)) => {
                    return Err(TransportError::ProtocolError(format!(
                        "plugin:{} protocol error: {}",
                        self.loaded.manifest.id, reason
                    )));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    }

    /// Perform the strict id=0 `init` request/response exchange.
    pub(crate) fn exchange_init(
        &mut self,
        params: Value,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Value, TransportError> {
        let frame = json!({
            "id": 0,
            "method": "init",
            "params": params,
        });
        self.write_frame(&frame, deadline, cancel)?;
        let resp = self.read_json_frame(deadline, cancel)?;
        if !is_ready_init_response(&resp) {
            return Err(TransportError::ProtocolError(format!(
                "plugin:{} refused or malformed init response",
                self.loaded.manifest.id
            )));
        }
        Ok(resp)
    }

    /// Send one strictly alternating NDJSON v1 request and validate matching `id`
    /// and absence of `method` on the response.
    pub(crate) fn exchange(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Value, TransportError> {
        let req_id = self.next_id;
        self.next_id += 1;
        let frame = json!({
            "id": req_id,
            "method": method,
            "params": params,
        });
        self.write_frame(&frame, deadline, cancel)?;
        let resp = self.read_json_frame(deadline, cancel)?;
        let valid_resp = resp.get("method").is_none()
            && resp.get("ok").and_then(Value::as_bool).is_some()
            && resp.get("id").and_then(Value::as_u64) == Some(req_id);
        if !valid_resp {
            return Err(TransportError::ProtocolError(format!(
                "plugin:{} protocol error: invalid response frame or mismatched id",
                self.loaded.manifest.id
            )));
        }
        Ok(resp)
    }

    /// Deterministically close stdin, terminate `TreeGuard`, run C6
    /// `observe_settlement(SettlementProbe::Real)`, and join stdio threads.
    pub(crate) fn settle_and_close(
        &mut self,
        role: &str,
        deadline: Instant,
        force_immediate: bool,
    ) -> TransportSettlement {
        if self.ended {
            return TransportSettlement {
                outcome: self.last_outcome.unwrap_or(LifecycleOutcome::Closed),
                settlement_event: Value::Null,
                exit_code: None,
                reason: String::new(),
                cleanup_error: None,
                stderr_tail: String::new(),
                elapsed_ms: self.started_at.elapsed().as_millis() as u64,
            };
        }
        self.ended = true;

        let writer_join = self.stdin.take().map(|StdinWriter { tx, join }| {
            drop(tx);
            join
        });
        drop(self.stdout_rx.take());

        if !force_immediate {
            if let Some(c) = self.child.as_mut() {
                let grace = deadline.min(Instant::now() + Duration::from_millis(500));
                let _ = reap_until(c, grace);
            }
        }

        #[cfg(windows)]
        let reap = {
            self.guard.terminate();
            if let Some(c) = self.child.as_mut() {
                if let Some(code) =
                    reap_until(c, deadline.min(Instant::now() + Duration::from_millis(500)))
                {
                    TerminateReapResult {
                        timely_reaped: true,
                        observed_reaped: true,
                        observed_exit: code,
                        cleanup_error: None,
                    }
                } else {
                    kill_child_bounded(c, Some(&self.guard), deadline, None, None)
                }
            } else {
                TerminateReapResult {
                    timely_reaped: Instant::now() < deadline,
                    observed_reaped: true,
                    observed_exit: None,
                    cleanup_error: None,
                }
            }
        };
        #[cfg(not(windows))]
        let reap = kill_opt_bounded(&mut self.child, Some(&self.guard), deadline, None, None);

        let settlement = observe_settlement(&self.guard, deadline, SettlementProbe::Real);
        let (mut outcome, reason) = classify_terminal(&reap, &settlement);

        let writer_settled = writer_join
            .map(|j| join_until(j, deadline).is_some())
            .unwrap_or(true);
        let stdout_settled = self
            .stdout_join
            .take()
            .map(|j| join_until(j, deadline).is_some())
            .unwrap_or(true);
        let stderr_tail = self
            .stderr_rx
            .take()
            .and_then(|rx| {
                rx.recv_timeout(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(200)),
                )
                .ok()
            })
            .unwrap_or_default();

        if outcome == LifecycleOutcome::Closed && (!writer_settled || !stdout_settled) {
            outcome = LifecycleOutcome::Unknown;
        }
        self.last_outcome = Some(outcome);

        let settle_ev = settlement_event(role, &self.loaded.manifest.id, &settlement);
        TransportSettlement {
            outcome,
            settlement_event: settle_ev,
            exit_code: reap.observed_exit,
            reason: reason.to_string(),
            cleanup_error: reap.cleanup_error,
            stderr_tail,
            elapsed_ms: self.started_at.elapsed().as_millis() as u64,
        }
    }
}

impl Drop for WebPluginTransport {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.settle_and_close(
                "web_browser",
                Instant::now() + DEFAULT_CLEANUP_WINDOW,
                true,
            );
        }
    }
}

fn policy_params_json(policy: &WebPolicy, allowed_endpoints: Option<&[String]>) -> Value {
    let mut v = json!({
        "egress_mode": policy.egress_mode.as_str(),
        "fetch_allow": policy.fetch_allow,
        "fetch_deny": policy.fetch_deny,
        "allow_private_urls": policy.allow_private_urls,
        "robots_txt": policy.robots_txt.as_str(),
    });
    if let Some(eps) = allowed_endpoints {
        v["allowed_endpoints"] = json!(eps);
    }
    v
}

/// Structured failure-path attribution preserved when a plugin/ring returns
/// `ok: false` (F4): ordered per-provider attempts, degradation reasons, and
/// retry/cooldown hint.
#[derive(Debug, Clone, Default)]
pub(crate) struct PluginFailureDetail {
    pub provider_attempts: Vec<Value>,
    pub degraded_reasons: Vec<String>,
    pub retry_after_ms: Option<u64>,
}

/// Plugin call failure pairing the host-classified `BackendFailure` with any
/// structured provider-attempt and degradation attribution reported by the plugin.
#[derive(Debug, Clone)]
pub(crate) struct PluginCallError {
    pub failure: BackendFailure,
    pub detail: PluginFailureDetail,
}

impl PluginCallError {
    fn plain(failure: BackendFailure) -> Self {
        Self {
            failure,
            detail: PluginFailureDetail::default(),
        }
    }
}

/// Normalized output from a `web.search` plugin RPC call.
#[derive(Debug, Clone)]
pub(crate) struct PluginSearchOutput {
    pub hits: Vec<SearchHit>,
    pub provider: Option<String>,
    pub recency_applied: bool,
    pub degraded_reasons: Vec<String>,
    pub provider_attempts: Vec<Value>,
}

/// Raw normalized output from a `web.extract` plugin RPC call (before host
/// `final_url` re-validation and empty-extraction checks).
#[derive(Debug, Clone)]
pub(crate) struct PluginExtractOutput {
    pub final_url: Option<String>,
    pub status_code: Option<u16>,
    pub is_origin_error: bool,
    pub title: Option<String>,
    pub content: String,
    pub content_kind: Option<String>,
    pub redirects: Option<usize>,
    pub ua_retried: Option<bool>,
    pub provider: Option<String>,
    pub degraded_reasons: Vec<String>,
    pub provider_attempts: Vec<Value>,
}

/// Stateful per-run subprocess host for a single `web_search` / `web_extract`
/// plugin. Maintains Windows Job Object / Unix process-group containment and
/// enforces deterministic teardown and settlement on timeout, cancel, error,
/// explicit shutdown, and Drop.
pub(crate) struct WebPluginSession {
    pub loaded: LoadedPlugin,
    child: Option<Child>,
    stdin: Option<StdinWriter>,
    stdout_rx: Option<mpsc::Receiver<FrameEvent>>,
    stdout_join: Option<JoinHandle<()>>,
    stderr_rx: Option<mpsc::Receiver<String>>,
    guard: crate::process::TreeGuard,
    next_id: u64,
    dead: bool,
    ended: bool,
    started_at: Instant,
    calls: usize,
    last_outcome: Option<LifecycleOutcome>,
}

impl WebPluginSession {
    pub(crate) fn is_dead(&self) -> bool {
        self.dead || self.ended
    }

    /// Spawn the plugin with selected-plugin-only `api_key_env` pass-through
    /// and complete the strict v1 `init` handshake within `deadline`.
    /// `allow_loopback_override` is `false` in ordinary runtime mode and in
    /// `plugin check`, and may only be enabled by explicit host test hooks (F5).
    pub(crate) fn spawn(
        loaded: &LoadedPlugin,
        secret_envs: &[String],
        probe_mode: bool,
        allow_loopback_override: bool,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(Self, Value), BackendFailure> {
        if cancel.is_cancelled() {
            return Err(BackendFailure::Cancelled(
                "WEB_CANCELLED: cancelled before plugin spawn".into(),
            ));
        }
        let init_deadline = deadline.min(Instant::now() + INIT_TIMEOUT);
        if Instant::now() >= init_deadline {
            return Err(BackendFailure::Timeout(format!(
                "plugin:{} deadline exceeded before spawn",
                loaded.manifest.id
            )));
        }

        let spawned = spawn_plugin_with_allowed_envs(
            loaded,
            secret_envs,
            &loaded.manifest.api_key_env,
            allow_loopback_override,
        )
        .map_err(|e| {
            BackendFailure::ProviderUnavailable(format!(
                "plugin:{} spawn failed: {}",
                loaded.manifest.id, e
            ))
        })?;
        let SpawnedPlugin {
            mut child,
            start,
            guard,
        } = spawned;
        let stdin = spawn_stdin_writer(child.stdin.take().expect("plugin stdin"));
        let (stdout_rx, stdout_join) =
            spawn_frame_reader(child.stdout.take().expect("plugin stdout"));
        let stderr_rx = spawn_stderr_tail(child.stderr.take().expect("plugin stderr"));

        let mut session = Self {
            loaded: loaded.clone(),
            child: Some(child),
            stdin: Some(stdin),
            stdout_rx: Some(stdout_rx),
            stdout_join: Some(stdout_join),
            stderr_rx: Some(stderr_rx),
            guard,
            next_id: 1,
            dead: false,
            ended: false,
            started_at: start,
            calls: 0,
            last_outcome: None,
        };

        let init_frame = json!({
            "id": 0,
            "method": "init",
            "params": {
                "protocol_version": PROTOCOL_VERSION,
                "roles": loaded.manifest.roles,
                "probe_mode": probe_mode,
                "allow_loopback_override": allow_loopback_override,
                "plugin": {
                    "id": loaded.manifest.id,
                    "version": loaded.manifest.version,
                }
            }
        });
        if let Err(err) = session.write_frame(&init_frame, init_deadline, cancel) {
            let _ = session.abort_and_settle(Instant::now() + DEFAULT_CLEANUP_WINDOW);
            return Err(err);
        }
        let reply = match session.read_json_frame(init_deadline, cancel) {
            Ok(v) => v,
            Err(err) => {
                let _ = session.abort_and_settle(Instant::now() + DEFAULT_CLEANUP_WINDOW);
                return Err(err);
            }
        };
        if !is_ready_init_response(&reply) {
            let _ = session.abort_and_settle(Instant::now() + DEFAULT_CLEANUP_WINDOW);
            return Err(BackendFailure::ProviderUnavailable(format!(
                "plugin:{} refused or malformed init response",
                loaded.manifest.id
            )));
        }

        let mut start_ev = json!({
            "event": "plugin_start",
            "role": "web_capability",
            "plugin_id": loaded.manifest.id,
            "version": loaded.manifest.version,
            "roles": loaded.manifest.roles,
            "manifest_sha256": loaded.manifest_sha256,
            "code_sha256": loaded.code_sha256,
            "api_key_env": loaded.manifest.api_key_env,
        });
        if allow_loopback_override {
            start_ev["endpoint_override_mode"] = json!("test_loopback");
        }
        Ok((session, start_ev))
    }

    fn write_frame(
        &mut self,
        frame: &Value,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(), BackendFailure> {
        let Some(writer) = self.stdin.as_ref() else {
            return Err(BackendFailure::ProviderUnavailable(format!(
                "plugin:{} stdin already closed",
                self.loaded.manifest.id
            )));
        };
        let payload = serde_json::to_string(frame).unwrap_or_else(|_| "{}".into());
        if payload.len() >= MAX_RPC_LINE_BYTES {
            return Err(BackendFailure::InvalidArgs(format!(
                "plugin:{} request exceeds protocol line cap",
                self.loaded.manifest.id
            )));
        }
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        if writer.tx.send((payload, tx)).is_err() {
            return Err(BackendFailure::Transport(format!(
                "plugin:{} stdin writer disconnected",
                self.loaded.manifest.id
            )));
        }
        loop {
            if cancel.is_cancelled() {
                return Err(BackendFailure::Cancelled(
                    "WEB_CANCELLED: cancelled while writing plugin request".into(),
                ));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(BackendFailure::Timeout(format!(
                    "plugin:{} timed out writing request",
                    self.loaded.manifest.id
                )));
            };
            match rx.recv_timeout(rem.min(POLL)) {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(e)) => {
                    return Err(BackendFailure::Transport(format!(
                        "plugin:{} stdin write error: {}",
                        self.loaded.manifest.id, e
                    )))
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(BackendFailure::Transport(format!(
                        "plugin:{} stdin writer exited",
                        self.loaded.manifest.id
                    )))
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    }

    fn read_json_frame(
        &mut self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Value, BackendFailure> {
        let Some(rx) = self.stdout_rx.as_ref() else {
            return Err(BackendFailure::ProviderUnavailable(format!(
                "plugin:{} stdout already closed",
                self.loaded.manifest.id
            )));
        };
        loop {
            if cancel.is_cancelled() {
                return Err(BackendFailure::Cancelled(
                    "WEB_CANCELLED: cancelled while waiting for plugin response".into(),
                ));
            }
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err(BackendFailure::Timeout(format!(
                    "plugin:{} timed out waiting for response",
                    self.loaded.manifest.id
                )));
            };
            match rx.recv_timeout(rem.min(POLL)) {
                Ok(FrameEvent::Line(bytes)) => {
                    return serde_json::from_slice::<Value>(&bytes).map_err(|e| {
                        BackendFailure::ProviderUnavailable(format!(
                            "plugin:{} malformed JSON response: {}",
                            self.loaded.manifest.id, e
                        ))
                    });
                }
                Ok(FrameEvent::Eof) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(BackendFailure::ProviderUnavailable(format!(
                        "plugin:{} closed stdout unexpectedly",
                        self.loaded.manifest.id
                    )));
                }
                Ok(FrameEvent::Invalid(reason)) => {
                    return Err(BackendFailure::ProviderUnavailable(format!(
                        "plugin:{} protocol error: {}",
                        self.loaded.manifest.id, reason
                    )));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
            }
        }
    }

    fn exchange(
        &mut self,
        method: &str,
        params: Value,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> (Result<Value, BackendFailure>, Vec<Value>) {
        let mut events = Vec::new();
        if self.is_dead() {
            return (
                Err(BackendFailure::ProviderUnavailable(format!(
                    "plugin:{} session is closed",
                    self.loaded.manifest.id
                ))),
                events,
            );
        }
        let req_id = self.next_id;
        self.next_id += 1;
        self.calls += 1;
        let frame = json!({
            "id": req_id,
            "method": method,
            "params": params,
        });
        if let Err(err) = self.write_frame(&frame, deadline, cancel) {
            let (teardown_evs, _) = self.abort_and_settle(Instant::now() + DEFAULT_CLEANUP_WINDOW);
            events.extend(teardown_evs);
            return (Err(err), events);
        }
        let resp = match self.read_json_frame(deadline, cancel) {
            Ok(v) => v,
            Err(err) => {
                let (teardown_evs, _) =
                    self.abort_and_settle(Instant::now() + DEFAULT_CLEANUP_WINDOW);
                events.extend(teardown_evs);
                return (Err(err), events);
            }
        };

        // Strict frame check: must be a response matching `req_id` with no `method`.
        let valid_resp = resp.get("method").is_none()
            && resp.get("ok").and_then(Value::as_bool).is_some()
            && resp.get("id").and_then(Value::as_u64) == Some(req_id);
        if !valid_resp {
            let (teardown_evs, _) = self.abort_and_settle(Instant::now() + DEFAULT_CLEANUP_WINDOW);
            events.extend(teardown_evs);
            return (
                Err(BackendFailure::ProviderUnavailable(format!(
                    "plugin:{} protocol error: invalid response frame or mismatched id",
                    self.loaded.manifest.id
                ))),
                events,
            );
        }
        (Ok(resp), events)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn call_search(
        &mut self,
        query: &str,
        limit: usize,
        recency: Option<SearchRecency>,
        policy: &WebPolicy,
        allowed_endpoints: Option<&[String]>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> (Result<PluginSearchOutput, PluginCallError>, Vec<Value>) {
        let timeout_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1) as u64;
        let params = json!({
            "query": query,
            "limit": limit,
            "recency": recency,
            "timeout_ms": timeout_ms,
            "policy": policy_params_json(policy, allowed_endpoints),
        });
        let (resp_res, events) = self.exchange("web.search", params, deadline, cancel);
        let resp = match resp_res {
            Ok(v) => v,
            Err(e) => return (Err(PluginCallError::plain(e)), events),
        };
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return (
                Err(map_plugin_error(
                    &self.loaded.manifest.id,
                    resp.get("error"),
                )),
                events,
            );
        }
        let Some(result) = resp.get("result").and_then(Value::as_object) else {
            return (
                Err(PluginCallError::plain(BackendFailure::ProviderUnavailable(
                    format!(
                        "plugin:{} web.search response missing result object",
                        self.loaded.manifest.id
                    ),
                ))),
                events,
            );
        };
        let Some(raw_hits) = result.get("hits").and_then(Value::as_array) else {
            return (
                Err(PluginCallError::plain(BackendFailure::ProviderUnavailable(
                    format!(
                        "plugin:{} web.search response missing hits array",
                        self.loaded.manifest.id
                    ),
                ))),
                events,
            );
        };

        let mut hits = Vec::with_capacity(raw_hits.len().min(limit));
        for item in raw_hits {
            if hits.len() >= limit {
                break;
            }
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
                .get("snippet")
                .or_else(|| item.get("description"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .to_string();
            let published_at = item
                .get("published_at")
                .or_else(|| item.get("publishedDate"))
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

        let provider = result
            .get("provider")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let recency_applied = result
            .get("recency_applied")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let degraded_reasons = result
            .get("degraded_reasons")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| format!("plugin:{}:{}", self.loaded.manifest.id, s))
                    .collect()
            })
            .unwrap_or_default();
        let provider_attempts = result
            .get("provider_attempts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        (
            Ok(PluginSearchOutput {
                hits,
                provider,
                recency_applied,
                degraded_reasons,
                provider_attempts,
            }),
            events,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn call_extract(
        &mut self,
        url: &str,
        format: OutputFormat,
        policy: &WebPolicy,
        allowed_endpoints: Option<&[String]>,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> (Result<PluginExtractOutput, PluginCallError>, Vec<Value>) {
        let timeout_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1) as u64;
        let fmt_str = match format {
            OutputFormat::Markdown => "markdown",
            OutputFormat::Text => "text",
        };
        let params = json!({
            "url": url,
            "format": fmt_str,
            "timeout_ms": timeout_ms,
            "max_bytes": policy.max_response_bytes,
            "policy": policy_params_json(policy, allowed_endpoints),
        });
        let (resp_res, events) = self.exchange("web.extract", params, deadline, cancel);
        let resp = match resp_res {
            Ok(v) => v,
            Err(e) => return (Err(PluginCallError::plain(e)), events),
        };
        if resp.get("ok").and_then(Value::as_bool) != Some(true) {
            return (
                Err(map_plugin_error(
                    &self.loaded.manifest.id,
                    resp.get("error"),
                )),
                events,
            );
        }
        let Some(result) = resp.get("result").and_then(Value::as_object) else {
            return (
                Err(PluginCallError::plain(BackendFailure::ProviderUnavailable(
                    format!(
                        "plugin:{} web.extract response missing result object",
                        self.loaded.manifest.id
                    ),
                ))),
                events,
            );
        };

        let final_url = result
            .get("final_url")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let status_code = result
            .get("status_code")
            .or_else(|| result.get("status"))
            .and_then(Value::as_u64)
            .map(|n| n as u16);
        let is_origin_error = result
            .get("is_origin_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let title = result
            .get("title")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let content = result
            .get("content")
            .or_else(|| result.get("markdown"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let content_kind = result
            .get("content_kind")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let redirects = result
            .get("redirects")
            .and_then(Value::as_u64)
            .map(|n| n as usize);
        let ua_retried = result.get("ua_retried").and_then(Value::as_bool);
        let provider = result
            .get("provider")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let degraded_reasons = result
            .get("degraded_reasons")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| format!("plugin:{}:{}", self.loaded.manifest.id, s))
                    .collect()
            })
            .unwrap_or_default();
        let provider_attempts = result
            .get("provider_attempts")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();

        (
            Ok(PluginExtractOutput {
                final_url,
                status_code,
                is_origin_error,
                title,
                content,
                content_kind,
                redirects,
                ua_retried,
                provider,
                degraded_reasons,
                provider_attempts,
            }),
            events,
        )
    }

    fn abort_and_settle(&mut self, deadline: Instant) -> (Vec<Value>, LifecycleOutcome) {
        self.dead = true;
        self.shutdown_inner(deadline, true)
    }

    /// Gracefully close stdin, then deterministically terminate the Job Object /
    /// process group and observe C6 descendant settlement within `deadline`.
    pub(crate) fn shutdown(&mut self, deadline: Instant) -> (Vec<Value>, LifecycleOutcome) {
        self.shutdown_inner(deadline, false)
    }

    fn shutdown_inner(
        &mut self,
        deadline: Instant,
        force_immediate: bool,
    ) -> (Vec<Value>, LifecycleOutcome) {
        if self.ended {
            return (
                Vec::new(),
                self.last_outcome.unwrap_or(LifecycleOutcome::Closed),
            );
        }
        self.ended = true;
        self.dead = true;

        // Close stdin so cooperative plugin sees EOF immediately.
        let writer_join = self.stdin.take().map(|StdinWriter { tx, join }| {
            drop(tx);
            join
        });
        drop(self.stdout_rx.take());

        // Give cooperative plugin a brief grace window on normal shutdown before
        // terminating the entire Job Object / process tree.
        if !force_immediate {
            if let Some(c) = self.child.as_mut() {
                let grace = deadline.min(Instant::now() + Duration::from_millis(250));
                let _ = reap_until(c, grace);
            }
        }

        // Always terminate the Job Object / process group even if the direct
        // child exited cleanly, so any orphaned grandchild is deterministically
        // killed (Windows Job `TerminateJobObject` + Unix `kill(-pid, SIGKILL)`).
        #[cfg(windows)]
        let reap = {
            self.guard.terminate();
            if let Some(c) = self.child.as_mut() {
                if let Some(code) =
                    reap_until(c, deadline.min(Instant::now() + Duration::from_millis(500)))
                {
                    TerminateReapResult {
                        timely_reaped: true,
                        observed_reaped: true,
                        observed_exit: code,
                        cleanup_error: None,
                    }
                } else {
                    kill_child_bounded(c, Some(&self.guard), deadline, None, None)
                }
            } else {
                TerminateReapResult {
                    timely_reaped: Instant::now() < deadline,
                    observed_reaped: true,
                    observed_exit: None,
                    cleanup_error: None,
                }
            }
        };
        #[cfg(not(windows))]
        let reap = kill_opt_bounded(&mut self.child, Some(&self.guard), deadline, None, None);

        let settlement = observe_settlement(&self.guard, deadline, SettlementProbe::Real);
        let (mut outcome, reason) = classify_terminal(&reap, &settlement);

        let writer_settled = writer_join
            .map(|j| join_until(j, deadline).is_some())
            .unwrap_or(true);
        let stdout_settled = self
            .stdout_join
            .take()
            .map(|j| join_until(j, deadline).is_some())
            .unwrap_or(true);
        let stderr_tail = self
            .stderr_rx
            .take()
            .and_then(|rx| {
                rx.recv_timeout(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(200)),
                )
                .ok()
            })
            .unwrap_or_default();

        if outcome == LifecycleOutcome::Closed && (!writer_settled || !stdout_settled) {
            outcome = LifecycleOutcome::Unknown;
        }
        self.last_outcome = Some(outcome);

        let settle_ev = settlement_event("web_capability", &self.loaded.manifest.id, &settlement);
        let mut end_ev = json!({
            "event": "plugin_end",
            "role": "web_capability",
            "plugin_id": self.loaded.manifest.id,
            "outcome": outcome.as_str(),
            "exit_code": reap.observed_exit,
            "calls": self.calls,
            "elapsed_ms": self.started_at.elapsed().as_millis() as u64,
            "reason": if reason.is_empty() { Value::Null } else { json!(reason) },
            "cleanup_error": reap.cleanup_error,
        });
        if !stderr_tail.trim().is_empty() {
            end_ev["stderr_tail"] = json!(stderr_tail.chars().take(512).collect::<String>());
        }
        (vec![settle_ev, end_ev], outcome)
    }
}

impl Drop for WebPluginSession {
    fn drop(&mut self) {
        if !self.ended {
            let _ = self.shutdown_inner(Instant::now() + DEFAULT_CLEANUP_WINDOW, true);
        }
    }
}

fn map_plugin_error(plugin_id: &str, err_val: Option<&Value>) -> PluginCallError {
    let code = err_val
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)
        .unwrap_or("provider_unavailable")
        .trim()
        .to_ascii_lowercase();
    let msg = err_val
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str)
        .unwrap_or("web plugin returned an error")
        .to_string();
    let prefixed = if msg.contains("WEB_") || msg.starts_with("plugin:") {
        msg
    } else {
        format!("plugin:{}: {}", plugin_id, msg)
    };
    let retry_after_ms = err_val
        .and_then(|e| e.get("retry_after_ms"))
        .and_then(Value::as_u64);
    let provider_attempts = err_val
        .and_then(|e| e.get("provider_attempts"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let degraded_reasons = err_val
        .and_then(|e| e.get("degraded_reasons"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| format!("plugin:{}:{}", plugin_id, s))
                .collect()
        })
        .unwrap_or_default();
    let failure = match code.as_str() {
        "rate_limited" => BackendFailure::RateLimited {
            message: prefixed,
            challenge_detected: err_val
                .and_then(|e| e.get("challenge_detected"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            retry_after_ms,
        },
        "timeout" => BackendFailure::Timeout(prefixed),
        "transport_error" => BackendFailure::Transport(prefixed),
        "provider_auth" => BackendFailure::ProviderAuth(prefixed),
        "empty_with_unresponsive_engines" => BackendFailure::EmptyWithUnresponsiveEngines(prefixed),
        "empty_extraction" => BackendFailure::EmptyExtraction(prefixed),
        "policy_denied" => BackendFailure::Guard(GuardError::PolicyDenied(
            if prefixed.contains("WEB_POLICY_DENIED") {
                prefixed
            } else {
                format!("WEB_POLICY_DENIED: {}", prefixed)
            },
        )),
        "ssrf_blocked" => BackendFailure::Guard(GuardError::SsrfBlocked(
            if prefixed.contains("WEB_SSRF_BLOCKED") {
                prefixed
            } else {
                format!("WEB_SSRF_BLOCKED: {}", prefixed)
            },
        )),
        "origin_http_error" => BackendFailure::OriginError {
            status: err_val
                .and_then(|e| e.get("status").or_else(|| e.get("status_code")))
                .and_then(Value::as_u64)
                .map(|n| n as u16)
                .unwrap_or(502),
            message: prefixed,
        },
        "invalid_args" => BackendFailure::InvalidArgs(prefixed),
        "cancelled" => BackendFailure::Cancelled(prefixed),
        _ => BackendFailure::ProviderUnavailable(prefixed),
    };
    PluginCallError {
        failure,
        detail: PluginFailureDetail {
            provider_attempts,
            degraded_reasons,
            retry_after_ms,
        },
    }
}

/// Conformance probe for `vb-agent plugin check --role web_search`.
/// Runs strictly offline (`probe_mode: true`, `allow_loopback_override: false`)
/// and verifies handshake, typed response schema, and Windows Job Object /
/// process-tree settlement.
pub(super) fn probe_web_search(loaded: &LoadedPlugin, secret_envs: &[String]) -> RoleReport {
    let mut report = RoleReport::new("web_search");
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let (mut session, _) =
        match WebPluginSession::spawn(loaded, secret_envs, true, false, deadline, &cancel) {
            Ok(s) => s,
            Err(e) => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                "handshake",
                e.message().to_string(),
                Some(
                    "reply to init with {\"id\": 0, \"ok\": true, \"result\": {\"ready\": true}}"
                        .into(),
                ),
            ));
                return report;
            }
        };

    let policy = WebPolicy::default();
    let (res, _) = session.call_search(
        "vb-agent conformance probe",
        3,
        None,
        &policy,
        None,
        deadline,
        &cancel,
    );
    match res {
        Ok(out) => {
            report.observations.push(format!(
                "init=ok search_hits={} provider={}",
                out.hits.len(),
                out.provider.as_deref().unwrap_or("-")
            ));
        }
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "web.search",
                e.failure.message().to_string(),
                Some("reply to web.search with {\"id\": <id>, \"ok\": true, \"result\": {\"hits\": [...]}}".into()),
            ));
        }
    }

    let (_, outcome) = session.shutdown(Instant::now() + DEFAULT_CLEANUP_WINDOW);
    report
        .observations
        .push(format!("settlement={}", outcome.as_str()));
    if outcome != LifecycleOutcome::Closed {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "settlement",
            format!(
                "plugin teardown outcome was {} (expected Closed)",
                outcome.as_str()
            ),
            Some("exit cleanly when stdin closes and do not leave descendants running".into()),
        ));
    }
    report
}

/// Conformance probe for `vb-agent plugin check --role web_extract`.
/// Runs strictly offline (`probe_mode: true`, `allow_loopback_override: false`)
/// and verifies handshake, typed response schema, and Windows Job Object /
/// process-tree settlement.
pub(super) fn probe_web_extract(loaded: &LoadedPlugin, secret_envs: &[String]) -> RoleReport {
    let mut report = RoleReport::new("web_extract");
    let cancel = CancellationToken::new();
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let (mut session, _) =
        match WebPluginSession::spawn(loaded, secret_envs, true, false, deadline, &cancel) {
            Ok(s) => s,
            Err(e) => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                "handshake",
                e.message().to_string(),
                Some(
                    "reply to init with {\"id\": 0, \"ok\": true, \"result\": {\"ready\": true}}"
                        .into(),
                ),
            ));
                return report;
            }
        };

    let policy = WebPolicy::default();
    let (res, _) = session.call_extract(
        "https://probe.vb-agent.invalid/doc",
        OutputFormat::Markdown,
        &policy,
        None,
        deadline,
        &cancel,
    );
    match res {
        Ok(out) => {
            if out.content.trim().is_empty() {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "web.extract",
                    "probe returned empty extracted content",
                    Some("return non-empty markdown/text in result.content for the conformance probe".into()),
                ));
            } else {
                report.observations.push(format!(
                    "init=ok content_bytes={} provider={}",
                    out.content.len(),
                    out.provider.as_deref().unwrap_or("-")
                ));
            }
        }
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "web.extract",
                e.failure.message().to_string(),
                Some("reply to web.extract with {\"id\": <id>, \"ok\": true, \"result\": {\"content\": \"...\"}}".into()),
            ));
        }
    }

    let (_, outcome) = session.shutdown(Instant::now() + DEFAULT_CLEANUP_WINDOW);
    report
        .observations
        .push(format!("settlement={}", outcome.as_str()));
    if outcome != LifecycleOutcome::Closed {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "settlement",
            format!(
                "plugin teardown outcome was {} (expected Closed)",
                outcome.as_str()
            ),
            Some("exit cleanly when stdin closes and do not leave descendants running".into()),
        ));
    }
    report
}

/// Conformance probe for `vb-agent plugin check --role web_browser` (A04 §2.2 #4,
/// BASE-DESIGN §6.1 #8).
///
/// Runs strictly offline (`probe_mode: true`, `allow_loopback_override: false`,
/// `about:blank`, zero outbound network) using the shared NDJSON v1 transport
/// and `TreeGuard` C6 settlement core.
pub(super) fn probe_web_browser(loaded: &LoadedPlugin, secret_envs: &[String]) -> RoleReport {
    use crate::web::browser::policy::{
        validate_viewport_observation, BrowserCapabilities, IMDS_BLOCKED_HOSTS,
    };

    let mut report = RoleReport::new("web_browser");
    let Some(manifest_caps) = loaded.manifest.browser_capabilities.as_ref() else {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "manifest",
            "web_browser role requires browser_capabilities in plugin.json",
            Some("add a valid browser_capabilities object to plugin.json".into()),
        ));
        return report;
    };
    if let Err(e) = manifest_caps.validate() {
        report.passed = false;
        report
            .diagnostics
            .push(Diagnostic::error("manifest", e, None));
        return report;
    }

    let cancel = CancellationToken::new();
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let mut transport = match WebPluginTransport::spawn(loaded, secret_envs, false) {
        Ok(t) => t,
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "spawn",
                format!("failed to spawn web_browser plugin: {}", e),
                Some("check entry.command and binary path".into()),
            ));
            return report;
        }
    };

    let init_params = json!({
        "protocol_version": PROTOCOL_VERSION,
        "roles": loaded.manifest.roles,
        "probe_mode": true,
        "allow_loopback_override": false,
        "plugin": {
            "id": loaded.manifest.id,
            "version": loaded.manifest.version,
        },
        "ownership": "owned",
        "attach_cdp_url": Value::Null,
        "profile": {
            "profile_id": "probe-ephemeral",
            "kind": "ephemeral",
            "profile_dir": "",
            "allowed_origins": [],
        },
        "download_policy": {
            "mode": "deny",
            "quarantine_dir": Value::Null,
            "max_download_bytes": crate::web::browser::policy::DEFAULT_MAX_DOWNLOAD_BYTES,
        },
        "policy": {
            "egress_mode": "allowlist_only",
            "browser_allow": [],
            "browser_deny": [],
            "allow_private_urls": false,
            "imds_blocked_hosts": IMDS_BLOCKED_HOSTS,
        }
    });

    let init_deadline = deadline.min(Instant::now() + INIT_TIMEOUT);
    let init_resp = match transport.exchange_init(init_params, init_deadline, &cancel) {
        Ok(v) => v,
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "handshake",
                e.message().to_string(),
                Some("reply to init with {\"id\": 0, \"ok\": true, \"result\": {\"ready\": true, \"capabilities\": {...}}}".into()),
            ));
            let _ = transport.settle_and_close(
                "web_browser",
                Instant::now() + DEFAULT_CLEANUP_WINDOW,
                true,
            );
            return report;
        }
    };

    let runtime_caps_res: Result<BrowserCapabilities, String> = init_resp
        .pointer("/result/capabilities")
        .ok_or_else(|| "init response missing result.capabilities".to_string())
        .and_then(|v| {
            serde_json::from_value::<BrowserCapabilities>(v.clone())
                .map_err(|e| format!("invalid init result.capabilities: {}", e))
        });

    match runtime_caps_res {
        Ok(runtime_caps) => {
            if let Err(e) = manifest_caps.verify_runtime_consistency(&runtime_caps) {
                report.passed = false;
                report
                    .diagnostics
                    .push(Diagnostic::error("handshake", e, None));
            } else {
                report
                    .observations
                    .push(format!("init=ok engine={}", runtime_caps.engine));
            }
        }
        Err(e) => {
            report.passed = false;
            report
                .diagnostics
                .push(Diagnostic::error("handshake", e, None));
        }
    }

    let mut opened_tab_id: Option<String> = None;
    if report.passed {
        let open_params = json!({
            "url": "about:blank",
            "viewport": {"width": 1280, "height": 720},
            "timeout_ms": deadline.saturating_duration_since(Instant::now()).as_millis().max(1) as u64,
        });
        match transport.exchange("browser.open", open_params, deadline, &cancel) {
            Ok(resp) if resp.get("ok").and_then(Value::as_bool) == Some(true) => {
                let tab_id = resp
                    .pointer("/result/tab_id")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let vp_res = validate_viewport_observation(resp.pointer("/result/viewport"));
                match (tab_id, vp_res) {
                    (Some(tid), Ok((w, h))) => {
                        report
                            .observations
                            .push(format!("open=ok tab_id={} viewport={}x{}", tid, w, h));
                        opened_tab_id = Some(tid);
                    }
                    (None, _) => {
                        report.passed = false;
                        report.diagnostics.push(Diagnostic::error(
                            "browser.open",
                            "browser.open response missing result.tab_id",
                            None,
                        ));
                    }
                    (_, Err(err)) => {
                        report.passed = false;
                        report.diagnostics.push(Diagnostic::error(
                            "browser.open",
                            format!("browser.open returned invalid viewport: {:?}", err),
                            None,
                        ));
                    }
                }
            }
            Ok(resp) => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "browser.open",
                    format!("browser.open failed during probe: {}", resp),
                    None,
                ));
            }
            Err(e) => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "browser.open",
                    e.message().to_string(),
                    None,
                ));
            }
        }
    }

    if report.passed {
        if let Some(ref tid) = opened_tab_id {
            let snap_params = json!({
                "tab_id": tid,
                "mode": "interactive",
                "max_nodes": 50,
                "timeout_ms": deadline.saturating_duration_since(Instant::now()).as_millis().max(1) as u64,
            });
            match transport.exchange("browser.snapshot", snap_params, deadline, &cancel) {
                Ok(resp) if resp.get("ok").and_then(Value::as_bool) == Some(true) => {
                    let vp_res = validate_viewport_observation(resp.pointer("/result/viewport"));
                    let nodes = resp.pointer("/result/nodes").and_then(Value::as_array);
                    match (nodes, vp_res) {
                        (Some(arr), Ok((w, h))) => {
                            report.observations.push(format!(
                                "snapshot=ok nodes={} viewport={}x{}",
                                arr.len(),
                                w,
                                h
                            ));
                        }
                        (None, _) => {
                            report.passed = false;
                            report.diagnostics.push(Diagnostic::error(
                                "browser.snapshot",
                                "browser.snapshot response missing result.nodes array",
                                None,
                            ));
                        }
                        (_, Err(err)) => {
                            report.passed = false;
                            report.diagnostics.push(Diagnostic::error(
                                "browser.snapshot",
                                format!("browser.snapshot returned invalid viewport: {:?}", err),
                                None,
                            ));
                        }
                    }
                }
                Ok(resp) => {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error(
                        "browser.snapshot",
                        format!("browser.snapshot failed during probe: {}", resp),
                        None,
                    ));
                }
                Err(e) => {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error(
                        "browser.snapshot",
                        e.message().to_string(),
                        None,
                    ));
                }
            }
        }
    }

    // Always issue bounded browser.close before settlement when initialized.
    let close_deadline = Instant::now() + DEFAULT_CLEANUP_WINDOW.min(Duration::from_secs(2));
    let close_params = json!({
        "reason": "probe_complete",
        "detach_only": false,
        "timeout_ms": 1000,
    });
    match transport.exchange("browser.close", close_params, close_deadline, &cancel) {
        Ok(resp) if resp.get("ok").and_then(Value::as_bool) == Some(true) => {
            report.observations.push("close=ok".into());
        }
        Ok(resp) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "browser.close",
                format!("browser.close failed during probe: {}", resp),
                None,
            ));
        }
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "browser.close",
                e.message().to_string(),
                None,
            ));
        }
    }

    let settled = transport.settle_and_close(
        "web_browser",
        Instant::now() + DEFAULT_CLEANUP_WINDOW,
        false,
    );
    report
        .observations
        .push(format!("settlement={}", settled.outcome.as_str()));
    if settled.outcome != LifecycleOutcome::Closed {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "settlement",
            format!(
                "plugin teardown outcome was {} (expected Closed)",
                settled.outcome.as_str()
            ),
            Some("exit cleanly on browser.close / stdin EOF and do not leave descendants running".into()),
        ));
    }
    report
}
