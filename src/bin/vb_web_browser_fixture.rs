//! Deterministic pure-Rust offline test-support fixture for Increment W4
//! (`web_browser` NDJSON v1 adapter protocol).
//!
//! Test-support binary only: never imported by `src/main.rs`, never selected by
//! production defaults, never opens network sockets, never launches a browser,
//! and never invokes external adapters.
//!
//! Speaks the W4 NDJSON v1 stdio protocol (`BASE-DESIGN.md` §3.3.B) and supports
//! deterministic CLI flags (supplied via per-test `plugin.json` `entry.command`)
//! for capability profiles, RPC logging, node-count generation, simulated
//! allowlist subresource interception, download quarantine, orphan-grandchild
//! spawning, attached-mode detach, and mid-session exit/protocol-fault injection.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PROTOCOL_VERSION: &str = "1";

const MINIMAL_PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
    0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52, // IHDR length + type
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, // 1x1
    0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, // RGBA + CRC
    0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, // IDAT length + type
    0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D,
    0xB4, // data + CRC
    0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, // IEND length + type
    0xAE, 0x42, 0x60, 0x82, // IEND CRC
];

const MINIMAL_JPEG_1X1: &[u8] = &[
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0xFF, 0xD9,
];

#[derive(Clone)]
struct Capabilities {
    engine: String,
    supports_request_interception: bool,
    interception_scope: Vec<String>,
    supports_network_telemetry: bool,
    supports_download_control: bool,
    supports_ax_snapshot: bool,
    supports_screenshot: bool,
    supports_js_eval: bool,
    supports_owned_launch: bool,
    supports_attach_cdp: bool,
    supports_isolated_profiles: bool,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            engine: "fixture".to_string(),
            supports_request_interception: true,
            interception_scope: vec![
                "document".to_string(),
                "redirect".to_string(),
                "subresource".to_string(),
                "xhr_fetch".to_string(),
                "form_post".to_string(),
                "websocket_handshake".to_string(),
            ],
            supports_network_telemetry: true,
            supports_download_control: true,
            supports_ax_snapshot: true,
            supports_screenshot: true,
            supports_js_eval: true,
            supports_owned_launch: true,
            supports_attach_cdp: true,
            supports_isolated_profiles: true,
        }
    }
}

impl Capabilities {
    fn to_json(&self) -> Value {
        json!({
            "engine": self.engine,
            "supports_request_interception": self.supports_request_interception,
            "interception_scope": self.interception_scope,
            "supports_network_telemetry": self.supports_network_telemetry,
            "supports_download_control": self.supports_download_control,
            "supports_ax_snapshot": self.supports_ax_snapshot,
            "supports_screenshot": self.supports_screenshot,
            "supports_js_eval": self.supports_js_eval,
            "supports_owned_launch": self.supports_owned_launch,
            "supports_attach_cdp": self.supports_attach_cdp,
            "supports_isolated_profiles": self.supports_isolated_profiles,
        })
    }
}

#[derive(Clone, Debug)]
struct MalformedViewportRule {
    method: String,
    variant: String,
    occurrence: Option<u32>,
}

struct FixtureConfig {
    /// Helper mode: sleep for N seconds (optionally writing own PID to `--pid-file`)
    /// so tests can spawn pure-Rust grandchild or external mock browser processes.
    sleep_helper_secs: Option<u64>,
    pid_file: Option<PathBuf>,

    capabilities: Capabilities,
    rpc_log: Option<PathBuf>,
    snapshot_nodes: Option<usize>,
    ignore_max_nodes: bool,
    spawn_grandchild: bool,
    grandchild_pid_file: Option<PathBuf>,
    leak_grandchild_on_close: bool,
    exit_code: i32,
    exit_on_method: Option<String>,
    exit_after_method: Option<String>,
    exit_signal_file: Option<PathBuf>,
    malformed_on_method: Option<String>,
    hang_on_method: Option<String>,
    force_final_url: Option<String>,
    omit_final_url: bool,
    trigger_download: Option<(String, usize)>,
    simulated_subresources: Vec<(String, String)>,

    // A04 §3.4.B viewport & pre-admission fault flags
    initial_viewport: Option<(u64, u64)>,
    ignore_open_viewport: bool,
    external_resize_seq_before_act: VecDeque<(u64, u64)>,
    external_resize_during_act: Option<(u64, u64)>,
    pre_mutation_error_once: Option<(String, String)>,
    uncertain_error_once: Option<(String, String)>,
    malformed_viewport_rules: Vec<MalformedViewportRule>,
    open_error_once: Option<String>,
}

impl Default for FixtureConfig {
    fn default() -> Self {
        Self {
            sleep_helper_secs: None,
            pid_file: None,
            capabilities: Capabilities::default(),
            rpc_log: None,
            snapshot_nodes: None,
            ignore_max_nodes: false,
            spawn_grandchild: false,
            grandchild_pid_file: None,
            leak_grandchild_on_close: false,
            exit_code: 42,
            exit_on_method: None,
            exit_after_method: None,
            exit_signal_file: None,
            malformed_on_method: None,
            hang_on_method: None,
            force_final_url: None,
            omit_final_url: false,
            trigger_download: None,
            simulated_subresources: Vec::new(),
            initial_viewport: None,
            ignore_open_viewport: false,
            external_resize_seq_before_act: VecDeque::new(),
            external_resize_during_act: None,
            pre_mutation_error_once: None,
            uncertain_error_once: None,
            malformed_viewport_rules: Vec::new(),
            open_error_once: None,
        }
    }
}

fn cli_usage_error(msg: &str) -> ! {
    eprintln!("error: {}", msg);
    std::process::exit(2);
}

fn parse_strict_dims(raw: &str) -> Result<(u64, u64), String> {
    if raw.chars().any(|c| c.is_whitespace()) {
        return Err(format!("whitespace not allowed in viewport dims {:?}", raw));
    }
    let Some((ws, hs)) = raw.split_once('x') else {
        return Err(format!("expected <W>x<H>, got {:?}", raw));
    };
    if ws.is_empty()
        || hs.is_empty()
        || !ws.bytes().all(|b| b.is_ascii_digit())
        || !hs.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(format!("invalid base-10 dimensions {:?}", raw));
    }
    let w: u64 = ws
        .parse()
        .map_err(|_| format!("width overflow in {:?}", raw))?;
    let h: u64 = hs
        .parse()
        .map_err(|_| format!("height overflow in {:?}", raw))?;
    if w == 0 || h == 0 {
        return Err(format!("viewport dimensions must be >= 1, got {:?}", raw));
    }
    Ok((w, h))
}

fn parse_malformed_viewport_rule(raw: &str) -> Result<MalformedViewportRule, String> {
    if raw.chars().any(|c| c.is_whitespace()) {
        return Err(format!("whitespace not allowed in {:?}", raw));
    }
    let (lhs, occurrence) = if let Some((l, n_str)) = raw.split_once('@') {
        if n_str.is_empty() || !n_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid @occurrence in {:?}", raw));
        }
        let n: u32 = n_str
            .parse()
            .map_err(|_| format!("occurrence out of u32 range in {:?}", raw))?;
        if n == 0 {
            return Err(format!("occurrence must be >= 1 in {:?}", raw));
        }
        (l, Some(n))
    } else {
        (raw, None)
    };
    let Some((method, variant)) = lhs.split_once(':') else {
        return Err(format!("expected <method>:<variant>[@<n>], got {:?}", raw));
    };
    if !matches!(
        method,
        "browser.open" | "browser.snapshot" | "browser.act" | "viewport_changed"
    ) {
        return Err(format!(
            "invalid method {:?} in --malformed-viewport-on",
            method
        ));
    }
    if !matches!(
        variant,
        "missing" | "null" | "extra_key" | "zero" | "over_max" | "string"
    ) {
        return Err(format!(
            "invalid variant {:?} in --malformed-viewport-on",
            variant
        ));
    }
    Ok(MalformedViewportRule {
        method: method.to_string(),
        variant: variant.to_string(),
        occurrence,
    })
}

fn parse_args() -> FixtureConfig {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut cfg = FixtureConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--sleep-helper" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) {
                    cfg.sleep_helper_secs = Some(v);
                }
            }
            "--pid-file" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.pid_file = Some(PathBuf::from(v));
                }
            }
            "--engine" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.capabilities.engine = v.clone();
                }
            }
            "--no-interception" | "--downgrade-interception" | "--no-request-interception" => {
                cfg.capabilities.supports_request_interception = false;
                cfg.capabilities.interception_scope.clear();
            }
            "--interception-scope" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.capabilities.interception_scope = if v.is_empty() {
                        Vec::new()
                    } else {
                        v.split(',').map(|s| s.trim().to_string()).collect()
                    };
                }
            }
            "--no-telemetry" => cfg.capabilities.supports_network_telemetry = false,
            "--no-download-control" => cfg.capabilities.supports_download_control = false,
            "--no-ax-snapshot" => cfg.capabilities.supports_ax_snapshot = false,
            "--no-screenshot" => cfg.capabilities.supports_screenshot = false,
            "--no-js-eval" => cfg.capabilities.supports_js_eval = false,
            "--no-owned-launch" => cfg.capabilities.supports_owned_launch = false,
            "--no-attach-cdp" => cfg.capabilities.supports_attach_cdp = false,
            "--no-isolated-profiles" => cfg.capabilities.supports_isolated_profiles = false,
            "--rpc-log" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.rpc_log = Some(PathBuf::from(v));
                }
            }
            "--snapshot-nodes" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<usize>().ok()) {
                    cfg.snapshot_nodes = Some(v);
                }
            }
            "--ignore-max-nodes" => cfg.ignore_max_nodes = true,
            "--spawn-grandchild" => cfg.spawn_grandchild = true,
            "--grandchild-pid-file" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.grandchild_pid_file = Some(PathBuf::from(v));
                }
            }
            "--leak-grandchild-on-close" => cfg.leak_grandchild_on_close = true,
            "--exit-code" => {
                i += 1;
                if let Some(v) = args.get(i).and_then(|s| s.parse::<i32>().ok()) {
                    cfg.exit_code = v;
                }
            }
            "--exit-on-method" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.exit_on_method = Some(v.clone());
                }
            }
            "--exit-after-method" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.exit_after_method = Some(v.clone());
                }
            }
            "--exit-signal-file" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.exit_signal_file = Some(PathBuf::from(v));
                }
            }
            "--malformed-on-method" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.malformed_on_method = Some(v.clone());
                }
            }
            "--hang-on-method" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.hang_on_method = Some(v.clone());
                }
            }
            "--force-final-url" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    cfg.force_final_url = Some(v.clone());
                }
            }
            "--omit-final-url" => cfg.omit_final_url = true,
            "--trigger-download" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    let (name, bytes) = match v.rsplit_once(':') {
                        Some((n, b)) => (n.to_string(), b.parse::<usize>().unwrap_or(16)),
                        None => (v.clone(), 16),
                    };
                    cfg.trigger_download = Some((name, bytes));
                }
            }
            "--subresource" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    let (rtype, url) = match v.split_once('=') {
                        Some((t, u)) => (t.to_string(), u.to_string()),
                        None => ("subresource".to_string(), v.clone()),
                    };
                    cfg.simulated_subresources.push((rtype, url));
                }
            }
            "--initial-viewport" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    cli_usage_error("--initial-viewport requires <W>x<H>");
                };
                match parse_strict_dims(v) {
                    Ok(dims) => cfg.initial_viewport = Some(dims),
                    Err(e) => cli_usage_error(&e),
                }
            }
            "--ignore-open-viewport" => {
                cfg.ignore_open_viewport = true;
            }
            "--external-resize-seq-before-act" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    cli_usage_error("--external-resize-seq-before-act requires <W1>x<H1>[,...]");
                };
                if v.is_empty() {
                    cli_usage_error("--external-resize-seq-before-act must be non-empty");
                }
                for part in v.split(',') {
                    match parse_strict_dims(part) {
                        Ok(dims) => cfg.external_resize_seq_before_act.push_back(dims),
                        Err(e) => cli_usage_error(&e),
                    }
                }
            }
            "--external-resize-during-act" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    cli_usage_error("--external-resize-during-act requires <W>x<H>");
                };
                match parse_strict_dims(v) {
                    Ok(dims) => cfg.external_resize_during_act = Some(dims),
                    Err(e) => cli_usage_error(&e),
                }
            }
            "--pre-mutation-error-once-on-method" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    cli_usage_error(
                        "--pre-mutation-error-once-on-method requires <method>:<error_code>",
                    );
                };
                let Some((m, code)) = v.split_once(':') else {
                    cli_usage_error("expected <method>:<error_code>");
                };
                if m.is_empty() || !matches!(code, "policy_denied" | "invalid_args") {
                    cli_usage_error(
                        "--pre-mutation-error-once-on-method error_code must be policy_denied or invalid_args",
                    );
                }
                cfg.pre_mutation_error_once = Some((m.to_string(), code.to_string()));
            }
            "--uncertain-error-once-on-method" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    cli_usage_error(
                        "--uncertain-error-once-on-method requires <method>:<error_code>",
                    );
                };
                let Some((m, code)) = v.split_once(':') else {
                    cli_usage_error("expected <method>:<error_code>");
                };
                if m.is_empty()
                    || code.is_empty()
                    || matches!(
                        code,
                        "policy_denied"
                            | "invalid_args"
                            | "viewport_changed"
                            | "viewport_outside_observation_domain"
                    )
                {
                    cli_usage_error(
                        "--uncertain-error-once-on-method error_code must not be policy_denied, invalid_args, viewport_changed, or viewport_outside_observation_domain",
                    );
                }
                cfg.uncertain_error_once = Some((m.to_string(), code.to_string()));
            }
            "--malformed-viewport-on" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    cli_usage_error("--malformed-viewport-on requires <method>:<variant>[@<n>]");
                };
                match parse_malformed_viewport_rule(v) {
                    Ok(rule) => cfg.malformed_viewport_rules.push(rule),
                    Err(e) => cli_usage_error(&e),
                }
            }
            "--open-error-once" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    cli_usage_error("--open-error-once requires <error_code>");
                };
                if !matches!(
                    v.as_str(),
                    "attach_failed" | "ssrf_blocked" | "policy_denied"
                ) {
                    cli_usage_error(
                        "--open-error-once must be attach_failed, ssrf_blocked, or policy_denied",
                    );
                }
                cfg.open_error_once = Some(v.clone());
            }
            other => {
                cli_usage_error(&format!("unknown fixture flag {:?}", other));
            }
        }
        i += 1;
    }
    cfg
}

#[derive(Default)]
struct NetworkCounts {
    document: u64,
    redirect: u64,
    subresource: u64,
    xhr_fetch: u64,
    form_post: u64,
    websocket_handshake: u64,
    blocked_by_policy: u64,
    blocked_samples: Vec<Value>,
}

impl NetworkCounts {
    fn record(&mut self, resource_type: &str) {
        match resource_type {
            "document" => self.document += 1,
            "redirect" => self.redirect += 1,
            "subresource" => self.subresource += 1,
            "xhr_fetch" => self.xhr_fetch += 1,
            "form_post" => self.form_post += 1,
            "websocket_handshake" => self.websocket_handshake += 1,
            _ => self.subresource += 1,
        }
    }

    fn record_blocked(&mut self, url: &str, resource_type: &str, reason: &str) {
        self.blocked_by_policy += 1;
        if self.blocked_samples.len() < 16 {
            self.blocked_samples.push(json!({
                "url": url,
                "resource_type": resource_type,
                "reason": reason,
            }));
        }
    }

    fn total(&self) -> u64 {
        self.document
            + self.redirect
            + self.subresource
            + self.xhr_fetch
            + self.form_post
            + self.websocket_handshake
    }

    fn to_summary(&self, telemetry_available: bool) -> Value {
        if !telemetry_available {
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
                "blocked_samples": [],
            });
        }
        json!({
            "telemetry_available": true,
            "requests_total": self.total(),
            "by_type": {
                "document": self.document,
                "redirect": self.redirect,
                "subresource": self.subresource,
                "xhr_fetch": self.xhr_fetch,
                "form_post": self.form_post,
                "websocket_handshake": self.websocket_handshake,
            },
            "blocked_by_policy": self.blocked_by_policy,
            "blocked_samples": self.blocked_samples,
        })
    }
}

struct TabState {
    final_url: String,
    title: String,
    viewport_width: u64,
    viewport_height: u64,
    navigation_epoch: u64,
    history: Vec<String>,
    history_index: usize,
}

#[derive(Default)]
struct NegotiatedPolicy {
    egress_mode: String,
    browser_allow: Vec<String>,
    browser_deny: Vec<String>,
    imds_blocked_hosts: Vec<String>,
    download_mode: String,
    quarantine_dir: Option<PathBuf>,
    max_download_bytes: usize,
}

struct FixtureState {
    cfg: FixtureConfig,
    initialized: bool,
    ownership: String,
    policy: NegotiatedPolicy,
    next_tab_num: u64,
    tabs: HashMap<String, TabState>,
    grandchild: Option<Child>,
    rpc_seq: u64,
    // A04 §3.4.B occurrence counters & one-shot trackers
    malformed_counts: HashMap<String, u32>,
    open_error_consumed: bool,
    pre_mutation_error_consumed: bool,
    uncertain_error_consumed: bool,
    resize_during_act_consumed: bool,
}

impl FixtureState {
    fn new(cfg: FixtureConfig) -> Self {
        Self {
            cfg,
            initialized: false,
            ownership: "owned".to_string(),
            policy: NegotiatedPolicy::default(),
            next_tab_num: 1,
            tabs: HashMap::new(),
            grandchild: None,
            rpc_seq: 0,
            malformed_counts: HashMap::new(),
            open_error_consumed: false,
            pre_mutation_error_consumed: false,
            uncertain_error_consumed: false,
            resize_during_act_consumed: false,
        }
    }

    fn apply_viewport_field(
        &mut self,
        method_key: &str,
        obj: &mut Value,
        key: &str,
        w: u64,
        h: u64,
    ) {
        let count = self
            .malformed_counts
            .entry(method_key.to_string())
            .or_insert(0);
        *count += 1;
        let current = *count;
        let matched_variant = self
            .cfg
            .malformed_viewport_rules
            .iter()
            .find(|r| {
                r.method == method_key
                    && match r.occurrence {
                        None => true,
                        Some(n) => n == current,
                    }
            })
            .map(|r| r.variant.as_str());

        match matched_variant {
            None => {
                obj[key] = json!({ "width": w, "height": h });
            }
            Some("missing") => {
                if let Some(m) = obj.as_object_mut() {
                    m.remove(key);
                }
            }
            Some("null") => {
                obj[key] = Value::Null;
            }
            Some("extra_key") => {
                obj[key] = json!({ "width": w, "height": h, "extra": 1 });
            }
            Some("zero") => {
                obj[key] = json!({ "width": 0, "height": h });
            }
            Some("over_max") => {
                obj[key] = json!({ "width": 10001, "height": h });
            }
            Some("string") => {
                obj[key] = json!({ "width": format!("{}", w), "height": h });
            }
            Some(_) => {
                obj[key] = json!({ "width": w, "height": h });
            }
        }
    }

    fn check_pre_mutation_error_once(&mut self, method: &str, id: &Value) -> Option<Value> {
        if self.pre_mutation_error_consumed {
            return None;
        }
        let (m, code) = self.cfg.pre_mutation_error_once.clone()?;
        if m == method {
            self.pre_mutation_error_consumed = true;
            return Some(error_reply(
                id,
                &code,
                &format!("injected pre-mutation error {} on {}", code, method),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            ));
        }
        None
    }

    fn log_rpc(&mut self, id: &Value, method: &str, params: &Value) {
        let Some(ref path) = self.cfg.rpc_log else {
            return;
        };
        self.rpc_seq += 1;
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
            let entry = json!({
                "seq": self.rpc_seq,
                "id": id,
                "method": method,
                "params": params,
            });
            if let Ok(line) = serde_json::to_string(&entry) {
                let _ = file.write_all(line.as_bytes());
                let _ = file.write_all(b"\n");
                let _ = file.flush();
                let _ = file.sync_data();
            }
        }
    }

    fn spawn_grandchild_if_configured(&mut self) -> Option<u32> {
        if !self.cfg.spawn_grandchild || self.ownership == "attached" {
            return None;
        }
        let exe = std::env::current_exe().ok()?;
        let mut cmd = Command::new(exe);
        cmd.arg("--sleep-helper").arg("60");
        if let Some(ref pid_file) = self.cfg.grandchild_pid_file {
            cmd.arg("--pid-file").arg(pid_file);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn().ok()?;
        let pid = child.id();
        self.grandchild = Some(child);
        Some(pid)
    }

    fn check_url_allowed(&self, url: &str) -> Result<(), &'static str> {
        let Some(host) = extract_host(url) else {
            return Ok(());
        };
        let host_lc = host.to_ascii_lowercase();
        if self
            .policy
            .imds_blocked_hosts
            .iter()
            .any(|h| h.eq_ignore_ascii_case(&host_lc))
        {
            return Err("imds_blocked");
        }
        if self
            .policy
            .browser_deny
            .iter()
            .any(|p| host_matches(&host_lc, p))
        {
            return Err("in_browser_deny");
        }
        if self.policy.egress_mode == "allowlist_only"
            && !self.policy.browser_allow.is_empty()
            && !self
                .policy
                .browser_allow
                .iter()
                .any(|p| host_matches(&host_lc, p))
        {
            return Err("not_in_allowlist");
        }
        Ok(())
    }

    fn simulate_page_requests(&self, url: &str, counts: &mut NetworkCounts) -> Vec<String> {
        let mut redirects = Vec::new();
        if url.is_empty() || url == "about:blank" {
            return redirects;
        }
        counts.record("document");

        if let Some(redir_target) = query_param(url, "redirect_to") {
            let allow_res = if self.cfg.capabilities.supports_request_interception {
                self.check_url_allowed(&redir_target)
            } else {
                Ok(())
            };
            counts.record("redirect");
            match allow_res {
                Ok(()) => redirects.push(redir_target),
                Err(reason) => counts.record_blocked(&redir_target, "redirect", reason),
            }
        }

        if let Some(fanout_str) =
            query_param(url, "fanout").or_else(|| query_param(url, "subresources"))
        {
            if let Ok(n) = fanout_str.parse::<u64>() {
                for _ in 0..n.min(256) {
                    counts.record("subresource");
                }
            }
        }

        for (rtype, sub_url) in &self.cfg.simulated_subresources {
            if self.cfg.capabilities.supports_request_interception {
                match self.check_url_allowed(sub_url) {
                    Ok(()) => counts.record(rtype),
                    Err(reason) => counts.record_blocked(sub_url, rtype, reason),
                }
            } else {
                counts.record(rtype);
            }
        }

        redirects
    }

    fn handle_init(&mut self, id: &Value, params: &Value) -> Value {
        let proto = params
            .get("protocol_version")
            .and_then(Value::as_str)
            .unwrap_or("");
        if proto != PROTOCOL_VERSION {
            return error_reply(
                id,
                "invalid_args",
                &format!("unsupported protocol_version {:?}", proto),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }

        self.ownership = params
            .get("ownership")
            .and_then(Value::as_str)
            .unwrap_or("owned")
            .to_string();

        if let Some(dp) = params.get("download_policy") {
            self.policy.download_mode = dp
                .get("mode")
                .and_then(Value::as_str)
                .unwrap_or("deny")
                .to_string();
            self.policy.quarantine_dir = dp
                .get("quarantine_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from);
            self.policy.max_download_bytes = dp
                .get("max_download_bytes")
                .and_then(Value::as_u64)
                .unwrap_or(10 * 1024 * 1024) as usize;
        }

        if let Some(pol) = params.get("policy") {
            self.policy.egress_mode = pol
                .get("egress_mode")
                .and_then(Value::as_str)
                .unwrap_or("public_internet")
                .to_string();
            self.policy.browser_allow = string_array(pol.get("browser_allow"));
            self.policy.browser_deny = string_array(pol.get("browser_deny"));
            self.policy.imds_blocked_hosts = string_array(pol.get("imds_blocked_hosts"));
        }

        let probe_mode = params
            .get("probe_mode")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let browser_pid = if probe_mode {
            std::process::id()
        } else {
            self.spawn_grandchild_if_configured()
                .unwrap_or_else(std::process::id)
        };

        self.initialized = true;
        json!({
            "id": id,
            "ok": true,
            "result": {
                "ready": true,
                "capabilities": self.cfg.capabilities.to_json(),
                "browser_pid": browser_pid,
            }
        })
    }

    fn handle_open(&mut self, id: &Value, params: &Value) -> Value {
        if let Some(err) = self.check_pre_mutation_error_once("browser.open", id) {
            return err;
        }
        if !self.open_error_consumed {
            if let Some(code) = self.cfg.open_error_once.clone() {
                self.open_error_consumed = true;
                return error_reply(
                    id,
                    &code,
                    &format!("injected open error {}", code),
                    &NetworkCounts::default(),
                    self.cfg.capabilities.supports_network_telemetry,
                );
            }
        }

        let default_vp = self.cfg.initial_viewport.unwrap_or((1280, 720));
        let (viewport_w, viewport_h) = if self.cfg.ignore_open_viewport {
            default_vp
        } else if let Some(vp) = params.get("viewport") {
            let w = vp
                .get("width")
                .and_then(Value::as_u64)
                .unwrap_or(default_vp.0);
            let h = vp
                .get("height")
                .and_then(Value::as_u64)
                .unwrap_or(default_vp.1);
            (w, h)
        } else {
            default_vp
        };

        // A04 §3.4.A #1 (N-4): truthful live viewport > 10_000 -> close/discard any tab
        // and return well-formed `viewport_outside_observation_domain` with NO tab_id/viewport.
        if viewport_w > 10_000 || viewport_h > 10_000 {
            return error_reply(
                id,
                "viewport_outside_observation_domain",
                &format!(
                    "live viewport {}x{} exceeds observation domain 1..=10000",
                    viewport_w, viewport_h
                ),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }

        let tab_id = format!("tab_{}", self.next_tab_num);
        self.next_tab_num += 1;

        let req_url = params
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("about:blank")
            .to_string();

        let mut counts = NetworkCounts::default();
        let redirects = self.simulate_page_requests(&req_url, &mut counts);
        let computed_final = self
            .cfg
            .force_final_url
            .clone()
            .or_else(|| redirects.last().cloned())
            .unwrap_or_else(|| req_url.clone());

        let title = if computed_final == "about:blank" {
            "Fixture Blank Page".to_string()
        } else {
            "Workspace Settings".to_string()
        };
        let status_code = if computed_final == "about:blank" {
            Value::Null
        } else {
            json!(200)
        };

        self.tabs.insert(
            tab_id.clone(),
            TabState {
                final_url: computed_final.clone(),
                title: title.clone(),
                viewport_width: viewport_w,
                viewport_height: viewport_h,
                navigation_epoch: 1,
                history: vec![computed_final.clone()],
                history_index: 0,
            },
        );

        let mut result = json!({
            "tab_id": tab_id,
            "url": req_url,
            "status_code": status_code,
            "title": title,
            "navigation_epoch": 1,
            "network_events_summary": counts.to_summary(self.cfg.capabilities.supports_network_telemetry),
        });
        if !self.cfg.omit_final_url {
            result["final_url"] = json!(computed_final);
        }
        self.apply_viewport_field(
            "browser.open",
            &mut result,
            "viewport",
            viewport_w,
            viewport_h,
        );

        json!({"id": id, "ok": true, "result": result})
    }

    fn handle_navigate(&mut self, id: &Value, params: &Value) -> Value {
        let Some(tab_id) = params.get("tab_id").and_then(Value::as_str) else {
            return error_reply(
                id,
                "invalid_args",
                "browser.navigate requires tab_id",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        if !self.tabs.contains_key(tab_id) {
            return error_reply(
                id,
                "invalid_args",
                &format!("unknown tab_id {:?}", tab_id),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }

        let target_url = if let Some(u) = params.get("url").and_then(Value::as_str) {
            u.to_string()
        } else if let Some(dir) = params.get("direction").and_then(Value::as_str) {
            let tab = self.tabs.get_mut(tab_id).unwrap();
            match dir {
                "back" => {
                    if tab.history_index > 0 {
                        tab.history_index -= 1;
                    }
                    tab.history[tab.history_index].clone()
                }
                "forward" => {
                    if tab.history_index + 1 < tab.history.len() {
                        tab.history_index += 1;
                    }
                    tab.history[tab.history_index].clone()
                }
                "reload" => tab.final_url.clone(),
                other => {
                    return error_reply(
                        id,
                        "invalid_args",
                        &format!("invalid direction {:?}", other),
                        &NetworkCounts::default(),
                        self.cfg.capabilities.supports_network_telemetry,
                    );
                }
            }
        } else {
            return error_reply(
                id,
                "invalid_args",
                "browser.navigate requires url or direction",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };

        let mut counts = NetworkCounts::default();
        let redirects = self.simulate_page_requests(&target_url, &mut counts);
        let computed_final = self
            .cfg
            .force_final_url
            .clone()
            .or_else(|| redirects.last().cloned())
            .unwrap_or_else(|| target_url.clone());

        let tab = self.tabs.get_mut(tab_id).unwrap();
        tab.final_url = computed_final.clone();
        tab.title = "Workspace Settings".to_string();
        tab.navigation_epoch += 1;
        if params.get("url").is_some() {
            tab.history.truncate(tab.history_index + 1);
            tab.history.push(computed_final.clone());
            tab.history_index = tab.history.len() - 1;
        }
        let epoch = tab.navigation_epoch;
        let title = tab.title.clone();

        let mut result = json!({
            "tab_id": tab_id,
            "status_code": 200,
            "title": title,
            "navigation_epoch": epoch,
            "redirects": redirects,
            "network_events_summary": counts.to_summary(self.cfg.capabilities.supports_network_telemetry),
        });
        if !self.cfg.omit_final_url {
            result["final_url"] = json!(computed_final);
        }

        json!({"id": id, "ok": true, "result": result})
    }

    fn handle_snapshot(&mut self, id: &Value, params: &Value) -> Value {
        let Some(tab_id) = params.get("tab_id").and_then(Value::as_str) else {
            return error_reply(
                id,
                "invalid_args",
                "browser.snapshot requires tab_id",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        let Some(tab) = self.tabs.get(tab_id) else {
            return error_reply(
                id,
                "invalid_args",
                &format!("unknown tab_id {:?}", tab_id),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        let vp_w = tab.viewport_width;
        let vp_h = tab.viewport_height;
        let final_url = tab.final_url.clone();
        let title = tab.title.clone();
        let nav_epoch = tab.navigation_epoch;

        // A04 §3.4.A #2 (N-4): truthful live viewport > 10_000 -> return error without result.viewport
        if vp_w > 10_000 || vp_h > 10_000 {
            return error_reply(
                id,
                "viewport_outside_observation_domain",
                &format!(
                    "live viewport {}x{} exceeds observation domain 1..=10000",
                    vp_w, vp_h
                ),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }

        let requested_max = params
            .get("max_nodes")
            .and_then(Value::as_u64)
            .unwrap_or(500) as usize;

        let all_nodes = self.build_snapshot_nodes(&final_url);
        let (nodes, truncated) = if !self.cfg.ignore_max_nodes && all_nodes.len() > requested_max {
            (all_nodes[..requested_max].to_vec(), true)
        } else {
            (all_nodes, false)
        };

        let counts = NetworkCounts::default();
        let mut result = json!({
            "tab_id": tab_id,
            "final_url": final_url,
            "title": title,
            "navigation_epoch": nav_epoch,
            "nodes": nodes,
            "truncated": truncated,
            "network_events_summary": counts.to_summary(self.cfg.capabilities.supports_network_telemetry),
        });
        self.apply_viewport_field("browser.snapshot", &mut result, "viewport", vp_w, vp_h);
        json!({
            "id": id,
            "ok": true,
            "result": result,
        })
    }

    fn build_snapshot_nodes(&self, current_url: &str) -> Vec<Value> {
        let base_origin =
            extract_origin(current_url).unwrap_or_else(|| "https://docs.example.com".to_string());
        let mut nodes = vec![
            json!({
                "ref": "@e1",
                "role": "textbox",
                "name": "Project Name",
                "value_redacted": "demo-project",
                "is_password": false,
                "interactive": true,
                "disabled": false,
                "checked": Value::Null,
                "href": Value::Null,
                "inferred_tier": "T2",
                "t3_signal": Value::Null,
            }),
            json!({
                "ref": "@e2",
                "role": "button",
                "name": "Delete Workspace",
                "value_redacted": Value::Null,
                "is_password": false,
                "interactive": true,
                "disabled": false,
                "checked": Value::Null,
                "href": Value::Null,
                "inferred_tier": "T3",
                "t3_signal": "heuristic_name_match:delete",
            }),
            json!({
                "ref": "@e3",
                "role": "link",
                "name": "API Docs",
                "value_redacted": Value::Null,
                "is_password": false,
                "interactive": true,
                "disabled": false,
                "checked": Value::Null,
                "href": format!("{}/api", base_origin),
                "inferred_tier": "T1",
                "t3_signal": Value::Null,
            }),
            json!({
                "ref": "@e4",
                "role": "textbox",
                "name": "Account Password",
                "value_redacted": "[REDACTED]",
                "is_password": true,
                "interactive": true,
                "disabled": false,
                "checked": Value::Null,
                "href": Value::Null,
                "inferred_tier": "T2",
                "t3_signal": Value::Null,
            }),
        ];

        if let Some(target_count) = self.cfg.snapshot_nodes {
            if target_count < nodes.len() {
                nodes.truncate(target_count);
            } else {
                for idx in (nodes.len() + 1)..=target_count {
                    nodes.push(json!({
                        "ref": format!("@e{}", idx),
                        "role": "button",
                        "name": format!("Action Item {}", idx),
                        "value_redacted": Value::Null,
                        "is_password": false,
                        "interactive": true,
                        "disabled": false,
                        "checked": Value::Null,
                        "href": Value::Null,
                        "inferred_tier": "T2",
                        "t3_signal": Value::Null,
                    }));
                }
            }
        }
        nodes
    }

    fn handle_act(&mut self, id: &Value, params: &Value) -> Value {
        let Some(tab_id) = params.get("tab_id").and_then(Value::as_str) else {
            return error_reply(
                id,
                "invalid_args",
                "browser.act requires tab_id",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        let Some(action) = params.get("action").and_then(Value::as_str) else {
            return error_reply(
                id,
                "invalid_args",
                "browser.act requires action",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        if !self.tabs.contains_key(tab_id) {
            return error_reply(
                id,
                "invalid_args",
                &format!("unknown tab_id {:?}", tab_id),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }

        // Pre-mutation error injection (strictly before any viewport mutation — N-5).
        if let Some(err) = self.check_pre_mutation_error_once("browser.act", id) {
            return err;
        }

        let mut counts = NetworkCounts::default();
        let mut downloads: Vec<Value> = Vec::new();
        let mut is_resize = false;

        if action == "submit" {
            counts.record("form_post");
        } else if action == "resize_viewport" {
            is_resize = true;
            // A04 §3.4.A #3: unconditionally require strict expected_viewport (1..=10_000)
            // and signed i64 delta_x / delta_y in [-10_000, 10_000] (zero legacy bypass).
            let Some((exp_w, exp_h)) = parse_expected_viewport(params.get("expected_viewport"))
            else {
                return error_reply(
                    id,
                    "invalid_args",
                    "resize_viewport requires valid expected_viewport {width: 1..=10000, height: 1..=10000}",
                    &counts,
                    self.cfg.capabilities.supports_network_telemetry,
                );
            };
            let Some(dx) = params.get("delta_x").and_then(Value::as_i64) else {
                return error_reply(
                    id,
                    "invalid_args",
                    "resize_viewport requires exact i64 delta_x in -10000..=10000",
                    &counts,
                    self.cfg.capabilities.supports_network_telemetry,
                );
            };
            let Some(dy) = params.get("delta_y").and_then(Value::as_i64) else {
                return error_reply(
                    id,
                    "invalid_args",
                    "resize_viewport requires exact i64 delta_y in -10000..=10000",
                    &counts,
                    self.cfg.capabilities.supports_network_telemetry,
                );
            };
            if !(-10_000..=10_000).contains(&dx) || !(-10_000..=10_000).contains(&dy) {
                return error_reply(
                    id,
                    "invalid_args",
                    "resize_viewport delta_x and delta_y must be in -10000..=10000",
                    &counts,
                    self.cfg.capabilities.supports_network_telemetry,
                );
            }

            // Consume 1 FIFO entry from --external-resize-seq-before-act (after validation, before domain/CAS)
            if let Some((ext_w, ext_h)) = self.cfg.external_resize_seq_before_act.pop_front() {
                if let Some(tab) = self.tabs.get_mut(tab_id) {
                    tab.viewport_width = ext_w;
                    tab.viewport_height = ext_h;
                }
            }

            let (live_w, live_h) = {
                let tab = self.tabs.get(tab_id).unwrap();
                (tab.viewport_width, tab.viewport_height)
            };

            // Pre-CAS observation-domain check (N-4)
            if live_w > 10_000 || live_h > 10_000 {
                return error_reply(
                    id,
                    "viewport_outside_observation_domain",
                    &format!(
                        "live viewport {}x{} exceeds observation domain 1..=10000",
                        live_w, live_h
                    ),
                    &counts,
                    self.cfg.capabilities.supports_network_telemetry,
                );
            }

            // In-domain CAS check
            if (live_w, live_h) != (exp_w, exp_h) {
                let mut err_obj = json!({
                    "code": "viewport_changed",
                    "message": format!(
                        "viewport changed: expected {}x{}, live {}x{}",
                        exp_w, exp_h, live_w, live_h
                    ),
                    "retryable": true,
                    "network_events_summary": counts.to_summary(self.cfg.capabilities.supports_network_telemetry),
                });
                self.apply_viewport_field(
                    "viewport_changed",
                    &mut err_obj,
                    "actual_viewport",
                    live_w,
                    live_h,
                );
                return json!({
                    "id": id,
                    "ok": false,
                    "error": err_obj,
                });
            }

            // Apply resize & persist on tab
            let next_w = (live_w as i64).saturating_add(dx).max(320).min(3_840) as u64;
            let next_h = (live_h as i64).saturating_add(dy).max(240).min(2_160) as u64;
            if let Some(tab) = self.tabs.get_mut(tab_id) {
                tab.viewport_width = next_w;
                tab.viewport_height = next_h;
            }

            // Apply-then-error uncertain error injection (N-3)
            if !self.uncertain_error_consumed {
                if let Some((m, code)) = self.cfg.uncertain_error_once.clone() {
                    if m == "browser.act" {
                        self.uncertain_error_consumed = true;
                        return error_reply(
                            id,
                            &code,
                            &format!("injected post-mutation uncertain error {}", code),
                            &counts,
                            self.cfg.capabilities.supports_network_telemetry,
                        );
                    }
                }
            }

            // One-shot external resize during act (after resize computation, before building response)
            if !self.resize_during_act_consumed {
                if let Some((dur_w, dur_h)) = self.cfg.external_resize_during_act {
                    self.resize_during_act_consumed = true;
                    if let Some(tab) = self.tabs.get_mut(tab_id) {
                        tab.viewport_width = dur_w;
                        tab.viewport_height = dur_h;
                    }
                }
            }

            // Post-resize live readback domain check
            let (post_w, post_h) = {
                let tab = self.tabs.get(tab_id).unwrap();
                (tab.viewport_width, tab.viewport_height)
            };
            if post_w > 10_000 || post_h > 10_000 {
                return error_reply(
                    id,
                    "viewport_outside_observation_domain",
                    &format!(
                        "post-resize viewport {}x{} exceeds observation domain 1..=10000",
                        post_w, post_h
                    ),
                    &counts,
                    self.cfg.capabilities.supports_network_telemetry,
                );
            }
        }

        if let Some((ref filename, byte_len)) = self.cfg.trigger_download {
            if self.policy.download_mode == "deny" {
                if self.cfg.capabilities.supports_download_control {
                    return error_reply(
                        id,
                        "download_blocked",
                        "download denied by policy",
                        &counts,
                        self.cfg.capabilities.supports_network_telemetry,
                    );
                }
            } else if self.policy.download_mode == "quarantine" {
                if byte_len > self.policy.max_download_bytes {
                    return error_reply(
                        id,
                        "download_blocked",
                        "download exceeds max_download_bytes",
                        &counts,
                        self.cfg.capabilities.supports_network_telemetry,
                    );
                }
                if let Some(ref qdir) = self.policy.quarantine_dir {
                    let _ = fs::create_dir_all(qdir);
                    let sanitized = sanitize_filename(filename);
                    let qpath = qdir.join(&sanitized);
                    let payload = vec![b'D'; byte_len];
                    if fs::write(&qpath, &payload).is_ok() {
                        downloads.push(json!({
                            "filename_sanitized": sanitized,
                            "quarantine_path": qpath.to_string_lossy(),
                            "bytes": payload.len(),
                            "sha256": sha256_hex(&payload),
                        }));
                    }
                }
            }
        }

        let (final_url, title, nav_epoch, vp_w, vp_h) = {
            let tab = self.tabs.get(tab_id).unwrap();
            let final_url = self
                .cfg
                .force_final_url
                .clone()
                .unwrap_or_else(|| tab.final_url.clone());
            (
                final_url,
                tab.title.clone(),
                tab.navigation_epoch,
                tab.viewport_width,
                tab.viewport_height,
            )
        };

        let mut result = json!({
            "tab_id": tab_id,
            "title": title,
            "navigation_epoch": nav_epoch,
            "outcome": "ok",
            "downloads": downloads,
            "network_events_summary": counts.to_summary(self.cfg.capabilities.supports_network_telemetry),
        });
        if !self.cfg.omit_final_url {
            result["final_url"] = json!(final_url);
        }
        if is_resize {
            self.apply_viewport_field("browser.act", &mut result, "viewport", vp_w, vp_h);
        }

        json!({"id": id, "ok": true, "result": result})
    }

    fn handle_screenshot(&mut self, id: &Value, params: &Value) -> Value {
        if !self.cfg.capabilities.supports_screenshot {
            return error_reply(
                id,
                "adapter_unavailable",
                "screenshot unsupported by fixture capabilities",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }
        let Some(tab_id) = params.get("tab_id").and_then(Value::as_str) else {
            return error_reply(
                id,
                "invalid_args",
                "browser.screenshot requires tab_id",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        let Some(output_path) = params.get("output_path").and_then(Value::as_str) else {
            return error_reply(
                id,
                "invalid_args",
                "browser.screenshot requires output_path",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        let Some(tab) = self.tabs.get(tab_id) else {
            return error_reply(
                id,
                "invalid_args",
                &format!("unknown tab_id {:?}", tab_id),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };

        let format = params
            .get("format")
            .and_then(Value::as_str)
            .unwrap_or("png");
        let (bytes, mime_type) = match format {
            "png" => (MINIMAL_PNG_1X1, "image/png"),
            "jpeg" => (MINIMAL_JPEG_1X1, "image/jpeg"),
            other => {
                return error_reply(
                    id,
                    "invalid_args",
                    &format!("unsupported screenshot format {:?}", other),
                    &NetworkCounts::default(),
                    self.cfg.capabilities.supports_network_telemetry,
                );
            }
        };

        let max_bytes = params
            .get("max_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(5 * 1024 * 1024) as usize;
        if bytes.len() > max_bytes {
            return error_reply(
                id,
                "invalid_args",
                "screenshot exceeds max_bytes",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }

        let out_p = Path::new(output_path);
        if let Some(parent) = out_p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::write(out_p, bytes) {
            return error_reply(
                id,
                "adapter_unavailable",
                &format!("write screenshot failed: {}", e),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }

        let counts = NetworkCounts::default();
        json!({
            "id": id,
            "ok": true,
            "result": {
                "tab_id": tab_id,
                "final_url": tab.final_url,
                "bytes": bytes.len(),
                "width": 1,
                "height": 1,
                "mime_type": mime_type,
                "sha256": sha256_hex(bytes),
                "network_events_summary": counts.to_summary(self.cfg.capabilities.supports_network_telemetry),
            }
        })
    }

    fn handle_eval(&mut self, id: &Value, params: &Value) -> Value {
        if !self.cfg.capabilities.supports_js_eval {
            return error_reply(
                id,
                "adapter_unavailable",
                "js_eval unsupported by fixture capabilities",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        }
        let Some(tab_id) = params.get("tab_id").and_then(Value::as_str) else {
            return error_reply(
                id,
                "invalid_args",
                "browser.eval requires tab_id",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        let Some(expr) = params.get("expression").and_then(Value::as_str) else {
            return error_reply(
                id,
                "invalid_args",
                "browser.eval requires expression",
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };
        let Some(tab) = self.tabs.get(tab_id) else {
            return error_reply(
                id,
                "invalid_args",
                &format!("unknown tab_id {:?}", tab_id),
                &NetworkCounts::default(),
                self.cfg.capabilities.supports_network_telemetry,
            );
        };

        let max_result_bytes = params
            .get("max_result_bytes")
            .and_then(Value::as_u64)
            .unwrap_or(65_536) as usize;

        let raw_val = match expr.trim() {
            "1+1" | "1 + 1" => json!(2),
            "document.title" => json!(tab.title),
            "location.href" => json!(tab.final_url),
            other => json!({"evaluated": other}),
        };

        let serialized = serde_json::to_string(&raw_val).unwrap_or_default();
        let (result_json, truncated) = if serialized.len() > max_result_bytes {
            let cut = serialized
                .chars()
                .take(max_result_bytes)
                .collect::<String>();
            (json!(cut), true)
        } else {
            (raw_val, false)
        };

        let counts = NetworkCounts::default();
        json!({
            "id": id,
            "ok": true,
            "result": {
                "tab_id": tab_id,
                "final_url": tab.final_url,
                "result_json": result_json,
                "truncated": truncated,
                "network_events_summary": counts.to_summary(self.cfg.capabilities.supports_network_telemetry),
            }
        })
    }

    fn handle_close(&mut self, id: &Value, params: &Value) -> Value {
        let detach_only = params
            .get("detach_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let detached = detach_only || self.ownership == "attached";
        let closed_tabs = self.tabs.len();
        self.tabs.clear();

        if !detached && !self.cfg.leak_grandchild_on_close {
            if let Some(mut child) = self.grandchild.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }

        let counts = NetworkCounts::default();
        json!({
            "id": id,
            "ok": true,
            "result": {
                "closed_tabs": closed_tabs,
                "detached": detached,
                "network_events_summary": counts.to_summary(self.cfg.capabilities.supports_network_telemetry),
            }
        })
    }
}

fn parse_expected_viewport(val: Option<&Value>) -> Option<(u64, u64)> {
    let map = val?.as_object()?;
    if map.len() != 2 || !map.contains_key("width") || !map.contains_key("height") {
        return None;
    }
    let w = map.get("width")?.as_u64()?;
    let h = map.get("height")?.as_u64()?;
    if !(1..=10_000).contains(&w) || !(1..=10_000).contains(&h) {
        return None;
    }
    Some((w, h))
}

fn error_reply(
    id: &Value,
    code: &str,
    message: &str,
    counts: &NetworkCounts,
    telemetry_available: bool,
) -> Value {
    json!({
        "id": id,
        "ok": false,
        "error": {
            "code": code,
            "message": message,
            "retryable": false,
            "network_events_summary": counts.to_summary(telemetry_available),
        }
    })
}

fn string_array(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn sanitize_filename(raw: &str) -> String {
    let base = Path::new(raw)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download.bin");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "download.bin".to_string()
    } else {
        cleaned
    }
}

fn extract_host(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .or_else(|| url.strip_prefix("ws://"))
        .or_else(|| url.strip_prefix("wss://"))?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    if host_port.starts_with('[') {
        let end = host_port.find(']')?;
        Some(&host_port[1..end])
    } else {
        Some(host_port.split(':').next().unwrap_or(host_port))
    }
}

fn extract_origin(url: &str) -> Option<String> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit('@').next()?;
    Some(format!("{}://{}", scheme, host_port))
}

fn host_matches(host_lc: &str, pattern: &str) -> bool {
    let pat = pattern.trim().to_ascii_lowercase();
    if let Some(suffix) = pat.strip_prefix("*.") {
        host_lc.ends_with(&format!(".{}", suffix))
    } else {
        host_lc == pat
    }
}

fn query_param(url: &str, key: &str) -> Option<String> {
    let query = url.split_once('?')?.1.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v.to_string());
            }
        }
    }
    None
}

fn run_sleep_helper(secs: u64, pid_file: Option<&Path>) {
    if let Some(pf) = pid_file {
        if let Some(parent) = pf.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(pf, std::process::id().to_string());
    }
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
}

fn write_json_line(stdout: &mut io::StdoutLock<'_>, val: &Value) {
    if let Ok(line) = serde_json::to_string(val) {
        let _ = stdout.write_all(line.as_bytes());
        let _ = stdout.write_all(b"\n");
        let _ = stdout.flush();
    }
}

fn main() {
    let cfg = parse_args();
    if let Some(secs) = cfg.sleep_helper_secs {
        run_sleep_helper(secs, cfg.pid_file.as_deref());
        return;
    }

    if let Some(ref sig_path) = cfg.exit_signal_file {
        let watched = sig_path.clone();
        let code = cfg.exit_code;
        thread::spawn(move || loop {
            if watched.exists() {
                std::process::exit(code);
            }
            thread::sleep(Duration::from_millis(15));
        });
    }

    let mut state = FixtureState::new(cfg);
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();
    let mut line = String::new();
    let mut reader = stdin.lock();

    loop {
        line.clear();
        let n = match reader.read_line(&mut line) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = error_reply(
                    &Value::Null,
                    "invalid_args",
                    &format!("malformed request JSON: {}", e),
                    &NetworkCounts::default(),
                    state.cfg.capabilities.supports_network_telemetry,
                );
                write_json_line(&mut out, &err);
                continue;
            }
        };

        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

        state.log_rpc(&id, &method, &params);

        if state.cfg.exit_on_method.as_deref() == Some(method.as_str()) {
            std::process::exit(state.cfg.exit_code);
        }
        if state.cfg.malformed_on_method.as_deref() == Some(method.as_str()) {
            let _ = out.write_all(b"not-valid-json\n");
            let _ = out.flush();
            continue;
        }
        if state.cfg.hang_on_method.as_deref() == Some(method.as_str()) {
            loop {
                thread::sleep(Duration::from_secs(60));
            }
        }

        let reply = if method == "init" {
            state.handle_init(&id, &params)
        } else if !state.initialized {
            error_reply(
                &id,
                "invalid_args",
                "init must precede browser RPC calls",
                &NetworkCounts::default(),
                state.cfg.capabilities.supports_network_telemetry,
            )
        } else {
            match method.as_str() {
                "browser.open" => state.handle_open(&id, &params),
                "browser.navigate" => state.handle_navigate(&id, &params),
                "browser.snapshot" => state.handle_snapshot(&id, &params),
                "browser.act" => state.handle_act(&id, &params),
                "browser.screenshot" => state.handle_screenshot(&id, &params),
                "browser.eval" => state.handle_eval(&id, &params),
                "browser.close" => state.handle_close(&id, &params),
                other => error_reply(
                    &id,
                    "invalid_args",
                    &format!("unknown method {:?}", other),
                    &NetworkCounts::default(),
                    state.cfg.capabilities.supports_network_telemetry,
                ),
            }
        };

        write_json_line(&mut out, &reply);

        if state.cfg.exit_after_method.as_deref() == Some(method.as_str()) {
            std::process::exit(state.cfg.exit_code);
        }
        if method == "browser.close" {
            break;
        }
    }
}
