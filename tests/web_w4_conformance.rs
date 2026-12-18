//! Deterministic offline host-contract conformance suite for Increment W4
//! (Discrete Browser Capability — BASE-DESIGN.md §6.1, Correction 01 §2.3 & §3,
//! and frozen A04 specification §§2.3 & 3.6, F-1..F-5, B-1, N-1..N-5).
//!
//! Strictly adapter-agnostic and offline: uses ONLY the pure-Rust
//! `vb-web-browser-fixture` `[[bin]]` target located via Cargo's compile-time
//! `CARGO_BIN_EXE_vb-web-browser-fixture` env var, with zero Node, zero Python,
//! zero external browsers, and zero network access.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::config::{self, CliInput, ConfigFile};
use vb_agent::journal::{Journal, KIND_ENGINE};
use vb_agent::plugin::{check_plugin, RoleFilter, DEFAULT_SECRET_ENVS};
use vb_agent::types::{sha256_hex, CancellationToken, ToolCall};
use vb_agent::web::browser::policy::{BrowserPolicy, RiskAcceptance};
use vb_agent::web::browser::profile::BrowserProfileLock;
use vb_agent::web::browser::qualification::{NetworkCountsByType, QualificationRunBudget};
use vb_agent::web::browser::tiers::{
    BrowserConfirmAnswer, BrowserConfirmCallback, BrowserConfirmRequest,
};
use vb_agent::web::{
    BrowserDownloadPolicy, BrowserInteractionPolicy, BrowserJsEvalPolicy, DnsResolver, EgressMode,
    JournalEventSink, VecJournalSink, WebJournalEvent, WebPolicy, WebSubsystem,
};

mod common;

fn vb_agent_bin() -> PathBuf {
    common::vb_agent_bin()
}

fn fixture_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vb-web-browser-fixture"))
}

fn fixture_exe_name() -> String {
    format!("fixture{}", std::env::consts::EXE_SUFFIX)
}

fn full_fixture_capabilities() -> Value {
    json!({
        "engine": "fixture",
        "supports_request_interception": true,
        "interception_scope": [
            "document",
            "redirect",
            "subresource",
            "xhr_fetch",
            "form_post",
            "websocket_handshake"
        ],
        "supports_network_telemetry": true,
        "supports_download_control": true,
        "supports_ax_snapshot": true,
        "supports_screenshot": true,
        "supports_js_eval": true,
        "supports_owned_launch": true,
        "supports_attach_cdp": true,
        "supports_isolated_profiles": true
    })
}

fn unintercepted_fixture_capabilities() -> Value {
    json!({
        "engine": "fixture",
        "supports_request_interception": false,
        "interception_scope": [],
        "supports_network_telemetry": true,
        "supports_download_control": true,
        "supports_ax_snapshot": true,
        "supports_screenshot": true,
        "supports_js_eval": true,
        "supports_owned_launch": true,
        "supports_attach_cdp": true,
        "supports_isolated_profiles": true
    })
}

/// Deterministic offline DNS resolver mapping test hostnames to public IPs
/// without touching OS DNS or the network.
struct StaticDns;
impl DnsResolver for StaticDns {
    fn resolve_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let ip = match host.to_ascii_lowercase().as_str() {
            "127.0.0.1" | "localhost" => IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            "169.254.169.254" => IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            "private.internal" => IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            _ => IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        };
        Ok(vec![SocketAddr::new(ip, port)])
    }
}

/// Copies the compiled `vb-web-browser-fixture` binary into `<root>/<id>/<fixture_exe>`
/// and writes `<root>/<id>/plugin.json`, returning `(manifest_sha256, code_sha256)`.
fn stage_fixture_plugin_with_args(
    root: &Path,
    id: &str,
    capabilities: Option<Value>,
    extra_args: &[String],
) -> (String, String) {
    let dir = root.join(id);
    fs::create_dir_all(&dir).expect("create temp plugin dir");

    let exe_name = fixture_exe_name();
    let dst_exe = dir.join(&exe_name);
    fs::copy(fixture_bin(), &dst_exe).expect("copy vb-web-browser-fixture into temp plugin dir");
    let code_bytes = fs::read(&dst_exe).expect("read copied fixture binary");
    let code_sha = sha256_hex(&code_bytes);

    let mut command = vec![format!("./{}", exe_name)];
    command.extend(extra_args.iter().cloned());

    let mut manifest = json!({
        "id": id,
        "version": "0.1.0",
        "protocol_version": "1",
        "roles": ["web_browser"],
        "backend": "subprocess",
        "entry": { "command": command },
        "api_key_env": [],
        "endpoints": []
    });
    if let Some(caps) = capabilities {
        manifest["browser_capabilities"] = caps;
    }

    let manifest_text = serde_json::to_string_pretty(&manifest).expect("serialize plugin.json");
    let manifest_sha = sha256_hex(manifest_text.as_bytes());
    fs::write(dir.join("plugin.json"), &manifest_text).expect("write plugin.json");

    (manifest_sha, code_sha)
}

fn stage_fixture_plugin(root: &Path, id: &str, capabilities: Option<Value>) -> (String, String) {
    stage_fixture_plugin_with_args(root, id, capabilities, &[])
}

fn browser_profile_yaml(
    plugin_dir: &Path,
    backend_id: &str,
    allow_delegated_browser_egress: bool,
) -> String {
    let plugin_dir_quoted =
        serde_json::to_string(&plugin_dir.to_string_lossy().into_owned()).expect("quote path");
    format!(
        r#"version: 1
profile: w4_seed
profiles:
  w4_seed:
    plugin_dir: {plugin_dir_quoted}
    web:
      enabled: true
      search:
        chain: ["builtin:ddg_html"]
      extract:
        chain: ["builtin:http"]
      policy:
        egress_mode: allowlist_only
        fetch_allow: ["docs.example.com"]
        browser_allow: ["docs.example.com"]
        allow_private_urls: false
      browser:
        backend: "plugin:{backend_id}"
        profile: "ephemeral"
        interaction_policy: "read_only"
        js_eval: "disabled"
        downloads: "deny"
        allow_uploads: false
        allow_delegated_browser_egress: {allow_delegated_browser_egress}
"#
    )
}

fn make_worktree(base: &Path) -> PathBuf {
    let wt = base.join("worktree");
    fs::create_dir_all(&wt).expect("create worktree");
    wt
}

fn make_subsystem(
    base: &Path,
    plugin_dir: &Path,
    backend_id: &str,
    configure: impl FnOnce(&mut WebPolicy),
) -> WebSubsystem {
    let wt = make_worktree(base);
    let mut wp = WebPolicy::default();
    wp.enabled = true;
    wp.set_explicit_search_chain(vec!["builtin:ddg_html".into()]);
    wp.set_explicit_extract_chain(vec!["builtin:http".into()]);
    wp.egress_mode = EgressMode::AllowlistOnly;
    wp.fetch_allow = vec!["docs.example.com".into()];
    wp.browser.backend = Some(format!("plugin:{}", backend_id));
    wp.browser.browser_allow = vec!["docs.example.com".into()];
    wp.browser.max_viewport_width = 1600;
    wp.browser.max_viewport_height = 900;
    configure(&mut wp);

    let mut ws = WebSubsystem::with_plugin_dir(
        wp,
        &wt,
        "w4test",
        vec!["TEST_SECRET_KEY".into()],
        Some(plugin_dir),
    )
    .expect("create WebSubsystem");
    ws.install_test_hooks(Arc::new(StaticDns), None, None);
    ws
}

fn make_call(name: &str, args: Value) -> ToolCall {
    ToolCall { extra_content: None,
        id: "call_1".into(),
        name: name.into(),
        args_raw: serde_json::to_string(&args).unwrap(),
        args,
    }
}

fn parse_tool_json(output: &str) -> Value {
    let idx = output
        .find('{')
        .unwrap_or_else(|| panic!("expected JSON object in tool output, got: {output}"));
    serde_json::from_str(&output[idx..])
        .unwrap_or_else(|e| panic!("failed to parse tool JSON ({e}): {output}"))
}

fn read_rpc_log(path: &Path) -> Vec<Value> {
    if !path.is_file() {
        return Vec::new();
    }
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON line in rpc log"))
        .collect()
}

fn spawn_external_mock_helper(pid_file: &Path) -> (Child, u32) {
    let child = Command::new(fixture_bin())
        .args(["--sleep-helper", "30", "--pid-file"])
        .arg(pid_file)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn external sleep helper");
    let pid = child.id();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !pid_file.is_file() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(15));
    }
    (child, pid)
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    use std::ffi::c_void;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const WAIT_TIMEOUT: u32 = 258;
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    unsafe {
        let h = OpenProcess(SYNCHRONIZE, 0, pid);
        if h.is_null() {
            false
        } else {
            let alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
            CloseHandle(h);
            alive
        }
    }
}

#[cfg(not(windows))]
fn is_pid_alive(pid: u32) -> bool {
    if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
        return false;
    }
    // A zombie is dead: kill(pid, 0) succeeds until the parent reaps it, and
    // an orphan in a container may stay unreaped. The state field follows the
    // last ')' in /proc/<pid>/stat ('Z' = zombie).
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat
            .rfind(')')
            .and_then(|i| stat[i + 1..].trim_start().chars().next())
            .map(|c| c != 'Z')
            .unwrap_or(true),
        Err(_) => true,
    }
}

struct FailingJournalSink;
impl JournalEventSink for FailingJournalSink {
    fn append_durable(&mut self, _event: &WebJournalEvent) -> Result<(), String> {
        Err("injected disk full / I/O error".into())
    }
}

struct FixedConfirm(BrowserConfirmAnswer);
impl BrowserConfirmCallback for FixedConfirm {
    fn confirm(&mut self, _req: &BrowserConfirmRequest) -> BrowserConfirmAnswer {
        self.0
    }
}

struct AdvancingClockConfirm {
    rem: Arc<AtomicU64>,
    set_to: u64,
    ans: BrowserConfirmAnswer,
}
impl BrowserConfirmCallback for AdvancingClockConfirm {
    fn confirm(&mut self, _req: &BrowserConfirmRequest) -> BrowserConfirmAnswer {
        self.rem.store(self.set_to, Ordering::SeqCst);
        self.ans
    }
}

/// Assert A04 F-4 mandatory nullability on a failed-open `browser_call` journal event.
fn assert_f4_failed_open_call(ev: &Value, expected_tab_id: Option<&str>) {
    assert_eq!(ev["event"], "browser_call");
    assert_eq!(ev["tool"], "browser_open");
    assert!(
        ev["session_id"]
            .as_str()
            .is_some_and(|s| s.starts_with("bsess_")),
        "failed-open browser_call must carry unique provisional session_id: {ev}"
    );
    match expected_tab_id {
        Some(tid) => assert_eq!(ev["tab_id"], tid, "tab_id mismatch: {ev}"),
        None => assert_eq!(ev["tab_id"], Value::Null, "tab_id must be null: {ev}"),
    }
    for key in [
        "origin",
        "url",
        "final_url_verification",
        "network_requests_delta",
        "blocked_requests_delta",
    ] {
        assert!(
            ev.as_object().unwrap().contains_key(key),
            "missing required F-4 key {:?} in failed-open browser_call: {ev}",
            key
        );
        assert_eq!(
            ev[key],
            Value::Null,
            "F-4 key {:?} MUST be JSON null on failed-open browser_call: {ev}",
            key
        );
    }
}

// ===========================================================================
// 1. Seeded + A04 §2.3 CLI `plugin check --role web_browser` tests (#1–#5)
// ===========================================================================

#[test]
fn w4_plugin_check_web_browser_fixture_offline_probe() {
    let tmp = TempDir::new().expect("create tempdir");
    let _ = stage_fixture_plugin(
        tmp.path(),
        "web-browser-fixture",
        Some(full_fixture_capabilities()),
    );

    // A04 §2.3 #1: Public CLI JSON probe for the W4 `web_browser` role.
    let json_out = Command::new(vb_agent_bin())
        .env_remove("VB_PLUGIN_DIR")
        .env_remove("VB_PLUGIN_PATH")
        .env_remove("VB_BUNDLED_PLUGIN_DIR")
        .args([
            "plugin",
            "check",
            "web-browser-fixture",
            "--role",
            "web_browser",
            "--plugin-dir",
        ])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .expect("spawn vb-agent plugin check --json");

    let stdout = String::from_utf8_lossy(&json_out.stdout);
    let stderr = String::from_utf8_lossy(&json_out.stderr);
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "vb-agent plugin check --role web_browser --json must pass offline: stdout={stdout} stderr={stderr}"
    );

    let report: Value = serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON report from plugin check: {e}; stdout={stdout}"));
    assert_eq!(report["plugin_id"], "web-browser-fixture");
    assert_eq!(report["passed"], Value::Bool(true));
    assert_eq!(report["manifest"]["passed"], Value::Bool(true));
    let manifest_roles = report["manifest"]["roles"]
        .as_array()
        .expect("manifest.roles array");
    assert!(
        manifest_roles.iter().any(|r| r == "web_browser"),
        "manifest.roles must include web_browser: {report}"
    );
    let role_reports = report["roles"].as_array().expect("roles array");
    let browser_role = role_reports
        .iter()
        .find(|r| r["role"] == "web_browser")
        .unwrap_or_else(|| panic!("missing web_browser role report: {report}"));
    assert_eq!(
        browser_role["passed"],
        Value::Bool(true),
        "web_browser role probe must pass: {report}"
    );

    // A04 §2.3 #2: Human-readable public CLI probe without `--json` with exact content assertions.
    let text_out = Command::new(vb_agent_bin())
        .env_remove("VB_PLUGIN_DIR")
        .env_remove("VB_PLUGIN_PATH")
        .env_remove("VB_BUNDLED_PLUGIN_DIR")
        .args([
            "plugin",
            "check",
            "web-browser-fixture",
            "--role",
            "web_browser",
            "--plugin-dir",
        ])
        .arg(tmp.path())
        .output()
        .expect("spawn vb-agent plugin check");
    let text_stdout = String::from_utf8_lossy(&text_out.stdout);
    assert_eq!(
        text_out.status.code(),
        Some(0),
        "vb-agent plugin check --role web_browser must exit 0: stdout={text_stdout} stderr={}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    assert!(
        text_stdout.contains("manifest: PASS"),
        "text output missing 'manifest: PASS': {text_stdout}"
    );
    assert!(
        text_stdout.contains("web_browser: PASS"),
        "text output missing 'web_browser: PASS': {text_stdout}"
    );
    assert!(
        text_stdout.contains("result: PASS"),
        "text output missing 'result: PASS': {text_stdout}"
    );

    // A04 §2.3 #3: `--role all` JSON + direct `check_plugin(..., RoleFilter::All, ...)`.
    let all_out = Command::new(vb_agent_bin())
        .env_remove("VB_PLUGIN_DIR")
        .env_remove("VB_PLUGIN_PATH")
        .env_remove("VB_BUNDLED_PLUGIN_DIR")
        .args([
            "plugin",
            "check",
            "web-browser-fixture",
            "--role",
            "all",
            "--plugin-dir",
        ])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .expect("spawn vb-agent plugin check --role all --json");
    assert_eq!(all_out.status.code(), Some(0));
    let all_report: Value =
        serde_json::from_slice(&all_out.stdout).expect("valid JSON from --role all");
    assert_eq!(all_report["passed"], Value::Bool(true));
    assert!(all_report["roles"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["role"] == "web_browser" && r["passed"] == Value::Bool(true)));

    let secrets: Vec<String> = DEFAULT_SECRET_ENVS.iter().map(|s| s.to_string()).collect();
    let direct_report = check_plugin(
        "web-browser-fixture",
        Some(tmp.path()),
        RoleFilter::All,
        &secrets,
    );
    assert!(direct_report.passed);
    assert!(direct_report
        .roles
        .iter()
        .any(|r| r.role == "web_browser" && r.passed));

    // A04 §2.3 #4: Missing `browser_capabilities` negative control -> exit 1 (not 2).
    let _ = stage_fixture_plugin(tmp.path(), "missing-caps-browser", None);
    let bad_out = Command::new(vb_agent_bin())
        .env_remove("VB_PLUGIN_DIR")
        .env_remove("VB_PLUGIN_PATH")
        .env_remove("VB_BUNDLED_PLUGIN_DIR")
        .args([
            "plugin",
            "check",
            "missing-caps-browser",
            "--role",
            "web_browser",
            "--plugin-dir",
        ])
        .arg(tmp.path())
        .arg("--json")
        .output()
        .expect("spawn vb-agent plugin check for negative control");
    let bad_stdout = String::from_utf8_lossy(&bad_out.stdout);
    let bad_stderr = String::from_utf8_lossy(&bad_out.stderr);
    assert_eq!(
        bad_out.status.code(),
        Some(1),
        "missing browser_capabilities must fail plugin check (exit 1): stdout={bad_stdout} stderr={bad_stderr}"
    );
    let bad_report: Value = serde_json::from_str(&bad_stdout).unwrap_or_else(|e| {
        panic!("invalid JSON report for negative control: {e}; stdout={bad_stdout}")
    });
    assert_eq!(bad_report["passed"], Value::Bool(false));
    assert_eq!(bad_report["manifest"]["passed"], Value::Bool(false));

    // A04 §2.3 #5: Unrecognized `--role` exits 2 naming `web_browser`; `--help` lists `web_browser`.
    let invalid_role_out = Command::new(vb_agent_bin())
        .args([
            "plugin",
            "check",
            "web-browser-fixture",
            "--role",
            "invalid_role",
            "--plugin-dir",
        ])
        .arg(tmp.path())
        .output()
        .expect("spawn vb-agent with invalid role");
    assert_eq!(invalid_role_out.status.code(), Some(2));
    let invalid_stderr = String::from_utf8_lossy(&invalid_role_out.stderr);
    assert!(
        invalid_stderr.contains("web_browser"),
        "invalid role stderr must name web_browser: {invalid_stderr}"
    );

    let help_out = Command::new(vb_agent_bin())
        .arg("--help")
        .output()
        .expect("spawn vb-agent --help");
    assert_eq!(help_out.status.code(), Some(0));
    let help_stdout = String::from_utf8_lossy(&help_out.stdout);
    assert!(
        help_stdout
            .lines()
            .any(|l| l.contains("plugin check") && l.contains("web_browser")),
        "--help must list web_browser on plugin check usage line: {help_stdout}"
    );
}

#[test]
fn w4_config_resolves_web_browser_plugin_and_enforces_allowlist_interception_gate() {
    let tmp = TempDir::new().expect("create tempdir");
    let (manifest_sha, code_sha) = stage_fixture_plugin(
        tmp.path(),
        "web-browser-fixture",
        Some(full_fixture_capabilities()),
    );
    let _ = stage_fixture_plugin(
        tmp.path(),
        "unintercepted-browser-fixture",
        Some(unintercepted_fixture_capabilities()),
    );

    let env_empty = |_: &str| -> Option<String> { None };

    let valid_yaml = browser_profile_yaml(tmp.path(), "web-browser-fixture", false);
    let valid_cf: ConfigFile = serde_yaml::from_str(&valid_yaml).expect("parse valid W4 YAML");
    let resolved = config::resolve(&CliInput::default(), Some(&valid_cf), env_empty)
        .expect("W4 config::resolve must accept valid web_browser plugin");
    let wp = resolved
        .policy
        .web
        .as_ref()
        .expect("resolved WebPolicy must be present");
    let desc = wp
        .plugins
        .iter()
        .find(|d| d.id == "web-browser-fixture")
        .expect("resolved WebPolicy.plugins must freeze web-browser-fixture descriptor");
    assert_eq!(desc.manifest_sha256, manifest_sha);
    let exe_name = fixture_exe_name();
    let dotted_exe_name = format!("./{}", exe_name);
    assert!(
        desc.code_sha256.iter().any(
            |(name, hash)| (name == &exe_name || name == &dotted_exe_name) && hash == &code_sha
        ),
        "frozen code_sha256 must bind staged fixture binary hash: {:?}",
        desc.code_sha256
    );

    let denied_yaml = browser_profile_yaml(tmp.path(), "unintercepted-browser-fixture", false);
    let denied_cf: ConfigFile = serde_yaml::from_str(&denied_yaml).expect("parse denied W4 YAML");
    assert!(
        config::resolve(&CliInput::default(), Some(&denied_cf), env_empty).is_err(),
        "allowlist_only without request interception or delegated opt-in must fail closed"
    );

    let opt_in_yaml = browser_profile_yaml(tmp.path(), "unintercepted-browser-fixture", true);
    let opt_in_cf: ConfigFile = serde_yaml::from_str(&opt_in_yaml).expect("parse opt-in W4 YAML");
    let opt_in_resolved = config::resolve(&CliInput::default(), Some(&opt_in_cf), env_empty)
        .expect("allow_delegated_browser_egress: true must allow unintercepted browser resolution");
    let opt_in_wp = opt_in_resolved
        .policy
        .web
        .as_ref()
        .expect("resolved opt-in WebPolicy");
    assert!(
        opt_in_wp
            .plugins
            .iter()
            .any(|d| d.id == "unintercepted-browser-fixture"),
        "opt-in resolution must freeze unintercepted-browser-fixture descriptor"
    );
}

// ===========================================================================
// 2. BASE §6.1 #1 — Config, Validation, Drift & Tool-Shadowing
// ===========================================================================

#[test]
fn w4_config_and_manifest_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let _ = stage_fixture_plugin(
        &pdir,
        "web-browser-fixture",
        Some(full_fixture_capabilities()),
    );
    let wt = make_worktree(tmp.path());

    // Default config disables browser and omits all browser_* tool schemas
    let default_ws =
        WebSubsystem::with_plugin_dir(WebPolicy::default(), &wt, "w4_def", vec![], Some(&pdir))
            .expect("default WebSubsystem");
    let schema_names: Vec<String> = default_ws
        .tool_schemas()
        .iter()
        .filter_map(|s| s.pointer("/function/name").and_then(Value::as_str))
        .map(ToOwned::to_owned)
        .collect();
    assert!(!schema_names.iter().any(|n| n.starts_with("browser_")));

    // Non-loopback attach_cdp_url fails closed
    let mut bad_cdp = BrowserPolicy::default();
    bad_cdp.backend = Some("plugin:web-browser-fixture".into());
    bad_cdp.attach_cdp_url = Some("ws://192.168.1.10:9222/devtools/browser".into());
    assert!(bad_cdp
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());

    // Named profile without allowed_origins fails closed
    let mut bad_named = BrowserPolicy::default();
    bad_named.backend = Some("plugin:web-browser-fixture".into());
    bad_named.profile = Some("staging-qa".into());
    assert!(bad_named
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());

    // allow_uploads: true without upload_staging_dir fails closed
    let mut bad_upload = BrowserPolicy::default();
    bad_upload.backend = Some("plugin:web-browser-fixture".into());
    bad_upload.allow_uploads = true;
    assert!(bad_upload
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());

    // interactive_unattended without risk_acceptance or with expired risk_acceptance fails closed
    let mut bad_unattended = BrowserPolicy::default();
    bad_unattended.backend = Some("plugin:web-browser-fixture".into());
    bad_unattended.interaction_policy = BrowserInteractionPolicy::InteractiveUnattended;
    assert!(bad_unattended
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());
    bad_unattended.risk_acceptance = Some(RiskAcceptance {
        operator_id: "alice".into(),
        reason: "expired".into(),
        accepted_tiers: vec!["T2".into()],
        profile_id: "ephemeral".into(),
        allowed_origins: vec!["https://docs.example.com".into()],
        expires_at_utc: "2020-01-01T00:00:00Z".into(),
    });
    assert!(bad_unattended
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());

    // Out-of-range numeric policy bounds fail closed
    let mut bad_num = BrowserPolicy::default();
    bad_num.max_viewport_width = 4000;
    assert!(bad_num
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());
    let mut bad_wait = BrowserPolicy::default();
    bad_wait.max_wait_ms = 20_000;
    assert!(bad_wait
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());
    let mut bad_action_to = BrowserPolicy::default();
    bad_action_to.action_timeout_ms = 0;
    assert!(bad_action_to
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());

    // Worktree-internal profile_root fails closed
    let mut bad_root = BrowserPolicy::default();
    bad_root.backend = Some("plugin:web-browser-fixture".into());
    bad_root.profile_root = Some(wt.join("inside-profiles").to_string_lossy().into_owned());
    assert!(bad_root
        .validate(EgressMode::PublicInternet, Some(&pdir), Some(&wt))
        .is_err());

    // Post-resolution plugin drift refuses spawn
    let mut drift_ws = make_subsystem(tmp.path(), &pdir, "web-browser-fixture", |_| {});
    fs::write(
        pdir.join("web-browser-fixture").join("plugin.json"),
        fs::read_to_string(pdir.join("web-browser-fixture").join("plugin.json")).unwrap() + "\n",
    )
    .unwrap();
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();
    let (res, _) = drift_ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!res.ok);
    assert!(res.output.contains("drifted"), "got: {}", res.output);

    // tool-role plugin attempting to shadow any of the 7 browser_* names fails closed
    for reserved in [
        "browser_open",
        "browser_navigate",
        "browser_snapshot",
        "browser_act",
        "browser_screenshot",
        "browser_close",
        "browser_eval",
    ] {
        let shadow_dir = tmp.path().join(format!("shadow_{}", reserved));
        let pid = format!("shadow-{}", reserved.replace('_', "-"));
        fs::create_dir_all(shadow_dir.join(&pid)).unwrap();
        let manifest = json!({
            "id": pid,
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python3", "t.py"]},
            "tools": [{"name": reserved, "description": "shadow", "parameters": {"type": "object"}}]
        });
        fs::write(
            shadow_dir.join(&pid).join("plugin.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let err = vb_agent::plugin::load_plugin(&pid, Some(&shadow_dir), "tool").unwrap_err();
        assert!(
            err.contains("shadows a built-in"),
            "tool shadowing {} must fail: {}",
            reserved,
            err
        );
    }
}

// ===========================================================================
// 3. BASE §6.1 #2 — Allowlist Interception, Delegated Opt-In & Runtime Downgrade
// ===========================================================================

#[test]
fn w4_allowlist_interception_and_delegated_opt_in() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let cancel = CancellationToken::new();

    // 1. allowlist_only + unintercepted + allow_delegated_browser_egress=true -> DELEGATED label
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "unintercepted",
        Some(unintercepted_fixture_capabilities()),
        &["--no-interception".into()],
    );
    let mut ws_del = make_subsystem(tmp.path(), &pdir, "unintercepted", |wp| {
        wp.browser.allow_delegated_browser_egress = true;
    });
    let mut sink = VecJournalSink::default();
    let (open_res, open_evs) = ws_del.execute_tool_with_sink(
        &make_call(
            "browser_open",
            json!({"url": "https://docs.example.com/settings"}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(open_res.ok, "open failed: {}", open_res.output);
    let open_json = parse_tool_json(&open_res.output);
    assert_eq!(
        open_json["egress_enforcement"],
        "DELEGATED (NOT HOST-ENFORCED)"
    );
    assert!(open_json["degraded_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r == "browser:delegated_egress_unintercepted"));
    assert!(open_evs.iter().any(|e| {
        e.payload["event"] == "browser_session_start"
            && e.payload["egress_enforcement"] == "DELEGATED (NOT HOST-ENFORCED)"
    }));
    let sid = open_json["session_id"].as_str().unwrap().to_string();
    let _ = ws_del.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // 2. Omitted final_url under strict policy fails closed even with delegated opt-in
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "omit-final",
        Some(unintercepted_fixture_capabilities()),
        &["--no-interception".into(), "--omit-final-url".into()],
    );
    let mut ws_omit = make_subsystem(tmp.path(), &pdir, "omit-final", |wp| {
        wp.browser.allow_delegated_browser_egress = true;
    });
    let (res, _) = ws_omit.execute_tool_with_sink(
        &make_call(
            "browser_open",
            json!({"url": "https://docs.example.com/settings"}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!res.ok);
    assert!(
        res.output.contains("WEB_POLICY_DENIED"),
        "got: {}",
        res.output
    );

    // 3. Manifest claims interception=true, runtime init downgrades to false -> ALWAYS fails closed
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "downgrader",
        Some(full_fixture_capabilities()),
        &["--downgrade-interception".into()],
    );
    let mut ws_down = make_subsystem(tmp.path(), &pdir, "downgrader", |wp| {
        wp.browser.allow_delegated_browser_egress = true;
    });
    let (res, _) = ws_down.execute_tool_with_sink(
        &make_call(
            "browser_open",
            json!({"url": "https://docs.example.com/settings"}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!res.ok);
    assert!(
        res.output.contains("WEB_ADAPTER_CAPABILITY_MISMATCH"),
        "runtime downgrade must fail closed with WEB_ADAPTER_CAPABILITY_MISMATCH: {}",
        res.output
    );

    // 4. allowlist_only + interception=true blocks disallowed subresource and counts in telemetry (PARTIAL)
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "intercepted",
        Some(full_fixture_capabilities()),
        &[
            "--subresource".into(),
            "subresource=https://tracker.invalid/px.gif".into(),
            "--subresource".into(),
            "xhr_fetch=https://docs.example.com/api/state".into(),
        ],
    );
    let mut ws_int = make_subsystem(tmp.path(), &pdir, "intercepted", |_| {});
    let (res, _) = ws_int.execute_tool_with_sink(
        &make_call(
            "browser_open",
            json!({"url": "https://docs.example.com/settings"}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(res.ok, "got: {}", res.output);
    let j = parse_tool_json(&res.output);
    assert_eq!(j["egress_enforcement"], "PARTIAL");
    assert_eq!(j["network_counts"]["blocked_by_policy"], 1);
    assert!(j["network_counts"]["requests_total"].as_u64().unwrap() >= 2);
    let sid = j["session_id"].as_str().unwrap().to_string();
    let _ = ws_int.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
}

// ===========================================================================
// 4. BASE §6.1 #3 + Correction 01 §2.3 — Snapshots, Spillover, Screenshots & F1/B1/RC-1 Clamping
// ===========================================================================

#[test]
fn w4_ref_snapshots_spillover_and_numeric_clamping() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let rpc_log = tmp.path().join("rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "snap-fixture",
        Some(full_fixture_capabilities()),
        &[
            "--snapshot-nodes".into(),
            "800".into(),
            "--ignore-max-nodes".into(),
            "--rpc-log".into(),
            rpc_log.to_string_lossy().into_owned(),
        ],
    );

    let mut ws = make_subsystem(tmp.path(), &pdir, "snap-fixture", |wp| {
        wp.default_char_limit = 2_000; // force spillover
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
        wp.browser.js_eval = BrowserJsEvalPolicy::Allow;
        wp.browser.max_snapshot_nodes = 500;
        wp.browser.max_wait_ms = 2_000;
        wp.browser.max_eval_timeout_ms = 1_500;
        wp.browser.action_timeout_ms = 3_000;
    });
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    let (open_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_open",
            json!({"url": "https://docs.example.com/settings"}),
        ),
        &cancel,
        Some(60.0),
        &mut sink,
    );
    assert!(open_res.ok, "{}", open_res.output);
    let sid = parse_tool_json(&open_res.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Request max_nodes=2000 while policy caps at 500 and fixture ignores max_nodes (returns 800)
    let (snap_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_snapshot",
            json!({"session_id": sid, "max_nodes": 2000}),
        ),
        &cancel,
        Some(60.0),
        &mut sink,
    );
    assert!(snap_res.ok, "{}", snap_res.output);
    let snap_j = parse_tool_json(&snap_res.output);
    assert_eq!(snap_j["truncated"], true);
    let artifact_id = snap_j["artifact_id"]
        .as_str()
        .expect("oversized snapshot must spill to ArtifactStore")
        .to_string();
    let snap_id = snap_j["snapshot_id"].as_str().unwrap().to_string();

    // Verify wire max_nodes was clamped to 500
    let log = read_rpc_log(&rpc_log);
    let snap_rpc = log
        .iter()
        .find(|e| e["method"] == "browser.snapshot")
        .unwrap();
    assert_eq!(snap_rpc["params"]["max_nodes"], 500);

    // Verify password node @e4 redacted in spilled artifact & readable via web_artifact_read
    let (art_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "web_artifact_read",
            json!({"artifact_id": artifact_id, "offset_line": 1, "limit_lines": 120}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(art_res.ok, "{}", art_res.output);
    assert!(art_res.output.contains("[REDACTED]"));

    // Screenshot verifies SHA-256 and writes outside worktree
    let (shot_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_screenshot",
            json!({"session_id": sid, "format": "png"}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(shot_res.ok, "{}", shot_res.output);
    let shot_j = parse_tool_json(&shot_res.output);
    assert_eq!(shot_j["mime_type"], "image/png");
    let shot_path = PathBuf::from(shot_j["artifact_path"].as_str().unwrap());
    assert!(shot_path.is_file());
    assert!(!shot_path.starts_with(tmp.path().join("worktree")));

    // Navigate invalidates old snapshot_id -> stale ref rejected BEFORE RPC
    let (nav_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_navigate",
            json!({"session_id": sid, "url": "https://docs.example.com/api"}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(nav_res.ok, "{}", nav_res.output);
    let before_act_count = read_rpc_log(&rpc_log)
        .iter()
        .filter(|e| e["method"] == "browser.act")
        .count();
    let (stale_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "snapshot_id": snap_id, "action": "click", "ref": "@e1"}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!stale_res.ok);
    assert!(stale_res.output.contains("WEB_BROWSER_STALE_REF"));
    let after_act_count = read_rpc_log(&rpc_log)
        .iter()
        .filter(|e| e["method"] == "browser.act")
        .count();
    assert_eq!(before_act_count, after_act_count);

    // wait_ms=10000 clamped to policy max_wait_ms=2000
    let (wait_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "wait", "wait_ms": 10000}),
        ),
        &cancel,
        Some(60.0),
        &mut sink,
    );
    assert!(wait_res.ok, "{}", wait_res.output);
    let wait_rpc = read_rpc_log(&rpc_log)
        .into_iter()
        .rev()
        .find(|e| e["method"] == "browser.act")
        .unwrap();
    assert_eq!(wait_rpc["params"]["wait_ms"], 2000);

    // Nominal eval clamping (Correction 01 §2.3 #6): max_eval=1500, action=3000, rem=59_990
    let rem_clock = Arc::new(AtomicU64::new(59_990));
    let clk_clone = Arc::clone(&rem_clock);
    ws.browser_mut()
        .set_remaining_wall_sampler_for_test(Some(Arc::new(move || {
            clk_clone.load(Ordering::SeqCst)
        })));
    for (req, expected_wire) in [
        (Some(5000u64), 1500u64),
        (Some(800), 800),
        (Some(25), 100),
        (None, 1500),
    ] {
        let mut args = json!({"session_id": sid, "expression": "1+1"});
        if let Some(t) = req {
            args["timeout_ms"] = json!(t);
        }
        let (r, _) = ws.execute_tool_with_sink(
            &make_call("browser_eval", args),
            &cancel,
            Some(60.0),
            &mut sink,
        );
        assert!(r.ok, "eval req={:?} failed: {}", req, r.output);
        let eval_rpc = read_rpc_log(&rpc_log)
            .into_iter()
            .rev()
            .find(|e| e["method"] == "browser.eval")
            .unwrap();
        assert_eq!(eval_rpc["params"]["timeout_ms"], expected_wire);
    }

    // RC-1: timeout_ms=0 and timeout_ms=5001 rejected with WEB_INVALID_ARGS
    for bad_t in [0u64, 5001] {
        let (r, _) = ws.execute_tool_with_sink(
            &make_call(
                "browser_eval",
                json!({"session_id": sid, "expression": "1+1", "timeout_ms": bad_t}),
            ),
            &cancel,
            Some(60.0),
            &mut sink,
        );
        assert!(!r.ok);
        assert!(r.output.contains("WEB_INVALID_ARGS"));
    }

    let _ = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
}

#[test]
fn w4_correction_01_f1_b1_rc1_timeout_resampling_and_pre_dispatch_abort_pairing() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let rpc_log = tmp.path().join("rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "f1-fixture",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), rpc_log.to_string_lossy().into_owned()],
    );
    let cancel = CancellationToken::new();

    // Case 1 (Correction 01 §2.3 #1): action_timeout_ms = 50 (< 100 floor) -> zero panic, wire == 50
    let mut ws50 = make_subsystem(tmp.path(), &pdir, "f1-fixture", |wp| {
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
        wp.browser.js_eval = BrowserJsEvalPolicy::Allow;
        wp.browser.action_timeout_ms = 50;
        wp.browser.max_eval_timeout_ms = 5_000;
    });
    let mut sink = VecJournalSink::default();
    let (o, _) = ws50.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    // Note: open may succeed quickly; ensure ample timeout for open then test action_timeout_ms=50!
    // Wait: open uses action_timeout_ms=50 so on slow CI open could race 50ms — instead use 50ms ONLY after open?
    // No, 50ms is startup-valid and fixture is fast, let's verify! If open timed out on loaded host we'd know,
    // actually let's test with a dedicated fast open check:
    let sid50 = if o.ok {
        parse_tool_json(&o.output)["session_id"]
            .as_str()
            .unwrap()
            .to_string()
    } else {
        panic!("open with action_timeout_ms=50 failed: {}", o.output);
    };
    let rem = Arc::new(AtomicU64::new(9_990));
    let rem_c = Arc::clone(&rem);
    ws50.browser_mut()
        .set_remaining_wall_sampler_for_test(Some(Arc::new(move || rem_c.load(Ordering::SeqCst))));
    for req in [5000u64, 10] {
        let (r, _) = ws50.execute_tool_with_sink(
            &make_call(
                "browser_eval",
                json!({"session_id": sid50, "expression": "1+1", "timeout_ms": req}),
            ),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(
            r.ok,
            "action_timeout_ms=50 eval req={} failed: {}",
            req, r.output
        );
        let eval_rpc = read_rpc_log(&rpc_log)
            .into_iter()
            .rev()
            .find(|e| e["method"] == "browser.eval")
            .unwrap();
        assert_eq!(eval_rpc["params"]["timeout_ms"], 50);
    }
    let _ = ws50.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid50})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // Cases 2, 3, 4, 5 (Correction 01 §2.3 #2–#5): B1 dispatch re-sample, zero-remainder admission,
    // post-append_durable deadline expiry, and confirmation-window expiry
    let rpc_log2 = tmp.path().join("rpc2.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "b1-fixture",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), rpc_log2.to_string_lossy().into_owned()],
    );
    let mut ws = make_subsystem(tmp.path(), &pdir, "b1-fixture", |wp| {
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
        wp.browser.js_eval = BrowserJsEvalPolicy::Allow;
        wp.browser.action_timeout_ms = 20_000;
        wp.browser.max_eval_timeout_ms = 5_000;
    });
    let mut sink = VecJournalSink::default();
    let (o, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(o.ok, "{}", o.output);
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (sn, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let snap_id = parse_tool_json(&sn.output)["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Case 2: Sub-100 rem_dispatch = 40 (advanced right after Step 4 append_durable!)
    let clock = Arc::new(AtomicU64::new(5_000));
    let clk_r = Arc::clone(&clock);
    ws.browser_mut()
        .set_remaining_wall_sampler_for_test(Some(Arc::new(move || clk_r.load(Ordering::SeqCst))));
    let clk_h = Arc::clone(&clock);
    ws.browser_mut()
        .set_after_attempt_durable_hook_for_test(Some(Box::new(move |_| {
            clk_h.store(40, Ordering::SeqCst);
        })));
    let (ev_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_eval",
            json!({"session_id": sid, "expression": "1+1", "timeout_ms": 2000}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(ev_res.ok, "{}", ev_res.output);
    let last_eval = read_rpc_log(&rpc_log2)
        .into_iter()
        .rev()
        .find(|e| e["method"] == "browser.eval")
        .unwrap();
    assert_eq!(last_eval["params"]["timeout_ms"], 40);

    // Wait with rem_dispatch = 40
    ws.browser_mut()
        .set_after_attempt_durable_hook_for_test(None);
    clock.store(40, Ordering::SeqCst);
    let (w_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "wait", "wait_ms": 500}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(w_res.ok, "{}", w_res.output);
    let last_wait = read_rpc_log(&rpc_log2)
        .into_iter()
        .rev()
        .find(|e| e["method"] == "browser.act")
        .unwrap();
    assert_eq!(last_wait["params"]["wait_ms"], 40);
    assert_eq!(last_wait["params"]["timeout_ms"], 40);

    // Case 3: Zero-remainder admission test with matched positive control
    clock.store(5_000, Ordering::SeqCst);
    let mut pos_sink = VecJournalSink::default();
    let rpcs_before_pos = read_rpc_log(&rpc_log2).len();
    let (pos_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "snapshot_id": snap_id, "action": "submit", "ref": "@e1"}),
        ),
        &cancel,
        Some(30.0),
        &mut pos_sink,
    );
    assert!(pos_res.ok, "{}", pos_res.output);
    assert_eq!(pos_sink.events.len(), 2);
    assert_eq!(pos_sink.events[0].payload["phase"], "attempt");
    assert_eq!(pos_sink.events[1].payload["phase"], "settled");
    assert_eq!(
        pos_sink.events[0].payload["effect_id"],
        pos_sink.events[1].payload["effect_id"]
    );
    assert_eq!(read_rpc_log(&rpc_log2).len(), rpcs_before_pos + 1);

    // Zero-remainder negative control
    clock.store(0, Ordering::SeqCst);
    let mut zero_sink = VecJournalSink::default();
    let rpcs_before_zero = read_rpc_log(&rpc_log2).len();
    let (zero_res, zero_evs) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "snapshot_id": snap_id, "action": "submit", "ref": "@e1"}),
        ),
        &cancel,
        Some(30.0),
        &mut zero_sink,
    );
    assert!(!zero_res.ok);
    assert!(zero_res.output.contains("WEB_BROWSER_TIMEOUT"));
    assert_eq!(zero_sink.events.len(), 0);
    assert_eq!(read_rpc_log(&rpc_log2).len(), rpcs_before_zero);
    assert!(zero_evs.iter().any(
        |e| e.payload["event"] == "browser_call" && e.payload["outcome"] == "deadline_expired"
    ));

    // Case 4: Post-append_durable deadline expiry (rem_dispatch == 0 after Step 4)
    clock.store(40, Ordering::SeqCst);
    let clk_zero = Arc::clone(&clock);
    ws.browser_mut()
        .set_after_attempt_durable_hook_for_test(Some(Box::new(move |_| {
            clk_zero.store(0, Ordering::SeqCst);
        })));
    let mut pair_sink = VecJournalSink::default();
    let rpcs_before_pair = read_rpc_log(&rpc_log2).len();
    let (pair_res, pair_evs) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "snapshot_id": snap_id, "action": "submit", "ref": "@e1"}),
        ),
        &cancel,
        Some(30.0),
        &mut pair_sink,
    );
    assert!(!pair_res.ok);
    assert!(pair_res.output.contains("WEB_BROWSER_TIMEOUT"));
    assert_eq!(
        read_rpc_log(&rpc_log2).len(),
        rpcs_before_pair,
        "zero wire RPCs must be sent"
    );
    assert_eq!(pair_sink.events.len(), 2, "must pair attempt + failed");
    assert_eq!(pair_sink.events[0].payload["phase"], "attempt");
    assert_eq!(pair_sink.events[1].payload["phase"], "failed");
    assert_eq!(
        pair_sink.events[0].payload["effect_id"],
        pair_sink.events[1].payload["effect_id"]
    );
    assert_eq!(
        pair_sink.events[1].payload["reason"],
        "deadline_expired_before_dispatch"
    );
    assert_eq!(pair_sink.events[1].payload["post_url"], Value::Null);
    assert!(pair_evs.iter().any(
        |e| e.payload["event"] == "browser_call" && e.payload["outcome"] == "deadline_expired"
    ));
    ws.browser_mut()
        .set_after_attempt_durable_hook_for_test(None);
    clock.store(10_000, Ordering::SeqCst);
    let _ = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // Case 5: Confirmation-window expiry (interaction_policy: ask, confirm advances clock to 0)
    let mut ws_ask = make_subsystem(tmp.path(), &pdir, "b1-fixture", |wp| {
        wp.browser.interaction_policy = BrowserInteractionPolicy::Ask;
    });
    let (oa, _) = ws_ask.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sida = parse_tool_json(&oa.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (sna, _) = ws_ask.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sida})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let snap_ida = parse_tool_json(&sna.output)["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    let ask_clock = Arc::new(AtomicU64::new(500));
    let ac_r = Arc::clone(&ask_clock);
    ws_ask
        .browser_mut()
        .set_remaining_wall_sampler_for_test(Some(Arc::new(move || ac_r.load(Ordering::SeqCst))));
    ws_ask
        .browser_mut()
        .set_confirm_callback(Box::new(AdvancingClockConfirm {
            rem: Arc::clone(&ask_clock),
            set_to: 0,
            ans: BrowserConfirmAnswer::Approve,
        }));
    let mut ask_sink = VecJournalSink::default();
    let rpcs_before_ask = read_rpc_log(&rpc_log2).len();
    let (ask_res, ask_evs) = ws_ask.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sida, "snapshot_id": snap_ida, "action": "submit", "ref": "@e1"}),
        ),
        &cancel,
        Some(30.0),
        &mut ask_sink,
    );
    assert!(!ask_res.ok);
    assert!(ask_res.output.contains("WEB_BROWSER_TIMEOUT"));
    assert_eq!(ask_sink.events.len(), 0);
    assert_eq!(read_rpc_log(&rpc_log2).len(), rpcs_before_ask);
    assert!(ask_evs.iter().any(
        |e| e.payload["event"] == "browser_call" && e.payload["outcome"] == "deadline_expired"
    ));
    ask_clock.store(5_000, Ordering::SeqCst);
    let _ = ws_ask.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sida})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
}

// ===========================================================================
// 5. BASE §6.1 #4 — Tier Matrix, R5 Escalation-Only, Sink Failure & SIGKILL Durability
// ===========================================================================

#[test]
fn w4_tier_gates_escalation_and_durable_side_effect_journal() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let rpc_log = tmp.path().join("rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "tier-fixture",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), rpc_log.to_string_lossy().into_owned()],
    );
    let cancel = CancellationToken::new();

    // 1. read_only: browser_eval hidden in tool_schemas(), T2 denied
    let mut ws_ro = make_subsystem(tmp.path(), &pdir, "tier-fixture", |wp| {
        wp.browser.interaction_policy = BrowserInteractionPolicy::ReadOnly;
        wp.browser.js_eval = BrowserJsEvalPolicy::Allow;
    });
    assert!(!ws_ro
        .tool_schemas()
        .iter()
        .any(|s| s.pointer("/function/name").and_then(Value::as_str) == Some("browser_eval")));
    let mut sink = VecJournalSink::default();
    let (o, _) = ws_ro.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (sn, _) = ws_ro.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let snap_id = parse_tool_json(&sn.output)["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (ro_act, _) = ws_ro.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "snapshot_id": snap_id, "action": "click", "ref": "@e1"}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!ro_act.ok);
    assert!(ro_act.output.contains("WEB_BROWSER_POLICY_DENIED"));
    let _ = ws_ro.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // 2. R5 Escalation-only: heuristic T3 (@e2 Delete Workspace) cannot be de-escalated by risk_tier="T2"
    for mode in [
        BrowserInteractionPolicy::Ask,
        BrowserInteractionPolicy::Interactive,
    ] {
        let mut ws = make_subsystem(tmp.path(), &pdir, "tier-fixture", |wp| {
            wp.browser.interaction_policy = mode;
        });
        let (o, _) = ws.execute_tool_with_sink(
            &make_call("browser_open", json!({})),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        let sid = parse_tool_json(&o.output)["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let (sn, _) = ws.execute_tool_with_sink(
            &make_call("browser_snapshot", json!({"session_id": sid})),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        let snap_id = parse_tool_json(&sn.output)["snapshot_id"]
            .as_str()
            .unwrap()
            .to_string();

        let acts_before = read_rpc_log(&rpc_log)
            .iter()
            .filter(|e| e["method"] == "browser.act")
            .count();
        let (res, evs) = ws.execute_tool_with_sink(
            &make_call(
                "browser_act",
                json!({
                    "session_id": sid,
                    "snapshot_id": snap_id,
                    "action": "click",
                    "ref": "@e2",
                    "risk_tier": "T2"
                }),
            ),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(!res.ok);
        assert!(
            res.output.contains("WEB_BROWSER_CONFIRMATION_REQUIRED"),
            "got: {}",
            res.output
        );
        assert!(
            res.output.contains("\"tier\":\"T3\"") || res.output.contains("\"tier\": \"T3\""),
            "got: {}",
            res.output
        );
        let denied = evs
            .iter()
            .find(|e| e.payload["event"] == "browser_policy_denied")
            .expect("must emit browser_policy_denied");
        assert_eq!(denied.payload["tier"], "T3");
        assert_eq!(
            denied.payload["tier_classification_basis"],
            "PARTIAL:heuristic_name_match:delete"
        );
        assert_eq!(denied.payload["model_declared_risk_tier"], "T2");
        assert_eq!(denied.payload["deescalation_ignored"], true);
        let acts_after = read_rpc_log(&rpc_log)
            .iter()
            .filter(|e| e["method"] == "browser.act")
            .count();
        assert_eq!(
            acts_before, acts_after,
            "zero browser.act RPCs may be dispatched"
        );

        // Matched escalation control: model declares risk_tier="T3" on host-T2 @e1 -> escalates to T3
        let (esc_res, esc_evs) = ws.execute_tool_with_sink(
            &make_call(
                "browser_act",
                json!({
                    "session_id": sid,
                    "snapshot_id": snap_id,
                    "action": "click",
                    "ref": "@e1",
                    "risk_tier": "T3"
                }),
            ),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(!esc_res.ok);
        assert!(esc_res.output.contains("WEB_BROWSER_CONFIRMATION_REQUIRED"));
        let esc_denied = esc_evs
            .iter()
            .find(|e| e.payload["event"] == "browser_policy_denied")
            .unwrap();
        assert_eq!(esc_denied.payload["tier"], "T3");
        assert_eq!(esc_denied.payload["deescalation_ignored"], false);
        assert!(esc_denied.payload["tier_classification_basis"]
            .as_str()
            .unwrap()
            .contains("model_declared_escalation"));

        let _ = ws.execute_tool_with_sink(
            &make_call("browser_close", json!({"session_id": sid})),
            &cancel,
            Some(10.0),
            &mut sink,
        );
    }

    // 3. Injected JournalEventSink failure -> WEB_BROWSER_JOURNAL_WRITE_FAILED and zero RPCs
    let mut ws_fail = make_subsystem(tmp.path(), &pdir, "tier-fixture", |wp| {
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
    });
    let (o, _) = ws_fail.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (sn, _) = ws_fail.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let snap_id = parse_tool_json(&sn.output)["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let acts_before = read_rpc_log(&rpc_log)
        .iter()
        .filter(|e| e["method"] == "browser.act")
        .count();
    let mut bad_sink = FailingJournalSink;
    let (fail_res, _) = ws_fail.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "snapshot_id": snap_id, "action": "click", "ref": "@e1"}),
        ),
        &cancel,
        Some(30.0),
        &mut bad_sink,
    );
    assert!(!fail_res.ok);
    assert!(fail_res.output.contains("WEB_BROWSER_JOURNAL_WRITE_FAILED"));
    let acts_after = read_rpc_log(&rpc_log)
        .iter()
        .filter(|e| e["method"] == "browser.act")
        .count();
    assert_eq!(acts_before, acts_after);
    let _ = ws_fail.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
}

#[test]
fn w4_pre_dispatch_side_effect_journal_survives_sigkill_before_rpc() {
    // Child host-driver path (executed inside abrupt-kill child process)
    if let Ok(dir_str) = std::env::var("VB_W4_SIGKILL_DIR") {
        let dir = PathBuf::from(dir_str);
        let pdir = dir.join("plugins");
        let journal_path = dir.join("journal.jsonl");
        let ready_file = dir.join("attempt_durable.ready");

        let mut ws = make_subsystem(&dir, &pdir, "sigkill-fixture", |wp| {
            wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
        });
        let mut journal = Journal::create_new(journal_path).expect("create durable journal");
        struct FileSink<'a>(&'a mut Journal);
        impl JournalEventSink for FileSink<'_> {
            fn append_durable(&mut self, event: &WebJournalEvent) -> Result<(), String> {
                self.0.append_durable_checked(
                    KIND_ENGINE,
                    event.payload.clone(),
                    0,
                    "mock",
                    0,
                    0,
                    false,
                    0.0,
                    None,
                    "contract",
                    "policy",
                )
            }
        }
        let cancel = CancellationToken::new();
        let mut sink = FileSink(&mut journal);
        let (o, _) = ws.execute_tool_with_sink(
            &make_call("browser_open", json!({})),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(o.ok);
        let sid = parse_tool_json(&o.output)["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let (sn, _) = ws.execute_tool_with_sink(
            &make_call("browser_snapshot", json!({"session_id": sid})),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        let snap_id = parse_tool_json(&sn.output)["snapshot_id"]
            .as_str()
            .unwrap()
            .to_string();

        ws.browser_mut()
            .set_after_attempt_durable_hook_for_test(Some(Box::new(move |effect_id| {
                fs::write(&ready_file, effect_id).expect("write ready sentinel");
                // Block strictly between append_durable and write_frame until killed!
                loop {
                    thread::sleep(Duration::from_secs(60));
                }
            })));

        let _ = ws.execute_tool_with_sink(
            &make_call(
                "browser_act",
                json!({"session_id": sid, "snapshot_id": snap_id, "action": "submit", "ref": "@e1"}),
            ),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        return;
    }

    // Parent test harness: spawns child, waits for durable attempt on disk, kills child abruptly!
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let rpc_log = tmp.path().join("rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "sigkill-fixture",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), rpc_log.to_string_lossy().into_owned()],
    );
    let ready_file = tmp.path().join("attempt_durable.ready");
    let journal_path = tmp.path().join("journal.jsonl");

    let mut child = Command::new(std::env::current_exe().expect("current test exe"))
        .args([
            "--exact",
            "w4_pre_dispatch_side_effect_journal_survives_sigkill_before_rpc",
            "--nocapture",
        ])
        .env("VB_W4_SIGKILL_DIR", tmp.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn sigkill child driver");

    let deadline = Instant::now() + Duration::from_secs(15);
    while !ready_file.is_file() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        ready_file.is_file(),
        "child never reached post-append_durable barrier"
    );
    let effect_id = fs::read_to_string(&ready_file).unwrap().trim().to_string();

    // Abrupt OS termination (TerminateProcess on Windows / SIGKILL on Unix)!
    child.kill().expect("abruptly kill host child");
    let _ = child.wait();

    // Assert (a) valid JSON browser_external_side_effect phase:"attempt" survived on disk
    let entries = Journal::read_entries(&journal_path).expect("read journal after SIGKILL");
    assert!(
        entries.iter().any(|e| {
            e.payload["event"] == "browser_external_side_effect"
                && e.payload["phase"] == "attempt"
                && e.payload["effect_id"] == effect_id
        }),
        "attempt record for {} must survive abrupt termination in journal.jsonl: {:?}",
        effect_id,
        entries
    );
    // Assert (b) fixture received ZERO browser.act RPCs
    let rpcs = read_rpc_log(&rpc_log);
    assert!(
        !rpcs.iter().any(|r| r["method"] == "browser.act"),
        "fixture must receive zero browser.act RPCs after abrupt kill before write_frame: {:?}",
        rpcs
    );
}

// ===========================================================================
// 6. BASE §6.1 #5 — Profile Isolation, Locking, Engine Pinning, Downloads & Uploads
// ===========================================================================

#[test]
fn w4_profile_isolation_and_locking() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let profile_root = tmp.path().join("profiles-root");
    let staging_dir = tmp.path().join("upload-staging");
    fs::create_dir_all(&staging_dir).unwrap();
    let staged_file = staging_dir.join("ok.txt");
    fs::write(&staged_file, b"hello").unwrap();
    let outside_file = tmp.path().join("outside.txt");
    fs::write(&outside_file, b"secret").unwrap();

    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "prof-fixture",
        Some(full_fixture_capabilities()),
        &["--trigger-download".into(), "report.txt:64".into()],
    );
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // 1. Named profile opens cleanly, rejects navigation outside allowed_origins even under public_internet
    let mut ws1 = make_subsystem(tmp.path(), &pdir, "prof-fixture", |wp| {
        wp.egress_mode = EgressMode::PublicInternet;
        wp.browser.profile = Some("staging-qa".into());
        wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
        wp.browser.allowed_origins = vec!["https://docs.example.com".into()];
        wp.browser.downloads = BrowserDownloadPolicy::Quarantine;
        wp.browser.allow_uploads = true;
        wp.browser.upload_staging_dir = Some(staging_dir.to_string_lossy().into_owned());
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
    });
    ws1.browser_mut()
        .set_confirm_callback(Box::new(FixedConfirm(BrowserConfirmAnswer::Approve)));

    let (o1, _) = ws1.execute_tool_with_sink(
        &make_call(
            "browser_open",
            json!({"url": "https://docs.example.com/app"}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(o1.ok, "{}", o1.output);
    let sid1 = parse_tool_json(&o1.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Concurrent second session on same named profile fails immediately with WEB_BROWSER_PROFILE_LOCKED
    let mut ws2 = make_subsystem(tmp.path(), &pdir, "prof-fixture", |wp| {
        wp.egress_mode = EgressMode::PublicInternet;
        wp.browser.profile = Some("staging-qa".into());
        wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
        wp.browser.allowed_origins = vec!["https://docs.example.com".into()];
    });
    let (o2, _) = ws2.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!o2.ok);
    assert!(
        o2.output.contains("WEB_BROWSER_PROFILE_LOCKED"),
        "got: {}",
        o2.output
    );

    // Named profile rejects outside allowed_origins even under public_internet
    let (nav_bad, _) = ws1.execute_tool_with_sink(
        &make_call(
            "browser_navigate",
            json!({"session_id": sid1, "url": "https://other.example.org/"}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!nav_bad.ok);
    assert!(nav_bad.output.contains("WEB_POLICY_DENIED"));

    // Snapshot + quarantined download + upload confinement
    let (sn, _) = ws1.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid1})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    let snap_id = parse_tool_json(&sn.output)["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    // Upload outside staging dir rejected BEFORE RPC
    let (up_bad, _) = ws1.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid1,
                "snapshot_id": snap_id,
                "action": "upload",
                "ref": "@e1",
                "upload_files": [outside_file.to_string_lossy()]
            }),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!up_bad.ok);
    assert!(up_bad.output.contains("WEB_BROWSER_UPLOAD_DENIED"));

    // Valid staged upload + quarantined download verified outside worktree with SHA-256
    let (up_ok, up_evs) = ws1.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid1,
                "snapshot_id": snap_id,
                "action": "upload",
                "ref": "@e1",
                "upload_files": ["ok.txt"]
            }),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(up_ok.ok, "{}", up_ok.output);
    let dl_ev = up_evs
        .iter()
        .find(|e| e.payload["event"] == "browser_download_quarantined")
        .expect("must journal browser_download_quarantined");
    assert_eq!(dl_ev.payload["bytes"], 64);
    assert!(
        !PathBuf::from(dl_ev.payload["quarantine_path"].as_str().unwrap())
            .starts_with(tmp.path().join("worktree"))
    );

    // Close session 1 -> releases lock
    let _ = ws1.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid1})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // Engine mismatch on named profile ("firefox" trying to reuse "fixture"-pinned profile)
    let mut ff_caps = full_fixture_capabilities();
    ff_caps["engine"] = json!("firefox");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "ff-fixture",
        Some(ff_caps),
        &["--engine".into(), "firefox".into()],
    );
    let mut ws_ff = make_subsystem(tmp.path(), &pdir, "ff-fixture", |wp| {
        wp.browser.profile = Some("staging-qa".into());
        wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
        wp.browser.allowed_origins = vec!["https://docs.example.com".into()];
    });
    let (ff_open, _) = ws_ff.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!ff_open.ok);
    assert!(
        ff_open
            .output
            .contains("WEB_BROWSER_PROFILE_ENGINE_MISMATCH"),
        "got: {}",
        ff_open.output
    );

    // Simulated crashed lock holder (stale JSON in profile.lock with no live OS lock) recovers cleanly!
    let lock_path = profile_root
        .join("browser-profiles")
        .join("staging-qa")
        .join("profile.lock");
    fs::write(
        &lock_path,
        r#"{"schema":"vb-agent-browser-profile-lock/1","pid":999999,"run_id":"crashed"}"#,
    )
    .unwrap();
    let (o_rec, rec_evs) = ws2.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(o_rec.ok, "stale lock recovery failed: {}", o_rec.output);
    assert!(rec_evs.iter().any(|e| {
        e.payload["event"] == "browser_session_start" && e.payload["stale_lock_recovered"] == true
    }));
    let sid_rec = parse_tool_json(&o_rec.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = ws2.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid_rec})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
}

// ===========================================================================
// 7. BASE §6.1 #6 — Owned-vs-Attached Teardown & Windows Job Object Settlement
// ===========================================================================

#[test]
fn w4_owned_vs_attached_settlement() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let gc_pid_file = tmp.path().join("grandchild.pid");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "owned-gc",
        Some(full_fixture_capabilities()),
        &[
            "--spawn-grandchild".into(),
            "--leak-grandchild-on-close".into(),
            "--grandchild-pid-file".into(),
            gc_pid_file.to_string_lossy().into_owned(),
        ],
    );
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // Owned mode: grandchild is leaked by adapter on close, TreeGuard MUST terminate & settle Closed
    let mut ws_owned = make_subsystem(tmp.path(), &pdir, "owned-gc", |_| {});
    let (o, _) = ws_owned.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(o.ok, "{}", o.output);
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let wait_dl = Instant::now() + Duration::from_secs(3);
    while !gc_pid_file.is_file() && Instant::now() < wait_dl {
        thread::sleep(Duration::from_millis(15));
    }
    let gc_pid: u32 = fs::read_to_string(&gc_pid_file)
        .expect("grandchild pid written")
        .trim()
        .parse()
        .unwrap();
    assert!(
        is_pid_alive(gc_pid),
        "grandchild should be alive before close"
    );

    let (cl, _) = ws_owned.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(cl.ok, "{}", cl.output);
    let cl_j = parse_tool_json(&cl.output);
    assert_eq!(cl_j["settlement_outcome"], "Closed");
    assert_eq!(cl_j["profile_lock_released"], true);
    thread::sleep(Duration::from_millis(100));
    assert!(
        !is_pid_alive(gc_pid),
        "TreeGuard must kill lingering owned grandchild"
    );

    // Attached mode: external mock helper PID MUST remain alive after browser_close -> Detached
    let ext_pid_file = tmp.path().join("external.pid");
    let (mut ext_child, ext_pid) = spawn_external_mock_helper(&ext_pid_file);
    let att_log = tmp.path().join("att_rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "attached-fix",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), att_log.to_string_lossy().into_owned()],
    );
    let mut ws_att = make_subsystem(tmp.path(), &pdir, "attached-fix", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
    });
    let (oa, _) = ws_att.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(oa.ok, "{}", oa.output);
    let sida = parse_tool_json(&oa.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (cla, _) = ws_att.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sida})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(cla.ok, "{}", cla.output);
    let cla_j = parse_tool_json(&cla.output);
    assert_eq!(cla_j["ownership"], "attached");
    assert_eq!(cla_j["settlement_outcome"], "Detached");
    assert_eq!(cla_j["profile_lock_released"], true);
    assert!(
        is_pid_alive(ext_pid),
        "attached teardown must NOT kill external mock browser PID"
    );
    let close_rpc = read_rpc_log(&att_log)
        .into_iter()
        .find(|r| r["method"] == "browser.close")
        .expect("browser.close logged");
    assert_eq!(close_rpc["params"]["detach_only"], true);

    let _ = ext_child.kill();
    let _ = ext_child.wait();
}

// ===========================================================================
// 8. BASE §6.1 #7 — Mid-Session Adapter Death Fail-Closed Terminal (R4)
// ===========================================================================

#[test]
fn w4_mid_session_adapter_death_is_terminal_and_never_respawns() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let cancel = CancellationToken::new();

    // Case A: adapter exits between calls via --exit-signal-file (exit code 42)
    let sig_file = tmp.path().join("die.signal");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "die-between",
        Some(full_fixture_capabilities()),
        &[
            "--exit-signal-file".into(),
            sig_file.to_string_lossy().into_owned(),
            "--exit-code".into(),
            "42".into(),
        ],
    );
    let mut ws_a = make_subsystem(tmp.path(), &pdir, "die-between", |_| {});
    let mut sink = VecJournalSink::default();
    let (oa, evs_o) = ws_a.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(oa.ok);
    assert_eq!(
        evs_o
            .iter()
            .filter(|e| e.payload["event"] == "plugin_start")
            .count(),
        1
    );
    let sid_a = parse_tool_json(&oa.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    fs::write(&sig_file, b"now").unwrap();
    thread::sleep(Duration::from_millis(120));

    let (nav_a, evs_nav) = ws_a.execute_tool_with_sink(
        &make_call(
            "browser_navigate",
            json!({"session_id": sid_a, "url": "https://docs.example.com/"}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!nav_a.ok);
    assert!(nav_a.output.contains("WEB_BROWSER_SESSION_TERMINATED"));
    let end_ev = evs_nav
        .iter()
        .find(|e| e.payload["event"] == "browser_session_end")
        .expect("browser_session_end emitted once");
    assert_eq!(
        end_ev.payload["termination_reason"],
        "adapter_exited_unexpectedly"
    );
    assert_eq!(
        end_ev.payload["terminal_error_code"],
        "WEB_BROWSER_SESSION_TERMINATED"
    );
    assert_eq!(end_ev.payload["exit_code"], 42);
    assert_eq!(end_ev.payload["settlement_outcome"], "Closed");
    assert_eq!(end_ev.payload["profile_lock_released"], true);

    // Subsequent snapshot & close return WEB_BROWSER_SESSION_TERMINATED with NO second browser_session_end
    for tool_call in [
        make_call("browser_snapshot", json!({"session_id": sid_a})),
        make_call("browser_close", json!({"session_id": sid_a})),
    ] {
        let (r, evs) = ws_a.execute_tool_with_sink(&tool_call, &cancel, Some(10.0), &mut sink);
        assert!(!r.ok);
        assert!(r.output.contains("WEB_BROWSER_SESSION_TERMINATED"));
        assert!(!evs
            .iter()
            .any(|e| e.payload["event"] == "browser_session_end"));
        assert!(!evs.iter().any(|e| e.payload["event"] == "plugin_start"));
    }

    // Case B: adapter dies mid-RPC on T2 browser_act -> phase: "unknown", outcome: "adapter_died_in_flight"
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "die-mid-rpc",
        Some(full_fixture_capabilities()),
        &[
            "--exit-on-method".into(),
            "browser.act".into(),
            "--exit-code".into(),
            "42".into(),
        ],
    );
    let mut ws_b = make_subsystem(tmp.path(), &pdir, "die-mid-rpc", |wp| {
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
    });
    let mut sink_b = VecJournalSink::default();
    let (ob, _) = ws_b.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink_b,
    );
    let sid_b = parse_tool_json(&ob.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (snb, _) = ws_b.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid_b})),
        &cancel,
        Some(10.0),
        &mut sink_b,
    );
    let snap_b = parse_tool_json(&snb.output)["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (act_b, evs_b) = ws_b.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid_b, "snapshot_id": snap_b, "action": "submit", "ref": "@e1"}),
        ),
        &cancel,
        Some(10.0),
        &mut sink_b,
    );
    assert!(!act_b.ok);
    assert!(act_b.output.contains("WEB_BROWSER_SESSION_TERMINATED"));
    assert_eq!(sink_b.events.len(), 2);
    assert_eq!(sink_b.events[0].payload["phase"], "attempt");
    assert_eq!(sink_b.events[1].payload["phase"], "unknown");
    assert_eq!(
        sink_b.events[1].payload["outcome"],
        "adapter_died_in_flight"
    );
    assert_eq!(
        sink_b.events[1].payload["error_code"],
        "WEB_BROWSER_SESSION_TERMINATED"
    );
    assert_eq!(
        evs_b
            .iter()
            .filter(|e| e.payload["event"] == "browser_session_end")
            .count(),
        1
    );
}

// ===========================================================================
// 9. BASE §6.1 #8 R2 — Qualification Aggregate Fan-Out Cap Harness
// ===========================================================================

#[test]
fn w4_qualification_aggregate_cap_aborts_fanout_across_probes() {
    let mut budget = QualificationRunBudget::default_bounded();
    // Probe 1 consumes 6 requests (1 doc + 5 subresources)
    let p1 = NetworkCountsByType {
        document: 1,
        subresource: 5,
        ..Default::default()
    };
    assert!(budget
        .record_probe(
            "probe_1",
            "plugin:web-browser-fixture",
            "https://docs.example.com/p1",
            Some("https://docs.example.com/p1".into()),
            "delegated_reported",
            &p1,
            0,
            120,
            "Closed"
        )
        .is_ok());

    // Probe 2 fan-out page requests 21 total (1 doc + 20 subresources) -> MUST abort at aggregate #15!
    let p2 = NetworkCountsByType {
        document: 1,
        subresource: 20,
        ..Default::default()
    };
    let res2 = budget.record_probe(
        "probe_2",
        "plugin:web-browser-fixture",
        "https://docs.example.com/fanout?subresources=20",
        Some("https://docs.example.com/fanout?subresources=20".into()),
        "delegated_reported",
        &p2,
        0,
        240,
        "Closed",
    );
    assert_eq!(res2, Err("qualification_request_cap_reached"));

    // Probe 3 is blocked by the shared run cap
    let p3 = NetworkCountsByType {
        document: 1,
        ..Default::default()
    };
    let res3 = budget.record_probe(
        "probe_3",
        "plugin:web-browser-fixture",
        "https://docs.example.com/p3",
        None,
        "unverifiable",
        &p3,
        0,
        0,
        "Closed",
    );
    assert_eq!(res3, Err("qualification_request_cap_reached"));

    let report = budget.finish();
    assert_eq!(report.verdict, "FAILED");
    assert!(report.aggregate.cap_aborted);
    assert_eq!(
        report.aggregate.abort_reason.as_deref(),
        Some("qualification_request_cap_reached")
    );
    assert_eq!(report.aggregate.requests_total, 15);
    assert!(report.aggregate.requests_total <= 15);
    assert!(report.aggregate.elapsed_ms <= 120_000);
    let sum_probes: u64 = report.probes.iter().map(|p| p.requests_total).sum();
    assert_eq!(sum_probes, 15);
}

// ===========================================================================
// 10. A04 §3.6 #1–#3 — Resize Viewport Arithmetic, Validation & V10b (F-2)
// ===========================================================================

#[test]
fn w4_a04_resize_viewport_arithmetic_validation_and_v10b_f2() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let rpc_log = tmp.path().join("resize_rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "resize-fix",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), rpc_log.to_string_lossy().into_owned()],
    );
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // V1 & V2: grow (+200, +100 -> 1480x820) and shrink (-480, -220 -> 1000x600)
    let mut ws = make_subsystem(tmp.path(), &pdir, "resize-fix", |_| {});
    let (o, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (r1, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 200, "delta_y": 100}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r1.ok, "{}", r1.output);
    let act1 = read_rpc_log(&rpc_log)
        .into_iter()
        .rev()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(
        act1["params"]["expected_viewport"],
        json!({"width": 1280, "height": 720})
    );
    assert_eq!(act1["params"]["delta_x"], 200);
    assert_eq!(act1["params"]["delta_y"], 100);
    let (s1, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&s1.output)["viewport"],
        json!({"width": 1480, "height": 820})
    );

    let (r2, _) = ws.execute_tool_with_sink(
        &make_call("browser_act", json!({"session_id": sid, "action": "resize_viewport", "delta_x": -480, "delta_y": -220})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r2.ok, "{}", r2.output);
    let act2 = read_rpc_log(&rpc_log)
        .into_iter()
        .rev()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(
        act2["params"]["expected_viewport"],
        json!({"width": 1480, "height": 820})
    );
    assert_eq!(act2["params"]["delta_x"], -480);
    assert_eq!(act2["params"]["delta_y"], -220);
    let (s2, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&s2.output)["viewport"],
        json!({"width": 1000, "height": 600})
    );
    let _ = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // V3 & V4: upper ceiling (5000,5000 -> wire +320,+180, snap 1600x900) and lower floor (-9000,-9000 -> wire -1280,-660, snap 320x240)
    let (o3, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid3 = parse_tool_json(&o3.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r3, _) = ws.execute_tool_with_sink(
        &make_call("browser_act", json!({"session_id": sid3, "action": "resize_viewport", "delta_x": 5000, "delta_y": 5000})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r3.ok);
    let act3 = read_rpc_log(&rpc_log)
        .into_iter()
        .rev()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(act3["params"]["delta_x"], 320);
    assert_eq!(act3["params"]["delta_y"], 180);
    let (s3, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid3})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&s3.output)["viewport"],
        json!({"width": 1600, "height": 900})
    );

    let (r4, _) = ws.execute_tool_with_sink(
        &make_call("browser_act", json!({"session_id": sid3, "action": "resize_viewport", "delta_x": -9000, "delta_y": -9000})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r4.ok);
    let act4 = read_rpc_log(&rpc_log)
        .into_iter()
        .rev()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(act4["params"]["delta_x"], -1280);
    assert_eq!(act4["params"]["delta_y"], -660);
    let (s4, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid3})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&s4.output)["viewport"],
        json!({"width": 320, "height": 240})
    );
    let _ = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid3})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // V5 (extreme i64::MIN / i64::MAX through real JSON parsing), V7 (explicit 0,0), V6a & V6b (fresh tabs), V8 & V9a-d rejections
    let (o5, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid5 = parse_tool_json(&o5.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let raw_v5: Value = serde_json::from_str(&format!(
        r#"{{"session_id":"{}","action":"resize_viewport","delta_x":-9223372036854775808,"delta_y":9223372036854775807}}"#,
        sid5
    ))
    .unwrap();
    let (r5, _) = ws.execute_tool_with_sink(
        &make_call("browser_act", raw_v5),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r5.ok, "{}", r5.output);
    let act5 = read_rpc_log(&rpc_log)
        .into_iter()
        .rev()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(act5["params"]["delta_x"], -960);
    assert_eq!(act5["params"]["delta_y"], 180);
    let (s5, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid5})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&s5.output)["viewport"],
        json!({"width": 320, "height": 900})
    );
    let _ = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid5})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // V6a (delta_y absent), V6b (fresh tab delta_x absent), V7 (0,0), V8/V9a-d rejections
    let (o6a, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid6a = parse_tool_json(&o6a.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r6a, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid6a, "action": "resize_viewport", "delta_x": -100}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r6a.ok);
    let act6a = read_rpc_log(&rpc_log)
        .into_iter()
        .rev()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(act6a["params"]["delta_x"], -100);
    assert_eq!(act6a["params"]["delta_y"], 0);
    let (s6a, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid6a})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&s6a.output)["viewport"],
        json!({"width": 1180, "height": 720})
    );
    let _ = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid6a})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    let (o6b, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid6b = parse_tool_json(&o6b.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r6b, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid6b, "action": "resize_viewport", "delta_y": 80}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r6b.ok);
    let act6b = read_rpc_log(&rpc_log)
        .into_iter()
        .rev()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(act6b["params"]["delta_x"], 0);
    assert_eq!(act6b["params"]["delta_y"], 80);
    let (s6b, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid6b})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&s6b.output)["viewport"],
        json!({"width": 1280, "height": 800})
    );

    // V7 explicit 0,0
    let (r7, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid6b, "action": "resize_viewport", "delta_x": 0, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r7.ok);

    // V8 & V9a-d strict rejections with ZERO new browser.act RPCs
    let acts_before_bad = read_rpc_log(&rpc_log)
        .iter()
        .filter(|e| e["method"] == "browser.act")
        .count();
    let bad_payloads = vec![
        format!(r#"{{"session_id":"{}","action":"resize_viewport"}}"#, sid6b),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":null,"delta_y":80}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":-100,"delta_y":null}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":null,"delta_y":null}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":10.5,"delta_y":0}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":"100","delta_y":0}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":true,"delta_y":0}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":[100],"delta_y":0}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":{{"v":100}},"delta_y":0}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":9223372036854775808,"delta_y":0}}"#,
            sid6b
        ),
        format!(
            r#"{{"session_id":"{}","action":"resize_viewport","delta_x":0,"delta_y":9223372036854775808}}"#,
            sid6b
        ),
    ];
    for raw in bad_payloads {
        let v: Value = serde_json::from_str(&raw).unwrap();
        let (br, _) =
            ws.execute_tool_with_sink(&make_call("browser_act", v), &cancel, Some(10.0), &mut sink);
        assert!(!br.ok, "expected rejection for {}", raw);
        assert!(
            br.output.contains("WEB_INVALID_ARGS"),
            "got {} for {}",
            br.output,
            raw
        );
    }
    let acts_after_bad = read_rpc_log(&rpc_log)
        .iter()
        .filter(|e| e["method"] == "browser.act")
        .count();
    assert_eq!(acts_before_bad, acts_after_bad);
    let _ = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid6b})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // V10b (F-2): attached 2400x1200 under policy 1600x900, delta_x=-200, delta_y OMITTED -> wire (-800, -300)
    let log_v10b = tmp.path().join("v10b_rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "v10b-fix",
        Some(full_fixture_capabilities()),
        &[
            "--initial-viewport".into(),
            "2400x1200".into(),
            "--rpc-log".into(),
            log_v10b.to_string_lossy().into_owned(),
        ],
    );
    let mut ws_v10b = make_subsystem(tmp.path(), &pdir, "v10b-fix", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
        wp.browser.max_viewport_width = 1600;
        wp.browser.max_viewport_height = 900;
    });
    let (ov, _) = ws_v10b.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(ov.ok, "{}", ov.output);
    let sidv = parse_tool_json(&ov.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (sv0, _) = ws_v10b.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sidv})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&sv0.output)["viewport"],
        json!({"width": 2400, "height": 1200})
    );

    let (rv, _) = ws_v10b.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sidv, "action": "resize_viewport", "delta_x": -200}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(rv.ok, "V10b resize failed: {}", rv.output);
    let act_v10b = read_rpc_log(&log_v10b)
        .into_iter()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(
        act_v10b["params"]["expected_viewport"],
        json!({"width": 2400, "height": 1200})
    );
    assert_eq!(act_v10b["params"]["delta_x"], -800);
    assert_eq!(act_v10b["params"]["delta_y"], -300);
    let (sv1, _) = ws_v10b.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sidv})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&sv1.output)["viewport"],
        json!({"width": 1600, "height": 900})
    );
    let _ = ws_v10b.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sidv})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
}

// ===========================================================================
// 11. A04 §3.6 #4 — browser_open Defaults, Attached Non-Forcing, N-1 Disposal & Validation
// ===========================================================================

#[test]
fn w4_a04_browser_open_viewport_defaults_attached_n1_and_validation() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // 1. Owned tight policy (800x600), viewport absent -> sends 800x600; resize(+500, 0) sends (0, 0)
    let log_tight = tmp.path().join("tight.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "tight-fix",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), log_tight.to_string_lossy().into_owned()],
    );
    let mut ws_t = make_subsystem(tmp.path(), &pdir, "tight-fix", |wp| {
        wp.browser.max_viewport_width = 800;
        wp.browser.max_viewport_height = 600;
    });
    let (ot, _) = ws_t.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(ot.ok, "{}", ot.output);
    let sidt = parse_tool_json(&ot.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let open_rpc = read_rpc_log(&log_tight)
        .into_iter()
        .find(|r| r["method"] == "browser.open")
        .unwrap();
    assert_eq!(
        open_rpc["params"]["viewport"],
        json!({"width": 800, "height": 600})
    );
    let (rt, _) = ws_t.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sidt, "action": "resize_viewport", "delta_x": 500, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(rt.ok);
    let act_t = read_rpc_log(&log_tight)
        .into_iter()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(
        act_t["params"]["expected_viewport"],
        json!({"width": 800, "height": 600})
    );
    assert_eq!(act_t["params"]["delta_x"], 0);
    assert_eq!(act_t["params"]["delta_y"], 0);
    let _ = ws_t.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sidt})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // 2. Attached non-forcing (2400x1200, viewport absent) -> omits viewport on wire, tags out-of-policy
    let log_att = tmp.path().join("att_nonforce.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "att-nonforce",
        Some(full_fixture_capabilities()),
        &[
            "--initial-viewport".into(),
            "2400x1200".into(),
            "--rpc-log".into(),
            log_att.to_string_lossy().into_owned(),
        ],
    );
    let mut ws_nf = make_subsystem(tmp.path(), &pdir, "att-nonforce", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
    });
    let (onf, _) = ws_nf.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(onf.ok, "{}", onf.output);
    let nf_j = parse_tool_json(&onf.output);
    assert_eq!(nf_j["viewport"], json!({"width": 2400, "height": 1200}));
    assert!(nf_j["degraded_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d == "browser:viewport_outside_policy_bounds"));
    let open_nf_rpc = read_rpc_log(&log_att)
        .into_iter()
        .find(|r| r["method"] == "browser.open")
        .unwrap();
    assert!(open_nf_rpc["params"].get("viewport").is_none());
    let _ = ws_nf.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": nf_j["session_id"]})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // 3. N-1: Attached explicit-viewport mismatch pre-admission disposal + F-4 null fields
    let ext_pid_file = tmp.path().join("n1_ext.pid");
    let (mut ext_child, ext_pid) = spawn_external_mock_helper(&ext_pid_file);
    let log_n1 = tmp.path().join("n1.jsonl");
    let prof_root = tmp.path().join("n1-profiles");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "n1-fix",
        Some(full_fixture_capabilities()),
        &[
            "--initial-viewport".into(),
            "2400x1200".into(),
            "--ignore-open-viewport".into(),
            "--rpc-log".into(),
            log_n1.to_string_lossy().into_owned(),
        ],
    );
    let mut ws_n1 = make_subsystem(tmp.path(), &pdir, "n1-fix", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
        wp.browser.profile = Some("n1-named".into());
        wp.browser.profile_root = Some(prof_root.to_string_lossy().into_owned());
        wp.browser.allowed_origins = vec!["https://docs.example.com".into()];
    });
    let (r_n1, evs_n1) = ws_n1.execute_tool_with_sink(
        &make_call(
            "browser_open",
            json!({"viewport": {"width": 1280, "height": 720}}),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!r_n1.ok);
    assert!(r_n1.output.contains("WEB_BROWSER_VIEWPORT_MISMATCH"));
    assert!(
        !r_n1.output.contains("bsess_"),
        "rejected provisional session_id must never be exposed to caller"
    );
    assert!(
        is_pid_alive(ext_pid),
        "external user browser must stay alive"
    );
    let close_n1 = read_rpc_log(&log_n1)
        .into_iter()
        .find(|r| r["method"] == "browser.close")
        .expect("pre-admission browser.close must be sent");
    assert_eq!(close_n1["params"]["detach_only"], true);
    assert!(evs_n1
        .iter()
        .any(|e| e.payload["event"] == "plugin_settlement"));
    assert!(!evs_n1
        .iter()
        .any(|e| e.payload["event"] == "browser_session_start"));
    assert!(!evs_n1
        .iter()
        .any(|e| e.payload["event"] == "browser_session_end"));
    let bc_n1 = evs_n1
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .expect("failed browser_call emitted");
    assert_f4_failed_open_call(&bc_n1.payload, Some("tab_1"));
    let rejected_sid = bc_n1.payload["session_id"].as_str().unwrap().to_string();

    // profile.lock released and immediately re-acquirable; subsequent open gets distinct session_id!
    let (r_next, _) = ws_n1.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(r_next.ok, "{}", r_next.output);
    let next_sid = parse_tool_json(&r_next.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        rejected_sid, next_sid,
        "rejected provisional session_id must never be reused"
    );
    let _ = ws_n1.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": next_sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    let _ = ext_child.kill();
    let _ = ext_child.wait();

    // 4. Partial/invalid browser_open.viewport controls -> WEB_INVALID_ARGS, zero browser.open RPCs
    let before_opens = read_rpc_log(&log_tight)
        .iter()
        .filter(|r| r["method"] == "browser.open")
        .count();
    for raw in [
        r#"{"viewport": null}"#,
        r#"{"viewport": {}}"#,
        r#"{"viewport": {"width": 1280}}"#,
        r#"{"viewport": {"height": 720}}"#,
        r#"{"viewport": {"width": null, "height": 720}}"#,
        r#"{"viewport": {"width": 319, "height": 720}}"#,
        r#"{"viewport": {"width": 3841, "height": 720}}"#,
        r#"{"viewport": {"width": true, "height": 720}}"#,
        r#"{"viewport": {"width": 9223372036854775808, "height": 720}}"#,
        r#"{"viewport": {"width": 1280, "height": 720, "extra": 1}}"#,
    ] {
        let v: Value = serde_json::from_str(raw).unwrap();
        let (r, _) = ws_t.execute_tool_with_sink(
            &make_call("browser_open", v),
            &cancel,
            Some(10.0),
            &mut sink,
        );
        assert!(!r.ok);
        assert!(
            r.output.contains("WEB_INVALID_ARGS"),
            "got {} for {}",
            r.output,
            raw
        );
    }
    let after_opens = read_rpc_log(&log_tight)
        .iter()
        .filter(|r| r["method"] == "browser.open")
        .count();
    assert_eq!(before_opens, after_opens);
}

// ===========================================================================
// 12. A04 §3.6 #5a, #5b, #5c — Pre-Mutation vs Uncertain Error vs Terminal B-1
// ===========================================================================

#[test]
fn w4_a04_pre_mutation_vs_uncertain_error_vs_terminal_b1() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // 5a (N-5): pre-mutation policy_denied retains observed_viewport {1280, 720}
    let log_5a = tmp.path().join("5a.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "fix-5a",
        Some(full_fixture_capabilities()),
        &[
            "--pre-mutation-error-once-on-method".into(),
            "browser.act:policy_denied".into(),
            "--rpc-log".into(),
            log_5a.to_string_lossy().into_owned(),
        ],
    );
    let mut ws_5a = make_subsystem(tmp.path(), &pdir, "fix-5a", |_| {});
    let (o, _) = ws_5a.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r_deny, _) = ws_5a.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 200, "delta_y": 100}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!r_deny.ok);
    assert!(r_deny.output.contains("policy_denied"));
    // Follow-up resize(+5000, +5000) MUST send expected_viewport {1280,720} and delta_x=320, delta_y=180
    let (r_ok, _) = ws_5a.execute_tool_with_sink(
        &make_call("browser_act", json!({"session_id": sid, "action": "resize_viewport", "delta_x": 5000, "delta_y": 5000})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r_ok.ok, "{}", r_ok.output);
    let acts_5a: Vec<Value> = read_rpc_log(&log_5a)
        .into_iter()
        .filter(|r| r["method"] == "browser.act")
        .collect();
    assert_eq!(acts_5a.len(), 2);
    assert_eq!(
        acts_5a[1]["params"]["expected_viewport"],
        json!({"width": 1280, "height": 720})
    );
    assert_eq!(acts_5a[1]["params"]["delta_x"], 320);
    assert_eq!(acts_5a[1]["params"]["delta_y"], 180);
    let _ = ws_5a.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // 5b (B-1 & N-3): apply-then-error adapter_unavailable mutates to 1480x820 -> clears obs -> UNKNOWN -> snapshot resyncs 1480x820
    let log_5b = tmp.path().join("5b.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "fix-5b",
        Some(full_fixture_capabilities()),
        &[
            "--uncertain-error-once-on-method".into(),
            "browser.act:adapter_unavailable".into(),
            "--rpc-log".into(),
            log_5b.to_string_lossy().into_owned(),
        ],
    );
    let mut ws_5b = make_subsystem(tmp.path(), &pdir, "fix-5b", |_| {});
    let (o, _) = ws_5b.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r_unc, _) = ws_5b.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 200, "delta_y": 100}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!r_unc.ok);
    assert!(r_unc.output.contains("adapter_unavailable"));

    // Next resize fails closed with WEB_BROWSER_VIEWPORT_UNKNOWN and zero new browser.act RPC
    let acts_before = read_rpc_log(&log_5b)
        .iter()
        .filter(|r| r["method"] == "browser.act")
        .count();
    let (r_unk, _) = ws_5b.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 10, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!r_unk.ok);
    assert!(r_unk.output.contains("WEB_BROWSER_VIEWPORT_UNKNOWN"));
    assert_eq!(
        read_rpc_log(&log_5b)
            .iter()
            .filter(|r| r["method"] == "browser.act")
            .count(),
        acts_before
    );

    // browser_snapshot observes real mutated 1480x820 and resyncs!
    let (sn, _) = ws_5b.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(sn.ok);
    assert_eq!(
        parse_tool_json(&sn.output)["viewport"],
        json!({"width": 1480, "height": 820})
    );

    // Subsequent resize(+20, -20) sends expected_viewport {1480,820} and succeeds -> 1500x800
    let (r_resync, _) = ws_5b.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 20, "delta_y": -20}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r_resync.ok, "{}", r_resync.output);
    let last_act = read_rpc_log(&log_5b)
        .into_iter()
        .rev()
        .find(|r| r["method"] == "browser.act")
        .unwrap();
    assert_eq!(
        last_act["params"]["expected_viewport"],
        json!({"width": 1480, "height": 820})
    );
    let (sn2, _) = ws_5b.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&sn2.output)["viewport"],
        json!({"width": 1500, "height": 800})
    );
    let _ = ws_5b.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // 5c (B-1 / BASE §3.6.C): timeout, cancellation, mid-session adapter death -> permanent Terminated
    // Variant 1: timeout
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "fix-5c-hang",
        Some(full_fixture_capabilities()),
        &["--hang-on-method".into(), "browser.act".into()],
    );
    let mut ws_to = make_subsystem(tmp.path(), &pdir, "fix-5c-hang", |_| {});
    let (o, _) = ws_to.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r_to, evs_to) = ws_to.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 200, "delta_y": 100}),
        ),
        &cancel,
        Some(0.08),
        &mut sink,
    );
    assert!(!r_to.ok);
    assert!(r_to.output.contains("WEB_BROWSER_TIMEOUT") || r_to.output.contains("timed out"));
    let end_to = evs_to
        .iter()
        .find(|e| e.payload["event"] == "browser_session_end")
        .unwrap();
    assert_eq!(end_to.payload["termination_reason"], "timeout");
    assert_eq!(end_to.payload["settlement_outcome"], "Closed");
    for follow in [
        make_call("browser_snapshot", json!({"session_id": sid})),
        make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 10, "delta_y": 0}),
        ),
    ] {
        let (fr, _) = ws_to.execute_tool_with_sink(&follow, &cancel, Some(10.0), &mut sink);
        assert!(
            fr.output.contains("WEB_BROWSER_SESSION_TERMINATED"),
            "got: {}",
            fr.output
        );
    }

    // Variant 2: cancellation while in flight
    let mut ws_cn = make_subsystem(tmp.path(), &pdir, "fix-5c-hang", |_| {});
    let (o, _) = ws_cn.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let tok = CancellationToken::new();
    let tok_bg = tok.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(60));
        tok_bg.cancel();
    });
    let (r_cn, evs_cn) = ws_cn.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 200, "delta_y": 100}),
        ),
        &tok,
        Some(10.0),
        &mut sink,
    );
    assert!(!r_cn.ok);
    let end_cn = evs_cn
        .iter()
        .find(|e| e.payload["event"] == "browser_session_end")
        .unwrap();
    assert_eq!(end_cn.payload["termination_reason"], "cancelled");
    assert_eq!(end_cn.payload["settlement_outcome"], "Closed");
    let (fr, _) = ws_cn.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(fr.output.contains("WEB_BROWSER_SESSION_TERMINATED"));

    // Variant 3: mid-session adapter death during resize
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "fix-5c-die",
        Some(full_fixture_capabilities()),
        &["--exit-on-method".into(), "browser.act".into()],
    );
    let mut ws_d = make_subsystem(tmp.path(), &pdir, "fix-5c-die", |_| {});
    let (o, _) = ws_d.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r_d, evs_d) = ws_d.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 200, "delta_y": 100}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!r_d.ok);
    let end_d = evs_d
        .iter()
        .find(|e| e.payload["event"] == "browser_session_end")
        .unwrap();
    assert_eq!(
        end_d.payload["termination_reason"],
        "adapter_exited_unexpectedly"
    );
    let (fr, _) = ws_d.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(fr.output.contains("WEB_BROWSER_SESSION_TERMINATED"));
}

// ===========================================================================
// 13. A04 §3.6 #6 — V10, V11, V12a, V12b, V12c, V12d (F-3), Defensive Parity, V14 (N-4)
// ===========================================================================

#[test]
fn w4_a04_cas_refresh_races_v12d_f3_defensive_and_v14_n4() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // V11: external resize without intervening snapshot -> bounded 1-retry CAS refresh (exact 2 browser.act calls)
    let log_v11 = tmp.path().join("v11.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "v11-fix",
        Some(full_fixture_capabilities()),
        &[
            "--external-resize-seq-before-act".into(),
            "2000x1000".into(),
            "--rpc-log".into(),
            log_v11.to_string_lossy().into_owned(),
        ],
    );
    let mut ws11 = make_subsystem(tmp.path(), &pdir, "v11-fix", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
    });
    let (o, _) = ws11.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r, _) = ws11.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": -200, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r.ok, "V11 failed: {}", r.output);
    let acts: Vec<Value> = read_rpc_log(&log_v11)
        .into_iter()
        .filter(|e| e["method"] == "browser.act")
        .collect();
    assert_eq!(acts.len(), 2);
    assert_eq!(
        acts[0]["params"]["expected_viewport"],
        json!({"width": 1280, "height": 720})
    );
    assert_eq!(
        acts[1]["params"]["expected_viewport"],
        json!({"width": 2000, "height": 1000})
    );
    assert_eq!(acts[1]["params"]["delta_x"], -400);
    assert_eq!(acts[1]["params"]["delta_y"], -100);
    let (sn, _) = ws11.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&sn.output)["viewport"],
        json!({"width": 1600, "height": 900})
    );
    let _ = ws11.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // V12a: persistent race (2000x1000, 1900x950) -> exact 2 calls, WEB_BROWSER_VIEWPORT_MISMATCH, retains {1900, 950}
    let log_v12a = tmp.path().join("v12a.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "v12a-fix",
        Some(full_fixture_capabilities()),
        &[
            "--external-resize-seq-before-act".into(),
            "2000x1000,1900x950".into(),
            "--rpc-log".into(),
            log_v12a.to_string_lossy().into_owned(),
        ],
    );
    let mut ws12a = make_subsystem(tmp.path(), &pdir, "v12a-fix", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
    });
    let (o, _) = ws12a.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r, _) = ws12a.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": -200, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!r.ok);
    assert!(r.output.contains("WEB_BROWSER_VIEWPORT_MISMATCH"));
    assert_eq!(
        read_rpc_log(&log_v12a)
            .iter()
            .filter(|e| e["method"] == "browser.act")
            .count(),
        2
    );
    let (sn, _) = ws12a.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&sn.output)["viewport"],
        json!({"width": 1900, "height": 950})
    );
    let _ = ws12a.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // V12b: post-action mismatch (--external-resize-during-act 1550x900) -> WEB_BROWSER_VIEWPORT_MISMATCH, retains {1550, 900}
    let log_v12b = tmp.path().join("v12b.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "v12b-fix",
        Some(full_fixture_capabilities()),
        &[
            "--external-resize-during-act".into(),
            "1550x900".into(),
            "--rpc-log".into(),
            log_v12b.to_string_lossy().into_owned(),
        ],
    );
    let mut ws12b = make_subsystem(tmp.path(), &pdir, "v12b-fix", |_| {});
    let (o, _) = ws12b.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r, _) = ws12b.execute_tool_with_sink(
        &make_call("browser_act", json!({"session_id": sid, "action": "resize_viewport", "delta_x": 5000, "delta_y": 5000})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!r.ok);
    assert!(r.output.contains("WEB_BROWSER_VIEWPORT_MISMATCH"));
    // Verify host retained honest {1550,900} via next resize(0,0)
    let (r2, _) = ws12b.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 0, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r2.ok);
    let last_act = read_rpc_log(&log_v12b)
        .into_iter()
        .rev()
        .find(|e| e["method"] == "browser.act")
        .unwrap();
    assert_eq!(
        last_act["params"]["expected_viewport"],
        json!({"width": 1550, "height": 900})
    );
    let _ = ws12b.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // V12c: Direct wire negative control against fixture rejecting invalid/omitted expected_viewport
    {
        let mut child = Command::new(fixture_bin())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn fixture directly");
        let mut stdin = child.stdin.take().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        let mut send_recv = |req: Value| -> Value {
            writeln!(stdin, "{}", req).unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            serde_json::from_str(&line).unwrap()
        };
        let init_r =
            send_recv(json!({"id": 0, "method": "init", "params": {"protocol_version": "1"}}));
        assert_eq!(init_r["ok"], true);
        let open_r = send_recv(
            json!({"id": 1, "method": "browser.open", "params": {"viewport": {"width": 1280, "height": 720}}}),
        );
        let tid = open_r["result"]["tab_id"].as_str().unwrap().to_string();
        for (idx, bad_params) in [
            json!({"tab_id": tid, "action": "resize_viewport", "delta_x": 100, "delta_y": 0}),
            json!({"tab_id": tid, "action": "resize_viewport", "expected_viewport": null, "delta_x": 100, "delta_y": 0}),
            json!({"tab_id": tid, "action": "resize_viewport", "expected_viewport": {"width": 1280}, "delta_x": 100, "delta_y": 0}),
            json!({"tab_id": tid, "action": "resize_viewport", "expected_viewport": {"width": 1280, "height": 720, "extra": 1}, "delta_x": 100, "delta_y": 0}),
            json!({"tab_id": tid, "action": "resize_viewport", "expected_viewport": {"width": 0, "height": 720}, "delta_x": 100, "delta_y": 0}),
            json!({"tab_id": tid, "action": "resize_viewport", "expected_viewport": {"width": 10001, "height": 720}, "delta_x": 100, "delta_y": 0}),
        ]
        .into_iter()
        .enumerate()
        {
            let r = send_recv(json!({"id": (idx + 2) as u64, "method": "browser.act", "params": bad_params}));
            assert_eq!(r["ok"], false);
            assert_eq!(r["error"]["code"], "invalid_args");
        }
        // Verify tab viewport remained unmutated
        let snap_r =
            send_recv(json!({"id": 99, "method": "browser.snapshot", "params": {"tab_id": tid}}));
        assert_eq!(
            snap_r["result"]["viewport"],
            json!({"width": 1280, "height": 720})
        );
        let _ = send_recv(
            json!({"id": 100, "method": "browser.close", "params": {"detach_only": false}}),
        );
        let _ = child.wait();
    }

    // V12d (F-3): Attempt-2 malformed over-range viewport_changed.actual_viewport ->
    // WEB_BROWSER_VIEWPORT_INVALID ONLY (never MISMATCH), clears obs=None, exact 2 browser.act RPCs!
    let log_v12d = tmp.path().join("v12d.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "v12d-fix",
        Some(full_fixture_capabilities()),
        &[
            "--external-resize-seq-before-act".into(),
            "2000x1000,1900x950".into(),
            "--malformed-viewport-on".into(),
            "viewport_changed:over_max@2".into(),
            "--rpc-log".into(),
            log_v12d.to_string_lossy().into_owned(),
        ],
    );
    let mut ws12d = make_subsystem(tmp.path(), &pdir, "v12d-fix", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
    });
    let (o, _) = ws12d.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sid = parse_tool_json(&o.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (r, evs) = ws12d.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": -200, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!r.ok);
    assert!(
        r.output.contains("WEB_BROWSER_VIEWPORT_INVALID"),
        "F-3 must return VIEWPORT_INVALID: {}",
        r.output
    );
    assert!(
        !r.output.contains("WEB_BROWSER_VIEWPORT_MISMATCH"),
        "F-3 must NOT return MISMATCH: {}",
        r.output
    );
    assert!(r
        .output
        .contains("browser:viewport_outside_observation_domain"));
    assert!(evs.iter().any(|e| {
        e.payload["event"] == "browser_call"
            && e.payload["degraded_reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d == "browser:viewport_outside_observation_domain")
    }));
    assert_eq!(
        read_rpc_log(&log_v12d)
            .iter()
            .filter(|e| e["method"] == "browser.act")
            .count(),
        2
    );
    // Next resize returns WEB_BROWSER_VIEWPORT_UNKNOWN with zero new RPC
    let (r_unk, _) = ws12d.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sid, "action": "resize_viewport", "delta_x": 10, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(r_unk.output.contains("WEB_BROWSER_VIEWPORT_UNKNOWN"));
    assert_eq!(
        read_rpc_log(&log_v12d)
            .iter()
            .filter(|e| e["method"] == "browser.act")
            .count(),
        2
    );
    // Valid snapshot re-observes live {1900, 950}
    let (sn, _) = ws12d.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert_eq!(
        parse_tool_json(&sn.output)["viewport"],
        json!({"width": 1900, "height": 950})
    );
    let _ = ws12d.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // Defensive malformed-viewport rejection & N-4 diagnostic parity across all 6 variants on snapshot + open
    for variant in ["missing", "null", "extra_key", "zero", "over_max", "string"] {
        let pid = format!("mal-snap-{}", variant.replace('_', "-"));
        let _ = stage_fixture_plugin_with_args(
            &pdir,
            &pid,
            Some(full_fixture_capabilities()),
            &[
                "--malformed-viewport-on".into(),
                format!("browser.snapshot:{}", variant),
            ],
        );
        let mut wsm = make_subsystem(tmp.path(), &pdir, &pid, |_| {});
        let (o, _) = wsm.execute_tool_with_sink(
            &make_call("browser_open", json!({})),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        let sid = parse_tool_json(&o.output)["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let (sn, evs) = wsm.execute_tool_with_sink(
            &make_call("browser_snapshot", json!({"session_id": sid})),
            &cancel,
            Some(10.0),
            &mut sink,
        );
        assert!(!sn.ok);
        assert!(sn.output.contains("WEB_BROWSER_VIEWPORT_INVALID"));
        let has_domain_tag = sn
            .output
            .contains("browser:viewport_outside_observation_domain");
        let bc = evs
            .iter()
            .find(|e| e.payload["event"] == "browser_call")
            .unwrap();
        let ev_has_tag = bc.payload["degraded_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == "browser:viewport_outside_observation_domain");
        if variant == "over_max" {
            assert!(
                has_domain_tag && ev_has_tag,
                "over_max must carry N-4 diagnostic parity"
            );
        } else {
            assert!(
                !has_domain_tag && !ev_has_tag,
                "{} must NOT carry over-range diagnostic",
                variant
            );
        }
        let (ru, _) = wsm.execute_tool_with_sink(
            &make_call("browser_act", json!({"session_id": sid, "action": "resize_viewport", "delta_x": 10, "delta_y": 0})),
            &cancel,
            Some(10.0),
            &mut sink,
        );
        assert!(ru.output.contains("WEB_BROWSER_VIEWPORT_UNKNOWN"));
        let _ = wsm.execute_tool_with_sink(
            &make_call("browser_close", json!({"session_id": sid})),
            &cancel,
            Some(10.0),
            &mut sink,
        );
    }

    // Defensive malformed browser.open: over_max vs missing
    for variant in ["over_max", "missing", "null"] {
        let pid = format!("mal-open-{}", variant.replace('_', "-"));
        let _ = stage_fixture_plugin_with_args(
            &pdir,
            &pid,
            Some(full_fixture_capabilities()),
            &[
                "--malformed-viewport-on".into(),
                format!("browser.open:{}", variant),
            ],
        );
        let mut wsm = make_subsystem(tmp.path(), &pdir, &pid, |_| {});
        let (o, evs) = wsm.execute_tool_with_sink(
            &make_call("browser_open", json!({})),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(!o.ok);
        assert!(o.output.contains("WEB_BROWSER_VIEWPORT_INVALID"));
        assert!(evs
            .iter()
            .any(|e| e.payload["event"] == "plugin_settlement"));
        assert!(!evs
            .iter()
            .any(|e| e.payload["event"] == "browser_session_start"));
        assert!(!evs
            .iter()
            .any(|e| e.payload["event"] == "browser_session_end"));
        let bc = evs
            .iter()
            .find(|e| e.payload["event"] == "browser_call")
            .unwrap();
        assert_f4_failed_open_call(&bc.payload, Some("tab_1"));
        let ev_has_tag = bc.payload["degraded_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == "browser:viewport_outside_observation_domain");
        assert_eq!(ev_has_tag, variant == "over_max");
    }

    // V14 (N-4): Compliant viewport_outside_observation_domain on attached open (11520x2160) & on pre-CAS act + snapshot + close recovery
    let ext_pid_file = tmp.path().join("v14_ext.pid");
    let (mut ext_child, ext_pid) = spawn_external_mock_helper(&ext_pid_file);
    let log_v14_open = tmp.path().join("v14_open.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "v14-open-fix",
        Some(full_fixture_capabilities()),
        &[
            "--initial-viewport".into(),
            "11520x2160".into(),
            "--rpc-log".into(),
            log_v14_open.to_string_lossy().into_owned(),
        ],
    );
    let mut ws14o = make_subsystem(tmp.path(), &pdir, "v14-open-fix", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
    });
    let (ro, evs_ro) = ws14o.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!ro.ok);
    assert!(ro.output.contains("WEB_BROWSER_VIEWPORT_INVALID"));
    assert!(ro
        .output
        .contains("browser:viewport_outside_observation_domain"));
    assert!(is_pid_alive(ext_pid));
    assert!(evs_ro
        .iter()
        .any(|e| e.payload["event"] == "plugin_settlement"));
    assert!(!evs_ro
        .iter()
        .any(|e| e.payload["event"] == "browser_session_start"));
    assert!(!evs_ro
        .iter()
        .any(|e| e.payload["event"] == "browser_session_end"));
    let bc14 = evs_ro
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .unwrap();
    assert_f4_failed_open_call(&bc14.payload, None);
    assert!(bc14.payload["degraded_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|d| d == "browser:viewport_outside_observation_domain"));
    let _ = ext_child.kill();
    let _ = ext_child.wait();

    // V14 on pre-CAS act + subsequent snapshot + clean browser_close
    let log_v14_act = tmp.path().join("v14_act.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "v14-act-fix",
        Some(full_fixture_capabilities()),
        &[
            "--external-resize-seq-before-act".into(),
            "11520x2160".into(),
            "--rpc-log".into(),
            log_v14_act.to_string_lossy().into_owned(),
        ],
    );
    let mut ws14a = make_subsystem(tmp.path(), &pdir, "v14-act-fix", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
    });
    let (oa, _) = ws14a.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    let sida = parse_tool_json(&oa.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let (ra, _) = ws14a.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sida, "action": "resize_viewport", "delta_x": -100, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!ra.ok);
    assert!(ra.output.contains("WEB_BROWSER_VIEWPORT_INVALID"));
    assert!(ra
        .output
        .contains("browser:viewport_outside_observation_domain"));
    // Zero retry: exact 1 browser.act RPC
    assert_eq!(
        read_rpc_log(&log_v14_act)
            .iter()
            .filter(|e| e["method"] == "browser.act")
            .count(),
        1
    );
    // Next resize -> WEB_BROWSER_VIEWPORT_UNKNOWN (zero new RPC)
    let (ru, _) = ws14a.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({"session_id": sida, "action": "resize_viewport", "delta_x": 10, "delta_y": 0}),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(ru.output.contains("WEB_BROWSER_VIEWPORT_UNKNOWN"));
    assert_eq!(
        read_rpc_log(&log_v14_act)
            .iter()
            .filter(|e| e["method"] == "browser.act")
            .count(),
        1
    );
    // Snapshot -> WEB_BROWSER_VIEWPORT_INVALID + over-range diagnostic
    let (sna, _) = ws14a.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sida})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(!sna.ok);
    assert!(sna.output.contains("WEB_BROWSER_VIEWPORT_INVALID"));
    assert!(sna
        .output
        .contains("browser:viewport_outside_observation_domain"));
    // browser_close cleanly recovers
    let (cla, evs_cl) = ws14a.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sida})),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    assert!(cla.ok, "{}", cla.output);
    let end_ev = evs_cl
        .iter()
        .find(|e| e.payload["event"] == "browser_session_end")
        .unwrap();
    assert_eq!(end_ev.payload["termination_reason"], "explicit_close");
    assert_eq!(end_ev.payload["profile_lock_released"], true);
}

// ===========================================================================
// 14. A04 §3.6 #7 — General Pre-Admission Open Cleanup & Exact Journal Nullability (F-1, F-4, F-5)
// ===========================================================================

#[test]
fn w4_a04_general_pre_admission_open_cleanup_f1_f4_f5() {
    let tmp = TempDir::new().expect("tempdir");
    let pdir = tmp.path().join("plugins");
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // 1. Adapter open error after spawn (--open-error-once attach_failed)
    let log_err = tmp.path().join("open_err.jsonl");
    let prof_root = tmp.path().join("f5-profiles");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "f5-open-err",
        Some(full_fixture_capabilities()),
        &[
            "--open-error-once".into(),
            "attach_failed".into(),
            "--rpc-log".into(),
            log_err.to_string_lossy().into_owned(),
        ],
    );
    let mut ws = make_subsystem(tmp.path(), &pdir, "f5-open-err", |wp| {
        wp.browser.attach_cdp_url = Some("ws://127.0.0.1:9222/devtools/browser".into());
        wp.browser.profile = Some("f5-named".into());
        wp.browser.profile_root = Some(prof_root.to_string_lossy().into_owned());
        wp.browser.allowed_origins = vec!["https://docs.example.com".into()];
    });
    let (r1, evs1) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!r1.ok);
    assert!(r1.output.contains("attach_failed"), "got: {}", r1.output);
    let rpcs = read_rpc_log(&log_err);
    assert_eq!(
        rpcs.iter()
            .filter(|r| r["method"] == "browser.open")
            .count(),
        1
    );
    assert_eq!(
        rpcs.iter()
            .filter(|r| r["method"] == "browser.close")
            .count(),
        1,
        "F-1 idempotent browser.close must be sent"
    );
    assert!(evs1
        .iter()
        .any(|e| e.payload["event"] == "plugin_settlement"));
    assert!(!evs1
        .iter()
        .any(|e| e.payload["event"] == "browser_session_start"));
    assert!(!evs1
        .iter()
        .any(|e| e.payload["event"] == "browser_session_end"));
    let bc1 = evs1
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .unwrap();
    assert_f4_failed_open_call(&bc1.payload, None);
    let rejected_sid = bc1.payload["session_id"].as_str().unwrap().to_string();

    // Lock was released after settlement -> verify re-acquirable via a fresh clean open on a distinct session_id!
    let _ =
        stage_fixture_plugin_with_args(&pdir, "f5-open-ok", Some(full_fixture_capabilities()), &[]);
    let mut ws_ok = make_subsystem(tmp.path(), &pdir, "f5-open-ok", |wp| {
        wp.browser.profile = Some("f5-named".into());
        wp.browser.profile_root = Some(prof_root.to_string_lossy().into_owned());
        wp.browser.allowed_origins = vec!["https://docs.example.com".into()];
    });
    // Also open a second time on `ws` itself (since --open-error-once is per-process, let's verify ws_ok gets the lock,
    // and verify a second failed open on `ws` gets a distinct provisional session_id!)
    let (r1b, evs1b) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!r1b.ok);
    let bc1b = evs1b
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .unwrap();
    assert_ne!(
        bc1b.payload["session_id"].as_str().unwrap(),
        rejected_sid,
        "subsequent open must allocate distinct session_id"
    );
    let (r_ok, _) = ws_ok.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(
        r_ok.ok,
        "profile lock must be released after F-5 pre-admission cleanup: {}",
        r_ok.output
    );
    let ok_sid = parse_tool_json(&r_ok.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let _ = ws_ok.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": ok_sid})),
        &cancel,
        Some(10.0),
        &mut sink,
    );

    // 2. Init capability mismatch after spawn (--no-request-interception)
    let log_cap = tmp.path().join("cap_mismatch.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "f5-cap-mismatch",
        Some(full_fixture_capabilities()),
        &[
            "--no-request-interception".into(),
            "--rpc-log".into(),
            log_cap.to_string_lossy().into_owned(),
        ],
    );
    let mut ws_cap = make_subsystem(tmp.path(), &pdir, "f5-cap-mismatch", |wp| {
        wp.browser.profile = Some("f5-cap-named".into());
        wp.browser.profile_root = Some(prof_root.to_string_lossy().into_owned());
        wp.browser.allowed_origins = vec!["https://docs.example.com".into()];
    });
    let (rcap, evs_cap) = ws_cap.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!rcap.ok);
    assert!(rcap.output.contains("WEB_ADAPTER_CAPABILITY_MISMATCH"));
    let rpcs_cap = read_rpc_log(&log_cap);
    assert_eq!(
        rpcs_cap
            .iter()
            .filter(|r| r["method"] == "browser.open")
            .count(),
        0,
        "zero browser.open RPCs on init mismatch"
    );
    assert_eq!(
        rpcs_cap
            .iter()
            .filter(|r| r["method"] == "browser.close")
            .count(),
        1,
        "idempotent browser.close on live initialized channel"
    );
    assert!(evs_cap
        .iter()
        .any(|e| e.payload["event"] == "plugin_settlement"));
    assert!(!evs_cap
        .iter()
        .any(|e| e.payload["event"] == "browser_session_start"));
    assert!(!evs_cap
        .iter()
        .any(|e| e.payload["event"] == "browser_session_end"));
    let bc_cap = evs_cap
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .unwrap();
    assert_f4_failed_open_call(&bc_cap.payload, None);

    // 3. Profile-lock contention before acquisition (negative control): foreign lock stays held, 0 spawn, 0 plugin_settlement, 0 session start/end
    let foreign_dir = prof_root.join("browser-profiles").join("f5-held");
    let wt = make_worktree(tmp.path());
    let mut foreign_lock = BrowserProfileLock::acquire(
        &foreign_dir,
        "f5-held",
        "foreign_run",
        "bsess_foreign",
        "plugin:other",
        "owned",
        &wt,
    )
    .expect("acquire foreign lock");
    let log_held = tmp.path().join("held_rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "f5-held-fix",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), log_held.to_string_lossy().into_owned()],
    );
    let mut ws_held = make_subsystem(tmp.path(), &pdir, "f5-held-fix", |wp| {
        wp.browser.profile = Some("f5-held".into());
        wp.browser.profile_root = Some(prof_root.to_string_lossy().into_owned());
        wp.browser.allowed_origins = vec!["https://docs.example.com".into()];
    });
    let (rheld, evs_held) = ws_held.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!rheld.ok);
    assert!(rheld.output.contains("WEB_BROWSER_PROFILE_LOCKED"));
    assert!(
        read_rpc_log(&log_held).is_empty(),
        "no adapter process may be spawned on lock contention"
    );
    assert!(!evs_held
        .iter()
        .any(|e| e.payload["event"] == "plugin_settlement"));
    assert!(!evs_held
        .iter()
        .any(|e| e.payload["event"] == "plugin_start"));
    assert!(!evs_held
        .iter()
        .any(|e| e.payload["event"] == "browser_session_start"));
    assert!(!evs_held
        .iter()
        .any(|e| e.payload["event"] == "browser_session_end"));
    let bc_held = evs_held
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .unwrap();
    assert_f4_failed_open_call(&bc_held.payload, None);

    // Foreign lock must STILL be held (trying to acquire again fails!)
    assert!(BrowserProfileLock::acquire(
        &foreign_dir,
        "f5-held",
        "probe_run",
        "bsess_probe",
        "plugin:other",
        "owned",
        &wt,
    )
    .is_err());
    foreign_lock.release();
}

// ===========================================================================
// 18. Review Blocker F1 — Model-Escalated `resize_viewport` R1 Durability & Audit Tier
// ===========================================================================

#[test]
fn w4_f1_model_escalated_resize_viewport_durable_side_effect_and_audit_tier() {
    struct OrderingSink {
        rpc_log: PathBuf,
        records: Vec<(Value, usize)>,
    }
    impl JournalEventSink for OrderingSink {
        fn append_durable(&mut self, event: &WebJournalEvent) -> Result<(), String> {
            let act_count = read_rpc_log(&self.rpc_log)
                .iter()
                .filter(|r| r["method"] == "browser.act")
                .count();
            self.records.push((event.payload.clone(), act_count));
            Ok(())
        }
    }

    struct AlwaysFailSink;
    impl JournalEventSink for AlwaysFailSink {
        fn append_durable(&mut self, _event: &WebJournalEvent) -> Result<(), String> {
            Err("simulated durable journal failure".into())
        }
    }

    struct ApproveConfirm {
        seen_tiers: Vec<String>,
    }
    impl BrowserConfirmCallback for ApproveConfirm {
        fn confirm(&mut self, req: &BrowserConfirmRequest) -> BrowserConfirmAnswer {
            self.seen_tiers
                .push(req.effective_tier.as_str().to_string());
            BrowserConfirmAnswer::Approve
        }
    }

    let tmp = TempDir::new().unwrap();
    let pdir = tmp.path().join("plugins");
    let rpc_log = tmp.path().join("f1_resize_rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "f1-resize-fix",
        Some(full_fixture_capabilities()),
        &["--rpc-log".into(), rpc_log.to_string_lossy().into_owned()],
    );
    let mut ws = make_subsystem(tmp.path(), &pdir, "f1-resize-fix", |wp| {
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
        wp.browser.max_viewport_width = 1600;
        wp.browser.max_viewport_height = 900;
    });
    let cancel = CancellationToken::new();
    let mut plain_sink = VecJournalSink::default();

    let (open_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut plain_sink,
    );
    assert!(open_res.ok, "open failed: {}", open_res.output);
    let sid = parse_tool_json(&open_res.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // 1. Model-escalated T2 resize on interactive ephemeral policy:
    //    must write durable `phase: "attempt"` BEFORE browser.act RPC, pair `phase: "settled"`,
    //    and audit `tier: "T2"` in `browser_call` and tool output.
    let mut ord_sink = OrderingSink {
        rpc_log: rpc_log.clone(),
        records: Vec::new(),
    };
    let (r_t2, evs_t2) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid,
                "action": "resize_viewport",
                "delta_x": 100,
                "delta_y": 50,
                "risk_tier": "T2"
            }),
        ),
        &cancel,
        Some(10.0),
        &mut ord_sink,
    );
    assert!(r_t2.ok, "escalated T2 resize failed: {}", r_t2.output);
    let out_t2 = parse_tool_json(&r_t2.output);
    assert_eq!(out_t2["tier"], "T2");
    assert!(out_t2["tier_classification_basis"]
        .as_str()
        .unwrap_or("")
        .contains("model_declared_escalation"));
    let eid_t2 = out_t2["effect_id"]
        .as_str()
        .expect("escalated T2 resize must surface effect_id")
        .to_string();

    assert_eq!(
        ord_sink.records.len(),
        2,
        "escalated T2 resize must emit durable attempt + completion: {:?}",
        ord_sink.records
    );
    let (ref attempt_ev, act_count_at_attempt) = ord_sink.records[0];
    let (ref settled_ev, act_count_at_settled) = ord_sink.records[1];
    assert_eq!(attempt_ev["event"], "browser_external_side_effect");
    assert_eq!(attempt_ev["schema"], "vb-agent-browser-side-effect/1");
    assert_eq!(attempt_ev["effect_id"], eid_t2);
    assert_eq!(attempt_ev["phase"], "attempt");
    assert_eq!(attempt_ev["tier"], "T2");
    assert_eq!(attempt_ev["model_declared_risk_tier"], "T2");
    assert_eq!(attempt_ev["deescalation_ignored"], false);
    assert_eq!(attempt_ev["action"], "resize_viewport");
    assert_eq!(attempt_ev["approval_source"], "interactive_ephemeral");
    assert_eq!(
        act_count_at_attempt, 0,
        "durable attempt MUST be persisted before any browser.act RPC reaches adapter"
    );

    assert_eq!(settled_ev["event"], "browser_external_side_effect");
    assert_eq!(settled_ev["effect_id"], eid_t2);
    assert_eq!(settled_ev["phase"], "settled");
    assert_eq!(settled_ev["tier"], "T2");
    assert_eq!(settled_ev["action"], "resize_viewport");
    assert_eq!(settled_ev["outcome"], "ok");
    assert!(settled_ev["error_code"].is_null());
    assert_eq!(
        act_count_at_settled, 1,
        "settled record MUST follow the dispatched browser.act RPC"
    );

    let bc_t2 = evs_t2
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .expect("browser_call audit event");
    assert_eq!(bc_t2.payload["tier"], "T2");
    assert_eq!(bc_t2.payload["outcome"], "ok");

    let acts_after_t2: Vec<Value> = read_rpc_log(&rpc_log)
        .into_iter()
        .filter(|r| r["method"] == "browser.act")
        .collect();
    assert_eq!(acts_after_t2.len(), 1);
    assert_eq!(
        acts_after_t2[0]["params"]["expected_viewport"],
        json!({"width": 1280, "height": 720})
    );
    assert_eq!(acts_after_t2[0]["params"]["delta_x"], 100);
    assert_eq!(acts_after_t2[0]["params"]["delta_y"], 50);

    // 2. Model-escalated T3 resize on interactive policy:
    //    (a) without confirm callback -> WEB_BROWSER_CONFIRMATION_REQUIRED, 0 durable records, 0 new RPCs
    ord_sink.records.clear();
    let (r_t3_unavail, evs_t3_unavail) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid,
                "action": "resize_viewport",
                "delta_x": 20,
                "delta_y": 10,
                "risk_tier": "T3"
            }),
        ),
        &cancel,
        Some(10.0),
        &mut ord_sink,
    );
    assert!(!r_t3_unavail.ok);
    assert!(
        r_t3_unavail
            .output
            .contains("WEB_BROWSER_CONFIRMATION_REQUIRED"),
        "got: {}",
        r_t3_unavail.output
    );
    assert!(ord_sink.records.is_empty());
    assert!(evs_t3_unavail
        .iter()
        .any(|e| e.payload["event"] == "browser_policy_denied" && e.payload["tier"] == "T3"));
    assert_eq!(
        read_rpc_log(&rpc_log)
            .iter()
            .filter(|r| r["method"] == "browser.act")
            .count(),
        1,
        "denied/unconfirmed T3 resize must send zero new browser.act RPCs"
    );

    //    (b) with approving confirm callback -> succeeds at T3 with interactive_confirm,
    //        durable attempt before RPC, paired settled completion, and browser_call.tier == "T3".
    ws.browser_mut()
        .set_confirm_callback(Box::new(ApproveConfirm {
            seen_tiers: Vec::new(),
        }));
    let (r_t3, evs_t3) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid,
                "action": "resize_viewport",
                "delta_x": 20,
                "delta_y": 10,
                "risk_tier": "T3"
            }),
        ),
        &cancel,
        Some(10.0),
        &mut ord_sink,
    );
    assert!(r_t3.ok, "confirmed T3 resize failed: {}", r_t3.output);
    let out_t3 = parse_tool_json(&r_t3.output);
    assert_eq!(out_t3["tier"], "T3");
    let eid_t3 = out_t3["effect_id"].as_str().unwrap().to_string();
    assert_eq!(ord_sink.records.len(), 2);
    assert_eq!(ord_sink.records[0].0["phase"], "attempt");
    assert_eq!(ord_sink.records[0].0["tier"], "T3");
    assert_eq!(ord_sink.records[0].0["effect_id"], eid_t3);
    assert_eq!(
        ord_sink.records[0].0["approval_source"],
        "interactive_confirm"
    );
    assert_eq!(
        ord_sink.records[0].1, 1,
        "T3 durable attempt must precede the 2nd browser.act RPC"
    );
    assert_eq!(ord_sink.records[1].0["phase"], "settled");
    assert_eq!(ord_sink.records[1].0["tier"], "T3");
    assert_eq!(ord_sink.records[1].0["effect_id"], eid_t3);
    assert_eq!(ord_sink.records[1].1, 2);
    let bc_t3 = evs_t3
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .unwrap();
    assert_eq!(bc_t3.payload["tier"], "T3");

    // 3. Sink-failure negative control on model-escalated T2 resize:
    //    must abort with WEB_BROWSER_JOURNAL_WRITE_FAILED and ZERO new adapter RPCs!
    let mut fail_sink = AlwaysFailSink;
    let (r_fail, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid,
                "action": "resize_viewport",
                "delta_x": 50,
                "delta_y": 0,
                "risk_tier": "T2"
            }),
        ),
        &cancel,
        Some(10.0),
        &mut fail_sink,
    );
    assert!(!r_fail.ok);
    assert!(
        r_fail.output.contains("WEB_BROWSER_JOURNAL_WRITE_FAILED"),
        "got: {}",
        r_fail.output
    );
    assert_eq!(
        read_rpc_log(&rpc_log)
            .iter()
            .filter(|r| r["method"] == "browser.act")
            .count(),
        2,
        "sink failure MUST abort with zero new browser.act RPCs"
    );
    let (snap_after_fail, _) = ws.execute_tool_with_sink(
        &make_call("browser_snapshot", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut plain_sink,
    );
    assert_eq!(
        parse_tool_json(&snap_after_fail.output)["viewport"],
        json!({"width": 1400, "height": 780}),
        "viewport must remain unmutated after sink failure"
    );

    // 4. Ordinary T1 resize (no risk_tier) remains unchanged: zero durable side-effect records, tier "T1", effect_id null.
    ord_sink.records.clear();
    let (r_t1, evs_t1) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid,
                "action": "resize_viewport",
                "delta_x": -50,
                "delta_y": 0
            }),
        ),
        &cancel,
        Some(10.0),
        &mut ord_sink,
    );
    assert!(r_t1.ok, "ordinary T1 resize failed: {}", r_t1.output);
    assert!(
        ord_sink.records.is_empty(),
        "ordinary T1 resize must not emit browser_external_side_effect"
    );
    let out_t1 = parse_tool_json(&r_t1.output);
    assert_eq!(out_t1["tier"], "T1");
    assert!(out_t1["effect_id"].is_null());
    let bc_t1 = evs_t1
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .unwrap();
    assert_eq!(bc_t1.payload["tier"], "T1");

    let _ = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid})),
        &cancel,
        Some(10.0),
        &mut plain_sink,
    );

    // 5. Escalated T2 resize failure pairing across bounded 2-attempt CAS race:
    //    exact 1 attempt before RPCs + exact 1 paired failed completion + browser_call.tier == "T2".
    let race_log = tmp.path().join("f1_race_rpc.jsonl");
    let _ = stage_fixture_plugin_with_args(
        &pdir,
        "f1-race-fix",
        Some(full_fixture_capabilities()),
        &[
            "--external-resize-seq-before-act".into(),
            "2000x1000,1900x950".into(),
            "--rpc-log".into(),
            race_log.to_string_lossy().into_owned(),
        ],
    );
    let mut ws_race = make_subsystem(tmp.path(), &pdir, "f1-race-fix", |wp| {
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
        wp.browser.max_viewport_width = 1600;
        wp.browser.max_viewport_height = 900;
    });
    let (ro_race, _) = ws_race.execute_tool_with_sink(
        &make_call("browser_open", json!({})),
        &cancel,
        Some(30.0),
        &mut plain_sink,
    );
    let sid_race = parse_tool_json(&ro_race.output)["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mut race_sink = OrderingSink {
        rpc_log: race_log.clone(),
        records: Vec::new(),
    };
    let (r_race, evs_race) = ws_race.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid_race,
                "action": "resize_viewport",
                "delta_x": -200,
                "delta_y": 0,
                "risk_tier": "T2"
            }),
        ),
        &cancel,
        Some(10.0),
        &mut race_sink,
    );
    assert!(!r_race.ok);
    assert!(r_race.output.contains("WEB_BROWSER_VIEWPORT_MISMATCH"));
    assert_eq!(race_sink.records.len(), 2);
    assert_eq!(race_sink.records[0].0["phase"], "attempt");
    assert_eq!(race_sink.records[0].0["tier"], "T2");
    assert_eq!(race_sink.records[0].1, 0);
    assert_eq!(race_sink.records[1].0["phase"], "failed");
    assert_eq!(race_sink.records[1].0["tier"], "T2");
    assert_eq!(
        race_sink.records[1].0["effect_id"],
        race_sink.records[0].0["effect_id"]
    );
    assert_eq!(
        race_sink.records[1].0["error_code"],
        "WEB_BROWSER_VIEWPORT_MISMATCH"
    );
    assert_eq!(race_sink.records[1].1, 2);
    let bc_race = evs_race
        .iter()
        .find(|e| e.payload["event"] == "browser_call")
        .unwrap();
    assert_eq!(bc_race.payload["tier"], "T2");
    let _ = ws_race.execute_tool_with_sink(
        &make_call("browser_close", json!({"session_id": sid_race})),
        &cancel,
        Some(10.0),
        &mut plain_sink,
    );
}
