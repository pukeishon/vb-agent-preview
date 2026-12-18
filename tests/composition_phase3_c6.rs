//! Composition Phase 3 C6 — Windows Job Object settlement guarantees.
//! Provider-free adversarial tests. These tests require affirmative
//! `ActiveProcesses == 0` observation and reject timeout/query failure.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::broker::CapabilityDecl;
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::plugin::{
    load_plugin, CleanupFault, LifecycleOutcome, LoadedPlugin, PluginEntry, PluginManifest,
    PluginToolDecl, PluginToolHost, SettlementFault,
};
use vb_agent::policy::{default_policy, AllowedCommand};
use vb_agent::provider::MockProvider;
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::{CancellationToken, TaskContract, Verdict};

fn loaded_plugin(dir: &Path, id: &str, tool: &str) -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            id: id.into(),
            version: "0.1.0".into(),
            protocol_version: "1".into(),
            roles: vec!["tool".into()],
            backend: "subprocess".into(),
            entry: PluginEntry {
                command: vec!["python3".into(), "ok.py".into()],
            },
            tools: vec![PluginToolDecl {
                name: tool.into(),
                description: "test".into(),
                parameters: json!({"type": "object"}),
            }],
            capabilities: vec![CapabilityDecl {
                name: "c6.cap".into(),
                version: "1.0.0".into(),
                tool: tool.into(),
                description: String::new(),
            }],
            dependencies: vec![],
            api_key_env: vec![],
            endpoints: vec![],
            browser_capabilities: None,
        },
        dir: dir.to_path_buf(),
        manifest_sha256: String::new(),
        code_sha256: vec![],
    }
}

fn pid_script(pid_file: &Path) -> String {
    r#"import json, sys, os
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
open(r"PIDFILE", "w").write(str(os.getpid()))
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    if req.get("method") == "execute":
        send({"id": req["id"], "ok": True, "result": {"output": "{}", "truncated": False}})
"#
    .replace("PIDFILE", &pid_file.display().to_string())
}

fn descendant_script(pid_file: &Path) -> String {
    r#"import json, sys, subprocess
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
g = subprocess.Popen(["python3", "-c", "import time; time.sleep(30)"])
open(r"PIDFILE", "w").write(str(g.pid))
"#
    .replace("PIDFILE", &pid_file.display().to_string())
}

struct PidGuard(Option<u32>);
impl Drop for PidGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0 {
            #[cfg(windows)]
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/T", "/F"])
                .output();
            #[cfg(not(windows))]
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
        }
    }
}

fn wait_pid_file(path: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(path) {
            if let Ok(pid) = s.trim().parse::<u32>() {
                return pid;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("pid file not written: {}", path.display());
}

fn process_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        let out = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid), "/NH"])
            .output()
            .expect("tasklist");
        String::from_utf8_lossy(&out.stdout).contains(&format!(" {}", pid))
    }
    #[cfg(not(windows))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

fn wait_gone(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if !process_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    !process_alive(pid)
}

fn end_payload<'a>(payloads: &'a [(&'static str, Value)]) -> &'a Value {
    payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .expect("plugin_end")
}

fn write_loop_plugin(pdir: &Path, id: &str, script: &str) {
    let dir = pdir.join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        json!({
            "id": id,
            "version": "1.0.0",
            "protocol_version": "1",
            "roles": ["loop"],
            "backend": "subprocess",
            "entry": {"command": ["python3", "loop.py"]},
        })
        .to_string(),
    )
    .unwrap();
    fs::write(dir.join("loop.py"), script).unwrap();
}

#[cfg(windows)]
fn compile_rust_exe(dir: &Path, name: &str, body: &str) -> PathBuf {
    let rs = dir.join(format!("{}.rs", name));
    let exe = dir.join(format!("{}.exe", name));
    fs::write(&rs, body).unwrap();
    let out = Command::new("rustc")
        .arg(&rs)
        .arg("-o")
        .arg(&exe)
        .output()
        .expect("invoke rustc for test exe");
    assert!(
        out.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    exe
}

fn write_tool_plugin(pdir: &Path, id: &str, tool: &str, script: &str) {
    let dir = pdir.join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        json!({
            "id": id,
            "version": "1.0.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python3", "ok.py"]},
            "tools": [{"name": tool, "parameters": {"type": "object"}}],
            "capabilities": [{"name": format!("{}.cap", id), "version": "1.0.0", "tool": tool}],
            "dependencies": [],
        })
        .to_string(),
    )
    .unwrap();
    fs::write(dir.join("ok.py"), script).unwrap();
}

fn contract() -> TaskContract {
    serde_json::from_value(json!({
        "task_id": "phase3-c6",
        "goal": "exercise C6 settlement observation",
        "scope_paths": ["src"],
        "verification": {
            "steps": [
                {"id": "s", "command": ["git", "status"], "expect": "exit_0", "discriminating": false}
            ],
            "baseline_capture": [],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": false
        },
        "max_budget": {
            "max_steps": 5,
            "max_wall_seconds": 30.0,
            "max_tool_seconds": 10.0,
            "max_output_tokens": 1000
        },
        "base_ref": "HEAD"
    }))
    .unwrap()
}

fn cfg(worktree: PathBuf, pdir: PathBuf, journal: PathBuf, plugins: Vec<String>) -> EngineConfig {
    let mut policy = default_policy();
    policy
        .allowed_commands
        .push(AllowedCommand::new("git", vec![vec!["status".into()]]));
    EngineConfig {
        model_id: "mock".into(),
        worktree,
        index_path: journal.parent().unwrap().join("idx"),
        journal_path: journal,
        policy,
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: Some(pdir),
        tool_plugins: plugins,
    }
}

fn init_git_repo(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn x() -> i32 { 1 }\n").unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run_git(&["init"]);
    run_git(&["config", "core.autocrlf", "false"]);
    run_git(&["config", "user.email", "audit@test.local"]);
    run_git(&["config", "user.name", "audit"]);
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", "initial"]);
}

fn journal_entries(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[cfg(windows)]
#[test]
fn c6_clean_shutdown_requires_observed_empty_job() {
    let d = TempDir::new().unwrap();
    let pid_file = d.path().join("pid.txt");
    let dir = d.path().join("plugin");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ok.py"), pid_script(&pid_file)).unwrap();
    let loaded = loaded_plugin(&dir, "c6_clean", "clean_tool");
    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    let pid = wait_pid_file(&pid_file);
    let _guard = PidGuard(Some(pid));
    assert!(process_alive(pid));

    let (payloads, outcome) = host.shutdown_with_outcome(Instant::now() + Duration::from_secs(3));
    assert_eq!(outcome, LifecycleOutcome::Closed);
    let end = end_payload(&payloads);
    assert_eq!(end["outcome"], "Closed");
    assert_eq!(end["reason"], "host_shutdown", "C4 reason preserved");
    assert_eq!(end["settlement"]["outcome"], "settled");
    assert_eq!(end["settlement"]["observed_active_processes"], 0);
    assert!(end["settlement"]["window_ms"].as_u64().unwrap() > 0);
    assert!(
        payloads.iter().any(|(_, p)| p["event"] == "plugin_settlement"),
        "settlement evidence must be a separate journal payload"
    );
    assert!(wait_gone(pid), "terminated plugin must not survive");
}

#[cfg(windows)]
#[test]
fn c6_surviving_descendant_is_detected_without_termination() {
    let d = TempDir::new().unwrap();
    let pid_file = d.path().join("grandchild.txt");
    let dir = d.path().join("plugin");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ok.py"), descendant_script(&pid_file)).unwrap();
    let loaded = loaded_plugin(&dir, "c6_desc", "desc_tool");
    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    let grandchild = wait_pid_file(&pid_file);
    let _guard = PidGuard(Some(grandchild));
    assert!(process_alive(grandchild), "descendant must be alive before shutdown");

    // Allow the direct child process to exit so shutdown_with_outcome sees a
    // timely direct-child reap (`reaped: true`, `cleanup_error: None`), while
    // skipping Job termination to exercise the production
    // `shutdown_with_outcome -> observe_settlement(Real) -> classify_terminal`
    // seam against a live Job descendant.
    std::thread::sleep(Duration::from_millis(80));
    host.set_skip_tree_terminate_for_test(true);
    let (payloads, outcome) = host.shutdown_with_outcome(Instant::now() + Duration::from_millis(350));
    assert_eq!(outcome, LifecycleOutcome::Unknown, "live descendant must fail closed");
    let end = end_payload(&payloads);
    assert_eq!(end["outcome"], "Unknown", "{}", end);
    assert_eq!(end["reason"], "settlement_unknown", "{}", end);
    assert_eq!(end["reaped"], true, "direct child exited: {}", end);
    assert_eq!(end["settlement"]["outcome"], "unknown", "{}", end);
    assert_eq!(end["settlement"]["reason"], "deadline_expired", "{}", end);
    let active = end["settlement"]["observed_active_processes"]
        .as_u64()
        .expect("observed count must be preserved");
    assert!(active >= 1, "live descendant must be counted: {}", end);
    assert!(
        end["settlement"]["observed_ms"].as_u64().unwrap() < 1000,
        "window must be bounded: {}",
        end
    );
    assert!(
        payloads
            .iter()
            .any(|(_, p)| p["event"] == "plugin_settlement" && p["outcome"] == "unknown"),
        "plugin_settlement payload must record unknown"
    );
    assert!(
        process_alive(grandchild),
        "grandchild must still be alive before test-owned cleanup"
    );

    // Test-owned cleanup of the intentionally surviving containment domain.
    host.terminate_tree_for_test();
    assert!(wait_gone(grandchild), "test descendant must be cleaned up");
}

#[cfg(windows)]
#[test]
fn c6_query_failure_is_fail_closed() {
    let d = TempDir::new().unwrap();
    let pid_file = d.path().join("pid.txt");
    let dir = d.path().join("plugin");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ok.py"), pid_script(&pid_file)).unwrap();
    let loaded = loaded_plugin(&dir, "c6_query", "query_tool");
    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    host.set_settlement_fault_for_test(SettlementFault::QueryFailed);
    let pid = wait_pid_file(&pid_file);
    let _guard = PidGuard(Some(pid));

    let (payloads, outcome) = host.shutdown_with_outcome(Instant::now() + Duration::from_secs(2));
    assert_eq!(outcome, LifecycleOutcome::Unknown);
    let end = end_payload(&payloads);
    assert_eq!(end["outcome"], "Unknown");
    assert_eq!(end["reason"], "settlement_unknown", "{}", end);
    assert_eq!(end["settlement"]["outcome"], "unknown");
    assert!(end["settlement"]["observed_active_processes"].is_null());
    assert!(
        end["settlement"]["reason"]
            .as_str()
            .unwrap_or("")
            .contains("query_failed"),
        "{}",
        end
    );
    assert!(end.get("cleanup_error").is_none(), "no cleanup error injected");
    assert!(wait_gone(pid));
}

#[cfg(windows)]
#[test]
fn c6_window_expiry_is_fail_closed_and_bounded() {
    let d = TempDir::new().unwrap();
    let pid_file = d.path().join("pid.txt");
    let dir = d.path().join("plugin");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ok.py"), pid_script(&pid_file)).unwrap();
    let loaded = loaded_plugin(&dir, "c6_stuck", "stuck_tool");
    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    host.set_settlement_fault_for_test(SettlementFault::Stuck);
    let pid = wait_pid_file(&pid_file);
    let _guard = PidGuard(Some(pid));

    // The 80ms window used previously could expire before Windows finished
    // terminating and reaping the child on a loaded hosted runner, producing
    // cleanup_unknown instead of the intended settlement_unknown. Keep the
    // window short enough to prove bounded expiry, but above observed
    // process-teardown latency; the <700ms bound below still rejects a stale
    // grace renewal.
    let t0 = Instant::now();
    let (payloads, outcome) = host.shutdown_with_outcome(Instant::now() + Duration::from_millis(300));
    let elapsed = t0.elapsed();
    assert_eq!(outcome, LifecycleOutcome::Unknown);
    assert!(elapsed < Duration::from_millis(700), "no fresh grace: {:?}", elapsed);
    let end = end_payload(&payloads);
    assert_eq!(end["reason"], "settlement_unknown", "{}", end);
    assert_eq!(end["settlement"]["observed_active_processes"], 1);
    assert_eq!(end["settlement"]["reason"], "deadline_expired");
    assert!(wait_gone(pid), "stuck observation must not leave the child alive");

    let td = Instant::now();
    drop(host);
    assert!(
        td.elapsed() < Duration::from_millis(300),
        "Drop must not renew the expired deadline"
    );
}

#[cfg(windows)]
#[test]
fn c6_termination_is_per_plugin() {
    let d = TempDir::new().unwrap();
    let p1 = d.path().join("one.pid");
    let p2 = d.path().join("two.pid");
    let dir1 = d.path().join("one");
    let dir2 = d.path().join("two");
    for (dir, pid) in [(&dir1, &p1), (&dir2, &p2)] {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("ok.py"), pid_script(pid)).unwrap();
    }
    let mut h1 = PluginToolHost::spawn(&loaded_plugin(&dir1, "c6_one", "one_tool"), &[]).unwrap();
    let mut h2 = PluginToolHost::spawn(&loaded_plugin(&dir2, "c6_two", "two_tool"), &[]).unwrap();
    let pid1 = wait_pid_file(&p1);
    let pid2 = wait_pid_file(&p2);
    let _g1 = PidGuard(Some(pid1));
    let _g2 = PidGuard(Some(pid2));

    let (p1p, o1) = h1.shutdown_with_outcome(Instant::now() + Duration::from_secs(3));
    assert_eq!(o1, LifecycleOutcome::Closed);
    assert_eq!(end_payload(&p1p)["settlement"]["outcome"], "settled");
    assert!(process_alive(pid2), "other plugin's job must remain intact");

    let (p2p, o2) = h2.shutdown_with_outcome(Instant::now() + Duration::from_secs(3));
    assert_eq!(o2, LifecycleOutcome::Closed);
    assert_eq!(end_payload(&p2p)["settlement"]["outcome"], "settled");
    assert!(wait_gone(pid1) && wait_gone(pid2));
}

#[cfg(windows)]
#[test]
fn c6_settlement_unknown_propagates_to_receipt_and_journal() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    let journal = worktree.join("journal.jsonl");
    let pid_file = d.path().join("pid.txt");
    init_git_repo(&worktree);
    write_tool_plugin(&pdir, "c6_rt", "rt_tool", &pid_script(&pid_file));

    let mut rt = Engine::new(cfg(
        worktree.clone(),
        pdir,
        journal.clone(),
        vec!["c6_rt".into()],
    ));
    rt.set_tool_settlement_fault_for_test(SettlementFault::QueryFailed);
    let receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![MockProvider::text("no edits needed")]),
        &CancellationToken::new(),
    );
    let pid = wait_pid_file(&pid_file);
    let _guard = PidGuard(Some(pid));

    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(receipt.cleanup_unknown, "settlement unknown must reach the receipt");
    let entries = journal_entries(&journal);
    let end = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "c6_rt")
        .expect("plugin_end");
    assert_eq!(end["payload"]["outcome"], "Unknown");
    assert_eq!(end["payload"]["reason"], "settlement_unknown");
    assert_eq!(end["payload"]["settlement"]["outcome"], "unknown");
    assert!(
        entries
            .iter()
            .any(|e| e["payload"]["event"] == "plugin_settlement"
                && e["payload"]["plugin_id"] == "c6_rt"),
        "plugin_settlement evidence must be journaled through Runtime"
    );
    assert!(
        entries
            .iter()
            .any(|e| e["payload"]["event"] == "cleanup_unknown"),
        "cleanup_unknown must be journaled"
    );
    assert!(wait_gone(pid));
}

#[cfg(windows)]
#[test]
fn c6_startup_rollback_surfaces_settlement_unknown() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    let journal = worktree.join("journal.jsonl");
    let pid_file = d.path().join("pid.txt");
    init_git_repo(&worktree);
    write_tool_plugin(&pdir, "c6_good", "good_tool", &pid_script(&pid_file));
    // Spawn failure is immediate (no 10 s init timeout).
    write_tool_plugin(
        &pdir,
        "c6_bad",
        "bad_tool",
        &pid_script(&d.path().join("never.pid")),
    );
    {
        let mut cfg_bad: Value = serde_json::from_str(
            &fs::read_to_string(pdir.join("c6_bad/plugin.json")).unwrap(),
        )
        .unwrap();
        cfg_bad["entry"]["command"] = json!(["no_such_c6_binary_xyz"]);
        fs::write(
            pdir.join("c6_bad/plugin.json"),
            cfg_bad.to_string(),
        )
        .unwrap();
    }

    // Install the fault before `Engine::new` registers plugins so the
    // constructor-time rollback itself observes the injected query failure.
    let mut rt = Engine::with_settlement_config_for_test(
        cfg(
            worktree,
            pdir,
            journal.clone(),
            vec!["c6_good".into(), "c6_bad".into()],
        ),
        SettlementFault::QueryFailed,
    );
    let _ = rt.run(
        &contract(),
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    let pid = wait_pid_file(&pid_file);
    let _guard = PidGuard(Some(pid));

    let entries = journal_entries(&journal);
    let rollback = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_rollback")
        .expect("plugin_rollback");
    assert_eq!(rollback["payload"]["rollback"]["unknown"], true);
    let end = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "c6_good")
        .expect("rolled-back plugin_end");
    assert_eq!(end["payload"]["reason"], "settlement_unknown");
    assert!(wait_gone(pid));
}

#[cfg(windows)]
#[test]
fn c6_midcall_cancel_timeout_and_protocol_observe_settlement_and_preserve_errors() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    let journal = worktree.join("journal.jsonl");
    init_git_repo(&worktree);

    let marker_file = d.path().join("mid_started.flag");
    let sleep_script = r#"import json, sys, time
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    mode = ((req.get("params") or {}).get("args") or {}).get("mode", "")
    if mode == "bad_frame":
        sys.stdout.write("NOT_JSON\n"); sys.stdout.flush()
    elif mode == "slow_mark":
        open(r"MARKER", "w").write("1")
        time.sleep(10)
        send({"id": req["id"], "ok": True, "result": {"output": "{}", "truncated": False}})
    else:
        time.sleep(10)
        send({"id": req["id"], "ok": True, "result": {"output": "{}", "truncated": False}})
"#
    .replace("MARKER", &marker_file.display().to_string());
    write_tool_plugin(&pdir, "c6_mid", "mid_tool", &sleep_script);

    // 1) Mid-call timeout with SettlementFault::QueryFailed propagates code `settlement_unknown`
    //    and immediately journals `plugin_settlement` before shutdown.
    let mut rt = Engine::new(cfg(
        worktree.clone(),
        pdir.clone(),
        journal.clone(),
        vec!["c6_mid".into()],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
    rt.set_capability_policy(vec![("plugin:driver".into(), "c6_mid.cap".into())]);
    rt.set_tool_settlement_fault_for_test(SettlementFault::QueryFailed);
    let err = rt
        .capability_call(
            "plugin:driver",
            "c6_mid.cap",
            json!({"mode": "slow"}),
            120,
            &CancellationToken::new(),
        )
        .expect_err("mid-call timeout with query failure must fail closed");
    assert_eq!(err.code(), "settlement_unknown", "{:?}", err);

    let immediate = journal_entries(&journal);
    assert!(
        immediate.iter().any(|e| {
            e["payload"]["event"] == "plugin_settlement"
                && e["payload"]["plugin_id"] == "c6_mid"
                && e["payload"]["outcome"] == "unknown"
        }),
        "plugin_settlement must be journaled immediately at mid-call timeout"
    );
    assert!(
        immediate.iter().any(|e| {
            e["payload"]["event"] == "capability_error"
                && e["payload"]["code"] == "settlement_unknown"
        }),
        "capability_error must record settlement_unknown"
    );

    let receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![MockProvider::text("done")]),
        &CancellationToken::new(),
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(receipt.cleanup_unknown);

    // 2) Mid-call cancellation on the model-issued path with SettlementFault::Stuck
    //    surfaces `SETTLEMENT_UNKNOWN` / `settlement_unknown` and downgrades receipt.
    let j2 = worktree.join("journal2.jsonl");
    let mut rt2 = Engine::new(cfg(
        worktree.clone(),
        pdir.clone(),
        j2.clone(),
        vec!["c6_mid".into()],
    ));
    assert!(rt2.startup_error().is_none(), "{:?}", rt2.startup_error());
    rt2.set_cleanup_window_for_test(Duration::from_millis(80));
    rt2.set_tool_settlement_fault_for_test(SettlementFault::Stuck);
    let token = Arc::new(CancellationToken::new());
    let token_bg = Arc::clone(&token);
    let marker_bg = marker_file.clone();
    let canceller = std::thread::spawn(move || {
        let wait_until = Instant::now() + Duration::from_secs(8);
        while Instant::now() < wait_until && !marker_bg.exists() {
            std::thread::sleep(Duration::from_millis(20));
        }
        token_bg.cancel();
    });
    let r2 = rt2.run(
        &contract(),
        &MockProvider::new(vec![
            MockProvider::tool_call("tc_c6", "mid_tool", json!({"mode": "slow_mark"})),
            MockProvider::text("done"),
        ]),
        &token,
    );
    canceller.join().unwrap();
    assert_eq!(r2.verdict, Verdict::Incomplete);
    assert!(r2.cleanup_unknown);
    let entries2 = journal_entries(&j2);
    assert!(
        entries2.iter().any(|e| {
            e["kind"] == "TOOL"
                && e["payload"]["name"] == "mid_tool"
                && e["payload"]["policy"] == "SETTLEMENT_UNKNOWN"
                && e["payload"]["output"]
                    .as_str()
                    .unwrap_or("")
                    .contains("settlement_unknown")
        }),
        "model-issued tool result must surface settlement_unknown: {:?}",
        entries2
    );

    // 3) Mid-call protocol error with SettlementFault::QueryFailed returns `settlement_unknown`.
    let loaded = load_plugin("c6_mid", Some(&pdir), "tool").unwrap();
    let mut h_proto = PluginToolHost::spawn(&loaded, &[]).unwrap();
    h_proto.set_settlement_fault_for_test(SettlementFault::QueryFailed);
    let proto_err = h_proto
        .execute("mid_tool", &json!({"mode": "bad_frame"}), 2.0)
        .expect_err("protocol error with unknown settlement must fail closed");
    assert!(
        proto_err.contains("settlement_unknown"),
        "expected settlement_unknown, got: {}",
        proto_err
    );
    let (_p, o_proto) = h_proto.shutdown_with_outcome(Instant::now() + Duration::from_secs(2));
    assert_eq!(o_proto, LifecycleOutcome::Unknown);

    // 4) Mid-call taskkill failure is preserved across shutdown_with_outcome (Failed, never Closed)
    //    and mid-call Hang sets cleanup_deadline so Drop does not renew a second grace window.
    let shim_dir = d.path().join("shim");
    fs::create_dir_all(&shim_dir).unwrap();
    let shim_exe = compile_rust_exe(&shim_dir, "taskkill", "fn main() { std::process::exit(42); }");
    let mut h_tk = PluginToolHost::spawn(&loaded, &[]).unwrap();
    h_tk.set_taskkill_program_for_test(shim_exe);
    let cancel_tk = CancellationToken::new();
    cancel_tk.cancel();
    let _ = h_tk.execute_with_cancel("mid_tool", &json!({"mode": "slow"}), 2.0, &cancel_tk);
    let (tk_payloads, tk_outcome) =
        h_tk.shutdown_with_outcome(Instant::now() + Duration::from_secs(2));
    assert_eq!(
        tk_outcome,
        LifecycleOutcome::Failed,
        "mid-call taskkill error must not be erased into Closed"
    );
    let tk_end = end_payload(&tk_payloads);
    assert_eq!(tk_end["reason"], "cleanup_failed");
    assert!(
        tk_end["cleanup_error"]
            .as_str()
            .unwrap_or("")
            .contains("taskkill exited"),
        "{}",
        tk_end
    );

    let mut h_drop = PluginToolHost::spawn(&loaded, &[]).unwrap();
    h_drop.set_cleanup_window_for_test(Duration::from_millis(120));
    h_drop.set_cleanup_fault_for_test(Some(CleanupFault::Hang));
    let cancel_drop = CancellationToken::new();
    cancel_drop.cancel();
    let _ = h_drop.execute_with_cancel("mid_tool", &json!({"mode": "slow"}), 2.0, &cancel_drop);
    let td = Instant::now();
    drop(h_drop);
    assert!(
        td.elapsed() < Duration::from_millis(80),
        "Drop after mid-call Hang kill must reuse cleanup_deadline without a second window: {:?}",
        td.elapsed()
    );
}

#[cfg(windows)]
#[test]
fn c6_loop_cooperative_exit_terminates_job_before_settlement() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    let pid_file = d.path().join("loop_helper.pid");
    init_git_repo(&worktree);

    let loop_script = r#"import json, sys, subprocess
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
g = subprocess.Popen(["python3", "-c", "import time; time.sleep(30)"])
open(r"PIDFILE", "w").write(str(g.pid))
send({"id": 1, "method": "finish.try_complete", "params": {}})
_ = json.loads(sys.stdin.readline())
send({"id": 2, "method": "loop.done", "params": {}})
_ = json.loads(sys.stdin.readline())
"#
    .replace("PIDFILE", &pid_file.display().to_string());
    write_loop_plugin(&pdir, "loop_desc", &loop_script);

    let journal = worktree.join("journal.jsonl");
    let mut c = cfg(worktree, pdir, journal.clone(), vec![]);
    c.loop_kind = vb_agent::LoopKind::Plugin("loop_desc".into());
    let mut rt = Engine::new(c);
    rt.set_cleanup_window_for_test(Duration::from_secs(3));

    let receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    let helper_pid = wait_pid_file(&pid_file);
    let _guard = PidGuard(Some(helper_pid));
    let entries = journal_entries(&journal);
    let settlement = entries
        .iter()
        .find(|e| {
            e["payload"]["event"] == "plugin_settlement"
                && e["payload"]["plugin_id"] == "loop_desc"
                && e["payload"]["role"] == "loop"
        })
        .expect("loop plugin_settlement evidence");

    assert_eq!(
        receipt.verdict,
        Verdict::Complete,
        "cooperative loop exit must terminate Job before observing settlement"
    );
    assert!(!receipt.cleanup_unknown);
    // Total wall time includes plugin start-up and varies with runner load.
    // The invariant is that settlement was observed with zero active
    // processes inside the configured 3s cleanup window; `Closed` above
    // already requires a timely reap and an affirmative empty-Job query.
    assert!(
        settlement["payload"]["outcome"] == "settled"
            && settlement["payload"]["observed_active_processes"] == 0
            && settlement["payload"]["observed_ms"].as_u64().unwrap()
                <= settlement["payload"]["window_ms"].as_u64().unwrap()
            && settlement["payload"]["window_ms"].as_u64().unwrap() <= 3_000,
        "cooperative loop exit must settle within the bounded cleanup window: {}",
        settlement
    );
    assert!(wait_gone(helper_pid), "loop helper process must be terminated");
    let end = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "loop_desc")
        .expect("loop plugin_end");
    assert_eq!(end["payload"]["outcome"], "Closed");
}

#[cfg(windows)]
#[test]
fn c6_loop_settlement_fault_downgrades_complete_receipt() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);

    let loop_script = r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
send({"id": 1, "method": "finish.try_complete", "params": {}})
_ = json.loads(sys.stdin.readline())
send({"id": 2, "method": "loop.done", "params": {}})
_ = json.loads(sys.stdin.readline())
"#;
    write_loop_plugin(&pdir, "loop_fault", loop_script);

    let journal = worktree.join("journal.jsonl");
    let mut c = cfg(worktree, pdir, journal.clone(), vec![]);
    c.loop_kind = vb_agent::LoopKind::Plugin("loop_fault".into());
    let mut rt = Engine::new(c);
    rt.set_loop_settlement_fault_for_test(SettlementFault::QueryFailed);

    let receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(receipt.cleanup_unknown);

    let entries = journal_entries(&journal);
    assert!(
        entries.iter().any(|e| {
            e["payload"]["event"] == "plugin_settlement"
                && e["payload"]["plugin_id"] == "loop_fault"
                && e["payload"]["role"] == "loop"
                && e["payload"]["outcome"] == "unknown"
        }),
        "loop plugin_settlement must be journaled on fault"
    );
    assert!(
        entries.iter().any(|e| {
            e["payload"]["event"] == "cleanup_unknown"
                && e["payload"]["plugin_id"] == "loop_fault"
                && e["payload"]["role"] == "loop"
                && e["payload"]["reason"] == "settlement_unknown"
        }),
        "loop cleanup_unknown must record settlement_unknown"
    );
    let end = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "loop_fault")
        .expect("loop plugin_end");
    assert_eq!(end["payload"]["outcome"], "Unknown");
    assert_eq!(end["payload"]["reason"], "settlement_unknown");
}

#[cfg(not(windows))]
#[test]
fn c6_non_windows_preserves_c4_classification() {
    let d = TempDir::new().unwrap();
    let pid_file = d.path().join("pid.txt");
    let dir = d.path().join("plugin");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("ok.py"), pid_script(&pid_file)).unwrap();
    let loaded = loaded_plugin(&dir, "c6_posix", "posix_tool");
    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    let pid = wait_pid_file(&pid_file);
    let _guard = PidGuard(Some(pid));
    let (payloads, outcome) = host.shutdown_with_outcome(Instant::now() + Duration::from_secs(3));
    assert_eq!(outcome, LifecycleOutcome::Closed);
    assert_eq!(end_payload(&payloads)["settlement"]["outcome"], "not_applicable");
    assert!(wait_gone(pid));
}
