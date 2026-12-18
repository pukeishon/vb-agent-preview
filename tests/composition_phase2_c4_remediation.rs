//! Phase 2 C4 remediation tests (H2-F1, H2-F2, H2-F4, H2-F5, H2-F6, H2-F8).
//! Provider-free; exercises real subprocesses and fault-injection hooks end-to-end.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::broker::{spawn_order, CapabilityDecl, DependencyDecl};
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::plugin::{
    load_plugin, CleanupFault, LifecycleOutcome, LoadedPlugin, PluginEntry, PluginManifest,
    PluginToolDecl, PluginToolHost,
};
use vb_agent::policy::{default_policy, AllowedCommand};
use vb_agent::provider::MockProvider;
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::{CancellationToken, TaskContract, Verdict};

fn manifest(id: &str, caps: &[(&str, &str, &str)], deps: &[(&str, &str)]) -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            id: id.into(),
            version: "0.1.0".into(),
            protocol_version: "1".into(),
            roles: vec!["tool".into()],
            backend: "subprocess".into(),
            entry: PluginEntry {
                command: vec!["python3".into(), "x.py".into()],
            },
            tools: caps
                .iter()
                .map(|(_, _, t)| PluginToolDecl {
                    name: (*t).into(),
                    description: "test".into(),
                    parameters: json!({}),
                })
                .collect(),
            capabilities: caps
                .iter()
                .map(|(n, v, t)| CapabilityDecl {
                    name: (*n).into(),
                    version: (*v).into(),
                    tool: (*t).into(),
                    description: String::new(),
                })
                .collect(),
            dependencies: deps
                .iter()
                .map(|(c, r)| DependencyDecl {
                    capability: (*c).into(),
                    requirement: (*r).into(),
                })
                .collect(),
            api_key_env: vec![],
            endpoints: vec![],
            browser_capabilities: None,
        },
        dir: PathBuf::from("/nonexistent"),
        manifest_sha256: String::new(),
        code_sha256: vec![],
    }
}

fn contract() -> TaskContract {
    serde_json::from_value(json!({
        "task_id": "phase2-c4-remediation",
        "goal": "exercise bounded lifecycle remediation",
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

fn cfg(
    worktree: PathBuf,
    pdir: PathBuf,
    journal: PathBuf,
    tool_plugins: Vec<String>,
) -> EngineConfig {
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
        tool_plugins,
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
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init"]);
    run_git(&["config", "core.autocrlf", "false"]);
    run_git(&["config", "user.email", "audit@test.local"]);
    run_git(&["config", "user.name", "audit"]);
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", "initial"]);
}

fn write_tool_plugin(
    pdir: &Path,
    id: &str,
    caps: &[(&str, &str, &str)],
    deps: &[(&str, &str)],
    command: &[&str],
    script: Option<&str>,
) {
    let dir = pdir.join(id);
    fs::create_dir_all(&dir).unwrap();
    let caps: Vec<Value> = caps
        .iter()
        .map(|(n, v, t)| json!({"name": n, "version": v, "tool": t}))
        .collect();
    let deps: Vec<Value> = deps
        .iter()
        .map(|(c, r)| json!({"capability": c, "requirement": r}))
        .collect();
    let tools: Vec<Value> = caps
        .iter()
        .map(|c| json!({"name": c["tool"], "parameters": {"type": "object"}}))
        .collect();
    fs::write(
        dir.join("plugin.json"),
        json!({
            "id": id,
            "version": "1.0.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": command},
            "tools": tools,
            "capabilities": caps,
            "dependencies": deps,
        })
        .to_string(),
    )
    .unwrap();
    if let Some(s) = script {
        fs::write(dir.join("ok.py"), s).unwrap();
    }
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

const OK_SCRIPT: &str = r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    if req.get("method") == "execute":
        send({"id": req["id"], "ok": True, "result": {"output": "{}", "truncated": False}})
"#;

const SHORT_SLEEP_SCRIPT: &str = r#"import json, sys, time
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
time.sleep(2.0)
"#;

fn journal_entries(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn h2f1_expired_deadline_before_termination_yields_unknown_promptly() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    write_tool_plugin(
        &pdir,
        "sleeper",
        &[("sleeper.cap", "1.0.0", "sleeper_tool")],
        &[],
        &["python3", "ok.py"],
        Some(SHORT_SLEEP_SCRIPT),
    );
    let loaded = load_plugin("sleeper", Some(&pdir), "tool").unwrap();
    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    host.set_cleanup_window_for_test(Duration::from_millis(150));

    let t0 = Instant::now();
    let (payloads, outcome) =
        host.shutdown_with_outcome(Instant::now() - Duration::from_secs(1));
    let elapsed = t0.elapsed();

    assert_eq!(outcome, LifecycleOutcome::Unknown);
    assert!(
        elapsed < Duration::from_millis(300),
        "expired deadline took too long: {:?}",
        elapsed
    );
    let end = payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .expect("plugin_end payload");
    assert_eq!(end["outcome"], "Unknown");
    assert_eq!(end["reason"], "cleanup_unknown");
}

#[test]
fn h2f1_injected_cleanup_timeout_end_to_end_downgrades_complete_receipt() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    write_tool_plugin(
        &pdir,
        "solo",
        &[("solo.cap", "1.0.0", "solo_tool")],
        &[],
        &["python3", "ok.py"],
        Some(OK_SCRIPT),
    );
    let journal = worktree.join("journal.jsonl");
    let mut rt = Engine::new(cfg(
        worktree,
        pdir,
        journal.clone(),
        vec!["solo".into()],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
    rt.set_cleanup_window_for_test(Duration::from_millis(120));
    rt.set_host_cleanup_fault_for_test("solo", CleanupFault::Hang);

    let receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![MockProvider::text("no edits needed")]),
        &CancellationToken::new(),
    );
    assert!(receipt.cleanup_unknown, "receipt must carry cleanup_unknown");
    assert!(!receipt.cleanup_failed);
    assert_eq!(
        receipt.verdict,
        Verdict::Incomplete,
        "cleanup_unknown must downgrade would-be Complete receipt"
    );

    let entries = journal_entries(&journal);
    let end = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "solo")
        .expect("solo plugin_end");
    assert_eq!(end["payload"]["outcome"], "Unknown");
    assert_eq!(end["payload"]["reason"], "cleanup_unknown");
    assert!(
        entries
            .iter()
            .any(|e| e["payload"]["event"] == "cleanup_unknown"),
        "cleanup_unknown event must be journaled"
    );
}

#[test]
fn h2f1_termination_failure_yields_failed_and_downgrades_complete_receipt() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    write_tool_plugin(
        &pdir,
        "failhost",
        &[("failhost.cap", "1.0.0", "fail_tool")],
        &[],
        &["python3", "ok.py"],
        Some(OK_SCRIPT),
    );
    let loaded = load_plugin("failhost", Some(&pdir), "tool").unwrap();
    let mut direct = PluginToolHost::spawn(&loaded, &[]).unwrap();
    direct.set_cleanup_fault_for_test(Some(CleanupFault::TerminateError));
    let (direct_payloads, direct_outcome) =
        direct.shutdown_with_outcome(Instant::now() + Duration::from_millis(100));
    assert_eq!(direct_outcome, LifecycleOutcome::Failed);
    let direct_end = direct_payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .unwrap();
    assert_eq!(direct_end["outcome"], "Failed");
    assert_eq!(direct_end["reason"], "cleanup_failed");
    drop(direct);

    let journal = worktree.join("journal.jsonl");
    let mut rt = Engine::new(cfg(
        worktree,
        pdir,
        journal.clone(),
        vec!["failhost".into()],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
    rt.set_cleanup_window_for_test(Duration::from_millis(120));
    rt.set_host_cleanup_fault_for_test("failhost", CleanupFault::TerminateError);

    let receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![MockProvider::text("no edits needed")]),
        &CancellationToken::new(),
    );
    assert!(receipt.cleanup_failed, "receipt must carry cleanup_failed");
    assert!(!receipt.cleanup_unknown);
    assert_eq!(
        receipt.verdict,
        Verdict::Incomplete,
        "cleanup_failed must downgrade would-be Complete receipt"
    );

    let entries = journal_entries(&journal);
    let end = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "failhost")
        .expect("failhost plugin_end");
    assert_eq!(end["payload"]["outcome"], "Failed");
    assert_eq!(end["payload"]["reason"], "cleanup_failed");
    assert!(
        entries
            .iter()
            .any(|e| e["payload"]["event"] == "cleanup_failed"),
        "cleanup_failed event must be journaled"
    );
}

#[test]
fn h2f2_drop_bounded_on_unkillable_child() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    write_tool_plugin(
        &pdir,
        "unkillable",
        &[("unk.cap", "1.0.0", "unk_tool")],
        &[],
        &["python3", "ok.py"],
        Some(SHORT_SLEEP_SCRIPT),
    );
    let loaded = load_plugin("unkillable", Some(&pdir), "tool").unwrap();
    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    host.set_cleanup_window_for_test(Duration::from_millis(150));
    host.set_cleanup_fault_for_test(Some(CleanupFault::Hang));

    let t0 = Instant::now();
    drop(host);
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(600),
        "PluginToolHost::drop blocked past bounded window: {:?}",
        elapsed
    );
}

#[test]
fn h2f4_fault_end_reason_preserved_across_shutdown_with_outcome() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    let script = r#"import json, sys, time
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
    elif mode == "slow":
        time.sleep(2.0)
"#;
    write_tool_plugin(
        &pdir,
        "faulty",
        &[("faulty.cap", "1.0.0", "fault_tool")],
        &[],
        &["python3", "ok.py"],
        Some(script),
    );
    let loaded = load_plugin("faulty", Some(&pdir), "tool").unwrap();

    // 1) protocol_error preserved
    let mut h_proto = PluginToolHost::spawn(&loaded, &[]).unwrap();
    let err = h_proto
        .execute("fault_tool", &json!({"mode": "bad_frame"}), 2.0)
        .unwrap_err();
    assert!(err.contains("bad plugin reply"), "{}", err);
    let (payloads, outcome) =
        h_proto.shutdown_with_outcome(Instant::now() + Duration::from_secs(2));
    assert_eq!(outcome, LifecycleOutcome::Closed);
    let end = payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .unwrap();
    assert_eq!(end["reason"], "protocol_error");
    assert_eq!(end["outcome"], "Closed");

    // 2) deadline_exceeded preserved
    let mut h_to = PluginToolHost::spawn(&loaded, &[]).unwrap();
    let err = h_to
        .execute("fault_tool", &json!({"mode": "slow"}), 0.1)
        .unwrap_err();
    assert!(err.contains("timed out"), "{}", err);
    let (payloads, outcome) = h_to.shutdown_with_outcome(Instant::now() + Duration::from_secs(2));
    assert_eq!(outcome, LifecycleOutcome::Closed);
    let end = payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .unwrap();
    assert_eq!(end["reason"], "deadline_exceeded");
    assert_eq!(end["outcome"], "Closed");

    // 3) cancelled preserved
    let mut h_cancel = PluginToolHost::spawn(&loaded, &[]).unwrap();
    let cancel = CancellationToken::new();
    cancel.cancel();
    let err = h_cancel
        .execute_with_cancel("fault_tool", &json!({"mode": "slow"}), 2.0, &cancel)
        .unwrap_err();
    assert_eq!(err, "cancelled");
    let (payloads, outcome) =
        h_cancel.shutdown_with_outcome(Instant::now() + Duration::from_secs(2));
    assert_eq!(outcome, LifecycleOutcome::Closed);
    let end = payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .unwrap();
    assert_eq!(end["reason"], "cancelled");
    assert_eq!(end["outcome"], "Closed");
}

#[test]
fn h2f4_loop_plugin_end_carries_outcome_and_propagates_cleanup_unknown() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    let loop_script_ok = r#"import json, sys
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
sys.stdout.write(json.dumps({"id": 1, "method": "finish.try_complete", "params": {}}) + "\n")
sys.stdout.flush()
_ = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": 2, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
_ = sys.stdin.readline()
_ = sys.stdin.readline()
"#;
    write_loop_plugin(&pdir, "drv_ok", loop_script_ok);
    let mut c_ok = cfg(worktree.clone(), pdir.clone(), worktree.join("j_ok.jsonl"), vec![]);
    c_ok.loop_kind = vb_agent::LoopKind::Plugin("drv_ok".into());
    let mut rt_ok = Engine::new(c_ok);
    let r_ok = rt_ok.run(&contract(), &MockProvider::new(vec![]), &CancellationToken::new());
    assert_eq!(r_ok.verdict, Verdict::Complete);
    assert!(!r_ok.cleanup_unknown);
    let entries_ok = journal_entries(&worktree.join("j_ok.jsonl"));
    let end_ok = entries_ok
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "drv_ok")
        .expect("loop plugin_end");
    assert_eq!(end_ok["payload"]["outcome"], "Closed");

    let loop_script_hang = r#"import json, sys
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
sys.stdout.write(json.dumps({"id": 1, "method": "finish.try_complete", "params": {}}) + "\n")
sys.stdout.flush()
_ = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": 2, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
_ = sys.stdin.readline()
_ = sys.stdin.readline()
"#;
    write_loop_plugin(&pdir, "drv_hang", loop_script_hang);
    let j_hang = worktree.join("j_hang.jsonl");
    let mut c_hang = cfg(worktree.clone(), pdir, j_hang.clone(), vec![]);
    c_hang.loop_kind = vb_agent::LoopKind::Plugin("drv_hang".into());
    let mut rt_hang = Engine::new(c_hang);
    rt_hang.set_cleanup_window_for_test(Duration::from_millis(120));
    rt_hang.set_loop_cleanup_fault_for_test(CleanupFault::Hang);
    let r_hang = rt_hang.run(&contract(), &MockProvider::new(vec![]), &CancellationToken::new());
    assert!(r_hang.cleanup_unknown);
    assert_eq!(r_hang.verdict, Verdict::Incomplete);
    let entries_hang = journal_entries(&j_hang);
    let end_hang = entries_hang
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "drv_hang")
        .expect("loop plugin_end");
    assert_eq!(end_hang["payload"]["outcome"], "Unknown");
    assert_eq!(end_hang["payload"]["reason"], "cleanup_unknown");
}

#[test]
fn h2f5_self_dependency_cycle_refused_before_spawn() {
    let loads = vec![manifest(
        "selfp",
        &[("selfp.cap", "1.0.0", "self_tool")],
        &[("selfp.cap", "*")],
    )];
    let err = spawn_order(&loads).expect_err("self-dependency cycle must be refused");
    assert!(err.contains("cycle"), "unexpected error: {}", err);

    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    write_tool_plugin(
        &pdir,
        "selfp",
        &[("selfp.cap", "1.0.0", "self_tool")],
        &[("selfp.cap", "*")],
        &["python3", "ok.py"],
        Some(OK_SCRIPT),
    );
    let journal = worktree.join("journal.jsonl");
    let rt = Engine::new(cfg(
        worktree,
        pdir,
        journal.clone(),
        vec!["selfp".into()],
    ));
    let startup_err = rt.startup_error().expect("self-cycle must refuse startup");
    assert!(startup_err.contains("cycle"), "unexpected error: {}", startup_err);
    let text = fs::read_to_string(&journal).unwrap();
    assert!(
        !text.contains("plugin_spawned"),
        "no subprocess spawn allowed on self-cycle: {}",
        text
    );
}

#[test]
fn h2f6_cli_mid_plan_startup_refusal_journals_startup_refused_with_rollback_outcome() {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_vb-agent"));

    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    write_tool_plugin(
        &pdir,
        "good",
        &[("good.cap", "1.0.0", "good_tool")],
        &[],
        &["python3", "ok.py"],
        Some(OK_SCRIPT),
    );
    write_tool_plugin(
        &pdir,
        "bad",
        &[("bad.cap", "1.0.0", "bad_tool")],
        &[],
        &["python3", "missing.py"],
        None,
    );
    let manifest_path = d.path().join("contract.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&contract()).unwrap(),
    )
    .unwrap();

    let out = Command::new(&bin)
        .args([
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--plugin-dir",
            pdir.to_str().unwrap(),
            "--tool-plugin",
            "good",
            "--tool-plugin",
            "bad",
        ])
        .output()
        .expect("run vb-agent");

    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("tool plugin startup refused"),
        "stderr: {}",
        stderr
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    let journal_path = stdout
        .lines()
        .find_map(|l| l.strip_prefix("journal: "))
        .expect("journal line in CLI stdout");
    assert!(
        !worktree.join("journal.jsonl").exists(),
        "run journal must not be created inside worktree"
    );

    let entries = journal_entries(std::path::Path::new(journal_path));
    assert!(entries
        .iter()
        .any(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "good"));
    assert!(entries
        .iter()
        .any(|e| e["payload"]["event"] == "plugin_rollback"));
    let refused = entries
        .iter()
        .find(|e| e["payload"]["event"] == "startup_refused")
        .expect("CLI path must emit startup_refused");
    assert_eq!(
        refused["payload"]["rollback_outcome"]["outcomes"][0]["plugin_id"],
        "good"
    );
    assert_eq!(
        refused["payload"]["rollback_outcome"]["outcomes"][0]["outcome"],
        "Closed"
    );
}

#[test]
fn h2f8_partial_rollback_reverse_order_and_slow_spawn_and_no_starvation() {
    // 1) Multi-host partial rollback reverse order + slow spawn > cleanup_window
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    // Use the C4 production budget (DEFAULT_CLEANUP_WINDOW = 5s) rather than a
    // sub-second per-host slice below Windows native taskkill/reap latency.
    // Measure p1's pre-ready init delay inside p1 so it excludes rollback time,
    // and keep p1 alive on stdin so it must be torn down by rollback.
    let cleanup_window = vb_agent::plugin::DEFAULT_CLEANUP_WINDOW;
    let half_window_ms = (cleanup_window / 2).as_millis() as u64;
    let slow_init_script = format!(
        r#"import json, sys, time
from pathlib import Path
init = json.loads(sys.stdin.readline())
started = time.monotonic_ns()
while True:
    elapsed = time.monotonic_ns() - started
    if elapsed > {cleanup_ns}:
        break
    time.sleep(({cleanup_ns} + 1 - elapsed) / 1_000_000_000)
Path("init-elapsed-ns").write_text(str(elapsed), encoding="ascii")
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
for _ in sys.stdin:
    pass
"#,
        cleanup_ns = cleanup_window.as_nanos(),
    );
    write_tool_plugin(
        &pdir,
        "p1",
        &[("p1.cap", "1.0.0", "t1")],
        &[],
        &["python3", "ok.py"],
        Some(&slow_init_script),
    );
    write_tool_plugin(
        &pdir,
        "p2",
        &[("p2.cap", "1.0.0", "t2")],
        &[],
        &["python3", "ok.py"],
        Some(OK_SCRIPT),
    );
    write_tool_plugin(
        &pdir,
        "p3",
        &[("p3.cap", "1.0.0", "t3")],
        &[],
        &["python3", "missing.py"],
        None,
    );
    let j_rb = worktree.join("j_rb.jsonl");
    let mut rt_rb = Engine::new(cfg(
        worktree.clone(),
        pdir.clone(),
        j_rb.clone(),
        vec!["p1".into(), "p2".into(), "p3".into()],
    ));
    assert!(rt_rb.startup_error().is_some());
    let init_elapsed_ns: u128 = fs::read_to_string(pdir.join("p1").join("init-elapsed-ns"))
        .expect("p1 must publish its measured pre-ready init delay")
        .parse()
        .expect("p1 init delay must be a nanosecond count");
    assert!(
        init_elapsed_ns > cleanup_window.as_nanos(),
        "pre-ready slow-spawn stimulus must exceed cleanup_window: {} <= {}",
        init_elapsed_ns,
        cleanup_window.as_nanos()
    );
    let entries = journal_entries(&j_rb);
    assert!(
        entries.iter().any(|e| {
            e["payload"]["event"] == "plugin_load_error" && e["payload"]["plugin_id"] == "p3"
        }),
        "p3 spawn failure must be journaled before rollback"
    );
    let rb_ends: Vec<&Value> = entries
        .iter()
        .filter(|e| e["payload"]["event"] == "plugin_end")
        .collect();
    let end_order: Vec<&str> = rb_ends
        .iter()
        .map(|e| e["payload"]["plugin_id"].as_str().unwrap())
        .collect();
    assert_eq!(end_order, vec!["p2", "p1"], "reverse rollback order");
    for e in &rb_ends {
        assert_eq!(
            e["payload"]["outcome"], "Closed",
            "slow spawn must not expire rollback window: {}",
            e
        );
        assert_eq!(
            e["payload"]["reaped"], true,
            "rollback must reap child: {}",
            e
        );
        #[cfg(windows)]
        {
            assert_eq!(
                e["payload"]["settlement"]["outcome"], "settled",
                "Windows rollback must observe Job settlement: {}",
                e
            );
            assert_eq!(e["payload"]["settlement"]["observed_active_processes"], 0);
        }
    }
    let rb_p2_window_ms = rb_ends[0]["payload"]["settlement"]["window_ms"]
        .as_u64()
        .expect("p2 settlement window_ms");
    assert!(
        rb_p2_window_ms <= half_window_ms,
        "first rollback host p2 must be bounded by its half-window slice ({}ms > {}ms)",
        rb_p2_window_ms,
        half_window_ms
    );
    let _ = rt_rb.run(&contract(), &MockProvider::new(vec![]), &CancellationToken::new());
    let entries = journal_entries(&j_rb);
    let refused = entries
        .iter()
        .find(|e| e["payload"]["event"] == "startup_refused")
        .expect("startup_refused");
    assert_eq!(refused["payload"]["rollback_outcome"]["outcomes"][0]["plugin_id"], "p2");
    assert_eq!(refused["payload"]["rollback_outcome"]["outcomes"][1]["plugin_id"], "p1");
    assert_eq!(refused["payload"]["rollback_outcome"]["unknown"], false);
    assert_eq!(refused["payload"]["rollback_outcome"]["failed"], false);
    drop(rt_rb);

    // 2a) No-starvation during normal teardown: p2 hangs, p1 must still close cleanly
    //     and a would-be Complete receipt must downgrade to Incomplete.
    //     Slow init belongs only to Part 1; both teardown hosts wait on stdin.
    fs::write(pdir.join("p1").join("ok.py"), OK_SCRIPT).unwrap();
    let j_ns = worktree.join("j_ns.jsonl");
    let mut rt_ns = Engine::new(cfg(
        worktree.clone(),
        pdir.clone(),
        j_ns.clone(),
        vec!["p1".into(), "p2".into()],
    ));
    assert!(rt_ns.startup_error().is_none(), "{:?}", rt_ns.startup_error());
    rt_ns.set_host_cleanup_fault_for_test("p2", CleanupFault::Hang);

    let receipt = rt_ns.run(
        &contract(),
        &MockProvider::new(vec![MockProvider::text("done")]),
        &CancellationToken::new(),
    );

    assert!(receipt.cleanup_unknown);
    assert!(!receipt.cleanup_failed);
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let entries_ns = journal_entries(&j_ns);
    let ends: Vec<&Value> = entries_ns
        .iter()
        .filter(|e| e["payload"]["event"] == "plugin_end")
        .collect();
    let [end_p2, end_p1] = ends.as_slice() else {
        panic!("expected exactly two teardown events: {ends:?}");
    };
    assert_eq!(end_p2["payload"]["plugin_id"], "p2");
    assert_eq!(end_p1["payload"]["plugin_id"], "p1");
    assert_eq!(end_p2["payload"]["outcome"], "Unknown");
    assert_eq!(end_p2["payload"]["reason"], "cleanup_unknown");
    assert_eq!(end_p2["payload"]["settlement"]["window_ms"], 0);
    assert_eq!(end_p1["payload"]["outcome"], "Closed", "p2 must not starve p1");
    assert_eq!(end_p1["payload"]["reaped"], true);
    let p1_window_ms = end_p1["payload"]["settlement"]["window_ms"]
        .as_u64()
        .expect("p1 settlement window_ms");
    assert!(
        p1_window_ms <= half_window_ms,
        "p1 must share the remaining common cleanup deadline after p2 hung ({}ms > {}ms)",
        p1_window_ms,
        half_window_ms
    );
    #[cfg(windows)]
    {
        assert_eq!(end_p1["payload"]["settlement"]["outcome"], "settled");
        assert_eq!(end_p1["payload"]["settlement"]["observed_active_processes"], 0);
    }
    let drop_ns_t0 = Instant::now();
    drop(rt_ns);
    let drop_ns_elapsed = drop_ns_t0.elapsed();
    assert!(
        drop_ns_elapsed < Duration::from_millis(500),
        "Drop after teardown must not allocate a fresh cleanup window: {:?}",
        drop_ns_elapsed
    );

    // 2b) Teardown wall-clock budget check isolated from git snapshot/verify
    //     overhead: prepare() refuses before any git subprocess when
    //     verification is absent, then invokes shutdown_plugin_tools() directly
    //     under DEFAULT_CLEANUP_WINDOW (5s).
    let j_bd = worktree.join("j_bd.jsonl");
    let mut rt_bd = Engine::new(cfg(
        worktree,
        pdir,
        j_bd.clone(),
        vec!["p1".into(), "p2".into()],
    ));
    assert!(rt_bd.startup_error().is_none(), "{:?}", rt_bd.startup_error());
    rt_bd.set_host_cleanup_fault_for_test("p2", CleanupFault::Hang);

    let mut no_verify = contract();
    no_verify.verification = None;
    let td_t0 = Instant::now();
    let receipt_bd = rt_bd.run(&no_verify, &MockProvider::new(vec![]), &CancellationToken::new());
    let teardown_elapsed = td_t0.elapsed();

    assert!(receipt_bd.cleanup_unknown);
    assert!(!receipt_bd.cleanup_failed);
    assert_eq!(receipt_bd.verdict, Verdict::Incomplete);
    let entries_bd = journal_entries(&j_bd);
    assert!(
        entries_bd
            .iter()
            .any(|e| e["payload"]["event"] == "contract_error"),
        "Part 2b must take the zero-git prepare() refusal path before shutdown_plugin_tools()"
    );
    let ends_bd: Vec<&Value> = entries_bd
        .iter()
        .filter(|e| e["payload"]["event"] == "plugin_end")
        .collect();
    let [bd_p2, bd_p1] = ends_bd.as_slice() else {
        panic!("expected exactly two teardown events: {ends_bd:?}");
    };
    assert_eq!(bd_p2["payload"]["plugin_id"], "p2");
    assert_eq!(bd_p1["payload"]["plugin_id"], "p1");
    assert_eq!(bd_p2["payload"]["outcome"], "Unknown");
    assert_eq!(bd_p2["payload"]["reason"], "cleanup_unknown");
    assert_eq!(bd_p2["payload"]["settlement"]["window_ms"], 0);
    assert_eq!(bd_p1["payload"]["outcome"], "Closed", "p2 must not starve p1");
    assert_eq!(bd_p1["payload"]["reaped"], true);
    let bd_p1_window_ms = bd_p1["payload"]["settlement"]["window_ms"]
        .as_u64()
        .expect("p1 settlement window_ms");
    assert!(
        bd_p1_window_ms <= half_window_ms,
        "p1 must share the remaining common cleanup deadline ({}ms > {}ms)",
        bd_p1_window_ms,
        half_window_ms
    );
    #[cfg(windows)]
    {
        assert_eq!(bd_p1["payload"]["settlement"]["outcome"], "settled");
        assert_eq!(bd_p1["payload"]["settlement"]["observed_active_processes"], 0);
    }
    assert!(
        teardown_elapsed >= (cleanup_window / 2) - Duration::from_millis(100),
        "p2 Hang must exercise its fair half-window slice before timing out: {:?}",
        teardown_elapsed
    );
    assert!(
        teardown_elapsed < cleanup_window,
        "teardown took too long: {:?} (budget {:?})",
        teardown_elapsed,
        cleanup_window
    );
    let drop_bd_t0 = Instant::now();
    drop(rt_bd);
    let drop_bd_elapsed = drop_bd_t0.elapsed();
    assert!(
        drop_bd_elapsed < Duration::from_millis(500),
        "Drop after teardown must not allocate a fresh cleanup window: {:?}",
        drop_bd_elapsed
    );
}

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    use std::ffi::c_void;
    extern "system" {
        fn OpenProcess(dw: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetExitCodeProcess(h: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }
    unsafe {
        let h = OpenProcess(0x1000, 0, pid);
        if h.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code) != 0;
        CloseHandle(h);
        ok && code == 259
    }
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

fn force_kill_pid(pid: u32) {
    #[cfg(windows)]
    {
        let _ = Command::new("C:\\Windows\\System32\\taskkill.exe")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .output();
    }
    #[cfg(unix)]
    {
        unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    }
}

struct PidCleanupGuard(Option<u32>);
impl Drop for PidCleanupGuard {
    fn drop(&mut self) {
        if let Some(pid) = self.0.take() {
            if process_alive(pid) {
                force_kill_pid(pid);
            }
        }
    }
}

fn wait_for_pid_file(path: &Path) -> u32 {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(s) = fs::read_to_string(path) {
            if let Ok(p) = s.trim().parse::<u32>() {
                return p;
            }
        }
        assert!(Instant::now() < deadline, "pid file never appeared: {:?}", path);
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn pid_ignoring_stdin_script(pid_file: &Path) -> String {
    format!(
        "import json, os, sys, time\n\
open(r'{}', 'w').write(str(os.getpid()))\n\
init = json.loads(sys.stdin.readline())\n\
sys.stdout.write(json.dumps({{\"id\": init.get(\"id\", 0), \"ok\": True, \"result\": {{\"ready\": True}}}}) + \"\\n\")\n\
sys.stdout.flush()\n\
while True:\n    time.sleep(1.0)\n",
        pid_file.display()
    )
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

#[test]
fn t_c4_01_late_exiting_child_observed_after_expired_deadline_is_not_closed() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    let script = r#"import json, sys, time
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
time.sleep(0.05)
sys.exit(0)
"#;
    write_tool_plugin(
        &pdir,
        "early_exit",
        &[("ee.cap", "1.0.0", "ee_tool")],
        &[],
        &["python3", "ok.py"],
        Some(script),
    );
    let loaded = load_plugin("early_exit", Some(&pdir), "tool").unwrap();
    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    // Wait until the child has already exited on its own, then pass an already-expired deadline.
    std::thread::sleep(Duration::from_millis(200));

    let (payloads, outcome) =
        host.shutdown_with_outcome(Instant::now() - Duration::from_millis(20));
    assert_eq!(
        outcome,
        LifecycleOutcome::Unknown,
        "child observed only after expired deadline must not report Closed"
    );
    let end = payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .expect("plugin_end");
    assert_eq!(end["outcome"], "Unknown");
    assert_eq!(end["reason"], "cleanup_unknown");
    assert_eq!(end["reaped"], true, "observed process state preserved separately");
    assert_eq!(end["exit_code"], 0, "observed exit code preserved separately");
}

#[cfg(windows)]
#[test]
fn t_c4_02_windows_nonzero_taskkill_followed_by_fallback_reap_yields_failed() {
    let d = TempDir::new().unwrap();
    let shim_dir = d.path().join("shim");
    fs::create_dir_all(&shim_dir).unwrap();
    let shim_exe = compile_rust_exe(&shim_dir, "taskkill", "fn main() { std::process::exit(42); }");

    let pdir = d.path().join("plugins");
    let pid_file = d.path().join("plugin.pid");
    let script = pid_ignoring_stdin_script(&pid_file);
    write_tool_plugin(
        &pdir,
        "tk_fail",
        &[("tk.cap", "1.0.0", "tk_tool")],
        &[],
        &["python3", "ok.py"],
        Some(&script),
    );
    let loaded = load_plugin("tk_fail", Some(&pdir), "tool").unwrap();

    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    host.set_taskkill_program_for_test(shim_exe);
    let pid = wait_for_pid_file(&pid_file);
    let _pid_guard = PidCleanupGuard(Some(pid));
    assert!(process_alive(pid), "plugin must be alive before shutdown");

    let (payloads, outcome) =
        host.shutdown_with_outcome(Instant::now() + Duration::from_secs(3));
    assert_eq!(
        outcome,
        LifecycleOutcome::Failed,
        "nonzero taskkill error must yield Failed even when fallback reaps"
    );
    let end = payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .expect("plugin_end");
    assert_eq!(end["outcome"], "Failed");
    assert_eq!(end["reason"], "cleanup_failed");
    assert_eq!(
        end["reaped"], true,
        "fallback reap observed state must be preserved separately: {}",
        end
    );
    assert!(
        end["cleanup_error"]
            .as_str()
            .unwrap_or("")
            .contains("taskkill exited"),
        "cleanup_error must be preserved: {}",
        end
    );
    assert!(!process_alive(pid), "fallback must have killed the child");
}

#[cfg(windows)]
#[test]
fn t_c4_03_04_windows_taskkill_timeout_honors_hard_deadline_kills_child_and_no_fresh_drop_budget() {
    let d = TempDir::new().unwrap();
    let shim_dir = d.path().join("shim");
    fs::create_dir_all(&shim_dir).unwrap();
    let shim_exe = compile_rust_exe(
        &shim_dir,
        "taskkill",
        "fn main() { std::thread::sleep(std::time::Duration::from_secs(2)); }",
    );

    let pdir = d.path().join("plugins");
    let pid_file = d.path().join("plugin.pid");
    let script = pid_ignoring_stdin_script(&pid_file);
    write_tool_plugin(
        &pdir,
        "tk_slow",
        &[("tks.cap", "1.0.0", "tks_tool")],
        &[],
        &["python3", "ok.py"],
        Some(&script),
    );
    let loaded = load_plugin("tk_slow", Some(&pdir), "tool").unwrap();

    let mut host = PluginToolHost::spawn(&loaded, &[]).unwrap();
    host.set_taskkill_program_for_test(shim_exe);
    let pid = wait_for_pid_file(&pid_file);
    let _pid_guard = PidCleanupGuard(Some(pid));
    assert!(process_alive(pid));

    let t0 = Instant::now();
    let (_payloads, outcome) =
        host.shutdown_with_outcome(Instant::now() + Duration::from_millis(80));
    let shutdown_elapsed = t0.elapsed();

    assert_eq!(outcome, LifecycleOutcome::Unknown);
    assert!(
        shutdown_elapsed < Duration::from_millis(160),
        "taskkill timeout must not add extra post-deadline grace (took {:?})",
        shutdown_elapsed
    );

    // T-C4-04: even when taskkill timed out, direct kill fallback must not abandon a killable child.
    let wait_dead = Instant::now() + Duration::from_millis(300);
    while Instant::now() < wait_dead && process_alive(pid) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !process_alive(pid),
        "killable child survived taskkill timeout"
    );

    // T-C4-03: Drop on an already-ended host must use the already-expired deadline, not a fresh budget.
    let td = Instant::now();
    drop(host);
    let drop_elapsed = td.elapsed();
    assert!(
        drop_elapsed < Duration::from_millis(50),
        "Drop must not add a fresh cleanup budget after shutdown timeout (took {:?})",
        drop_elapsed
    );
}

#[test]
fn t_c4_05_loop_init_write_failure_emits_terminal_plugin_end_and_outcome() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);

    // Loop plugin immediately closes stdin and exits before reading the 1 MiB init payload.
    let loop_closed = "import sys\nsys.stdin.close()\nsys.exit(0)\n";
    write_loop_plugin(&pdir, "init_fail_ok", loop_closed);

    let mut c = contract();
    c.goal = "x".repeat(1024 * 1024);

    let j1 = worktree.join("j_init_fail.jsonl");
    let mut cfg1 = cfg(worktree.clone(), pdir.clone(), j1.clone(), vec![]);
    cfg1.loop_kind = vb_agent::LoopKind::Plugin("init_fail_ok".into());
    let mut rt1 = Engine::new(cfg1);
    let r1 = rt1.run(&c, &MockProvider::new(vec![]), &CancellationToken::new());
    assert_eq!(r1.verdict, Verdict::Incomplete);
    let entries1 = journal_entries(&j1);
    assert!(
        entries1
            .iter()
            .any(|e| e["payload"]["event"] == "plugin_protocol_error"),
        "expected plugin_protocol_error"
    );
    let end1 = entries1
        .iter()
        .find(|e| {
            e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "init_fail_ok"
        })
        .expect("init-write failure must still emit loop plugin_end");
    assert_eq!(end1["payload"]["reason"], "protocol_error");
    assert!(
        end1["payload"]["outcome"].is_string(),
        "plugin_end must carry outcome: {}",
        end1
    );

    // Loop plugin closes OS fd 0 (broken pipe on init write) and stays alive, with cleanup timeout injected.
    let loop_alive = "import os, time\nos.close(0)\ntime.sleep(5.0)\n";
    write_loop_plugin(&pdir, "init_fail_hang", loop_alive);
    let j2 = worktree.join("j_init_hang.jsonl");
    let mut cfg2 = cfg(worktree, pdir, j2.clone(), vec![]);
    cfg2.loop_kind = vb_agent::LoopKind::Plugin("init_fail_hang".into());
    let mut rt2 = Engine::new(cfg2);
    rt2.set_cleanup_window_for_test(Duration::from_millis(100));
    rt2.set_loop_cleanup_fault_for_test(CleanupFault::Hang);
    let r2 = rt2.run(&c, &MockProvider::new(vec![]), &CancellationToken::new());
    let entries2 = journal_entries(&j2);
    assert_eq!(r2.verdict, Verdict::Incomplete);
    assert!(
        r2.cleanup_unknown,
        "init-write failure teardown Unknown must propagate to receipt; journal={:?}",
        entries2
    );
    let end2 = entries2
        .iter()
        .find(|e| {
            e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "init_fail_hang"
        })
        .expect("loop plugin_end");
    assert_eq!(end2["payload"]["outcome"], "Unknown");
    assert_eq!(end2["payload"]["reason"], "cleanup_unknown");
    assert!(entries2
        .iter()
        .any(|e| e["payload"]["event"] == "cleanup_unknown"));
}

#[test]
fn t_c4_06_native_cleanup_and_drop_fail_under_noop_mutants() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");

    // 1) Native shutdown_with_outcome (no fault injection) must actually kill a stdin-ignoring process BEFORE Drop.
    let pid_file_1 = d.path().join("p1.pid");
    write_tool_plugin(
        &pdir,
        "native_sd",
        &[("nsd.cap", "1.0.0", "nsd_tool")],
        &[],
        &["python3", "ok.py"],
        Some(&pid_ignoring_stdin_script(&pid_file_1)),
    );
    let loaded1 = load_plugin("native_sd", Some(&pdir), "tool").unwrap();
    let mut host1 = PluginToolHost::spawn(&loaded1, &[]).unwrap();
    let pid1 = wait_for_pid_file(&pid_file_1);
    let _g1 = PidCleanupGuard(Some(pid1));
    assert!(process_alive(pid1));

    let (payloads1, outcome1) =
        host1.shutdown_with_outcome(Instant::now() + Duration::from_secs(3));
    assert_eq!(outcome1, LifecycleOutcome::Closed);
    let end1 = payloads1
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .map(|(_, p)| p)
        .unwrap();
    assert_eq!(end1["reaped"], true);
    assert!(
        !process_alive(pid1),
        "native shutdown_with_outcome must kill the real OS process before Drop"
    );
    drop(host1);

    // 2) Drop without prior shutdown must run its own bounded cleanup path.
    //    On Windows the TreeGuard Job Object has KILL_ON_JOB_CLOSE, so the
    //    child's final death alone cannot distinguish an active Drop from
    //    automatic handle closure. A taskkill shim records its invocation and
    //    exits 0 without killing: the marker witnesses that Drop ran the
    //    termination path, and the later death confirms the child was reaped.
    //    A no-op Drop never invokes the shim, so the marker stays absent.
    let pid_file_2 = d.path().join("p2.pid");
    write_tool_plugin(
        &pdir,
        "native_drop",
        &[("nd.cap", "1.0.0", "nd_tool")],
        &[],
        &["python3", "ok.py"],
        Some(&pid_ignoring_stdin_script(&pid_file_2)),
    );
    let loaded2 = load_plugin("native_drop", Some(&pdir), "tool").unwrap();
    let mut host2 = PluginToolHost::spawn(&loaded2, &[]).unwrap();
    #[cfg(windows)]
    let marker_2 = {
        let marker = d.path().join("p2.taskkill");
        let shim_dir = d.path().join("shim2");
        fs::create_dir_all(&shim_dir).unwrap();
        let body = format!(
            "fn main() {{ let _ = std::fs::write(r\"{}\", b\"invoked\"); }}",
            marker.display()
        );
        let shim_exe = compile_rust_exe(&shim_dir, "taskkill", &body);
        host2.set_taskkill_program_for_test(shim_exe);
        marker
    };
    #[cfg(not(windows))]
    let _ = &mut host2;
    let pid2 = wait_for_pid_file(&pid_file_2);
    let _g2 = PidCleanupGuard(Some(pid2));
    assert!(process_alive(pid2));

    drop(host2);
    #[cfg(windows)]
    assert!(
        marker_2.exists(),
        "PluginToolHost::drop must run the bounded cleanup termination path, not rely on Job Object handle closure"
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline && process_alive(pid2) {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        !process_alive(pid2),
        "PluginToolHost::drop must kill the real OS process"
    );

    // 3) Pristine no-fault Runtime::run end-to-end control: Complete receipt + process killed.
    let worktree = d.path().join("wt");
    init_git_repo(&worktree);
    let pid_file_3 = d.path().join("p3.pid");
    write_tool_plugin(
        &pdir,
        "native_e2e",
        &[("ne.cap", "1.0.0", "ne_tool")],
        &[],
        &["python3", "ok.py"],
        Some(&pid_ignoring_stdin_script(&pid_file_3)),
    );
    let journal = worktree.join("journal.jsonl");
    let mut rt = Engine::new(cfg(
        worktree,
        pdir,
        journal.clone(),
        vec!["native_e2e".into()],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
    let pid3 = wait_for_pid_file(&pid_file_3);
    let _g3 = PidCleanupGuard(Some(pid3));
    assert!(process_alive(pid3));

    let receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![MockProvider::text("no edits needed")]),
        &CancellationToken::new(),
    );
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert!(!receipt.cleanup_unknown);
    assert!(!receipt.cleanup_failed);
    assert!(!process_alive(pid3));
    let entries = journal_entries(&journal);
    let end3 = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == "native_e2e")
        .unwrap();
    assert_eq!(end3["payload"]["outcome"], "Closed");
    assert_eq!(end3["payload"]["reaped"], true);
}
