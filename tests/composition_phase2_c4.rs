//! Phase 2 — C4 dependency-aware lifecycle: deterministic dependency-ordered
//! spawn, cycle refusal before spawn, reverse-order bounded rollback with a
//! common cleanup deadline, terminal `plugin_end` outcomes, and rollback
//! evidence on the startup-refused path.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::broker::{spawn_order, CapabilityDecl, DependencyDecl};
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::plugin::{LoadedPlugin, PluginEntry, PluginManifest, PluginToolDecl};
use vb_agent::policy::default_policy;
use vb_agent::provider::MockProvider;
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::{CancellationToken, TaskContract, Verdict};

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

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
        "task_id": "phase2-c4",
        "goal": "exercise dependency-aware lifecycle",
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

fn cfg(worktree: PathBuf, pdir: PathBuf, journal: PathBuf, tool_plugins: Vec<String>) -> EngineConfig {
    EngineConfig {
        model_id: "mock".into(),
        worktree,
        index_path: journal.parent().unwrap().join("idx"),
        journal_path: journal,
        policy: default_policy(),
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

fn journal_entries(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn c4_spawn_order_puts_providers_before_dependents() {
    // Declaration order is [report, calc]; report depends on math.add (calc).
    let loads = vec![
        manifest("report", &[("report.compose", "0.3.0", "compose")], &[("math.add", ">=1.0.0")]),
        manifest("calc", &[("math.add", "1.2.0", "add")], &[]),
    ];
    let order = spawn_order(&loads).unwrap();
    let ids: Vec<&str> = order.iter().map(|&i| loads[i].manifest.id.as_str()).collect();
    assert_eq!(ids, vec!["calc", "report"], "provider spawns before dependent");
}

#[test]
fn c4_spawn_order_is_stable_for_independent_plugins() {
    let loads = vec![
        manifest("a", &[("a.cap", "1.0.0", "a")], &[]),
        manifest("b", &[("b.cap", "1.0.0", "b")], &[]),
        manifest("c", &[("c.cap", "1.0.0", "c")], &[]),
    ];
    let order = spawn_order(&loads).unwrap();
    let ids: Vec<&str> = order.iter().map(|&i| loads[i].manifest.id.as_str()).collect();
    assert_eq!(ids, vec!["a", "b", "c"], "declaration order is the tie-break");
}

#[test]
fn c4_spawn_order_detects_cycles() {
    let loads = vec![
        manifest("a", &[("a.cap", "1.0.0", "a")], &[("b.cap", "*")]),
        manifest("b", &[("b.cap", "1.0.0", "b")], &[("a.cap", "*")]),
    ];
    let err = spawn_order(&loads).expect_err("cycle must be refused");
    assert!(err.contains("cycle"), "unexpected error: {}", err);
}

#[test]
fn c4_runtime_spawns_in_dependency_order() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    fs::create_dir_all(pdir.join("calc")).unwrap();
    fs::create_dir_all(pdir.join("report")).unwrap();
    fs::copy(plugins_dir().join("calc/plugin.json"), pdir.join("calc/plugin.json")).unwrap();
    fs::copy(plugins_dir().join("calc/calc.py"), pdir.join("calc/calc.py")).unwrap();
    fs::copy(plugins_dir().join("report/plugin.json"), pdir.join("report/plugin.json")).unwrap();
    fs::copy(plugins_dir().join("report/report.py"), pdir.join("report/report.py")).unwrap();
    let journal = worktree.join("journal.jsonl");
    // Declare the dependent first; the plan must still spawn the provider first.
    let rt = Engine::new(cfg(
        worktree,
        pdir,
        journal.clone(),
        vec!["report".into(), "calc".into()],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
    let entries = journal_entries(&journal);
    let spawned: Vec<String> = entries
        .iter()
        .filter(|e| e["payload"]["event"] == "plugin_spawned")
        .map(|e| e["payload"]["plugin_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(spawned, vec!["calc", "report"], "dependency-ordered spawn");
}

#[test]
fn c4_dependency_cycle_fails_before_any_spawn() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    write_tool_plugin(
        &pdir,
        "cyc_a",
        &[("cyc.a", "1.0.0", "a")],
        &[("cyc.b", "*")],
        &["python3", "ok.py"],
        Some(OK_SCRIPT),
    );
    write_tool_plugin(
        &pdir,
        "cyc_b",
        &[("cyc.b", "1.0.0", "b")],
        &[("cyc.a", "*")],
        &["python3", "ok.py"],
        Some(OK_SCRIPT),
    );
    let journal = worktree.join("journal.jsonl");
    let rt = Engine::new(cfg(
        worktree,
        pdir,
        journal.clone(),
        vec!["cyc_a".into(), "cyc_b".into()],
    ));
    let err = rt.startup_error().expect("cycle must refuse startup");
    assert!(err.contains("cycle"), "unexpected error: {}", err);
    let text = fs::read_to_string(&journal).unwrap();
    assert!(!text.contains("plugin_spawned"), "no spawn before cycle refusal");
}

#[test]
fn c4_mid_plan_spawn_failure_rolls_back_in_reverse_order() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    write_tool_plugin(
        &pdir,
        "good",
        &[("good.cap", "1.0.0", "good")],
        &[],
        &["python3", "ok.py"],
        Some(OK_SCRIPT),
    );
    // Exit without replying, but only after reading the complete init frame.
    // A missing script can close stdin before the host writes, racing EOF
    // against a broken pipe. Keep the frame as a witness of the failure phase.
    write_tool_plugin(
        &pdir,
        "bad",
        &[("bad.cap", "1.0.0", "bad")],
        &[],
        &["python3", "-c", "import sys, pathlib; pathlib.Path('init.json').write_bytes(sys.stdin.buffer.readline())"],
        None,
    );
    let journal = worktree.join("journal.jsonl");
    let init_path = pdir.join("bad/init.json");
    let mut rt = Engine::new(cfg(
        worktree,
        pdir,
        journal.clone(),
        vec!["good".into(), "bad".into()],
    ));
    let err = rt.startup_error().expect("spawn failure must refuse startup");
    assert!(
        err.contains("exited without responding"),
        "unexpected error: {}",
        err
    );
    let frame = fs::read(init_path).expect("bad plugin must consume init before exiting");
    let init: Value = serde_json::from_slice(&frame).unwrap();
    assert_eq!(init["method"], "init");
    assert_eq!(init["params"]["plugin"]["id"], "bad");

    let entries = journal_entries(&journal);
    // The already-spawned `good` host is torn down and its outcome recorded.
    let ends: Vec<&Value> = entries
        .iter()
        .filter(|e| e["payload"]["event"] == "plugin_end")
        .collect();
    assert_eq!(ends.len(), 1, "one rollback plugin_end");
    assert_eq!(ends[0]["payload"]["plugin_id"], "good");
    assert_eq!(ends[0]["payload"]["outcome"], "Closed");
    let rollback = entries
        .iter()
        .find(|e| e["payload"]["event"] == "plugin_rollback")
        .expect("plugin_rollback event");
    assert_eq!(rollback["payload"]["rollback"]["unknown"], false);
    assert_eq!(rollback["payload"]["rollback"]["outcomes"][0]["plugin_id"], "good");

    // C4-R4.5: the startup-refused path surfaces the rollback outcome.
    let receipt = rt.run(&contract(), &MockProvider::new(vec![]), &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let entries = journal_entries(&journal);
    let refused = entries
        .iter()
        .find(|e| e["payload"]["event"] == "startup_refused")
        .expect("startup_refused event");
    assert!(
        refused["payload"]["rollback_outcome"].is_object(),
        "startup_refused must carry rollback_outcome: {:?}",
        refused["payload"]
    );
}

#[test]
fn c4_receipt_carries_no_cleanup_unknown_on_clean_shutdown() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    write_tool_plugin(
        &pdir,
        "solo",
        &[("solo.cap", "1.0.0", "solo")],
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
    // Drive a run so the normal teardown path journals plugin_end.
    let _ = rt.run(&contract(), &MockProvider::new(vec![]), &CancellationToken::new());
    let text = fs::read_to_string(&journal).unwrap();
    assert!(text.contains("\"outcome\":\"Closed\""), "clean teardown outcome: {}", text);
    assert!(!text.contains("cleanup_unknown"), "no Unknown on clean shutdown");
}
