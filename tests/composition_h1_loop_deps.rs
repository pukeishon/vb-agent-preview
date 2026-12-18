//! H-1 regression: the configured loop plugin's manifest and dependencies must
//! be registered and validated before `broker.freeze()`. A loop caller with an
//! unsatisfiable, missing or malformed dependency must be refused before
//! execution; a compatible dependency must run; a v1 loop plugin without
//! composition fields must keep working.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::policy::default_policy;
use vb_agent::provider::MockProvider;
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::{CancellationToken, TaskContract, Verdict};

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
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

fn copy_calc(pdir: &Path) {
    let calc = pdir.join("calc");
    fs::create_dir_all(&calc).unwrap();
    fs::copy(
        plugins_dir().join("calc/plugin.json"),
        calc.join("plugin.json"),
    )
    .unwrap();
    fs::copy(plugins_dir().join("calc/calc.py"), calc.join("calc.py")).unwrap();
}

/// Write a loop-role plugin that declares `deps` (omitted entirely when `None`,
/// matching a v1 loop manifest) and calls `math.add` once. The marker file is
/// written only if the plugin actually executes.
fn write_loop_plugin(pdir: &Path, id: &str, deps: Option<Value>, marker: &Path) {
    let dir = pdir.join(id);
    fs::create_dir_all(&dir).unwrap();
    let mut manifest = json!({
        "id": id,
        "version": "0.1.0",
        "protocol_version": "1",
        "roles": ["loop"],
        "backend": "subprocess",
        "entry": {"command": ["python", "driver.py"]}
    });
    if let Some(d) = deps {
        manifest["dependencies"] = d;
    }
    fs::write(
        dir.join("plugin.json"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let marker_json = serde_json::to_string(&marker.to_string_lossy()).unwrap();
    let script = format!(
        r#"import json, sys, pathlib
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
sys.stdout.write(json.dumps({{"id": 10, "method": "capability.call", "params": {{"capability": "math.add", "args": {{"a": 2, "b": 3}}}}}}) + "\n")
sys.stdout.flush()
resp = json.loads(sys.stdin.readline())
pathlib.Path({marker_json}).write_text(json.dumps(resp), encoding="utf-8")
sys.stdout.write(json.dumps({{"id": 11, "method": "loop.done", "params": {{"final_text": json.dumps(resp)}}}}) + "\n")
sys.stdout.flush()
_done = json.loads(sys.stdin.readline())
"#
    );
    fs::write(dir.join("driver.py"), script).unwrap();
}

fn contract() -> TaskContract {
    serde_json::from_value(json!({
        "task_id": "h1-loop-deps",
        "goal": "exercise loop plugin dependency registration",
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

fn cfg(worktree: PathBuf, pdir: PathBuf, journal: PathBuf, loop_id: &str) -> EngineConfig {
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
        loop_kind: vb_agent::LoopKind::Plugin(loop_id.into()),
        plugin_dir: Some(pdir),
        tool_plugins: vec!["calc".into()],
    }
}

fn assert_loop_dependency_refused(deps: Value, expect: &str) {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    copy_calc(&pdir);
    let marker = d.path().join("marker.json");
    write_loop_plugin(&pdir, "driver_dep", Some(deps), &marker);

    let journal = worktree.join("journal.jsonl");
    let mut rt = Engine::new(cfg(worktree, pdir, journal.clone(), "driver_dep"));
    let err = rt
        .startup_error()
        .expect("loop dependency failure must refuse startup");
    assert!(
        err.contains(expect),
        "expected {:?} in startup error, got {:?}",
        expect,
        err
    );
    rt.set_capability_policy(vec![("plugin:driver_dep".into(), "math.add".into())]);

    let receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let journal_text = fs::read_to_string(&journal).unwrap();
    assert!(
        journal_text.contains("plugin_load_error"),
        "journal must record the refusal: {}",
        journal_text
    );
    assert!(
        !journal_text.contains("\"sum\":5"),
        "refused loop must not dispatch the capability: {}",
        journal_text
    );
    assert!(!marker.exists(), "refused loop plugin must not execute");
}

#[test]
fn h1_unsatisfied_loop_dependency_refused_before_execution() {
    // Hydrogen's exact case: the loop declares math.add >=9.0.0 while only
    // calc@1.2.0 is registered.
    assert_loop_dependency_refused(
        json!([{"capability": "math.add", "requirement": ">=9.0.0"}]),
        "math.add",
    );
}

#[test]
fn h1_missing_loop_dependency_refused() {
    assert_loop_dependency_refused(
        json!([{"capability": "math.missing", "requirement": ">=1.0.0"}]),
        "math.missing",
    );
}

#[test]
fn h1_malformed_loop_dependency_refused() {
    assert_loop_dependency_refused(
        json!([{"capability": "math.add", "requirement": "not-a-version"}]),
        "math.add",
    );
    assert_loop_dependency_refused(
        json!([{"capability": "bad-name", "requirement": ">=1.0.0"}]),
        "bad-name",
    );
}

#[test]
fn h1_compatible_loop_dependency_runs() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    copy_calc(&pdir);
    let marker = d.path().join("marker.json");
    write_loop_plugin(
        &pdir,
        "driver_ok",
        Some(json!([{"capability": "math.add", "requirement": ">=1.0.0"}])),
        &marker,
    );

    let journal = worktree.join("journal.jsonl");
    let mut rt = Engine::new(cfg(worktree, pdir, journal.clone(), "driver_ok"));
    assert!(
        rt.startup_error().is_none(),
        "compatible loop dependency must not refuse startup: {:?}",
        rt.startup_error()
    );
    rt.set_capability_policy(vec![("plugin:driver_ok".into(), "math.add".into())]);

    let _receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    let journal_text = fs::read_to_string(&journal).unwrap();
    assert!(
        journal_text.contains("\"sum\":5"),
        "compatible loop dependency must dispatch calc@1.2.0: {}",
        journal_text
    );
    let marker_text = fs::read_to_string(&marker).unwrap();
    assert!(
        marker_text.contains("\"sum\": 5"),
        "loop plugin must execute and receive the capability result: {}",
        marker_text
    );
}

#[test]
fn h1_v1_loop_plugin_without_dependencies_still_runs() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    copy_calc(&pdir);
    let marker = d.path().join("marker.json");
    write_loop_plugin(&pdir, "driver_v1", None, &marker);

    let journal = worktree.join("journal.jsonl");
    let mut rt = Engine::new(cfg(worktree, pdir, journal.clone(), "driver_v1"));
    assert!(
        rt.startup_error().is_none(),
        "v1 loop plugin without composition fields must not refuse startup: {:?}",
        rt.startup_error()
    );
    rt.set_capability_policy(vec![("plugin:driver_v1".into(), "math.add".into())]);

    let _receipt = rt.run(
        &contract(),
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    let journal_text = fs::read_to_string(&journal).unwrap();
    assert!(
        journal_text.contains("\"sum\":5"),
        "v1 loop plugin must retain the * fallback: {}",
        journal_text
    );
    assert!(marker.exists(), "v1 loop plugin must execute");
}

fn write_dual_role_plugin(pdir: &Path, roles: Value) {
    let dir = pdir.join("dual");
    fs::create_dir_all(&dir).unwrap();
    let manifest = json!({
        "id": "dual", "version": "0.1.0", "protocol_version": "1", "roles": roles,
        "backend": "subprocess", "entry": {"command": ["python", "dual.py"]},
        "tools": [{"name": "echo_pid"}],
        "capabilities": [{"name": "dual.echo", "version": "1.0.0", "tool": "echo_pid"}]
    });
    fs::write(dir.join("plugin.json"), manifest.to_string()).unwrap();
    fs::write(
        dir.join("dual.py"),
        r#"import json, os, pathlib, sys
def recv():
    return json.loads(sys.stdin.readline())
def send(value):
    print(json.dumps(value), flush=True)
def reply(req, result):
    send({'id': req['id'], 'ok': True, 'result': result})
pathlib.Path('started').touch()
init = recv()
params = init['params']
if 'tools' in params:
    assert params['tools'] == ['echo_pid']
    reply(init, {'ready': True})
    for line in sys.stdin:
        req = json.loads(line)
        assert req['method'] == 'execute' and req['params']['name'] == 'echo_pid'
        reply(req, {'output': json.dumps({'tool_pid': os.getpid()})})
else:
    assert 'contract' in params and 'messages' in params
    reply(init, {'ready': True})
    send({'id': 1, 'method': 'capability.call', 'params': {'capability': 'dual.echo', 'args': {}}})
    result = recv()
    pathlib.Path('loop-result.json').write_text(json.dumps({'loop_pid': os.getpid(), 'reply': result}))
    send({'id': 2, 'method': 'loop.done', 'params': {'final_text': 'done'}})
    recv()
"#,
    )
    .unwrap();
}

#[test]
fn a6_same_manifest_selected_for_both_roles_registers_once_and_executes_both() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);
    write_dual_role_plugin(&pdir, json!(["loop", "tool"]));
    let journal = worktree.join("journal.jsonl");
    let mut config = cfg(worktree, pdir.clone(), journal, "dual");
    config.tool_plugins = vec!["dual".into()];
    let mut rt = Engine::new(config);
    assert_eq!(rt.startup_error(), None, "dual-role startup refused");
    assert_eq!(rt.broker_host_count(), 1);
    let caps = rt.list_capabilities();
    assert_eq!(caps.len(), 1);
    assert_eq!(caps[0].name, "dual.echo");

    rt.set_capability_policy(vec![("plugin:dual".into(), "dual.echo".into())]);
    rt.run(
        &contract(),
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    let result: Value = serde_json::from_slice(
        &fs::read(pdir.join("dual/loop-result.json")).expect("loop ran and received a reply"),
    )
    .unwrap();
    assert_eq!(result["reply"]["ok"], true, "{result}");
    let loop_pid = result["loop_pid"].as_u64().expect("loop subprocess PID");
    let tool_pid = result["reply"]["result"]["tool_pid"]
        .as_u64()
        .expect("tool subprocess PID returned through capability.call");
    assert_ne!(loop_pid, tool_pid, "roles must run in separate processes");
}

fn assert_a6_refused(rt: &Engine, journal: &Path, expected: &str) {
    assert_eq!(rt.startup_error(), Some(expected));
    assert!(rt.list_capabilities().is_empty());
    assert_eq!(rt.broker_host_count(), 0);
    let text = fs::read_to_string(journal).unwrap();
    assert!(text.contains("plugin_load_error"), "{text}");
    assert!(!text.contains("plugin_spawned"), "{text}");
}

#[test]
fn a6_inactive_tool_role_cannot_satisfy_selected_tool_callers_dependency() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    fs::create_dir(&worktree).unwrap();
    let pdir = d.path().join("plugins");
    write_dual_role_plugin(&pdir, json!(["loop", "tool"]));
    copy_calc(&pdir);
    let manifest = pdir.join("calc/plugin.json");
    let mut calc: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    calc["dependencies"] = json!([{"capability": "dual.echo", "requirement": "^1.0"}]);
    fs::write(manifest, calc.to_string()).unwrap();
    let script = pdir.join("calc/calc.py");
    let body = fs::read_to_string(&script).unwrap();
    fs::write(&script, format!("open('started', 'w').close()\n{body}")).unwrap();
    let journal = worktree.join("journal.jsonl");
    let rt = Engine::new(cfg(worktree, pdir.clone(), journal.clone(), "dual"));

    assert_a6_refused(
        &rt,
        &journal,
        "plugin calc dependency: unknown capability dual.echo",
    );
    assert!(
        !pdir.join("calc/started").exists(),
        "tool ran before refusal"
    );
    assert!(
        !pdir.join("dual/started").exists(),
        "loop ran before refusal"
    );
}

#[test]
fn a6_unknown_manifest_role_refuses_startup_even_with_a_known_role() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    fs::create_dir(&worktree).unwrap();
    let pdir = d.path().join("plugins");
    write_dual_role_plugin(&pdir, json!(["loop", "unknown"]));
    copy_calc(&pdir);
    let journal = worktree.join("journal.jsonl");
    let rt = Engine::new(cfg(worktree, pdir, journal.clone(), "dual"));
    assert_a6_refused(&rt, &journal, "unknown role \"unknown\"");
}

#[test]
fn a6_repeated_tool_selection_refuses_ambiguous_identity_before_registration() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    fs::create_dir(&worktree).unwrap();
    let pdir = d.path().join("plugins");
    write_dual_role_plugin(&pdir, json!(["loop", "tool"]));
    let journal = worktree.join("journal.jsonl");
    let mut config = cfg(worktree, pdir, journal.clone(), "dual");
    config.tool_plugins = vec!["dual".into(), "dual".into()];
    let rt = Engine::new(config);
    assert_a6_refused(&rt, &journal, "duplicate tool plugin id \"dual\"");
}
