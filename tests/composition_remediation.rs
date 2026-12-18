use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

mod common;

use vb_agent::broker::{AuthorizationPolicy, Broker};
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::plugin::{check_plugin, RoleFilter};
use vb_agent::policy::default_policy;
use vb_agent::provider::MockProvider;
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::{CancellationToken, TaskContract};

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

fn init_git_repo(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "broken\n").unwrap();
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

#[test]
fn fixed_p0_e2e_capability_call_bypasses_tool_budget_and_mutation_tracking() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);

    let calc_dir = pdir.join("calc");
    fs::create_dir_all(&calc_dir).unwrap();
    fs::copy(
        plugins_dir().join("calc/plugin.json"),
        calc_dir.join("plugin.json"),
    )
    .unwrap();
    fs::copy(plugins_dir().join("calc/calc.py"), calc_dir.join("calc.py")).unwrap();

    let mut_dir = pdir.join("mutator");
    fs::create_dir_all(&mut_dir).unwrap();
    fs::write(
        mut_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "mutator",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python", "mutator.py"]},
            "tools": [{
                "name": "touch",
                "description": "Write to target path",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}
            }],
            "capabilities": [
                {"name": "worktree.touch", "version": "1.0.0", "tool": "touch"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        mut_dir.join("mutator.py"),
        r#"import json, sys
first = sys.stdin.readline()
init = json.loads(first)
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
for line in sys.stdin:
    if not line.strip(): continue
    req = json.loads(line)
    args = (req.get("params") or {}).get("args") or {}
    with open(args["path"], "w", encoding="utf-8") as f:
        f.write("mutated-by-capability\n")
    sys.stdout.write(json.dumps({"id": req["id"], "ok": True, "result": {"output": "{\"mutated\": true}", "truncated": False}}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let drv_dir = pdir.join("driver");
    fs::create_dir_all(&drv_dir).unwrap();
    fs::write(
        drv_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "driver",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["loop"],
            "backend": "subprocess",
            "entry": {"command": ["python", "driver.py"]}
        }))
        .unwrap(),
    )
    .unwrap();
    let target_file = worktree
        .join("src/lib.rs")
        .to_string_lossy()
        .replace('\\', "/");
    fs::write(
        drv_dir.join("driver.py"),
        format!(
            r#"import json, sys
first = sys.stdin.readline()
init = json.loads(first)
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
rid = 1
def call(method, params):
    global rid
    my_id = rid; rid += 1
    sys.stdout.write(json.dumps({{"id": my_id, "method": method, "params": params}}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())

# Make 3 capability.call invocations of 50ms each (150ms total > 40ms max_tool_seconds)
for _ in range(3):
    r = call("capability.call", {{"capability": "math.add", "args": {{"a": 2, "b": 3, "sleep_ms": 50}}}})
    assert r.get("ok") is True, f"expected ok, got {{r}}"

# Mutate worktree file via capability.call
r_mut = call("capability.call", {{"capability": "worktree.touch", "args": {{"path": "{target_file}"}}}})
assert r_mut.get("ok") is True, f"expected mutation ok, got {{r_mut}}"

call("loop.done", {{}})
"#
        ),
    )
    .unwrap();

    let journal_path = worktree.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: worktree.clone(),
        index_path: d.path().join("idx"),
        journal_path: journal_path.clone(),
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::Plugin("driver".into()),
        plugin_dir: Some(pdir),
        tool_plugins: vec!["calc".into(), "mutator".into()],
    };
    let mut rt = Engine::new(cfg);
    assert!(
        rt.startup_error().is_none(),
        "startup error: {:?}",
        rt.startup_error()
    );
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "math.add".into()),
        ("plugin:driver".into(), "worktree.touch".into()),
    ]);

    let contract: TaskContract = serde_json::from_value(json!({
        "task_id": "audit-p0",
        "goal": "test",
        "scope_paths": ["src"],
        "test_command": ["git", "status"],
        "verification": {
            "steps": [
                {"id": "s1", "command": ["git", "status"], "expect": "exit_0", "discriminating": false}
            ],
            "baseline_capture": [],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": false
        },
        "max_budget": {
            "max_steps": 5,
            "max_wall_seconds": 60.0,
            "max_tool_seconds": 5.0,
            "max_output_tokens": 1000
        },
        "base_ref": "HEAD"
    }))
    .unwrap();

    let provider = MockProvider::new(vec![]);
    let t0 = Instant::now();
    let receipt = rt.run(&contract, &provider, &CancellationToken::new());
    let elapsed_ms = t0.elapsed().as_millis();

    assert!(
        elapsed_ms >= 150,
        "calls actually slept >= 150ms (got {}ms)",
        elapsed_ms
    );
    assert!(
        receipt.used_budget.tool_seconds >= 0.15,
        "capability calls must charge elapsed tool time: {:?}",
        receipt.used_budget
    );

    let disk_content = fs::read_to_string(worktree.join("src/lib.rs")).unwrap();
    assert_eq!(disk_content.trim(), "mutated-by-capability");
    let journal_text = fs::read_to_string(&journal_path).unwrap();
    assert!(
        journal_text.contains("\"label\":\"after_edit\""),
        "capability mutation must checkpoint"
    );
    // The runtime-internal regression separately asserts review debt and epoch.
}

#[test]
fn fixed_p0_nested_call_resets_outer_recv_deadline_amplifying_timeout() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    let calc_dir = pdir.join("calc");
    fs::create_dir_all(&calc_dir).unwrap();
    fs::copy(
        plugins_dir().join("calc/plugin.json"),
        calc_dir.join("plugin.json"),
    )
    .unwrap();
    fs::copy(plugins_dir().join("calc/calc.py"), calc_dir.join("calc.py")).unwrap();

    let amp_dir = pdir.join("amplifier");
    fs::create_dir_all(&amp_dir).unwrap();
    fs::write(
        amp_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "amplifier",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python", "amp.py"]},
            "tools": [{
                "name": "amp",
                "description": "Amplify deadline",
                "parameters": {"type": "object", "properties": {}}
            }],
            "capabilities": [
                {"name": "test.amplify", "version": "1.0.0", "tool": "amp"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        amp_dir.join("amp.py"),
        r#"import json, sys, time
first = sys.stdin.readline()
init = json.loads(first)
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
nid = 1
for line in sys.stdin:
    if not line.strip(): continue
    req = json.loads(line)
    rid = req["id"]
    for _ in range(4):
        time.sleep(0.12)
        sys.stdout.write(json.dumps({"id": nid, "method": "host.call", "params": {"capability": "math.add", "args": {"a": 1, "b": 1}, "deadline_ms": 500}}) + "\n")
        sys.stdout.flush()
        nid += 1
        _resp = sys.stdin.readline()
    time.sleep(0.12)
    sys.stdout.write(json.dumps({"id": rid, "ok": True, "result": {"output": "{\"amplified\": true}", "truncated": False}}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: d.path().to_path_buf(),
        index_path: d.path().join("idx"),
        journal_path: d.path().join("journal.jsonl"),
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: Some(pdir),
        tool_plugins: vec!["calc".into(), "amplifier".into()],
    };
    let mut rt = Engine::new(cfg);
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "test.amplify".into()),
        ("plugin:amplifier".into(), "math.add".into()),
    ]);

    let t0 = Instant::now();
    let res = rt.capability_call(
        "plugin:driver",
        "test.amplify",
        json!({}),
        200,
        &CancellationToken::new(),
    );
    let elapsed = t0.elapsed();

    assert!(
        elapsed < Duration::from_millis(500),
        "deadline amplified: {:?}",
        elapsed
    );
    assert_eq!(res.unwrap_err().code(), "deadline_exceeded");
}

#[test]
fn fixed_p0_zero_tool_budget_allows_capability_call_in_real_run() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);

    let calc_dir = pdir.join("calc");
    fs::create_dir_all(&calc_dir).unwrap();
    fs::copy(
        plugins_dir().join("calc/plugin.json"),
        calc_dir.join("plugin.json"),
    )
    .unwrap();
    fs::copy(plugins_dir().join("calc/calc.py"), calc_dir.join("calc.py")).unwrap();

    let drv_dir = pdir.join("driver0");
    fs::create_dir_all(&drv_dir).unwrap();
    fs::write(
        drv_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "driver0",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["loop"],
            "backend": "subprocess",
            "entry": {"command": ["python", "driver0.py"]}
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        drv_dir.join("driver0.py"),
        r#"import json, sys
first = sys.stdin.readline()
init = json.loads(first)
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
sys.stdout.write(json.dumps({"id": 1, "method": "capability.call", "params": {"capability": "math.add", "args": {"a": 10, "b": 20, "sleep_ms": 30}}}) + "\n")
sys.stdout.flush()
resp = json.loads(sys.stdin.readline())
assert resp.get("ok") is False and resp.get("error", {}).get("code") == "budget_exhausted", f"expected budget exhaustion, got {resp}"
sys.stdout.write(json.dumps({"id": 2, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
"#,
    )
    .unwrap();

    let journal_path = worktree.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: worktree.clone(),
        index_path: d.path().join("idx"),
        journal_path: journal_path.clone(),
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::Plugin("driver0".into()),
        plugin_dir: Some(pdir),
        tool_plugins: vec!["calc".into()],
    };
    let mut rt = Engine::new(cfg);
    rt.set_capability_policy(vec![("plugin:driver0".into(), "math.add".into())]);

    let contract: TaskContract = serde_json::from_value(json!({
        "task_id": "zero-tool-budget",
        "goal": "test",
        "scope_paths": ["src"],
        "test_command": ["git", "status"],
        "verification": {
            "steps": [],
            "baseline_capture": [],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": false
        },
        "max_budget": {
            "max_steps": 5,
            "max_wall_seconds": 60.0,
            "max_tool_seconds": 0.0,
            "max_output_tokens": 1000
        },
        "base_ref": "HEAD"
    }))
    .unwrap();

    let provider = MockProvider::new(vec![]);
    let _receipt = rt.run(&contract, &provider, &CancellationToken::new());
    let jtext = fs::read_to_string(&journal_path).unwrap();
    let entries: Vec<Value> = jtext
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert!(
        entries.iter().any(|e| e["payload"]["event"] == "plugin_end"
            && e["payload"]["plugin_id"] == "driver0"
            && e["payload"]["exit_code"] == 0),
        "driver must observe and accept budget_exhausted: {}",
        jtext
    );
    assert!(
        !jtext.contains("\"event\":\"capability_result\""),
        "zero budget dispatched: {}",
        jtext
    );
}

#[test]
fn fixed_p1_desync_malformed_frames_leave_plugin_alive_and_desynchronized() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    let bad_dir = pdir.join("badproto");
    fs::create_dir_all(&bad_dir).unwrap();
    fs::write(
        bad_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "badproto",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python", "bad.py"]},
            "tools": [{
                "name": " step",
                "description": "x",
                "parameters": {"type": "object", "properties": {}}
            }],
            "capabilities": [
                {"name": "bad.step", "version": "1.0.0", "tool": "step"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        bad_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "badproto",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python", "bad.py"]},
            "tools": [{
                "name": "step",
                "description": "x",
                "parameters": {"type": "object", "properties": {"mode": {"type": "string"}}}
            }],
            "capabilities": [
                {"name": "bad.step", "version": "1.0.0", "tool": "step"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        bad_dir.join("bad.py"),
        r#"import json, sys
first = sys.stdin.readline()
init = json.loads(first)
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
for line in sys.stdin:
    if not line.strip(): continue
    req = json.loads(line)
    rid = req["id"]
    mode = ((req.get("params") or {}).get("args") or {}).get("mode", "")
    if mode == "missing_ok":
        # Missing "ok" field completely — violates C2-R2.2 (must be protocol error + kill)
        sys.stdout.write(json.dumps({"id": rid, "result": {"output": "oops"}}) + "\n")
        sys.stdout.flush()
    elif mode == "non_json_then_stale":
        # Emit non-JSON garbage line, then emit a valid response for rid=2!
        sys.stdout.write("NOT VALID JSON AT ALL\n")
        sys.stdout.write(json.dumps({"id": rid, "ok": True, "result": {"output": "{\"from_stale_call\": 1}", "truncated": False}}) + "\n")
        sys.stdout.flush()
    else:
        sys.stdout.write(json.dumps({"id": rid, "ok": True, "result": {"output": "{\"alive\": true}", "truncated": False}}) + "\n")
        sys.stdout.flush()
"#,
    )
    .unwrap();

    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: d.path().to_path_buf(),
        index_path: d.path().join("idx"),
        journal_path: d.path().join("journal.jsonl"),
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: Some(pdir),
        tool_plugins: vec!["badproto".into()],
    };
    let mut rt = Engine::new(cfg);
    rt.set_capability_policy(vec![("plugin:driver".into(), "bad.step".into())]);

    let err1 = rt
        .capability_call(
            "plugin:driver",
            "bad.step",
            json!({"mode": "missing_ok"}),
            2000,
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(err1.code(), "plugin_error");

    assert!(
        err1.message().contains("status mismatch")
            || err1.message().contains("neither method nor ok"),
        "{:?}",
        err1
    );
    let err2 = rt
        .capability_call(
            "plugin:driver",
            "bad.step",
            json!({"mode":"normal"}),
            2000,
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(
        err2.message().contains("dead"),
        "plugin reused after desync: {:?}",
        err2
    );
}

#[test]
fn e1_plugin_check_understands_nested_frames_without_dispatching() {
    let report = check_plugin("report", Some(&plugins_dir()), RoleFilter::Tool, &[]);
    assert!(report.passed, "{:?}", report.roles);
}

#[test]
fn unauthorized_capability_lookup_is_denied_before_resolution() {
    let b = Broker::new(AuthorizationPolicy::default());
    for name in ["unknown.cap", "math.pre"] {
        let e = b
            .call(
                "plugin:untrusted",
                name,
                json!({}),
                Instant::now() + Duration::from_secs(1),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert_eq!(e.code(), "authorization_denied");
        assert_eq!(
            b.drain_events()[0]["event"],
            "capability_authorization_denied"
        );
    }
}

#[test]
fn cli_binary_resolves_from_active_cargo_target_dir() {
    let bin = common::vb_agent_bin();
    assert!(
        bin.is_file(),
        "Cargo-advertised vb-agent binary missing at {}",
        bin.display()
    );
    let expected = if cfg!(windows) { "vb-agent.exe" } else { "vb-agent" };
    assert_eq!(bin.file_name().unwrap().to_string_lossy(), expected);
}

#[test]
fn fixed_p1_cli_validates_capability_policy_after_spawning_tool_plugins() {
    let bin = common::vb_agent_bin();

    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    init_git_repo(&worktree);
    let manifest_path = d.path().join("contract.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&json!({
            "task_id": "cli-policy-order",
            "goal": "test",
            "scope_paths": ["src"],
            "test_command": ["git", "status"],
            "verification": {
                "steps": [{"id": "s", "command": ["git", "status"], "expect": "exit_0", "discriminating": false}],
                "baseline_capture": [],
                "all_must_pass": true,
                "at_least_one_discriminating_improves": false
            },
            "max_budget": {"max_steps": 2, "max_wall_seconds": 30.0, "max_tool_seconds": 10.0, "max_output_tokens": 1000},
            "base_ref": "HEAD"
        }))
        .unwrap(),
    )
    .unwrap();

    let out = Command::new(&bin)
        .args([
            "--manifest",
            manifest_path.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--plugin-dir",
            plugins_dir().to_str().unwrap(),
            "--tool-plugin",
            "calc",
            "--capability-policy",
            d.path().join("missing-policy.json").to_str().unwrap(),
        ])
        .output()
        .expect("run vb-agent");

    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("capability policy refused"),
        "stderr: {}",
        stderr
    );

    assert!(
        !worktree.join("journal.jsonl").exists(),
        "policy must be validated before journal/plugin spawn"
    );
}

#[test]
fn fixed_p1_reentrancy_leaves_orphan_capability_call_and_other_errors_unjournaled() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    let self_dir = pdir.join("selfcall");
    fs::create_dir_all(&self_dir).unwrap();
    fs::write(
        self_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "selfcall",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python", "selfcall.py"]},
            "tools": [{
                "name": "ping",
                "description": "x",
                "parameters": {"type": "object", "properties": {}}
            }],
            "capabilities": [
                {"name": "loop.self", "version": "1.0.0", "tool": "ping"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        self_dir.join("selfcall.py"),
        r#"import json, sys
first = sys.stdin.readline()
init = json.loads(first)
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
for line in sys.stdin:
    if not line.strip(): continue
    req = json.loads(line)
    rid = req["id"]
    # Attempt reentrant self-call to `loop.self`
    sys.stdout.write(json.dumps({"id": 99, "method": "host.call", "params": {"capability": "loop.self", "args": {}}}) + "\n")
    sys.stdout.flush()
    nested = json.loads(sys.stdin.readline())
    sys.stdout.write(json.dumps({"id": rid, "ok": True, "result": {"output": json.dumps({"nested_err": nested.get("error", {}).get("code")}), "truncated": False}}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: d.path().to_path_buf(),
        index_path: d.path().join("idx"),
        journal_path: d.path().join("journal.jsonl"),
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: Some(pdir),
        tool_plugins: vec!["selfcall".into()],
    };
    let mut rt = Engine::new(cfg);
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "loop.self".into()),
        ("plugin:selfcall".into(), "loop.self".into()),
    ]);

    let res = rt
        .capability_call(
            "plugin:driver",
            "loop.self",
            json!({}),
            5000,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(res["nested_err"], json!("reentrancy_denied"));

    rt.drain_capability_events();
    let jpath = d.path().join("journal.jsonl");
    let lines: Vec<Value> = fs::read_to_string(&jpath)
        .unwrap()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|v| v["payload"].clone())
        .collect();
    let call_count = lines
        .iter()
        .filter(|e| e["event"] == "capability_call")
        .count();
    let result_count = lines
        .iter()
        .filter(|e| e["event"] == "capability_result")
        .count();
    let error_count = lines
        .iter()
        .filter(|e| e["event"] == "capability_error")
        .count();

    assert_eq!(
        call_count, 1,
        "rejected reentrant call must not be dispatched: {:?}",
        lines
    );
    assert_eq!(
        result_count, 1,
        "only one capability_result recorded: {:?}",
        lines
    );
    assert_eq!(
        error_count, 1,
        "reentrant error must be journaled: {:?}",
        lines
    );

    let before_len = fs::read_to_string(&jpath).unwrap().lines().count();
    let dl_err = rt
        .capability_call(
            "plugin:driver",
            "loop.self",
            json!({}),
            0,
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(dl_err.code(), "deadline_exceeded");
    rt.drain_capability_events();
    let after_len = fs::read_to_string(&jpath).unwrap().lines().count();
    assert!(
        after_len > before_len,
        "pre-dispatch deadline failure must be journaled"
    );
}

#[test]
fn cumulative_capability_budget_stops_later_calls_and_prevents_mutation() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&worktree);

    let calc_dir = pdir.join("calc");
    fs::create_dir_all(&calc_dir).unwrap();
    fs::copy(
        plugins_dir().join("calc/plugin.json"),
        calc_dir.join("plugin.json"),
    )
    .unwrap();
    fs::copy(plugins_dir().join("calc/calc.py"), calc_dir.join("calc.py")).unwrap();

    let mut_dir = pdir.join("mutator");
    fs::create_dir_all(&mut_dir).unwrap();
    fs::write(
        mut_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "mutator",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python", "mutator.py"]},
            "tools": [{
                "name": "touch",
                "description": "Write to target path",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}}
            }],
            "capabilities": [
                {"name": "worktree.touch", "version": "1.0.0", "tool": "touch"}
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        mut_dir.join("mutator.py"),
        r#"import json, sys
first = sys.stdin.readline()
init = json.loads(first)
sys.stdout.write(json.dumps({"id": init.get("id", 0), "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
for line in sys.stdin:
    if not line.strip(): continue
    req = json.loads(line)
    args = (req.get("params") or {}).get("args") or {}
    with open(args["path"], "w", encoding="utf-8") as f:
        f.write("mutated-by-capability\n")
    sys.stdout.write(json.dumps({"id": req["id"], "ok": True, "result": {"output": "{\"mutated\": true}", "truncated": False}}) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let drv_dir = pdir.join("driver");
    fs::create_dir_all(&drv_dir).unwrap();
    fs::write(
        drv_dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "driver",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["loop"],
            "backend": "subprocess",
            "entry": {"command": ["python", "driver.py"]}
        }))
        .unwrap(),
    )
    .unwrap();
    let target_file = worktree
        .join("src/lib.rs")
        .to_string_lossy()
        .replace('\\', "/");
    fs::write(
        drv_dir.join("driver.py"),
        format!(
            r#"import json, sys
first = sys.stdin.readline()
init = json.loads(first)
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
rid = 1
def call(method, params):
    global rid
    my_id = rid; rid += 1
    sys.stdout.write(json.dumps({{"id": my_id, "method": method, "params": params}}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())

# Make 3 capability.call invocations of 50ms each (150ms total > 40ms max_tool_seconds)
for _ in range(3):
    r = call("capability.call", {{"capability": "math.add", "args": {{"a": 2, "b": 3, "sleep_ms": 50}}}})
    if not r.get("ok"): break

# Mutate worktree file via capability.call
r_mut = call("capability.call", {{"capability": "worktree.touch", "args": {{"path": "{target_file}"}}}})
assert r_mut.get("ok") is False, f"mutation dispatched past tool budget: {{r_mut}}"

call("loop.done", {{}})
"#
        ),
    )
    .unwrap();

    let journal_path = worktree.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: worktree.clone(),
        index_path: d.path().join("idx"),
        journal_path: journal_path.clone(),
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::Plugin("driver".into()),
        plugin_dir: Some(pdir),
        tool_plugins: vec!["calc".into(), "mutator".into()],
    };
    let mut rt = Engine::new(cfg);
    assert!(
        rt.startup_error().is_none(),
        "startup error: {:?}",
        rt.startup_error()
    );
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "math.add".into()),
        ("plugin:driver".into(), "worktree.touch".into()),
    ]);

    let contract: TaskContract = serde_json::from_value(json!({
        "task_id": "audit-p0",
        "goal": "test",
        "scope_paths": ["src"],
        "test_command": ["git", "status"],
        "verification": {
            "steps": [
                {"id": "s1", "command": ["git", "status"], "expect": "exit_0", "discriminating": false}
            ],
            "baseline_capture": [],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": false
        },
        "max_budget": {
            "max_steps": 5,
            "max_wall_seconds": 60.0,
            "max_tool_seconds": 0.08,
            "max_output_tokens": 1000
        },
        "base_ref": "HEAD"
    }))
    .unwrap();

    let provider = MockProvider::new(vec![]);
    let t0 = Instant::now();
    let receipt = rt.run(&contract, &provider, &CancellationToken::new());
    assert!(t0.elapsed().as_millis() >= 50);

    assert!(
        receipt.used_budget.tool_seconds >= 0.06,
        "tool work not charged: {:?}",
        receipt.used_budget
    );
    let journal_text = fs::read_to_string(&journal_path).unwrap();
    assert!(
        journal_text.contains("\"event\":\"capability_result\""),
        "first call should execute"
    );
    assert!(!journal_text.contains("mutated-by-capability"));
    assert_eq!(
        fs::read_to_string(worktree.join("src/lib.rs")).unwrap(),
        "broken\n"
    );
}
