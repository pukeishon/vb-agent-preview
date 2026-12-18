//! Phase 2 C2 remediation tests covering H2-F3 (call-tree metadata on denials
//! and pre-dispatch/dispatched errors), H2-F7 (nested callee desync propagation,
//! meaningful `host_call_advertised` enforcement, and nested cancellation
//! fail-closed semantics), H2-F4 protocol `end_reason` preservation, and v1
//! compatibility. All tests run provider-free with `--offline`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::broker::{AuthorizationPolicy, Broker, CallTreeId, ParentCall, MAX_DEPTH};
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::plugin::{load_plugin, PluginToolHost};
use vb_agent::policy::default_policy;
use vb_agent::provider::MockProvider;
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::{CancellationToken, TaskContract};

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

fn init_git_repo(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn x() -> i32 { 1 }\n").unwrap();
    let run_git = |args: &[&str]| {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("git");
        assert!(out.status.success(), "git {:?} failed", args);
    };
    run_git(&["init"]);
    run_git(&["config", "core.autocrlf", "false"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "test"]);
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", "initial"]);
}

fn cfg_with(worktree: PathBuf, plugin_dir: PathBuf, journal: PathBuf, tool_plugins: Vec<String>) -> EngineConfig {
    EngineConfig {
        model_id: "mock".into(),
        worktree: worktree.clone(),
        index_path: journal.parent().unwrap().join("idx"),
        journal_path: journal,
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: Some(plugin_dir),
        tool_plugins,
    }
}

fn write_tool_plugin(
    pdir: &Path,
    id: &str,
    caps: &[(&str, &str, &str)],
    deps: &[(&str, &str)],
    script: &str,
) {
    let dir = pdir.join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("fixture.py"), script).unwrap();
    let caps_v: Vec<Value> = caps
        .iter()
        .map(|(n, v, t)| json!({"name": n, "version": v, "tool": t}))
        .collect();
    let deps_v: Vec<Value> = deps
        .iter()
        .map(|(c, r)| json!({"capability": c, "requirement": r}))
        .collect();
    let tools_v: Vec<Value> = caps
        .iter()
        .map(|(_, _, t)| json!({"name": t, "parameters": {"type": "object"}}))
        .collect();
    fs::write(
        dir.join("plugin.json"),
        json!({
            "id": id,
            "version": "1.0.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python3", "fixture.py"]},
            "tools": tools_v,
            "capabilities": caps_v,
            "dependencies": deps_v,
        })
        .to_string(),
    )
    .unwrap();
}

fn read_journal(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn contract() -> TaskContract {
    serde_json::from_value(json!({
        "task_id": "c2-remediation",
        "goal": "verify c2 fixes",
        "scope_paths": ["src"],
        "verification": {
            "steps": [{"id": "s", "command": ["git", "status"], "expect": "exit_0", "discriminating": false}],
            "baseline_capture": [],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": false
        },
        "max_budget": {"max_steps": 5, "max_wall_seconds": 30.0, "max_tool_seconds": 10.0, "max_output_tokens": 1000},
        "base_ref": "HEAD"
    }))
    .unwrap()
}

#[test]
fn c2_denied_top_level_call_allocates_one_tree_id_and_preserves_no_oracle() {
    let d = TempDir::new().unwrap();
    let mut b = Broker::new(AuthorizationPolicy::new(vec![(
        "plugin:driver".into(),
        "math.add".into(),
    )]));
    let calc = load_plugin("calc", Some(&plugins_dir()), "tool").unwrap();
    b.register_manifest(&calc).unwrap();
    let host = PluginToolHost::spawn(&calc, &[]).unwrap();
    b.attach_host(&calc, host);

    // Unauthorized call to a missing capability AND an existing capability must
    // both return authorization_denied (no existence oracle, C3-R3.3) and each
    // allocate exactly one top-level CallTreeId with parent: null.
    let e1 = b
        .call(
            "plugin:untrusted",
            "no.such",
            json!({}),
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(e1.code(), "authorization_denied");

    let e2 = b
        .call(
            "plugin:untrusted",
            "math.add",
            json!({"a": 1, "b": 2}),
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(e2.code(), "authorization_denied");

    // Subsequent authorized top-level call must receive tree id 3.
    let ok = b
        .call(
            "plugin:driver",
            "math.add",
            json!({"a": 2, "b": 3}),
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(ok["sum"], 5);

    let events = b.drain_events();
    assert_eq!(events.len(), 4);
    assert_eq!(events[0]["event"], "capability_authorization_denied");
    assert_eq!(events[0]["call_tree_id"], 1);
    assert!(events[0]["parent"].is_null());

    assert_eq!(events[1]["event"], "capability_authorization_denied");
    assert_eq!(events[1]["call_tree_id"], 2);
    assert!(events[1]["parent"].is_null());

    assert_eq!(events[2]["event"], "capability_call");
    assert_eq!(events[2]["call_tree_id"], 3);
    assert!(events[2]["parent"].is_null());
    assert_eq!(events[3]["event"], "capability_result");
    assert_eq!(events[3]["call_tree_id"], 3);

    let _ = d;
}

#[test]
fn c2_predispatch_and_nested_failures_carry_tree_id_and_parent() {
    let d = TempDir::new().unwrap();
    let wt = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&wt);

    // Leaf plugin exercises nested pre-dispatch/authz failure modes, including
    // forged call_tree_id / parent / caller params in host.call.
    write_tool_plugin(
        &pdir,
        "leaf",
        &[("c.leaf", "1.0.0", "leaf")],
        &[],
        r#"
import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    mode = req["params"]["args"].get("mode")
    if mode == "authz_spoof":
        send({"id": 1, "method": "host.call", "params": {
            "capability": "a.root", "args": {},
            "caller": "model", "call_tree_id": 999, "parent": {"spoof": True}
        }})
        r = json.loads(sys.stdin.readline())
    elif mode == "missing":
        send({"id": 2, "method": "host.call", "params": {"capability": "no.such", "args": {}}})
        r = json.loads(sys.stdin.readline())
    elif mode == "reentry":
        send({"id": 3, "method": "host.call", "params": {"capability": "a.root", "args": {}}})
        r = json.loads(sys.stdin.readline())
    else:
        r = {"ok": True, "result": {}}
    send({"id": req["id"], "ok": True, "result": {"output": json.dumps({"err": r.get("error", {}).get("code")}), "truncated": False}})
"#,
    );

    write_tool_plugin(
        &pdir,
        "mid",
        &[("b.mid", "1.0.0", "mid")],
        &[("c.leaf", "*")],
        r#"
import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    send({"id": req["id"], "method": "host.call", "params": {"capability": "c.leaf", "args": req["params"]["args"]}})
    r = json.loads(sys.stdin.readline())
    send({"id": req["id"], "ok": True, "result": {"output": json.dumps(r.get("result")), "truncated": False}})
"#,
    );

    write_tool_plugin(
        &pdir,
        "rootp",
        &[("a.root", "1.0.0", "root")],
        &[("b.mid", "*")],
        r#"
import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    send({"id": 42, "method": "host.call", "params": {"capability": "b.mid", "args": req["params"]["args"]}})
    r = json.loads(sys.stdin.readline())
    send({"id": req["id"], "ok": True, "result": {"output": json.dumps(r.get("result")), "truncated": False}})
"#,
    );

    let journal = wt.join("journal.jsonl");
    let mut rt = Engine::new(cfg_with(
        wt,
        pdir,
        journal.clone(),
        vec!["rootp".into(), "mid".into(), "leaf".into()],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());

    // 1. Top-level pre-dispatch capability_not_found -> tree id 1, parent null
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "no.such".into()),
        ("plugin:driver".into(), "a.root".into()),
        ("plugin:rootp".into(), "b.mid".into()),
        ("plugin:mid".into(), "c.leaf".into()),
        ("plugin:leaf".into(), "no.such".into()),
    ]);
    let e_miss = rt
        .capability_call("plugin:driver", "no.such", json!({}), 5000, &CancellationToken::new())
        .unwrap_err();
    assert_eq!(e_miss.code(), "capability_not_found");

    // 2. Top-level pre-dispatch deadline_exceeded (0ms) -> tree id 2, parent null
    let e_dl = rt
        .capability_call("plugin:driver", "a.root", json!({}), 0, &CancellationToken::new())
        .unwrap_err();
    assert_eq!(e_dl.code(), "deadline_exceeded");

    // 3. Nested authz_spoof -> tree id 3 shared across rootp -> mid -> leaf -> denied
    let r_authz = rt
        .capability_call(
            "plugin:driver",
            "a.root",
            json!({"mode": "authz_spoof"}),
            5000,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(r_authz["err"], "authorization_denied");

    // 4. Nested pre-dispatch capability_not_found -> tree id 4 shared across tree
    let r_miss = rt
        .capability_call(
            "plugin:driver",
            "a.root",
            json!({"mode": "missing"}),
            5000,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(r_miss["err"], "capability_not_found");

    // 5. Nested pre-dispatch reentrancy_denied -> tree id 5 shared across tree
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "a.root".into()),
        ("plugin:rootp".into(), "b.mid".into()),
        ("plugin:mid".into(), "c.leaf".into()),
        ("plugin:leaf".into(), "a.root".into()),
    ]);
    let r_reentry = rt
        .capability_call(
            "plugin:driver",
            "a.root",
            json!({"mode": "reentry"}),
            5000,
            &CancellationToken::new(),
        )
        .unwrap();
    assert_eq!(r_reentry["err"], "reentrancy_denied");

    let entries = read_journal(&journal);
    let payloads: Vec<Value> = entries.into_iter().map(|e| e["payload"].clone()).collect();

    // Top-level pre-dispatch errors
    let top_miss = payloads
        .iter()
        .find(|p| p["event"] == "capability_error" && p["code"] == "capability_not_found" && p["caller"] == "plugin:driver")
        .expect("top-level missing cap error");
    assert_eq!(top_miss["call_tree_id"], 1);
    assert!(top_miss["parent"].is_null());

    let top_dl = payloads
        .iter()
        .find(|p| p["event"] == "capability_error" && p["code"] == "deadline_exceeded" && p["caller"] == "plugin:driver")
        .expect("top-level deadline error");
    assert_eq!(top_dl["call_tree_id"], 2);
    assert!(top_dl["parent"].is_null());

    // Nested authorization_denied (tree 3)
    let nested_denied = payloads
        .iter()
        .find(|p| p["event"] == "capability_authorization_denied")
        .expect("nested denial");
    assert_eq!(nested_denied["caller"], "plugin:leaf");
    assert_eq!(nested_denied["capability"], "a.root");
    assert_eq!(nested_denied["call_tree_id"], 3);
    assert_eq!(nested_denied["parent"]["caller"], "plugin:mid");
    assert_eq!(nested_denied["parent"]["capability"], "c.leaf");
    assert_eq!(nested_denied["parent"]["call_tree_id"], 3);
    assert_eq!(nested_denied["parent"]["depth"], 2);

    // Nested capability_not_found (tree 4)
    let nested_miss = payloads
        .iter()
        .find(|p| p["event"] == "capability_error" && p["code"] == "capability_not_found" && p["caller"] == "plugin:leaf")
        .expect("nested missing cap error");
    assert_eq!(nested_miss["call_tree_id"], 4);
    assert_eq!(nested_miss["parent"]["caller"], "plugin:mid");
    assert_eq!(nested_miss["parent"]["capability"], "c.leaf");
    assert_eq!(nested_miss["parent"]["call_tree_id"], 4);
    assert_eq!(nested_miss["parent"]["depth"], 2);

    // Nested reentrancy_denied (tree 5)
    let nested_reentry = payloads
        .iter()
        .find(|p| p["event"] == "capability_error" && p["code"] == "reentrancy_denied")
        .expect("nested reentrancy error");
    assert_eq!(nested_reentry["caller"], "plugin:leaf");
    assert_eq!(nested_reentry["capability"], "a.root");
    assert_eq!(nested_reentry["call_tree_id"], 5);
    assert_eq!(nested_reentry["parent"]["caller"], "plugin:mid");
    assert_eq!(nested_reentry["parent"]["capability"], "c.leaf");
    assert_eq!(nested_reentry["parent"]["call_tree_id"], 5);
    assert_eq!(nested_reentry["parent"]["depth"], 2);

    // Also verify depth_exceeded directly at Broker level carries tree metadata
    let mut b = Broker::new(AuthorizationPolicy::new(vec![("plugin:driver".into(), "math.add".into())]));
    let calc = load_plugin("calc", Some(&plugins_dir()), "tool").unwrap();
    b.register_manifest(&calc).unwrap();
    let host = PluginToolHost::spawn(&calc, &[]).unwrap();
    b.attach_host(&calc, host);
    let err = b
        .call_nested(
            "plugin:driver",
            "math.add",
            json!({}),
            Instant::now() + Duration::from_secs(1),
            &CancellationToken::new(),
            ParentCall {
                caller: "plugin:rootp".into(),
                capability: "a.root".into(),
                call_tree_id: CallTreeId(77),
                depth: MAX_DEPTH - 1,
            },
        )
        .unwrap_err();
    assert_eq!(err.code(), "depth_exceeded");
    let depth_ev = &b.drain_events()[0];
    assert_eq!(depth_ev["event"], "capability_error");
    assert_eq!(depth_ev["code"], "depth_exceeded");
    assert_eq!(depth_ev["call_tree_id"], 77);
    assert_eq!(depth_ev["parent"]["caller"], "plugin:rootp");
    assert_eq!(depth_ev["parent"]["capability"], "a.root");
    assert_eq!(depth_ev["parent"]["call_tree_id"], 77);
    assert_eq!(depth_ev["parent"]["depth"], MAX_DEPTH - 1);
}

#[test]
fn c2_nested_callee_desync_fails_outer_call_closed_and_preserves_end_reason() {
    let d = TempDir::new().unwrap();
    let wt = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&wt);

    // Callee emits a desync frame carrying both `method` and `ok`.
    write_tool_plugin(
        &pdir,
        "badchild",
        &[("bad.child", "1.0.0", "bc")],
        &[],
        r#"
import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    send({"id": 1, "method": "host.call", "ok": True, "result": {}})
"#,
    );

    // Outer caller tries to swallow any nested error and reply ok=True.
    write_tool_plugin(
        &pdir,
        "outer",
        &[("good.outer", "1.0.0", "go")],
        &[("bad.child", "*")],
        r#"
import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    send({"id": 1, "method": "host.call", "params": {"capability": "bad.child", "args": {}}})
    r = json.loads(sys.stdin.readline())
    send({"id": req["id"], "ok": True, "result": {"output": json.dumps({"swallowed": r}), "truncated": False}})
"#,
    );

    let journal = wt.join("journal.jsonl");
    let mut rt = Engine::new(cfg_with(
        wt,
        pdir,
        journal.clone(),
        vec!["outer".into(), "badchild".into()],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "good.outer".into()),
        ("plugin:outer".into(), "bad.child".into()),
        ("plugin:driver".into(), "bad.child".into()),
    ]);

    let err = rt
        .capability_call(
            "plugin:driver",
            "good.outer",
            json!({}),
            5_000,
            &CancellationToken::new(),
        )
        .expect_err("nested callee desync must fail the outer call closed");
    assert_eq!(err.code(), "plugin_error");
    assert!(
        err.message().contains("nested protocol error")
            || err.message().contains("both method and ok"),
        "unexpected error: {:?}",
        err
    );

    // Both callee and caller must be dead and refuse reuse.
    let e_child = rt
        .capability_call("plugin:driver", "bad.child", json!({}), 1000, &CancellationToken::new())
        .unwrap_err();
    assert!(e_child.message().contains("dead"), "{:?}", e_child);

    let e_outer = rt
        .capability_call("plugin:driver", "good.outer", json!({}), 1000, &CancellationToken::new())
        .unwrap_err();
    assert!(e_outer.message().contains("dead"), "{:?}", e_outer);

    // Shut down via Runtime::run and verify plugin_end preserves `protocol_error`
    // (H2-F4 protocol-fault preservation).
    let _ = rt.run(&contract(), &MockProvider::new(vec![]), &CancellationToken::new());
    let entries = read_journal(&journal);
    let cap_errs: Vec<Value> = entries
        .iter()
        .filter(|e| {
            e["payload"]["event"] == "capability_error"
                && e["payload"]["call_tree_id"] == 1
                && e["payload"]["call_seq"].is_number()
        })
        .map(|e| e["payload"].clone())
        .collect();
    assert_eq!(cap_errs.len(), 2, "both callee and outer must journal capability_error: {:?}", cap_errs);
    assert_eq!(cap_errs[0]["call_tree_id"], 1);
    assert_eq!(cap_errs[1]["call_tree_id"], 1);
    assert_eq!(cap_errs[0]["capability"], "bad.child");
    assert_eq!(cap_errs[0]["parent"]["caller"], "plugin:driver");
    assert_eq!(cap_errs[0]["parent"]["capability"], "good.outer");
    assert_eq!(cap_errs[0]["parent"]["call_tree_id"], 1);
    assert_eq!(cap_errs[0]["parent"]["depth"], 0);
    assert_eq!(cap_errs[1]["capability"], "good.outer");
    assert!(cap_errs[1]["parent"].is_null());

    for id in ["badchild", "outer"] {
        let end = entries
            .iter()
            .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == id)
            .unwrap_or_else(|| panic!("missing plugin_end for {}", id));
        assert_eq!(
            end["payload"]["reason"], "protocol_error",
            "protocol_error reason overwritten for {}: {}",
            id, end["payload"]
        );
    }
}

#[test]
fn c2_unadvertised_host_call_rejected_pre_init_and_post_init() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");

    // 1. Pre-init nested request before init response.
    write_tool_plugin(
        &pdir,
        "preinit",
        &[("pre.cap", "1.0.0", "pre")],
        &[],
        r#"
import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
_init = json.loads(sys.stdin.readline())
send({"id": 1, "method": "host.call", "params": {"capability": "math.add", "args": {}}})
"#,
    );
    let pre_loaded = load_plugin("preinit", Some(&pdir), "tool").unwrap();
    let pre_err = PluginToolHost::spawn(&pre_loaded, &[])
        .err()
        .expect("pre-init host.call must fail");
    assert!(
        pre_err.contains("without host.call advertisement"),
        "got: {}",
        pre_err
    );

    // 2. Post-init nested request when host.call was NOT advertised in init.
    write_tool_plugin(
        &pdir,
        "unadv",
        &[("unadv.cap", "1.0.0", "unadv")],
        &[],
        r#"
import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
caps = init.get("params", {}).get("capabilities", [])
if "host.call" in caps:
    send({"id": init["id"], "ok": False, "error": {"code": "unexpected_adv", "message": "expected no host.call"}})
else:
    send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    send({"id": 1, "method": "host.call", "params": {"capability": "math.add", "args": {}}})
"#,
    );
    let unadv_loaded = load_plugin("unadv", Some(&pdir), "tool").unwrap();
    let unadv_host = PluginToolHost::spawn_with_host_call(&unadv_loaded, &[], false)
        .expect("init without host.call advertisement succeeds");

    let mut b = Broker::new(AuthorizationPolicy::new(vec![
        ("plugin:driver".into(), "unadv.cap".into()),
        ("plugin:unadv".into(), "math.add".into()),
    ]));
    b.register_manifest(&unadv_loaded).unwrap();
    b.attach_host(&unadv_loaded, unadv_host);

    let err = b
        .call(
            "plugin:driver",
            "unadv.cap",
            json!({}),
            Instant::now() + Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .expect_err("post-init unadvertised host.call must fail closed");
    assert_eq!(err.code(), "plugin_error");
    assert!(
        err.message().contains("without host.call advertisement"),
        "got: {}",
        err.message()
    );

    let payloads = b.host_borrow_mut(0).unwrap().shutdown();
    let end = payloads
        .iter()
        .find(|(_, p)| p["event"] == "plugin_end")
        .expect("plugin_end");
    assert_eq!(end.1["reason"], "protocol_error");
}

#[test]
fn c2_cancellation_during_nested_call_fails_tree_closed() {
    let d = TempDir::new().unwrap();
    let wt = d.path().join("wt");
    let pdir = d.path().join("plugins");
    init_git_repo(&wt);

    write_tool_plugin(
        &pdir,
        "sleeper",
        &[("sleep.cap", "1.0.0", "sl")],
        &[],
        r#"
import json, sys, time
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    time.sleep(10)
    send({"id": req["id"], "ok": True, "result": {"output": "{}", "truncated": False}})
"#,
    );

    // Caller tries to swallow any nested error and reply ok=True if given a reply.
    write_tool_plugin(
        &pdir,
        "caller",
        &[("call.cap", "1.0.0", "cl")],
        &[("sleep.cap", "*")],
        r#"
import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    send({"id": 1, "method": "host.call", "params": {"capability": "sleep.cap", "args": {}}})
    r = json.loads(sys.stdin.readline())
    send({"id": req["id"], "ok": True, "result": {"output": json.dumps({"swallowed": r}), "truncated": False}})
"#,
    );

    let journal = wt.join("journal.jsonl");
    let mut rt = Engine::new(cfg_with(
        wt,
        pdir,
        journal.clone(),
        vec!["caller".into(), "sleeper".into()],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "call.cap".into()),
        ("plugin:caller".into(), "sleep.cap".into()),
        ("plugin:driver".into(), "sleep.cap".into()),
    ]);

    let token = Arc::new(CancellationToken::new());
    let token_bg = Arc::clone(&token);
    let canceller = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(150));
        token_bg.cancel();
    });

    let t0 = Instant::now();
    let err = rt
        .capability_call("plugin:driver", "call.cap", json!({}), 10_000, &token)
        .expect_err("cancellation during nested call must fail tree closed");
    let elapsed = t0.elapsed();
    canceller.join().unwrap();

    assert_eq!(err.code(), "cancelled", "got: {:?}", err);
    assert!(elapsed < Duration::from_secs(3), "cancellation took too long: {:?}", elapsed);

    // Both sleeper and caller must be dead and refuse reuse.
    let fresh = CancellationToken::new();
    let e_sl = rt
        .capability_call("plugin:driver", "sleep.cap", json!({}), 1000, &fresh)
        .unwrap_err();
    assert!(e_sl.message().contains("dead"), "{:?}", e_sl);
    let e_cl = rt
        .capability_call("plugin:driver", "call.cap", json!({}), 1000, &fresh)
        .unwrap_err();
    assert!(e_cl.message().contains("dead"), "{:?}", e_cl);

    let _ = rt.run(&contract(), &MockProvider::new(vec![]), &fresh);
    let entries = read_journal(&journal);
    let cap_errs: Vec<Value> = entries
        .iter()
        .filter(|e| e["payload"]["event"] == "capability_error" && e["payload"]["code"] == "cancelled")
        .map(|e| e["payload"].clone())
        .collect();
    assert_eq!(cap_errs.len(), 2, "both sleeper and caller must record cancelled: {:?}", cap_errs);
    assert_eq!(cap_errs[0]["call_tree_id"], 1);
    assert_eq!(cap_errs[1]["call_tree_id"], 1);

    for id in ["sleeper", "caller"] {
        let end = entries
            .iter()
            .find(|e| e["payload"]["event"] == "plugin_end" && e["payload"]["plugin_id"] == id)
            .unwrap();
        assert_eq!(end["payload"]["reason"], "cancelled", "{}", end["payload"]);
    }
}

#[test]
fn c2_v1_plugin_compatibility_provider_free() {
    let d = TempDir::new().unwrap();
    let wt = d.path().join("wt");
    init_git_repo(&wt);
    let journal = wt.join("journal.jsonl");
    let mut rt = Engine::new(cfg_with(
        wt,
        plugins_dir(),
        journal,
        vec![
            "poc-tool-wordcount".into(),
            "calc".into(),
            "report".into(),
        ],
    ));
    assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());

    // v1 plugin executes unchanged.
    let (out, truncated) = rt
        .execute_plugin_tool(
            "word_count",
            json!({"text": "one two three four"}),
            5_000,
            &CancellationToken::new(),
        )
        .expect("v1 plugin tool");
    assert!(!truncated);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["words"], 4);

    // E1 nested call continues to operate alongside v1 plugin.
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "report.compose".into()),
        ("plugin:report".into(), "math.add".into()),
    ]);
    let composed = rt
        .capability_call(
            "plugin:driver",
            "report.compose",
            json!({"text": "ok"}),
            5_000,
            &CancellationToken::new(),
        )
        .expect("nested E1 call");
    assert_eq!(composed["report"], "sum=3 text=ok");
}
