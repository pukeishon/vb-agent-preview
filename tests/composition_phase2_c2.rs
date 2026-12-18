//! Phase 2 — C2 nested-call guarantees: host-generated `CallTreeId`, parent-call
//! identity, strict frame classification (desync fail-closed), and v1/E1
//! compatibility. Exercises the real `calc`/`report` plugins plus injected
//! malformed-frame fixtures.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::policy::default_policy;
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::CancellationToken;

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

fn cfg_with(plugin_dir: PathBuf, journal: PathBuf, tool_plugins: Vec<String>) -> EngineConfig {
    let root = journal.parent().unwrap().to_path_buf();
    EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("idx"),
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

fn cfg(journal: PathBuf, tool_plugins: Vec<String>) -> EngineConfig {
    cfg_with(plugins_dir(), journal, tool_plugins)
}

fn read_journal(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn capability_calls(entries: &[Value]) -> Vec<Value> {
    entries
        .iter()
        .filter(|e| e["payload"]["event"] == "capability_call")
        .map(|e| e["payload"].clone())
        .collect()
}

fn write_fixture(dir: &Path, id: &str, script: &str) {
    let plugin_dir = dir.join(id);
    std::fs::create_dir_all(&plugin_dir).unwrap();
    std::fs::write(plugin_dir.join("fixture.py"), script).unwrap();
    std::fs::write(
        plugin_dir.join("plugin.json"),
        json!({
            "id": id,
            "version": "1.0.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python3", "fixture.py"]},
            "tools": [{"name": "run", "parameters": {"type": "object"}}],
            "capabilities": [{"name": format!("{}.cap", id), "version": "1.0.0", "tool": "run"}],
        })
        .to_string(),
    )
    .unwrap();
}

#[test]
fn c2_nested_call_records_call_tree_and_parent_identity() {
    let d = TempDir::new().unwrap();
    let journal = d.path().join("journal.jsonl");
    let mut rt = Engine::new(cfg(journal.clone(), vec!["calc".into(), "report".into()]));
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "report.compose".into()),
        ("plugin:report".into(), "math.add".into()),
    ]);
    let v = rt
        .capability_call(
            "plugin:driver",
            "report.compose",
            json!({"text": "hello"}),
            10_000,
            &CancellationToken::new(),
        )
        .expect("nested call");
    assert_eq!(v["report"], json!("sum=3 text=hello"));
    rt.drain_capability_events();

    let calls = capability_calls(&read_journal(&journal));
    assert_eq!(calls.len(), 2, "outer + nested capability_call");
    let outer = calls
        .iter()
        .find(|p| p["capability"] == "report.compose")
        .expect("outer call");
    let inner = calls
        .iter()
        .find(|p| p["capability"] == "math.add")
        .expect("nested call");

    let outer_tree = outer["call_tree_id"].as_u64().expect("outer tree id");
    let inner_tree = inner["call_tree_id"].as_u64().expect("inner tree id");
    assert_eq!(outer_tree, inner_tree, "nested call shares the tree id");
    assert!(outer["parent"].is_null(), "top-level call has no parent");

    let parent = &inner["parent"];
    assert_eq!(parent["caller"], "plugin:driver", "parent is the in-flight execute context");
    assert_eq!(parent["capability"], "report.compose");
    assert_eq!(parent["call_tree_id"].as_u64().unwrap(), outer_tree);
    assert_eq!(parent["depth"], 0, "parent depth is the executing context depth");
}

#[test]
fn c2_top_level_calls_allocate_distinct_tree_ids() {
    let d = TempDir::new().unwrap();
    let journal = d.path().join("journal.jsonl");
    let mut rt = Engine::new(cfg(journal.clone(), vec!["calc".into(), "report".into()]));
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "report.compose".into()),
        ("plugin:report".into(), "math.add".into()),
    ]);
    for _ in 0..2 {
        rt.capability_call(
            "plugin:driver",
            "report.compose",
            json!({"text": "x"}),
            10_000,
            &CancellationToken::new(),
        )
        .expect("call");
    }
    rt.drain_capability_events();
    let calls = capability_calls(&read_journal(&journal));
    assert_eq!(calls.len(), 4, "two trees, each with an outer and nested call");
    let trees: HashSet<u64> = calls
        .iter()
        .map(|p| p["call_tree_id"].as_u64().unwrap())
        .collect();
    assert_eq!(trees.len(), 2, "each top-level call gets a distinct tree id");
}

#[test]
fn c2_frame_with_method_and_ok_is_a_protocol_error_and_fails_closed() {
    let d = TempDir::new().unwrap();
    let plugin_dir = d.path().join("plugins");
    let script = r#"
import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "execute":
        # Both method and ok: a desync frame the host must reject (C2-R2.2).
        send({"id": 1, "method": "host.call", "ok": True, "result": {}})
        try:
            sys.stdin.readline()
        except Exception:
            pass
        break
"#;
    write_fixture(&plugin_dir, "badframe", script);
    let journal = d.path().join("journal.jsonl");
    let mut rt = Engine::new(cfg_with(
        plugin_dir,
        journal.clone(),
        vec!["badframe".into()],
    ));
    if let Some(e) = rt.startup_error() {
        let text = std::fs::read_to_string(&journal).unwrap_or_default();
        panic!("startup refused: {} | journal: {}", e, text);
    }
    rt.set_capability_policy(vec![("plugin:driver".into(), "badframe.cap".into())]);
    let err = rt
        .capability_call(
            "plugin:driver",
            "badframe.cap",
            json!({}),
            5_000,
            &CancellationToken::new(),
        )
        .expect_err("desync frame must fail the call");
    assert_eq!(err.code(), "plugin_error", "message: {}", err.message());
    let second = rt
        .capability_call(
            "plugin:driver",
            "badframe.cap",
            json!({}),
            5_000,
            &CancellationToken::new(),
        )
        .expect_err("dead host must not be reused");
    assert_eq!(second.code(), "plugin_error");
}

#[test]
fn c2_unknown_nested_method_errors_without_desync() {
    let d = TempDir::new().unwrap();
    let plugin_dir = d.path().join("plugins");
    let script = r#"
import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    if req.get("method") != "execute":
        send({"id": rid, "ok": False, "error": {"code": "unknown_method", "message": "?"}})
        continue
    send({"id": 1, "method": "bogus.method", "params": {}})
    reply = json.loads(sys.stdin.readline())
    if not reply.get("ok"):
        send({"id": rid, "ok": True, "result": {"output": json.dumps({"code": reply["error"]["code"]}), "truncated": False}})
    else:
        send({"id": rid, "ok": False, "error": {"code": "unexpected", "message": "stream desync"}})
"#;
    write_fixture(&plugin_dir, "bogus", script);
    let journal = d.path().join("journal.jsonl");
    let mut rt = Engine::new(cfg_with(plugin_dir, journal, vec!["bogus".into()]));
    rt.set_capability_policy(vec![("plugin:driver".into(), "bogus.cap".into())]);
    let v = rt
        .capability_call(
            "plugin:driver",
            "bogus.cap",
            json!({}),
            5_000,
            &CancellationToken::new(),
        )
        .expect("unknown nested method must not desync the stream");
    assert_eq!(v["code"], "unknown_method");
}

#[test]
fn c2_v1_plugin_without_nested_frames_still_runs() {
    let d = TempDir::new().unwrap();
    let mut rt = Engine::new(cfg(
        d.path().join("journal.jsonl"),
        vec!["poc-tool-wordcount".into()],
    ));
    assert!(rt.startup_error().is_none());
    let (out, _trunc) = rt
        .execute_plugin_tool(
            "word_count",
            json!({"text": "a b c"}),
            10_000,
            &CancellationToken::new(),
        )
        .expect("v1 tool");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["words"], 3);
    let _ = Duration::from_secs(0);
}
