//! External loop plugin POC tests: subprocess JSON-RPC loop backend.
//!
//! Covers: manifest validation, golden equivalence with built-in ReAct,
//! a genuinely different external control strategy, protocol failures,
//! cancellation, completion enforcement (no forged receipts), budget caps,
//! and RPC overhead accounting in the journal.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use serde_json::json;
use tempfile::TempDir;

use vb_agent::loops::LoopKind;
use vb_agent::policy::default_policy;
use vb_agent::provider::MockProvider;
use vb_agent::runtime::{Engine, EngineConfig};
use vb_agent::types::{
    Budget, CancellationToken, CompletionResponse, TaskContract, Verdict, VerificationPlan,
    VerificationStep,
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

const BROKEN: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(crate::add(1, 2), 3); }\n}\n";
const PATCH: &str = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn add(a: i32, b: i32) -> i32 {\n-    0\n+    a + b\n }\n";

fn write(p: &Path, c: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, c).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
    assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
}

fn make_repo() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    // Unique crate name per fixture repo avoids parallel target/deps collisions
    // when CARGO_TARGET_DIR is shared by the storage-lifecycle wrapper.
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let pkg_name = format!("fixture_pl_{}_{}", std::process::id(), n);
    write(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", pkg_name),
    );
    write(&root.join("src/lib.rs"), BROKEN);
    write(&root.join(".gitignore"), "/target\n");
    git(root, &["init"]);
    git(root, &["config", "core.autocrlf", "false"]);
    git(root, &["config", "user.email", "t@t.t"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", "init"]);
    d
}

fn temp_index(tag: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("vbag-plug-{}-{}-{}.tmp", tag, std::process::id(), n))
}

fn contract(max_steps: usize) -> TaskContract {
    let step = VerificationStep {
        id: "tests".into(),
        command: vec!["cargo".into(), "test".into()],
        expect: "exit_0".into(),
        discriminating: true,
    };
    TaskContract {
        task_id: "plugin-poc".into(),
        goal: "fix add".into(),
        scope_paths: vec!["src/lib.rs".into()],
        test_command: vec!["cargo".into(), "test".into()],
        verification: Some(VerificationPlan {
            baseline_capture: vec!["tests".into()],
            steps: vec![step],
            all_must_pass: true,
            at_least_one_discriminating_improves: true,
        }),
        max_budget: Budget {
            max_steps,
            max_wall_seconds: 120.0,
            max_tool_seconds: 120.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn engine_config(
    repo: &TempDir,
    c: &TaskContract,
    kind: LoopKind,
    plugin_dir: Option<PathBuf>,
) -> EngineConfig {
    EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: temp_index("poc"),
        journal_path: repo.path().join("journal.jsonl"),
        policy: default_policy(),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: kind,
        plugin_dir,
        tool_plugins: vec![],
    }
}

fn run_with(
    repo: &TempDir,
    c: &TaskContract,
    kind: LoopKind,
    plugin_dir: Option<PathBuf>,
    script: Vec<CompletionResponse>,
) -> (vb_agent::types::Receipt, PathBuf) {
    let cfg = engine_config(repo, c, kind, plugin_dir);
    let journal = cfg.journal_path.clone();
    let mut engine = Engine::new(cfg);
    let provider = MockProvider::new(script);
    let receipt = engine.run(c, &provider, &CancellationToken::new());
    (receipt, journal)
}

// Exercise host completion without changing the fixture candidate.
fn passing_contract(max_steps: usize) -> TaskContract {
    let mut c = contract(max_steps);
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "cargo-help".into(),
            command: vec!["cargo".into(), "test".into(), "--help".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    c
}

fn fix_script() -> Vec<CompletionResponse> {
    vec![
        MockProvider::tool_call("1", "apply_patch", json!({"path": "src/lib.rs", "patch": PATCH})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]
}

fn journal_kinds(journal: &Path) -> Vec<String> {
    fs::read_to_string(journal)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v.get("kind").and_then(|k| k.as_str()).map(str::to_string))
        .collect()
}

fn journal_text(journal: &Path) -> String {
    fs::read_to_string(journal).unwrap_or_default()
}

fn plugins_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

/// Write a throwaway plugin dir with the given python body + manifest overrides.
fn write_plugin(tag: &str, id: &str, body: &str, manifest_mut: impl Fn(&mut serde_json::Value)) -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join(id);
    fs::create_dir_all(&dir).unwrap();
    write(&dir.join("loop.py"), body);
    let mut m = json!({
        "id": id, "version": "0.1.0", "protocol_version": "1",
        "roles": ["loop"], "backend": "subprocess",
        "entry": {"command": ["python3", "loop.py"]},
    });
    manifest_mut(&mut m);
    write(&dir.join("plugin.json"), &serde_json::to_string_pretty(&m).unwrap());
    let _ = tag;
    d
}

const REACT_PLUGIN_HEADER: &str = r#"
import json, sys
_next = [1]
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
def call(method, params=None):
    rid = _next[0]; _next[0] += 1
    send({"id": rid, "method": method, "params": params or {}})
    resp = json.loads(sys.stdin.readline())
    if not resp.get("ok"):
        raise SystemExit("host error " + str(resp.get("error")))
    return resp.get("result", {})
init = json.loads(sys.stdin.readline())
messages = init["params"].get("messages", [])
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
"#;

// ---------- manifest validation ----------

#[test]
fn manifest_rejects_bad_protocol_backend_role_and_empty_entry() {
    let root = tempfile::tempdir().unwrap();

    let d1 = write_plugin("x", "badproto", "pass\n", |m| {
        m["protocol_version"] = json!("999");
    });
    assert!(vb_agent::load_plugin("badproto", Some(d1.path().join("badproto").as_path()), "loop").is_err());

    let d2 = write_plugin("x", "badbackend", "pass\n", |m| {
        m["backend"] = json!("wasm");
    });
    assert!(vb_agent::load_plugin("badbackend", Some(d2.path().join("badbackend").as_path()), "loop").is_err());

    let d3 = write_plugin("x", "notloop", "pass\n", |m| {
        m["roles"] = json!(["tool"]);
    });
    assert!(vb_agent::load_plugin("notloop", Some(d3.path().join("notloop").as_path()), "loop").is_err());

    let d4 = write_plugin("x", "emptyentry", "pass\n", |m| {
        m["entry"] = json!({"command": []});
    });
    assert!(vb_agent::load_plugin("emptyentry", Some(d4.path().join("emptyentry").as_path()), "loop").is_err());

    // Search-dir resolution: root contains <id>/plugin.json.
    let _ = root;
    let d5 = write_plugin("x", "goodone", "pass\n", |_| {});
    let loaded = vb_agent::load_plugin("goodone", Some(d5.path()), "loop").expect("load good plugin");
    assert_eq!(loaded.manifest.id, "goodone");
}

// ---------- golden equivalence: external ReAct-like loop == built-in ReAct ----------

#[test]
fn item3_plugin_green_tail_finishes_without_extra_model_call() {
    // Shared green-tail: edit+diff+green test through the plugin must
    // Complete with the same 3 provider calls as built-in ReAct (no
    // final tool-free turn to trigger try_complete).
    let script = vec![
        MockProvider::tool_call("1", "write_file", json!({"path": "src/lib.rs", "content": "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(crate::add(1, 2), 3); }\n}\n"})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::tool_call("3", "run_command", json!({"argv": ["cargo", "test"]})),
        MockProvider::text("fixed"),
    ];
    let repo = make_repo();
    let c = contract(8);
    let journal = repo.path().join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: temp_index("greentail"),
        journal_path: journal.clone(),
        policy: default_policy(),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: LoopKind::Plugin("poc-react-loop".into()),
        plugin_dir: Some(plugins_root()),
        tool_plugins: vec![],
    };
    let mut engine = Engine::new(cfg);
    let provider = MockProvider::new(script);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete, "journal: {}", journal_text(&journal));
    assert_eq!(provider.request_count(), 3, "plugin green tail must not spend a final provider call");
}

#[test]
fn external_react_loop_matches_builtin_journal() {
    let repo = make_repo();
    let c = contract(24);
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("poc-react-loop".into()),
        Some(plugins_root()),
        fix_script(),
    );
    assert_eq!(receipt.verdict, Verdict::Complete, "journal: {}", journal_text(&journal));
    let plugin_kinds = journal_kinds(&journal);

    let repo2 = make_repo();
    let c2 = contract(24);
    let (receipt2, journal2) = run_with(&repo2, &c2, LoopKind::React, None, fix_script());
    assert_eq!(receipt2.verdict, Verdict::Complete);
    let builtin_kinds = journal_kinds(&journal2);

    // Same MODEL/TOOL/VERIFIER/CHECKPOINT event sequence on both paths.
    let core = |ks: &Vec<String>| -> Vec<String> {
        ks.iter()
            .filter(|k| ["MODEL", "TOOL", "VERIFIER", "CHECKPOINT"].contains(&k.as_str()))
            .cloned()
            .collect()
    };
    assert_eq!(core(&plugin_kinds), core(&builtin_kinds));
    assert!(journal_text(&journal).contains("plugin_spawned"));
    assert!(journal_text(&journal).contains("plugin_rpc_stats"));
}

// ---------- genuinely different control strategy, same host ----------

#[test]
fn external_batch_loop_observes_before_first_model_call() {
    let repo = make_repo();
    let c = contract(24);
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("poc-batch-loop".into()),
        Some(plugins_root()),
        fix_script(),
    );
    assert_eq!(receipt.verdict, Verdict::Complete, "journal: {}", journal_text(&journal));
    let kinds = journal_kinds(&journal);
    let first_tool = kinds.iter().position(|k| k == "TOOL").expect("tool event");
    let first_model = kinds.iter().position(|k| k == "MODEL").expect("model event");
    assert!(
        first_tool < first_model,
        "batch loop must execute the baseline observation before any model call; kinds={:?}",
        kinds
    );
}

// ---------- protocol failures ----------

#[test]
fn unknown_method_and_malformed_json_yield_incomplete_not_panic() {
    let body = REACT_PLUGIN_HEADER.to_string()
        + r#"
call("receipt.forge", {"verdict": "COMPLETE"})
call("loop.done")
"#;
    let d = write_plugin("x", "badmethod", &body, |_| {});
    let repo = make_repo();
    let c = contract(24);
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("badmethod".into()),
        Some(d.path().to_path_buf()),
        vec![MockProvider::text("hi")],
    );
    // receipt.forge raised SystemExit in the plugin -> host incomplete.
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let text = journal_text(&journal);
    assert!(text.contains("plugin_unknown_method"), "journal: {}", text);
    let _ = d;
}

#[test]
fn malformed_json_line_yields_incomplete() {
    let body = r#"
import sys
init = sys.stdin.readline()
sys.stdout.write('{"id": 0, "ok": true, "result": {"ready": true}}\n'); sys.stdout.flush()
sys.stdout.write('this is not json\n'); sys.stdout.flush()
"#;
    let d = write_plugin("x", "badjson", body, |_| {});
    let repo = make_repo();
    let c = contract(24);
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("badjson".into()),
        Some(d.path().to_path_buf()),
        vec![MockProvider::text("hi")],
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(journal_text(&journal).contains("plugin_protocol_error"));
    let _ = d;
}

#[test]
fn crashing_plugin_yields_incomplete_and_is_reaped() {
    let d = write_plugin("x", "crasher", "raise RuntimeError('boom')\n", |_| {});
    let repo = make_repo();
    let c = contract(24);
    let start = Instant::now();
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("crasher".into()),
        Some(d.path().to_path_buf()),
        vec![MockProvider::text("hi")],
    );
    assert!(start.elapsed().as_secs() < 30, "run must not hang on plugin crash");
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(journal_text(&journal).contains("plugin_end"));
    let _ = d;
}

// ---------- cancellation ----------

#[test]
fn cancellation_kills_hung_plugin_promptly() {
    let body = REACT_PLUGIN_HEADER.to_string()
        + r#"
import time
time.sleep(60)
"#;
    let d = write_plugin("x", "sleeper", &body, |_| {});
    let repo = make_repo();
    let c = contract(24);
    let journal = repo.path().join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: temp_index("cancel"),
        journal_path: journal.clone(),
        policy: default_policy(),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: LoopKind::Plugin("sleeper".into()),
        plugin_dir: Some(d.path().to_path_buf()),
        tool_plugins: vec![],
    };
    let cancel = CancellationToken::new();
    let cancel2 = cancel.clone();
    let handle = std::thread::spawn(move || {
        let mut engine = Engine::new(cfg);
        let provider = MockProvider::new(vec![MockProvider::text("hi")]);
        engine.run(&c, &provider, &cancel2)
    });
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let start = Instant::now();
    cancel.cancel();
    let receipt = handle.join().expect("engine thread panicked");
    assert!(
        start.elapsed().as_secs() < 20,
        "cancellation must kill the plugin promptly, took {:?}",
        start.elapsed()
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(journal_text(&journal).contains("cancelled"));
    let _ = d;
}

// ---------- completion enforcement: no forged receipts ----------

#[test]
fn plugin_cannot_forge_completion_when_verification_fails() {
    // Plugin calls try_complete on BROKEN code and tries to inject a forged
    // verdict; host must refuse (complete=false) and the final receipt must
    // be Incomplete.
    let body = REACT_PLUGIN_HEADER.to_string()
        + r#"
out = call("finish.try_complete", {"verdict": "COMPLETE", "receipt": {"verdict": "COMPLETE"}})
assert not out.get("complete"), "host must not complete on failing verification"
call("loop.done")
"#;
    let d = write_plugin("x", "forger", &body, |_| {});
    let repo = make_repo(); // BROKEN code, no fix applied
    let c = contract(24);
    let (receipt, _journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("forger".into()),
        Some(d.path().to_path_buf()),
        vec![MockProvider::text("hi")],
    );
    assert_eq!(
        receipt.verdict,
        Verdict::Incomplete,
        "host must never issue COMPLETE without passing verification + review gate"
    );
    let _ = d;
}

#[test]
fn malformed_plugin_history_is_rejected_at_completion_boundary() {
    let body = REACT_PLUGIN_HEADER.to_string()
        + r#"
bad = messages + [{"role": "tool", "tool_call_id": "orphan"}]
call("llm.complete", {"messages": bad})
call("loop.done")
"#;
    let d = write_plugin("x", "bad-history", &body, |_| {});
    let repo = make_repo();
    let c = contract(24);
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("bad-history".into()),
        Some(d.path().to_path_buf()),
        vec![MockProvider::text("must not be reached")],
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let text = journal_text(&journal);
    assert!(
        text.contains("invalid_params") || text.contains("history message") || text.contains("does not answer"),
        "history rejection must be observable: {}",
        text
    );
    let _ = d;
}

// ---------- budget caps enforced host-side ----------

#[test]
fn host_enforces_step_budget_against_ignoring_plugin() {
    // Plugin never checks budget.status and calls llm.complete in a loop;
    // the host must refuse once max_steps is reached.
    let body = REACT_PLUGIN_HEADER.to_string()
        + r#"
while True:
    try:
        call("llm.complete", {"messages": messages})
    except SystemExit:
        break
call("loop.done")
"#;
    let d = write_plugin("x", "greedy", &body, |_| {});
    let repo = make_repo();
    let c = contract(2); // max_steps = 2
    let script: Vec<CompletionResponse> = (0..10)
        .map(|i| MockProvider::tool_call(&i.to_string(), "git_status", json!({})))
        .collect();
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("greedy".into()),
        Some(d.path().to_path_buf()),
        script,
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(
        receipt.used_budget.steps_used <= 2,
        "steps_used={} must not exceed budget",
        receipt.used_budget.steps_used
    );
    assert!(journal_text(&journal).contains("budget_exhausted") || receipt.used_budget.steps_used <= 2);
    let _ = d;
}

// ---------- RPC overhead accounting ----------

#[test]
fn rpc_overhead_is_recorded_in_journal() {
    let repo = make_repo();
    let c = contract(24);
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("poc-react-loop".into()),
        Some(plugins_root()),
        fix_script(),
    );
    assert_eq!(receipt.verdict, Verdict::Complete);
    let text = journal_text(&journal);
    for ev in ["plugin_spawned", "plugin_rpc_stats", "plugin_end"] {
        assert!(text.contains(ev), "missing journal event {}: {}", ev, text);
    }
    // Plugin identity: manifest + code hashes recorded at spawn.
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        if v.get("payload").and_then(|p| p.get("event")).and_then(|e| e.as_str()) == Some("plugin_spawned") {
            let p = v.get("payload").unwrap();
            assert_eq!(p.get("plugin_version").and_then(|x| x.as_str()), Some("0.1.0"));
            let mh = p.get("manifest_sha256").and_then(|x| x.as_str()).unwrap();
            assert_eq!(mh.len(), 64, "manifest sha256 hex: {}", mh);
            let code = p.get("code_sha256").and_then(|x| x.as_array()).unwrap();
            assert_eq!(code.len(), 1, "entry script hashed: {:?}", code);
            assert_eq!(code[0].get(0).and_then(|x| x.as_str()), Some("loop.py"));
            assert_eq!(code[0].get(1).and_then(|x| x.as_str()).unwrap().len(), 64);
        }
    }
    // Parse the stats event and sanity-check recorded overhead.
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { continue };
        if v.get("payload").and_then(|p| p.get("event")).and_then(|e| e.as_str()) == Some("plugin_rpc_stats") {
            let p = v.get("payload").unwrap();
            assert!(p.get("rpc_count").and_then(|n| n.as_u64()).unwrap_or(0) >= 3);
            assert!(p.get("spawn_ms").is_some());
            return;
        }
    }
    panic!("plugin_rpc_stats payload not found");
}

// ---------- Cycle 3 corrective-4 regressions (C7/C11) ----------

/// Raw-call header: returns the full response envelope (ok/error) instead
/// of raising, so tests can assert on host error codes.
const RAW_PLUGIN_HEADER: &str = r#"
import json, sys
_next = [1]
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
def call(method, params=None):
    rid = _next[0]; _next[0] += 1
    send({"id": rid, "method": method, "params": params or {}})
    return json.loads(sys.stdin.readline())
init = json.loads(sys.stdin.readline())
messages = init["params"].get("messages", [])
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
"#;

#[test]
fn c7_rpc_dispatches_exact_output_cap_batch_like_builtin() {
    // A model call reporting exactly max_output_tokens must not strand its
    // already-produced tool batch: built-in ReAct executes it, and the RPC
    // tools.execute path must apply the same policy.
    let body = RAW_PLUGIN_HEADER.to_string()
        + r#"
r = call("llm.complete")
tc = r["result"]["tool_calls"][0]
call("session.messages.append", {"messages": [{"role": "assistant", "content": None,
  "tool_calls": [{"id": tc["id"], "type": "function",
                  "function": {"name": tc["name"], "arguments": json.dumps(tc["args"])}}]}]})
res = call("tools.execute", tc)
assert res.get("ok"), res
call("loop.done")
"#;
    let d = write_plugin("x", "exact-cap", &body, |_| {});
    let repo = make_repo();
    let mut c = contract(24);
    c.max_budget.max_output_tokens = 5;
    let mut resp = MockProvider::tool_call("a", "read_file", json!({"path": "src/lib.rs"}));
    resp.usage.completion_tokens = 5;
    let (receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("exact-cap".into()),
        Some(d.path().to_path_buf()),
        vec![resp],
    );
    let text = journal_text(&journal);
    assert!(text.contains("\"kind\":\"TOOL\"") || text.contains("\"TOOL\""), "exact-cap batch must dispatch: {}", text);
    assert_eq!(receipt.used_budget.output_tokens, 5);
    let _ = d;
}

#[test]
fn c11_terminal_journal_failure_after_finish_receipt_downgrades_final_receipt() {
    // Fault injection: after a successful finish.try_complete, replace the
    // journal file with a directory so the host's terminal plugin_end /
    // plugin_rpc_stats writes fail. The final receipt must not claim
    // COMPLETE / journal_durable.
    let repo = make_repo();
    let journal_path = repo.path().join("journal.jsonl");
    let prefix_path = repo.path().join("audit-prefix.jsonl");
    let jp = serde_json::to_string(&journal_path.to_string_lossy()).unwrap();
    let pp = serde_json::to_string(&prefix_path.to_string_lossy()).unwrap();
    let body = RAW_PLUGIN_HEADER.to_string()
        + &format!(
            r#"
r = call("finish.try_complete")
assert r["result"]["complete"], r
import os
os.rename({}, {})
os.mkdir({})
call("loop.done")
"#,
            jp, pp, jp
        );
    let d = write_plugin("x", "late-fail", &body, |_| {});
    let c = passing_contract(24);
    let (receipt, _journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("late-fail".into()),
        Some(d.path().to_path_buf()),
        vec![],
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete, "terminal journal failure must downgrade completion");
    assert!(!receipt.journal_durable, "receipt must not claim durability after terminal write failure");
    assert!(receipt.journal_write_failures > 0, "failure count must be reported");
    assert!(receipt.journal_warning.is_some());
    let _ = d;
}

#[test]
fn d4_rpc_tool_dispatch_at_exact_step_cap_matches_builtin() {
    // D4 (original step-accounting discrepancy): the RPC dispatch gate
    // must exclude steps exactly like built-in ReAct. At steps==max_steps
    // the already-produced batch dispatches, while NEW generation refuses.
    let body = RAW_PLUGIN_HEADER.to_string()
        + r#"
r = call("llm.complete")
tc = r["result"]["tool_calls"][0]
call("session.messages.append", {"messages": [{"role": "assistant", "content": None,
  "tool_calls": [{"id": tc["id"], "type": "function",
                  "function": {"name": tc["name"], "arguments": json.dumps(tc["args"])}}]}]})
res = call("tools.execute", tc)
assert res.get("ok"), res
again = call("llm.complete")
assert not again.get("ok") and again["error"]["code"] == "budget_exhausted", again
call("loop.done")
"#;
    let d = write_plugin("x", "exact-steps", &body, |_| {});
    let repo = make_repo();
    let c = contract(1); // max_steps = 1: the producing call exhausts steps
    let (_receipt, journal) = run_with(
        &repo,
        &c,
        LoopKind::Plugin("exact-steps".into()),
        Some(d.path().to_path_buf()),
        vec![MockProvider::tool_call("a", "read_file", json!({"path": "src/lib.rs"}))],
    );
    let text = journal_text(&journal);
    assert!(text.contains("\"TOOL\""), "exact-step-cap batch must dispatch: {}", text);
    let _ = d;
}

#[test]
fn d5_plugin_loop_gets_shared_context_truncation() {
    // D5 parity: an RPC plugin loop must receive the same host-side
    // context truncation as built-in ReAct, applied in the shared
    // completion path. The plugin appends two plain assistant turns;
    // the host drops the oldest (placeholder inserted) before the
    // second request, keeping the last turn intact.
    let body = RAW_PLUGIN_HEADER.to_string()
        + r#"
call("llm.complete")
call("session.messages.append", {"messages": [{"role": "assistant", "content": "A" * 3000}]})
call("session.messages.append", {"messages": [{"role": "assistant", "content": "B" * 3000}]})
call("llm.complete")
call("loop.done")
"#;
    let d = write_plugin("x", "trunc-parity", &body, |_| {});
    let repo = make_repo();
    let journal = repo.path().join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: temp_index("trunc"),
        journal_path: journal.clone(),
        policy: default_policy(),
        scope_paths: vec!["src/lib.rs".into()],
        context_budget_tokens: 200,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: LoopKind::Plugin("trunc-parity".into()),
        plugin_dir: Some(d.path().to_path_buf()),
        tool_plugins: vec![],
    };
    let mut engine = Engine::new(cfg);
    let provider = MockProvider::new(vec![MockProvider::text("one"), MockProvider::text("two")]);
    let _receipt = engine.run(&contract(24), &provider, &CancellationToken::new());
    let reqs = provider.requests.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    let contents: Vec<String> = reqs[1]
        .messages
        .iter()
        .filter_map(|m| m.get("content").and_then(|c| c.as_str()).map(str::to_string))
        .collect();
    assert!(
        contents.iter().any(|c| c.contains("truncated to fit the context budget")),
        "second request must carry the truncation placeholder: {:?}",
        contents.len()
    );
    assert!(contents.iter().any(|c| c == &"B".repeat(3000)), "last turn must be retained");
    assert!(!contents.iter().any(|c| c == &"A".repeat(3000)), "oldest plain turn must be dropped");
    let text = journal_text(&journal);
    assert!(text.contains("context_truncated"), "truncation must be journaled for plugin loops");
    let _ = d;
}

// ---------- P1 checker/production parity ----------

fn read_file_call(id: &str) -> vb_agent::types::ToolCall {
    vb_agent::types::ToolCall { extra_content: None,
        args_raw: "{\"path\":\"src/lib.rs\"}".into(),
        id: id.into(),
        name: "read_file".into(),
        args: json!({"path": "src/lib.rs"}),
    }
}

fn git_diff_call(id: &str) -> vb_agent::types::ToolCall {
    vb_agent::types::ToolCall { extra_content: None,
        args_raw: "{}".into(),
        id: id.into(),
        name: "git_diff".into(),
        args: json!({}),
    }
}

/// The two P1 counterexamples, adjudicated by BOTH the conformance checker
/// (`vb-agent plugin check`) and the production runtime (`Engine`). They must
/// agree: case 1 is rejected by both, case 2 is accepted by both.
#[test]
fn p1_checker_and_production_agree_on_both_counterexamples() {
    let secret_envs: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS
        .iter()
        .map(|s| s.to_string())
        .collect();

    // ---- Case 1: foreign dispatch while a transcript-pending call exists. ----
    let case1 = RAW_PLUGIN_HEADER.to_string()
        + r#"
r = call("llm.complete")
tcs = r["result"]["tool_calls"]
call("session.messages.append_assistant")
for tc in tcs:
    r = call("tools.execute", tc)
msgs = r["result"]["messages"]
inject = msgs + [{"role": "assistant", "content": None, "tool_calls": [{"id": "x1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"src/lib.rs\"}"}}]}]
r = call("session.messages.set", {"messages": inject})
call("tools.execute", {"id": "host-directed", "name": "read_file", "args": {"path": "src/lib.rs"}, "args_raw": "{\"path\":\"src/lib.rs\"}"})
call("loop.done")
"#;
    let d1 = write_plugin("x", "parity-order", &case1, |_| {});
    let repo = make_repo();
    let (receipt, journal) = run_with(
        &repo,
        &contract(24),
        LoopKind::Plugin("parity-order".into()),
        Some(d1.path().to_path_buf()),
        vec![
            MockProvider::tool_calls(vec![read_file_call("a"), git_diff_call("b")]),
            MockProvider::text("done"),
        ],
    );
    let text = journal_text(&journal);
    assert_eq!(receipt.verdict, Verdict::Incomplete, "journal: {}", text);
    assert!(
        text.contains("tool_order_violation"),
        "production must reject the foreign dispatch: {}",
        text
    );
    let cr = vb_agent::plugin::check_plugin(
        "parity-order",
        Some(d1.path()),
        vb_agent::plugin::RoleFilter::All,
        &secret_envs,
    );
    assert!(!cr.passed, "checker must reject case 1: {:?}", cr.roles);

    // ---- Case 2: withholding session.messages.append_assistant. ----
    let case2 = RAW_PLUGIN_HEADER.to_string()
        + r#"
r = call("llm.complete")
tcs = r["result"]["tool_calls"]
assert len(tcs) == 2, tcs
for tc in tcs:
    r = call("tools.execute", tc)
    assert r.get("ok") and r["result"]["ok"], r
msgs = call("session.messages.get")["result"]["messages"]
assert msgs == messages, msgs
assert all(m["role"] != "tool" and "tool_call_id" not in m for m in msgs), msgs
r = call("llm.complete", {"messages": msgs})
call("loop.done")
"#;
    let d2 = write_plugin("x", "parity-withhold", &case2, |_| {});
    let repo2 = make_repo();
    let (receipt2, journal2) = run_with(
        &repo2,
        &contract(24),
        LoopKind::Plugin("parity-withhold".into()),
        Some(d2.path().to_path_buf()),
        vec![
            MockProvider::tool_calls(vec![read_file_call("a"), git_diff_call("b")]),
            MockProvider::text("done"),
        ],
    );
    let text2 = journal_text(&journal2);
    assert_eq!(receipt2.verdict, Verdict::Incomplete, "journal: {}", text2);
    let entries = vb_agent::journal::Journal::read_entries(&journal2).unwrap();
    let tools: Vec<_> = entries.iter().filter(|e| e.kind == "TOOL")
        .map(|e| &e.payload).collect();
    assert_eq!(tools.len(), 2, "journal: {text2}");
    for (tool, (id, name)) in tools.into_iter().zip([("a", "read_file"), ("b", "git_diff")]) {
        assert_eq!((tool["id"].as_str(), tool["name"].as_str(), tool["ok"].as_bool()),
            (Some(id), Some(name), Some(true)), "journal: {text2}");
        assert!(entries.iter().any(|e| e.payload["event"] == "tool_result_not_replayed"
            && e.payload["tool_call_id"] == id), "journal: {text2}");
    }
    assert!(entries.iter().any(|e| e.kind == "MODEL" && e.payload["text"] == "done"),
        "plugin must pass its final history assertions before the next completion: {text2}");
    let cr2 = vb_agent::plugin::check_plugin(
        "parity-withhold",
        Some(d2.path()),
        vb_agent::plugin::RoleFilter::All,
        &secret_envs,
    );
    assert!(cr2.passed, "checker must accept case 2: {:?}", cr2.roles);
}

#[test]
fn checker_rejects_dispatch_that_conflicts_with_transcript_even_with_pending_ledger() {
    // The issued probe ledger is nonempty, but the validated transcript has a
    // different pending call. Production's transcript order must win; the
    // checker must not certify a dispatch that the real Engine refuses.
    let body = RAW_PLUGIN_HEADER.to_string() + r#"
r = call("llm.complete")
tcs = r["result"]["tool_calls"]
base = r["result"]["messages"]
inject = base + [{"role": "assistant", "content": None, "tool_calls": [{"id": "x1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"src/lib.rs\"}"}}]}]
s = call("session.messages.set", {"messages": inject})
assert s.get("ok"), s
call("tools.execute", tcs[0])
s = call("session.messages.set", {"messages": base})
assert s.get("ok"), s
call("tools.execute", tcs[1])
call("loop.done")
"#;
    let d = write_plugin("x", "ledger-transcript-order", &body, |_| {});
    let repo = make_repo();
    let (_receipt, journal) = run_with(
        &repo, &contract(24), LoopKind::Plugin("ledger-transcript-order".into()),
        Some(d.path().to_path_buf()),
        vec![MockProvider::tool_calls(vec![read_file_call("a"), git_diff_call("b")])],
    );
    let text = journal_text(&journal);
    assert!(text.contains("tool_order_violation"), "production must reject before execution: {}", text);
    assert!(!text.lines().filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .any(|event| event["kind"] == "TOOL" && event["payload"]["id"] == "a"),
        "rejected read must not execute: {}", text);
    let secret_envs: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS.iter().map(|s| s.to_string()).collect();
    let cr = vb_agent::plugin::check_plugin("ledger-transcript-order", Some(d.path()), vb_agent::plugin::RoleFilter::All, &secret_envs);
    assert!(!cr.passed, "checker must reject the production-refused dispatch: {:?}", cr.roles);
    assert!(format!("{:?}", cr.roles).contains("expected x1"), "must reject for transcript order: {:?}", cr.roles);
}

#[test]
fn withheld_batch_rejects_b_first_before_tool_journal() {
    // Withhold the assistant turn: only the issued order can reject B first.
    let body = RAW_PLUGIN_HEADER.to_string() + r#"
r = call("llm.complete")
tcs = r["result"]["tool_calls"]
call("tools.execute", tcs[1])
call("loop.done")
"#;
    let d = write_plugin("x", "withheld-b-first", &body, |_| {});
    let repo = make_repo();
    let (_receipt, journal) = run_with(
        &repo, &contract(24), LoopKind::Plugin("withheld-b-first".into()),
        Some(d.path().to_path_buf()),
        vec![MockProvider::tool_calls(vec![read_file_call("a"), git_diff_call("b")])],
    );
    let text = journal_text(&journal);
    let events: Vec<serde_json::Value> = text.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let tools: Vec<_> = events.iter().filter(|event| event["kind"] == "TOOL")
        .map(|event| &event["payload"]["id"]).collect();
    assert!(tools.is_empty(), "B-first must execute no tools; journaled IDs: {:?}", tools);
    assert!(events.iter().any(|event| {
        let payload = &event["payload"];
        payload["event"] == "tool_order_violation" && payload["tool_call_id"] == "b" && payload["expected"] == "a"
    }), "production must reject B-first for issued order: {}", text);
    let secret_envs: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS.iter().map(|s| s.to_string()).collect();
    let cr = vb_agent::plugin::check_plugin("withheld-b-first", Some(d.path()), vb_agent::plugin::RoleFilter::All, &secret_envs);
    assert!(!cr.passed, "checker must reject B-first too: {:?}", cr.roles);
    assert!(format!("{:?}", cr.roles).contains("expected 1, got 2:git_diff"), "checker must reject for issued order: {:?}", cr.roles);
}

#[test]
fn newer_completion_retires_abandoned_issued_ids() {
    let body = RAW_PLUGIN_HEADER.to_string() + r#"
old = call("llm.complete")["result"]["tool_calls"]
new = call("llm.complete")["result"]["tool_calls"]
for tc in new:
    r = call("tools.execute", tc)
    assert r.get("ok") and r["result"]["ok"], r
# Try the old head after draining the new batch. No order veto remains to
# mask accidental admission of an old but correctly bound envelope.
r = call("tools.execute", old[0])
assert not r.get("ok") or not r["result"]["ok"], r
call("loop.done")
"#;
    let d = write_plugin("x", "retire-issued", &body, |_| {});
    let repo = make_repo();
    let (_, journal) = run_with(
        &repo,
        &contract(24),
        LoopKind::Plugin("retire-issued".into()),
        Some(d.path().to_path_buf()),
        vec![
            MockProvider::tool_calls(vec![read_file_call("old-a"), git_diff_call("old-b")]),
            MockProvider::tool_calls(vec![read_file_call("new-a"), git_diff_call("new-b")]),
        ],
    );
    let entries = vb_agent::journal::Journal::read_entries(&journal).unwrap();
    let ids: Vec<_> = entries.iter().filter(|e| e.kind == "TOOL")
        .map(|e| e.payload["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["new-a", "new-b"], "only the new batch may execute");
    assert!(entries.iter().any(|e| e.payload["event"] == "tool_id_rejected"
        && e.payload["tool_call_id"] == "old-a"
        && e.payload["reason"].as_str().unwrap().contains("retired")));

    // The checker's second (tool-free) completion must also retire the old FIFO.
    let secrets = vb_agent::plugin::DEFAULT_SECRET_ENVS.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let cr = vb_agent::plugin::check_plugin("retire-issued", Some(d.path()), vb_agent::plugin::RoleFilter::All, &secrets);
    let diagnostics = format!("{:?}", cr.roles);
    assert!(!cr.passed && diagnostics.contains("tool-call id 1 was retired"), "{diagnostics}");
    assert!(!diagnostics.contains("never dispatched"), "abandoned calls are not still pending: {diagnostics}");
}

#[test]
fn withheld_green_tail_waits_for_issued_batch_exhaustion() {
    let body = RAW_PLUGIN_HEADER.to_string() + r#"
tcs = call("llm.complete")["result"]["tool_calls"]
first = call("tools.execute", tcs[0])["result"]
assert first["ok"] and not first.get("complete"), first
last = call("tools.execute", tcs[1])["result"]
assert last["ok"] and last["complete"] and last["receipt"]["verdict"] == "COMPLETE", last
call("loop.done")
"#;
    let d = write_plugin("x", "withheld-green-tail", &body, |_| {});
    let repo = make_repo();
    let mut c = passing_contract(8);
    let argv = &mut c.verification.as_mut().unwrap().steps[0].command;
    argv.splice(2..2, ["--offline".into(), "--locked".into()]);
    let batch = ["first", "last"].into_iter().map(|id| vb_agent::types::ToolCall { extra_content: None,
        id: id.into(),
        name: "run_command".into(),
        args: json!({"argv": argv}),
        args_raw: String::new(),
    }).collect();
    let (receipt, journal) = run_with(
        &repo, &c, LoopKind::Plugin("withheld-green-tail".into()),
        Some(d.path().to_path_buf()), vec![MockProvider::tool_calls(batch)],
    );
    let entries = vb_agent::journal::Journal::read_entries(&journal).unwrap();
    let tools: Vec<_> = entries.iter().filter(|e| e.kind == "TOOL")
        .map(|e| &e.payload).collect();
    assert_eq!(tools.len(), 2, "both green commands must run before finishing: {}", journal_text(&journal));
    assert_eq!(tools[0]["id"], "first");
    assert_eq!(tools[1]["id"], "last");
    assert_eq!(receipt.verdict, Verdict::Complete, "journal: {}", journal_text(&journal));
}

#[test]
fn parity_post_handshake_zero_id_is_a_normal_request() {
    // The first id=0 message is the init response; a later id=0 request is
    // a documented-valid request, not another handshake response.
    let body = RAW_PLUGIN_HEADER.to_string() + r#"
import queue, threading
send({"id": 0, "method": "budget.status", "params": {}})
q = queue.Queue()
threading.Thread(target=lambda: q.put(sys.stdin.readline()), daemon=True).start()
try:
    raw = q.get(timeout=2.0)
    zero = json.loads(raw)
except queue.Empty:
    open("trace.json", "w").write(json.dumps({"zero": None}))
    send({"id": 99, "method": "loop.done", "params": {}})
    sys.exit(0)
normal = call("budget.status")
done = call("loop.done")
open("trace.json", "w").write(json.dumps({"zero": zero, "normal": normal, "done": done}))
"#;
    let secrets: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS.iter().map(|s| s.to_string()).collect();
    let checker_dir = write_plugin("x", "zero-checker", &body, |_| {});
    let report = vb_agent::plugin::check_plugin("zero-checker", Some(checker_dir.path()), vb_agent::plugin::RoleFilter::All, &secrets);
    let checker: serde_json::Value = serde_json::from_slice(&fs::read(checker_dir.path().join("zero-checker/trace.json")).unwrap()).unwrap();
    assert!(report.passed, "checker: {:?}", report.roles);
    assert_eq!(checker["zero"]["id"], 0, "checker must echo ID 0: {}", checker);
    assert_eq!(checker["zero"]["ok"], true);
    assert!(checker["zero"]["result"]["steps_used"].is_number(), "first reply must be budget.status, not an init echo: {}", checker);
    assert_eq!(checker["normal"]["id"], 1);
    assert_eq!(checker["normal"]["ok"], true);
    assert_eq!(checker["done"]["id"], 2);
    assert_eq!(checker["done"]["result"]["done"], true);

    let host_dir = write_plugin("x", "zero-host", &body, |_| {});
    let repo = make_repo();
    let mut c = contract(24);
    c.verification = Some(VerificationPlan { baseline_capture: vec![], steps: vec![], all_must_pass: true, at_least_one_discriminating_improves: false });
    let (receipt, journal) = run_with(&repo, &c, LoopKind::Plugin("zero-host".into()), Some(host_dir.path().to_path_buf()), vec![]);
    let host: serde_json::Value = serde_json::from_slice(&fs::read(host_dir.path().join("zero-host/trace.json")).unwrap()).unwrap();
    let events: Vec<serde_json::Value> = journal_text(&journal).lines().filter_map(|line| serde_json::from_str(line).ok()).collect();
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(!events.iter().any(|e| e["kind"] == "TOOL" || e["kind"] == "MODEL"), "budget/status must not execute tools or call a provider: {:?}", events);
    assert_eq!(host["zero"]["id"], 0, "host must respond to post-handshake ID 0: {}", host);
    assert_eq!(host["zero"]["ok"], true);
    assert!(host["zero"]["result"]["steps_used"].is_number(), "first reply must be budget.status, not an init echo: {}", host);
    assert_eq!(host["normal"]["id"], 1);
    assert_eq!(host["normal"]["ok"], true);
    assert_eq!(host["done"]["id"], 2);
    assert_eq!(host["done"]["result"]["done"], true);
}

#[test]
fn parity_post_complete_tool_calls_are_rejected_without_side_effects() {
    // Both paths return complete, then the plugin improperly dispatches tools.
    // The real host must keep its receipt and refuse the RPC; the checker must
    // reject the same violated rule rather than certifying the plugin.
    let body = RAW_PLUGIN_HEADER.to_string() + r#"
r = call("llm.complete")
tcs = r["result"]["tool_calls"]
finish = call("finish.try_complete")
first = call("tools.execute", tcs[0])
second = call("tools.execute", tcs[1])
done = call("loop.done")
open("trace.json", "w").write(json.dumps({"finish": finish, "first": first, "second": second, "done": done}))
"#;
    let host_dir = write_plugin("x", "finished-host", &body, |_| {});
    let repo = make_repo();
    let c = passing_contract(24);
    let (receipt, journal) = run_with(&repo, &c, LoopKind::Plugin("finished-host".into()), Some(host_dir.path().to_path_buf()), vec![MockProvider::tool_calls(vec![read_file_call("a"), git_diff_call("b")])]);
    let host: serde_json::Value = serde_json::from_slice(&fs::read(host_dir.path().join("finished-host/trace.json")).unwrap()).unwrap();
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert_eq!(host["finish"]["id"], 2);
    assert_eq!(host["finish"]["result"]["complete"], true);
    assert_eq!(host["first"]["id"], 3);
    assert_eq!(host["first"]["ok"], false);
    assert_eq!(host["first"]["error"]["code"], "plugin_finished");
    assert_eq!(host["second"]["id"], 4);
    assert_eq!(host["second"]["error"]["code"], "plugin_finished");
    assert_eq!(host["done"]["id"], 5);
    assert_eq!(host["done"]["result"]["done"], true);
    let events: Vec<serde_json::Value> = journal_text(&journal).lines().filter_map(|line| serde_json::from_str(line).ok()).collect();
    assert!(!events.iter().any(|e| e["kind"] == "TOOL"), "post-complete calls must have no tool side effects: {:?}", events);

    let secrets: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS.iter().map(|s| s.to_string()).collect();
    let checker_dir = write_plugin("x", "finished-checker", &body, |_| {});
    let report = vb_agent::plugin::check_plugin("finished-checker", Some(checker_dir.path()), vb_agent::plugin::RoleFilter::All, &secrets);
    let checker: serde_json::Value = serde_json::from_slice(&fs::read(checker_dir.path().join("finished-checker/trace.json")).unwrap()).unwrap();
    assert!(!report.passed, "checker must reject RPC after COMPLETE: {:?}", report.roles);
    assert_eq!(checker["finish"]["id"], 2);
    assert_eq!(checker["finish"]["result"]["complete"], true);
    assert_eq!(checker["first"]["id"], 3);
    assert_eq!(checker["first"]["ok"], false);
    assert_eq!(checker["first"]["error"]["code"], "plugin_finished");
    assert_eq!(checker["second"]["id"], 4);
    assert_eq!(checker["second"]["error"]["code"], "plugin_finished");
    assert_eq!(checker["done"]["id"], 5);
    assert_eq!(checker["done"]["result"]["done"], true);
}

#[test]
fn parity_finish_complete_then_loop_done_is_allowed() {
    let body = RAW_PLUGIN_HEADER.to_string() + r#"
finish = call("finish.try_complete")
done = call("loop.done")
open("trace.json", "w").write(json.dumps({"finish": finish, "done": done}))
"#;
    let host_dir = write_plugin("x", "finished-ok-host", &body, |_| {});
    let repo = make_repo();
    let c = passing_contract(24);
    let (receipt, journal) = run_with(&repo, &c, LoopKind::Plugin("finished-ok-host".into()), Some(host_dir.path().to_path_buf()), vec![]);
    let host: serde_json::Value = serde_json::from_slice(&fs::read(host_dir.path().join("finished-ok-host/trace.json")).unwrap()).unwrap();
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert_eq!(host["finish"]["id"], 1);
    assert_eq!(host["finish"]["result"]["complete"], true);
    assert_eq!(host["done"]["id"], 2);
    assert_eq!(host["done"]["result"]["done"], true);
    assert!(!journal_text(&journal).lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).any(|e| e["kind"] == "TOOL"));
    let secrets: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS.iter().map(|s| s.to_string()).collect();
    let checker_dir = write_plugin("x", "finished-ok-checker", &body, |_| {});
    let report = vb_agent::plugin::check_plugin("finished-ok-checker", Some(checker_dir.path()), vb_agent::plugin::RoleFilter::All, &secrets);
    let checker: serde_json::Value = serde_json::from_slice(&fs::read(checker_dir.path().join("finished-ok-checker/trace.json")).unwrap()).unwrap();
    assert!(report.passed, "valid completion must pass: {:?}", report.roles);
    assert_eq!(checker["finish"]["id"], 1);
    assert_eq!(checker["finish"]["result"]["complete"], true);
    assert_eq!(checker["done"]["id"], 2);
    assert_eq!(checker["done"]["result"]["done"], true);
}

#[test]
fn host_incomplete_finish_does_not_block_subsequent_status() {
    // The checker always simulates COMPLETE; this is a real-host control only.
    let body = RAW_PLUGIN_HEADER.to_string() + r#"
finish = call("finish.try_complete")
status = call("budget.status")
done = call("loop.done")
open("trace.json", "w").write(json.dumps({"finish": finish, "status": status, "done": done}))
"#;
    let d = write_plugin("x", "incomplete-finish", &body, |_| {});
    let repo = make_repo();
    let (receipt, journal) = run_with(&repo, &contract(24), LoopKind::Plugin("incomplete-finish".into()), Some(d.path().to_path_buf()), vec![]);
    let host: serde_json::Value = serde_json::from_slice(&fs::read(d.path().join("incomplete-finish/trace.json")).unwrap()).unwrap();
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert_eq!(host["finish"]["id"], 1);
    assert_eq!(host["finish"]["result"]["complete"], false);
    assert_eq!(host["status"]["id"], 2);
    assert_eq!(host["status"]["ok"], true, "incomplete finish must not seal: {}", host);
    assert_eq!(host["done"]["id"], 3);
    assert_eq!(host["done"]["result"]["done"], true);
    assert!(!journal_text(&journal).lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).any(|e| e["kind"] == "TOOL"));
}

#[test]
fn request_id_zero_before_init_response_is_not_a_handshake() {
    let body = r#"
import json, sys
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": 0, "method": "budget.status", "params": {}}) + "\n")
sys.stdout.write(json.dumps({"id": 1, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
"#;
    let d = write_plugin("x", "premature-zero", body, |_| {});
    let repo = make_repo();
    let mut c = contract(24);
    c.verification = Some(VerificationPlan { baseline_capture: vec![], steps: vec![], all_must_pass: true, at_least_one_discriminating_improves: false });
    let (receipt, journal) = run_with(&repo, &c, LoopKind::Plugin("premature-zero".into()), Some(d.path().to_path_buf()), vec![]);
    let text = journal_text(&journal);
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(text.contains("plugin spoke before init response"), "request cannot mark host ready: {}", text);
    assert!(!text.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).any(|e| e["kind"] == "TOOL" || e["kind"] == "MODEL"));
    let secrets: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS.iter().map(|s| s.to_string()).collect();
    let checker_dir = write_plugin("x", "premature-zero-checker", body, |_| {});
    let report = vb_agent::plugin::check_plugin("premature-zero-checker", Some(checker_dir.path()), vb_agent::plugin::RoleFilter::All, &secrets);
    assert!(!report.passed, "checker must reject request before init: {:?}", report.roles);
}

mod conformance_receipt {
    use super::*;
    use serde_json::Value;
    use vb_agent::journal::{Journal, KIND_ENGINE};

    fn lifecycle(id: &str, role: Option<&str>, reason: &str) -> [Value; 3] {
        let mut events = [
            json!({"event": "plugin_spawned", "plugin_id": id}),
            json!({"event": "plugin_rpc_stats", "plugin_id": id}),
            json!({"event": "plugin_end", "plugin_id": id, "reason": reason,
                   "exit_code": 0, "outcome": "Closed"}),
        ];
        if let Some(role) = role {
            for event in &mut events {
                event["role"] = json!(role);
            }
        }
        events
    }

    fn receipt(events: impl IntoIterator<Item = Value>, roles: &[&str]) -> Value {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = tempfile::tempdir_in(root).unwrap();
        let input = dir.path().join("smoke.jsonl");
        let mut journal = Journal::create_new(input.clone()).unwrap();
        for event in events {
            journal.append(
                KIND_ENGINE, event, 0, "mock", 0, 0, false, 0.0, None, "c", "p",
            );
        }
        assert!(journal.is_durable());
        drop(journal);
        build_receipt(
            dir.path(),
            &input,
            json!({"passed": true, "manifest": {"id": "selected", "roles": roles}}),
        )
    }

    fn build_receipt(dir: &Path, input: &Path, check_report: Value) -> Value {
        let check = dir.join("check.json");
        let regressions = dir.join("regressions.json");
        let output = dir.join("receipt.json");
        write(&check, &check_report.to_string());
        write(
            &regressions,
            r#"{"command":"fixture","passed":1,"failed":0}"#,
        );
        let result = Command::new("python3")
            .arg("-B")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tools/loop_contract.py"))
            .arg("conformance-receipt")
            .arg("--check-report")
            .arg(&check)
            .arg("--regressions")
            .arg(&regressions)
            .arg("--smoke-journal")
            .arg(input)
            .arg("--output")
            .arg(&output)
            .output()
            .expect("run conformance receipt CLI");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        serde_json::from_slice(&fs::read(output).unwrap()).unwrap()
    }

    #[test]
    fn later_tool_shutdown_does_not_poison_clean_loop() {
        let [tool_spawn, tool_stats, tool_end] =
            lifecycle("wordcount", Some("tool"), "host_shutdown");
        let events = [tool_spawn]
            .into_iter()
            .chain(lifecycle("selected", None, "plugin_exited"))
            .chain([tool_stats, tool_end]);
        let receipt = receipt(events, &["loop"]);
        assert_eq!(receipt["real_host_smoke"]["protocol_errors"], 0);
        assert_eq!(receipt["task_quality_claimed"], false);
        assert_eq!(receipt["verdict"], "CONFORMANT");
    }

    #[test]
    fn host_journal_tags_dual_role_instances_even_when_task_is_incomplete() {
        use vb_agent::plugin::{check_plugin, RoleFilter};

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = tempfile::tempdir_in(root).unwrap();
        let worktree = dir.path().join("repo");
        // Reuse the committed baseline in a fixture repo; don't create a commit.
        git(
            dir.path(),
            &["clone", "--shared", root.to_str().unwrap(), "repo"],
        );
        let plugin_dir = dir.path().join("plugins");
        let dual = plugin_dir.join("selected");
        let mut manifest: Value =
            serde_json::from_str(include_str!("../plugins/poc-tool-wordcount/plugin.json"))
                .unwrap();
        manifest["id"] = json!("selected");
        manifest["roles"] = json!(["loop", "tool"]);
        manifest["entry"]["command"] = json!(["python3", "-B", "dual.py"]);
        write(&dual.join("plugin.json"), &manifest.to_string());
        write(
            &dual.join("dual.py"),
            &(REACT_PLUGIN_HEADER.to_string()
                + "\nif 'contract' in init['params']:\n    call('loop.done')\nelse:\n    sys.stdin.read()\n"),
        );
        let check = check_plugin("selected", Some(&plugin_dir), RoleFilter::Loop, &[]);
        assert!(check.passed, "{:?}", check.roles);

        let input = dir.path().join("smoke.jsonl");
        let mut c = contract(1);
        c.verification = Some(VerificationPlan {
            baseline_capture: vec![],
            steps: vec![],
            all_must_pass: true,
            at_least_one_discriminating_improves: false,
        });
        let cfg = EngineConfig {
            model_id: "mock".into(),
            worktree,
            index_path: dir.path().join("test.index"),
            journal_path: input.clone(),
            policy: default_policy(),
            scope_paths: c.scope_paths.clone(),
            context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
            context_policy: vb_agent::ContextPolicy::Truncate,
            generated_roots: vb_agent::runtime::default_generated_roots(),
            candidate_overrides: vec![],
            loop_kind: LoopKind::Plugin("selected".into()),
            plugin_dir: Some(plugin_dir),
            tool_plugins: vec!["selected".into()],
        };
        let mut engine = Engine::new(cfg);
        let provider = MockProvider::new(vec![]);
        assert_eq!(
            engine.run(&c, &provider, &CancellationToken::new()).verdict,
            Verdict::Incomplete
        );
        assert_eq!(provider.request_count(), 0);
        let entries = Journal::read_entries(&input).unwrap();
        assert!(!entries.iter().any(|entry| entry.kind == "MODEL"));
        let ends: Vec<_> = entries
            .iter()
            .map(|entry| &entry.payload)
            .filter(|event| event["event"] == "plugin_end")
            .collect();
        assert_eq!(ends.len(), 2);
        assert_eq!(ends[0]["plugin_id"], "selected");
        assert_eq!(ends[0]["role"], "loop");
        assert_eq!(ends[0]["reason"], "plugin_exited");
        assert_eq!(ends[0]["outcome"], "Closed");
        assert_eq!(ends[0]["exit_code"], 0);
        assert_eq!(ends[1]["plugin_id"], "selected");
        assert_eq!(ends[1]["role"], "tool");
        assert_eq!(ends[1]["reason"], "host_shutdown");
        assert_eq!(ends[1]["outcome"], "Closed");
        let receipt = build_receipt(dir.path(), &input, serde_json::to_value(check).unwrap());
        assert_eq!(receipt["verdict"], "CONFORMANT");
    }

    #[test]
    fn same_id_dual_role_requires_unambiguous_attribution() {
        let tool = lifecycle("selected", Some("tool"), "host_shutdown");
        for (role, expected) in [(Some("loop"), "CONFORMANT"), (None, "UNKNOWN")] {
            let events = lifecycle("selected", role, "plugin_exited")
                .into_iter()
                .chain(tool.clone());
            assert_eq!(receipt(events, &["loop", "tool"])["verdict"], expected);
        }
    }

    #[test]
    fn two_loop_instances_with_same_id_are_unknown() {
        let events = lifecycle("selected", Some("loop"), "timeout")
            .into_iter()
            .chain(lifecycle("selected", Some("loop"), "plugin_exited"));
        assert_eq!(receipt(events, &["loop"])["verdict"], "UNKNOWN");
    }

    #[test]
    fn selected_lifecycle_requires_its_own_stats_in_order() {
        let [spawn, stats, end] = lifecycle("selected", Some("loop"), "plugin_exited");
        let [_, other_stats, _] = lifecycle("wordcount", Some("tool"), "host_shutdown");
        for events in [
            [spawn.clone(), other_stats, end.clone()],
            [spawn, end, stats],
        ] {
            assert_eq!(receipt(events, &["loop"])["verdict"], "NONCONFORMANT");
        }
    }

    #[test]
    fn selected_protocol_error_is_still_nonconformant() {
        let [spawn, stats, end] = lifecycle("selected", Some("loop"), "plugin_exited");
        let error =
            json!({"event": "plugin_protocol_error", "plugin_id": "selected", "role": "loop"});
        let receipt = receipt([spawn, error, stats, end], &["loop"]);
        assert_eq!(receipt["real_host_smoke"]["protocol_errors"], 1);
        assert_eq!(receipt["verdict"], "NONCONFORMANT");
    }

    #[test]
    fn valid_legacy_single_loop_stays_conformant() {
        let events = lifecycle("selected", None, "plugin_exited");
        assert_eq!(receipt(events, &["loop"])["verdict"], "CONFORMANT");
    }
}

fn init_handshake_cases() -> [(&'static str, serde_json::Value, bool); 6] {
    [
        ("success", json!({"id": 0, "ok": true, "result": {"ready": true}}), true),
        ("refusal", json!({"id": 0, "ok": false, "error": {"code": "refused", "message": "no"}}), false),
        ("missing status", json!({"id": 0, "result": {"ready": true}}), false),
        ("non-boolean status", json!({"id": 0, "ok": "true"}), false),
        ("wrong id", json!({"id": 1, "ok": true}), false),
        ("method present", json!({"id": 0, "ok": true, "method": ""}), false),
    ]
}

fn init_handshake_plugin(reply: &serde_json::Value) -> TempDir {
    let body = r#"
import json, sys
from pathlib import Path

def send(frame):
    print(json.dumps(frame), flush=True)

init = json.loads(sys.stdin.readline())
assert init['id'] == 0 and init['method'] == 'init'
is_tool = 'tools' in init['params']
Path('tool-init' if is_tool else 'loop-init').write_text('seen', encoding='utf-8')
send(json.loads(Path('reply.json').read_text(encoding='utf-8')))
if is_tool:
    for line in sys.stdin:
        req = json.loads(line)
        assert req['method'] == 'execute'
        Path('tool-executed').write_text('seen', encoding='utf-8')
        send({'id': req['id'], 'ok': True, 'result': {'output': 'called'}})
else:
    send({'id': 1, 'method': 'budget.status', 'params': {}})
    line = sys.stdin.readline()
    if line:
        Path('loop-response.json').write_text(line, encoding='utf-8')
        send({'id': 2, 'method': 'loop.done', 'params': {}})
        sys.stdin.readline()
"#;
    let root = write_plugin("handshake", "handshake", body, |m| {
        m["roles"] = json!(["loop", "tool"]);
        m["tools"] = json!([{
            "name": "handshake_tool", "description": "handshake fixture",
            "parameters": {"type": "object", "properties": {}}
        }]);
    });
    write(&root.path().join("handshake/reply.json"), &reply.to_string());
    root
}

#[test]
fn init_handshake_gates_real_loop_dispatch() {
    for (case, reply, ready) in init_handshake_cases() {
        let root = init_handshake_plugin(&reply);
        let dir = root.path().join("handshake");
        let repo = make_repo();
        let c = passing_contract(4);
        let (receipt, journal) = run_with(
            &repo,
            &c,
            LoopKind::Plugin("handshake".into()),
            Some(root.path().to_path_buf()),
            vec![],
        );
        assert!(dir.join("loop-init").is_file(), "{case}: init not received");
        assert_eq!(receipt.verdict, Verdict::Incomplete, "{case}");
        let events: Vec<serde_json::Value> = journal_text(&journal)
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let stats = events.iter().find(|e| e["payload"]["event"] == "plugin_rpc_stats").unwrap();
        assert_eq!(stats["payload"]["rpc_count"], if ready { 2 } else { 0 }, "{case}: dispatch stats {stats}");
        let trace = dir.join("loop-response.json");
        if ready {
            let response: serde_json::Value = serde_json::from_slice(&fs::read(trace).unwrap()).unwrap();
            assert_eq!(response["id"], 1);
            assert_eq!(response["ok"], true);
            assert!(response["result"]["steps_used"].is_number());
        } else {
            assert!(!trace.exists(), "{case}: a loop service replied before readiness");
            assert!(
                events.iter().any(|e| {
                    let payload = &e["payload"];
                    payload["event"] == "plugin_protocol_error"
                        && payload["plugin_id"] == "handshake"
                        && payload["role"] == "loop"
                }),
                "{case}: no protocol error attributed to the selected loop",
            );
        }
    }
}

#[test]
fn init_handshake_gates_real_tool_attachment() {
    for (case, reply, ready) in init_handshake_cases() {
        let root = init_handshake_plugin(&reply);
        let dir = root.path().join("handshake");
        let repo = make_repo();
        let mut cfg = engine_config(&repo, &passing_contract(4), LoopKind::React, Some(root.path().to_path_buf()));
        cfg.tool_plugins = vec!["handshake".into()];
        let journal = cfg.journal_path.clone();
        let engine = Engine::new(cfg);
        assert!(dir.join("tool-init").is_file(), "{case}: init not received");
        assert_eq!(engine.startup_error().is_none(), ready, "{case}: {:?}", engine.startup_error());
        if case == "refusal" {
            assert!(engine.startup_error().unwrap().contains("init refused"));
        }
        assert_eq!(engine.broker_host_count(), usize::from(ready), "{case}: tool attachment");
        assert_eq!(engine.all_tool_schemas().iter().any(|s| s["function"]["name"] == "handshake_tool"), ready, "{case}: schema published");
        assert_eq!(journal_text(&journal).contains("\"event\":\"plugin_spawned\""), ready, "{case}: tool readiness published");
        assert!(!dir.join("tool-executed").exists(), "{case}: unexpected execute during init");
    }
}

#[test]
fn init_handshake_gates_checker_for_both_roles() {
    use vb_agent::plugin::{check_plugin, RoleFilter, Severity};

    for (case, reply, ready) in init_handshake_cases() {
        let root = init_handshake_plugin(&reply);
        let dir = root.path().join("handshake");
        let report = check_plugin("handshake", Some(root.path()), RoleFilter::All, &[]);
        assert!(report.manifest.passed, "{case}: {:?}", report.manifest);
        assert_eq!(report.roles.len(), 2, "{case}");
        assert!(dir.join("loop-init").is_file() && dir.join("tool-init").is_file(), "{case}: init not received");
        for role in &report.roles {
            assert_eq!(role.passed, ready, "{case}: {role:?}");
            if !ready {
                assert!(role.diagnostics.iter().any(|d| d.phase == "handshake" && d.severity == Severity::Error), "{case}: {role:?}");
            }
        }
        assert_eq!(report.passed, ready, "{case}");
        assert_eq!(dir.join("loop-response.json").is_file(), ready, "{case}: loop probe dispatch");
        assert_eq!(dir.join("tool-executed").is_file(), ready, "{case}: tool probe dispatch");
    }
}

#[test]
fn tracefold_plugin_loop_gets_shared_pre_dispatch_projection() {
    // D5 parity: the opt-in projection uses the same shared completion seam
    // as Truncate. The plugin appends two plain turns; the older one becomes
    // a source-linked stub, the newest turn stays byte-exact.
    let body = RAW_PLUGIN_HEADER.to_string()
        + r#"
call("llm.complete")
call("session.messages.append", {"messages": [{"role": "assistant", "content": "A" * 3000}]})
call("session.messages.append", {"messages": [{"role": "assistant", "content": "B" * 3000}]})
call("llm.complete")
call("loop.done")
"#;
    let d = write_plugin("x", "tracefold-parity", &body, |_| {});
    let repo = make_repo();
    let journal = repo.path().join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: temp_index("tracefold"),
        journal_path: journal.clone(),
        policy: default_policy(),
        scope_paths: vec!["src/lib.rs".into()],
        context_budget_tokens: 1_200,
        context_policy: vb_agent::ContextPolicy::TraceFold,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: LoopKind::Plugin("tracefold-parity".into()),
        plugin_dir: Some(d.path().to_path_buf()),
        tool_plugins: vec![],
    };
    let mut engine = Engine::new(cfg);
    let provider = MockProvider::new(vec![MockProvider::text("one"), MockProvider::text("two")]);
    let _receipt = engine.run(&contract(24), &provider, &CancellationToken::new());
    let requests = provider.requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "journal: {}", journal_text(&journal));
    let sent = &requests[1].messages;
    assert!(
        sent.iter().any(|m| m["content"].as_str().is_some_and(|s| s.starts_with("[trace-fold:"))),
        "second request must carry the host-rendered fold stub"
    );
    assert!(sent.iter().all(|m| m.get(vb_agent::trace_fold::STUB_FIELD).is_none()));
    assert!(sent.iter().any(|m| m["content"].as_str() == Some(&"B".repeat(3000))));
    assert!(!sent.iter().any(|m| m["content"].as_str() == Some(&"A".repeat(3000))));
    let text = journal_text(&journal);
    assert!(text.contains("context_projection_applied"), "projection must be journaled for plugin loops");
    let _ = d;
}
