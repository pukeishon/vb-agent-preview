//! Behavioral-equivalence regression tests for the v2 loop refactor.
//! These pin the pre-refactor ReAct behavior through the selectable
//! `--loop react` path: verification, review gate, checkpoint recovery,
//! timeouts, and cancellation.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use tempfile::TempDir;

use vb_agent::loops::LoopKind;
use vb_agent::policy::default_policy;
use vb_agent::provider::MockProvider;
use vb_agent::runtime::{Engine, EngineConfig};
use vb_agent::types::{
    Budget, CancellationToken, TaskContract, Verdict, VerificationPlan, VerificationStep,
};

#[path = "loop_equivalence/focus.rs"]
mod focus;

static NEXT: AtomicUsize = AtomicUsize::new(0);

const BROKEN: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(crate::add(1, 2), 3); }\n}\n";
const FIXED: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(crate::add(1, 2), 3); }\n}\n";

fn write(p: &Path, c: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, c).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
    assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
}

fn make_repo(src: &str) -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    // Unique crate name per fixture repo avoids parallel target/deps collisions
    // when CARGO_TARGET_DIR is shared by the storage-lifecycle wrapper.
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let pkg_name = format!("fixture_le_{}_{}", std::process::id(), n);
    write(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", pkg_name),
    );
    write(&root.join("src/lib.rs"), src);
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
    std::env::temp_dir().join(format!("vbag2-{}-{}-{}.tmp", tag, std::process::id(), n))
}

fn contract(max_steps: usize, max_wall: f64) -> TaskContract {
    let step = VerificationStep {
        id: "tests".into(),
        command: vec!["cargo".into(), "test".into()],
        expect: "exit_0".into(),
        discriminating: true,
    };
    TaskContract {
        task_id: "loop-eq".into(),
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
            max_wall_seconds: max_wall,
            max_tool_seconds: 120.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn run_with(repo: &TempDir, c: &TaskContract, kind: LoopKind) -> (Engine, PathBuf) {
    let journal = repo.path().join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: temp_index("eq"),
        journal_path: journal.clone(),
        policy: default_policy(),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: kind,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    (Engine::new(cfg), journal)
}

const PATCH: &str = "--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn add(a: i32, b: i32) -> i32 {
-    0
+    a + b
 }
";

fn fix_then_diff_then_answer() -> Vec<vb_agent::types::CompletionResponse> {
    vec![
        MockProvider::tool_call("1", "apply_patch", json!({"path": "src/lib.rs", "patch": PATCH})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]
}

#[test]
fn loop_selection_defaults_and_parses() {
    assert_eq!(LoopKind::default(), LoopKind::React);
    assert_eq!(LoopKind::parse("react"), Some(LoopKind::React));
    assert_eq!(LoopKind::parse("bogus"), None);
    assert_eq!(LoopKind::React.name(), "react");
}

#[test]
fn verified_fix_with_review_completes() {
    let repo = make_repo(BROKEN);
    let c = contract(6, 300.0);
    let provider = MockProvider::new(fix_then_diff_then_answer());
    let (mut engine, _journal) = run_with(&repo, &c, LoopKind::React);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete, "journal: {:?}", engine.get_journal().entries().iter().map(|e| &e.kind).collect::<Vec<_>>());
    let kinds: Vec<&str> = engine.get_journal().entries().iter().map(|e| e.kind.as_str()).collect();
    for k in ["CHECKPOINT", "VERIFIER", "MODEL", "TOOL"] {
        assert!(kinds.contains(&k), "missing {} in {:?}", k, kinds);
    }
}

#[test]
fn review_gate_blocks_completion_without_diff() {
    let repo = make_repo(BROKEN);
    let c = contract(6, 300.0);
    // Fix, then try to finish WITHOUT git_diff: the gate must demand review.
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "apply_patch", json!({"path": "src/lib.rs", "patch": PATCH})),
        MockProvider::text("done"),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let (mut engine, _j) = run_with(&repo, &c, LoopKind::React);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);
    let demanded = engine.get_journal().entries().iter().any(|e| {
        e.kind == "ENGINE" && e.payload.get("event").and_then(|v| v.as_str()) == Some("post_edit_review_required")
    });
    assert!(demanded, "review gate event must fire before the diff-less finish");
}

#[test]
fn missing_verification_plan_refuses() {
    let repo = make_repo(BROKEN);
    let mut c = contract(6, 300.0);
    c.verification = None;
    let provider = MockProvider::new(vec![]);
    let (mut engine, _j) = run_with(&repo, &c, LoopKind::React);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
}

#[test]
fn step_budget_exhaustion_is_incomplete() {
    let repo = make_repo(BROKEN);
    let c = contract(1, 300.0);
    // Only makes an edit; budget stops before any finish.
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "apply_patch", json!({"path": "src/lib.rs", "patch": PATCH})),
    ]);
    let (mut engine, _j) = run_with(&repo, &c, LoopKind::React);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
}

#[test]
fn reasoning_and_args_raw_survive_multi_turn_replay() {
    // D1: a response carrying reasoning + tool calls must be replayed
    // with reasoning state and the ORIGINAL arguments string intact
    // on the next provider request (MockProvider records requests).
    use vb_agent::types::{CompletionResponse, Usage};
    let repo = make_repo(BROKEN);
    let c = contract(6, 300.0);
    let first = CompletionResponse {
        text: None,
        tool_calls: vec![vb_agent::types::ToolCall { extra_content: None,
            id: "1".into(),
            name: "read_file".into(),
            args: json!({"path": "src/lib.rs"}),
            args_raw: "{\"path\":\"src/lib.rs\"}".into(),
        }],
        usage: Usage { prompt_tokens: 10, completion_tokens: 5, reasoning_tokens: Some(77),
                       cached_tokens: None, cache_read_tokens: None, cache_write_tokens: None, estimated: false, cost_usd: None, cost_origin: Some("unknown".to_string()) },
        reasoning: Some(json!("the phantom match blocks the default")),
        reasoning_key: Some("reasoning".into()),
        reasoning_content: None,
        reasoning_details: Some(json!([{"type": "reasoning.text", "id": "rs_9"}])),
        codex_reasoning_items: None,
        responses_output: None,
        finish_reason: Some("tool_calls".into()),
        returned_model: Some("deepseek/deepseek-v4-flash".into()),
        provider_raw: Some(json!({"name": "GMICloud"})),
    };
    let provider = MockProvider::new(vec![
        first,
        MockProvider::tool_call("2", "apply_patch", json!({"path": "src/lib.rs", "patch": PATCH})),
        MockProvider::tool_call("3", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let (mut engine, _j) = run_with(&repo, &c, LoopKind::React);
    let _receipt = engine.run(&c, &provider, &CancellationToken::new());
    let reqs = provider.requests.lock().unwrap();
    assert!(reqs.len() >= 2, "expected multi-turn requests, got {}", reqs.len());
    // Second request must carry the first assistant turn with reasoning replayed.
    let msgs = &reqs[1].messages;
    let asst = msgs.iter().find(|m| m.get("role").and_then(|r| r.as_str()) == Some("assistant")).expect("assistant turn");
    assert_eq!(asst["reasoning"], json!("the phantom match blocks the default"));
    assert_eq!(asst["reasoning_details"], json!([{"type": "reasoning.text", "id": "rs_9"}]));
    let tcs = asst["tool_calls"].as_array().expect("tool_calls");
    assert_eq!(tcs[0]["function"]["arguments"], "{\"path\":\"src/lib.rs\"}");
    // Journal MODEL event must carry telemetry.
    let journal = engine.get_journal();
    let model_evt = journal.entries().iter().find(|e| e.kind == "MODEL").expect("MODEL event");
    assert_eq!(model_evt.payload["finish_reason"], json!("tool_calls"));
    assert_eq!(model_evt.payload["returned_model"], json!("deepseek/deepseek-v4-flash"));
    assert_eq!(model_evt.payload["reasoning"], json!("the phantom match blocks the default"));
}

#[test]
fn pre_cancelled_token_stops_immediately() {
    let repo = make_repo(BROKEN);
    let c = contract(6, 300.0);
    let provider = MockProvider::new(fix_then_diff_then_answer());
    let (mut engine, _j) = run_with(&repo, &c, LoopKind::React);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let receipt = engine.run(&c, &provider, &cancel);
    assert_eq!(receipt.verdict, Verdict::Incomplete);
}

#[test]
fn d3_tool_free_assistant_turn_and_reasoning_survive_continuation() {
    // D3: a tool-free response followed by inconclusive/failing verifier
    // feedback must appear, with its reasoning state, in the NEXT request.
    // Native key (reasoning_content) is used because DeepSeek requires
    // tool-free reasoning_content replay.
    use vb_agent::types::{CompletionResponse, Usage};
    let repo = make_repo(BROKEN); // verification fails -> feedback + continue
    let c = contract(2, 300.0); // two model calls, then step budget stops
    let first = CompletionResponse {
        text: Some("the phantom match blocks the default".into()),
        tool_calls: vec![],
        usage: Usage { prompt_tokens: 10, completion_tokens: 5, reasoning_tokens: Some(7),
                       cached_tokens: None, cache_read_tokens: None, cache_write_tokens: None, estimated: false, cost_usd: None, cost_origin: Some("unknown".into()) },
        reasoning: Some(json!("the phantom match blocks the default")),
        reasoning_key: Some("reasoning_content".into()),
        reasoning_content: None,
        reasoning_details: Some(json!([{"type": "reasoning.text", "id": "rs_9"}])),
        codex_reasoning_items: None,
        responses_output: None,
        finish_reason: Some("stop".into()),
        returned_model: Some("deepseek/deepseek-v4-flash".into()),
        provider_raw: None,
    };
    let provider = MockProvider::new(vec![first, MockProvider::text("second explanation")]);
    let (mut engine, _j) = run_with(&repo, &c, LoopKind::React);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let reqs = provider.requests.lock().unwrap();
    assert_eq!(reqs.len(), 2, "expected exactly two model calls");
    let msgs = &reqs[1].messages;
    let asst_idx = msgs.iter().position(|m| m.get("role").and_then(|r| r.as_str()) == Some("assistant")).expect("assistant turn must be replayed");
    let asst = &msgs[asst_idx];
    assert_eq!(asst["content"], "the phantom match blocks the default");
    assert_eq!(asst["reasoning_content"], "the phantom match blocks the default", "native reasoning key must be replayed");
    assert_eq!(asst["reasoning_details"], json!([{"type": "reasoning.text", "id": "rs_9"}]));
    // The preserved turn precedes the verifier feedback it prompted.
    let feedback_idx = msgs.iter().position(|m| m.get("content").and_then(|v| v.as_str()).is_some_and(|s| s.contains("verifier"))).expect("verifier feedback must follow");
    assert!(asst_idx < feedback_idx, "assistant turn must precede verifier feedback");
}
