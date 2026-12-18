//! Drive the actual selector, host and verifier with scripted turns. The
//! original ReAct expectations in the parent stay unchanged.
use super::*;
use vb_agent::session::{MessageOrigin, SessionStore};
use vb_agent::ToolCall;

fn call(id: &str, name: &str, args: serde_json::Value) -> ToolCall {
    MockProvider::tool_call(id, name, args).tool_calls.remove(0)
}

fn edit() -> ToolCall {
    call(
        "edit",
        "apply_patch",
        json!({"path":"src/lib.rs", "patch":PATCH}),
    )
}

fn diff() -> ToolCall {
    call("diff", "git_diff", json!({}))
}

fn check() -> ToolCall {
    call("tests", "run_command", json!({"argv":["cargo", "test"]}))
}

fn signals(engine: &Engine) -> Vec<&str> {
    engine
        .get_journal()
        .entries()
        .iter()
        .filter(|e| e.kind == "ENGINE" && e.payload["event"] == "focus_guidance")
        .map(|e| e.payload["reason"].as_str().unwrap())
        .collect()
}

#[test]
fn two_step_edit_and_review_then_submit_preserves_prefix() {
    let repo = make_repo(BROKEN);
    let c = contract(2, 300.0);
    let kind = vb_agent::config::resolve_loop(Some("focus")).unwrap();
    assert_eq!(kind.name(), "focus");
    let (mut engine, _) = run_with(&repo, &c, kind);
    let mut batch = MockProvider::tool_calls(vec![edit(), diff()]);
    batch.reasoning_content = Some("Inspect the sum".into());
    batch.tool_calls[1].args_raw = "{  }".into();
    let provider = MockProvider::new(vec![batch, MockProvider::text("fixed")]);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(engine.last_dispatched_loop_kind(), Some(&LoopKind::Focus));
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert!(receipt.journal_durable);
    assert_eq!(signals(&engine), ["start", "review_window", "last_step"]);
    let requests = provider.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    let prefix = &requests[0].messages;
    assert!(requests[1].messages.starts_with(prefix));
    let tail = &requests[1].messages[prefix.len()..];
    assert_eq!(tail[0]["reasoning_content"], "Inspect the sum");
    assert_eq!(tail[0]["tool_calls"][1]["function"]["arguments"], "{  }");
    assert_eq!(tail[1]["tool_call_id"], "edit");
    assert_eq!(tail[2]["tool_call_id"], "diff");
    assert!(tail[2]["content"].as_str().unwrap().contains("+    a + b"));
}

#[test]
fn partial_patch_failure_defers_effects_but_not_observations_and_can_repair() {
    let repo = make_repo(BROKEN);
    let mut c = contract(5, 300.0);
    // Creating a new file requires its nearest existing parent in scope.
    c.scope_paths = vec!["src".into()];
    let (mut engine, _) = run_with(&repo, &c, LoopKind::Focus);
    let sessions = tempfile::tempdir().unwrap();
    let store = SessionStore::create(sessions.path(), repo.path()).unwrap();
    let id = store.session_id().to_owned();
    engine.set_session(store);
    // V4A has real partial effects: first add succeeds, second is out of scope.
    let patch = "*** Begin Patch\n*** Add File: src/note\n+partial\n*** Add File: forbidden\n+bad\n*** End Patch\n";
    let provider = MockProvider::new(vec![
        MockProvider::tool_calls(vec![
            call("bad", "apply_patch_v4a", json!({"patch":patch})),
            call(
                "stale",
                "write_file",
                json!({"path":"src/lib.rs", "content":"stale"}),
            ),
            check(),
            call("inspect", "read_file", json!({"path":"src/note"})),
            call(
                "later",
                "write_file",
                json!({"path":"src/note", "content":"stale"}),
            ),
            call("look", "git_diff", json!({})),
        ]),
        MockProvider::tool_calls(vec![edit(), diff()]),
        MockProvider::text("done"),
    ]);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert_eq!(provider.request_count(), 3);
    assert!(!repo.path().join("forbidden").exists());
    assert_eq!(
        fs::read_to_string(repo.path().join("src/note"))
            .unwrap()
            .trim(),
        "partial"
    );
    let journal = engine.get_journal().entries();
    let executed: Vec<_> = journal
        .iter()
        .filter(|e| e.kind == "TOOL")
        .map(|e| e.payload["id"].as_str().unwrap())
        .collect();
    assert_eq!(executed, ["bad", "inspect", "look", "edit", "diff"]);
    assert!(signals(&engine).contains(&"edit_failure"));
    drop(engine);
    let store = SessionStore::open_for_resume(sessions.path(), &id, repo.path()).unwrap();
    let saved = store.resumed().unwrap();
    // Q1 lives in the pinned prefix. Guidance must not mint tail user turns.
    assert_eq!(saved.active_request_goal(), Some(c.goal.as_str()));
    assert!(!saved.message_origins.contains(&MessageOrigin::UserTurn));
    assert!(saved
        .message_origins
        .contains(&MessageOrigin::HostInstruction));
    assert!(saved.ends_at_terminal_boundary());
    assert!(saved.repaired_tool_calls.is_empty());
    assert_eq!(saved.dropped_orphan_tool_results, 0);
    let replies: Vec<_> = saved
        .messages
        .iter()
        .filter(|m| m["role"] == "tool")
        .map(|m| {
            (
                m["tool_call_id"].as_str().unwrap(),
                m["content"].as_str().unwrap().starts_with("NOT EXECUTED:"),
            )
        })
        .collect();
    assert_eq!(
        replies,
        [
            ("bad", false),
            ("stale", true),
            ("tests", true),
            ("inspect", false),
            ("later", true),
            ("look", false),
            ("edit", false),
            ("diff", false)
        ]
    );
}

#[test]
fn same_batch_green_cannot_acknowledge_its_own_diff_at_exact_cap() {
    let repo = make_repo(BROKEN);
    let mut c = contract(1, 300.0);
    c.max_budget.max_output_tokens = 10;
    let (mut engine, _) = run_with(&repo, &c, LoopKind::Focus);
    let mut batch = MockProvider::tool_calls(vec![edit(), diff(), check()]);
    batch.usage.completion_tokens = 10;
    let provider = MockProvider::new(vec![batch]);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let entries = engine.get_journal().entries();
    assert!(entries.iter().any(|e| e.kind == "TOOL"
        && e.payload["id"] == "tests"
        && e.payload["output"]
            .as_str()
            .unwrap()
            .starts_with("exit_code=0")));
    assert!(entries
        .iter()
        .any(|e| e.payload["event"] == "post_edit_review_required"));
    assert_eq!(provider.request_count(), 1);
}

#[test]
fn untracked_file_needs_read_then_green_tail_runs_real_verifier() {
    let repo = make_repo(BROKEN);
    let mut c = contract(6, 300.0);
    // Creating a new file requires its nearest existing parent in scope.
    c.scope_paths = vec!["src".into()];
    let (mut engine, _) = run_with(&repo, &c, LoopKind::Focus);
    let provider = MockProvider::new(vec![
        MockProvider::tool_calls(vec![
            edit(),
            call(
                "new",
                "write_file",
                json!({"path":"src/note","content":"hello"}),
            ),
            diff(),
        ]),
        MockProvider::text("premature"),
        MockProvider::tool_call("read", "read_file", json!({"path":"src/note"})),
        MockProvider::tool_calls(vec![check()]),
    ]);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert_eq!(provider.request_count(), 4);
    assert!(signals(&engine).contains(&"partial_diff"));
    let entries = engine.get_journal().entries();
    assert!(entries
        .iter()
        .any(|e| e.payload["event"] == "post_edit_review_required"));
    assert!(entries
        .iter()
        .any(|e| e.kind == "VERIFIER" && e.payload["verdict"] == "PASS"));
}

#[test]
fn identical_reads_nudge_once_without_suppressing_dispatch_or_faking_improvement() {
    let repo = make_repo(FIXED);
    let c = contract(8, 300.0);
    let (mut engine, _) = run_with(&repo, &c, LoopKind::Focus);
    let mut script: Vec<_> = ["r1", "r2", "r3"]
        .into_iter()
        .map(|id| MockProvider::tool_call(id, "read_file", json!({"path":"src/lib.rs"})))
        .collect();
    script.extend([MockProvider::text("done"), MockProvider::text("done again")]);
    let provider = MockProvider::new(script);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert_eq!(provider.request_count(), 5);
    assert_eq!(
        signals(&engine),
        ["start", "baseline_green", "repeated_observation"]
    );
    let entries = engine.get_journal().entries();
    assert_eq!(entries.iter().filter(|e| e.kind == "TOOL").count(), 3);
    assert!(entries
        .iter()
        .any(|e| e.payload["event"] == "inconclusive_submission_terminated"));
}

#[test]
fn verifier_failure_restarts_with_fresh_advice_and_host_history() {
    let repo = make_repo(BROKEN);
    let c = contract(8, 300.0);
    let (mut engine, _) = run_with(&repo, &c, LoopKind::Focus);
    let mut script = vec![
        MockProvider::text("not fixed"),
        MockProvider::text("still broken"),
    ];
    script.extend(fix_then_diff_then_answer());
    let provider = MockProvider::new(script);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert_eq!(signals(&engine), ["start", "start", "review_due"]);
    let requests = provider.requests.lock().unwrap();
    assert!(requests[1]
        .messages
        .iter()
        .any(|m| m["content"] == "not fixed"));
    assert!(!requests[2]
        .messages
        .iter()
        .any(|m| m["role"] == "assistant"));
    assert!(requests[2].messages.iter().any(|m| m["content"]
        .as_str()
        .unwrap_or_default()
        .contains("Restarted from checkpoint")));
}

#[test]
fn empty_and_unfinished_responses_cannot_submit_or_mutate() {
    for reason in ["length", "content_filter", "stop"] {
        let repo = make_repo(BROKEN);
        let c = contract(5, 300.0);
        let (mut engine, _) = run_with(&repo, &c, LoopKind::Focus);
        let mut response = if reason == "stop" {
            MockProvider::text(" ")
        } else {
            MockProvider::tool_calls(vec![edit()])
        };
        response.finish_reason = Some(reason.into());
        let provider = MockProvider::new(vec![response, MockProvider::text("")]);
        let receipt = engine.run(&c, &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        assert_eq!(
            provider.request_count(),
            if reason == "stop" { 2 } else { 1 }
        );
        assert_eq!(
            fs::read_to_string(repo.path().join("src/lib.rs")).unwrap(),
            BROKEN
        );
        assert!(engine
            .get_journal()
            .entries()
            .iter()
            .all(|e| e.kind != "TOOL"
                && (e.kind != "VERIFIER" || e.payload["verdict"] == "BASELINE")));
    }
}
#[test]
fn deferral_does_not_free_an_issued_id_for_reuse() {
    let repo = make_repo(BROKEN);
    let c = contract(4, 300.0);
    let (mut engine, _) = run_with(&repo, &c, LoopKind::Focus);
    let provider = MockProvider::new(vec![
        MockProvider::tool_calls(vec![
            call(
                "bad",
                "apply_patch",
                json!({"path":"src/lib.rs","patch":"no hunks"}),
            ),
            check(),
        ]),
        // Even the valid prefix of this malformed second batch must not run.
        MockProvider::tool_calls(vec![edit(), check()]),
    ]);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert_eq!(provider.request_count(), 2);
    assert_eq!(
        fs::read_to_string(repo.path().join("src/lib.rs")).unwrap(),
        BROKEN
    );
    let entries = engine.get_journal().entries();
    assert!(entries
        .iter()
        .any(|e| e.payload["event"] == "focus_deferred" && e.payload["recorded"] == true));
    assert!(entries
        .iter()
        .any(|e| e.payload["event"] == "completion_batch_rejected"));
    assert_eq!(entries.iter().filter(|e| e.kind == "TOOL").count(), 1);
}
