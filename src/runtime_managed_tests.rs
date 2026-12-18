use super::*;
use crate::managed_tasks::{Handoff, TaskChange};
use crate::policy::{CommandMode, PolicyManifest};
use crate::provider::MockProvider;
use crate::session::SessionWriteFault;
use crate::types::{CompletionResponse, VerificationStep};
use std::sync::atomic::{AtomicUsize, Ordering};

fn cfg(worktree: &Path) -> EngineConfig {
    EngineConfig {
        model_id: "fixture".into(),
        worktree: worktree.into(),
        index_path: Default::default(),
        journal_path: Default::default(),
        scope_paths: vec!["src".into()],
        policy: PolicyManifest::for_mode(CommandMode::Full),
        context_budget_tokens: DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: ContextPolicy::TraceFold,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: crate::LoopKind::React,
        tool_plugins: vec![],
        plugin_dir: None,
    }
}

fn fixture() -> (tempfile::TempDir, SessionStore, TaskContract, String) {
    let tmp = tempfile::tempdir().unwrap();
    let workspace = tmp.path().join("fixture");
    std::fs::create_dir_all(workspace.join("src")).unwrap();
    std::fs::write(workspace.join("src/a.txt"), "red\n").unwrap();
    for argv in [
        &["init"][..],
        &["config", "user.name", "Fixture"],
        &["config", "user.email", "fixture@example.invalid"],
        &["config", "core.autocrlf", "false"],
        &["add", "-A"],
        &["commit", "-m", "fixture"],
    ] {
        git::git_run(&workspace, argv, None).unwrap();
    }
    let mut manager =
        SessionStore::create_task_manager(&tmp.path().join("sessions"), &workspace).unwrap();
    manager
        .commit_task_change(TaskChange::Create {
            id: "T".into(),
            objective: "Fixture".into(),
            handoff: Handoff::default(),
        })
        .unwrap();
    manager
        .commit_task_change(TaskChange::Ready { id: "T".into() })
        .unwrap();
    let contract: TaskContract = serde_json::from_value(json!({"task_id":"T","goal":"Fixture","scope_paths":["src"],"base_ref":"HEAD",
        "max_budget":{"max_steps":8,"max_wall_seconds":70.0,"max_tool_seconds":25.0,"max_output_tokens":12000},
        "verification":{"steps":[VerificationStep {id:"v".into(),command:vec!["git".into(),"diff".into(),"--exit-code".into(),"--".into(),"src/a.txt".into()],
            expect:"exit_nonzero".into(),discriminating:true}],"baseline_capture":["v"],
            "all_must_pass":true,"at_least_one_discriminating_improves":true}})).unwrap();
    let digest = Runtime::bind_managed_task(
        &mut manager,
        "T",
        contract.clone(),
        &cfg(&workspace),
        &json!({"fixture":true}),
        &[],
    )
    .unwrap();
    (tmp, manager, contract, digest)
}

#[test]
fn task_recovery_admission_fault_dispatches_nothing_and_preserves_the_clean_prefix() {
    let (tmp, mut manager, contract, digest) = fixture();
    let provider = MockProvider::new(vec![MockProvider::text("not admitted")]);
    let before = std::fs::read(manager.jsonl_path()).unwrap();
    manager.set_write_fault_for_test(SessionWriteFault::FailNextOnce);
    let call = Runtime::run_managed_task(
        &mut manager,
        "T",
        &digest,
        false,
        &contract,
        cfg(&tmp.path().join("fixture")),
        &json!({"fixture":true}),
        vec![],
        &provider,
        &CancellationToken::new(),
    );
    assert!(call.unwrap_err().contains("injected session write fault"));
    assert_eq!(provider.request_count(), 0);
    assert!(!tmp.path().join("sessions/runs").exists());
    assert_eq!(std::fs::read(manager.jsonl_path()).unwrap(), before);
    assert!(manager.tasks.attempt("T").is_none());
}

struct PauseAfterEdit(AtomicUsize);

fn goal_fixture(limits: [u8; 3]) -> (tempfile::TempDir, SessionStore, TaskContract, String) {
    goal_fixture_with_verifier(limits, &["git", "version"])
}

fn goal_fixture_with_verifier(
    limits: [u8; 3],
    command: &[&str],
) -> (tempfile::TempDir, SessionStore, TaskContract, String) {
    let (tmp, mut manager, mut contract, _) = fixture();
    let work = tmp.path().join("fixture");
    let plan = contract.verification.as_mut().unwrap();
    plan.steps[0].command = command.iter().map(|arg| (*arg).into()).collect();
    plan.steps[0].expect = "exit_0".into();
    plan.steps[0].discriminating = false;
    plan.baseline_capture.clear();
    plan.at_least_one_discriminating_improves = false;
    let [max_attempts, max_continuations, max_tool_dispatches] = limits;
    let digest = Runtime::bind_goal_task(
        &mut manager,
        "T",
        contract.clone(),
        &cfg(&work),
        &json!({"fixture":true}),
        &[],
        GoalPolicy {
            criteria: vec!["v".into()],
            max_attempts,
            max_continuations,
            max_tool_dispatches,
        },
    )
    .unwrap();
    (tmp, manager, contract, digest)
}

#[test]
fn goal_mode_rejects_a_model_command_as_a_whole_batch_before_effects() {
    let (tmp, mut manager, contract, digest) = goal_fixture([1, 1, 5]);
    let work = tmp.path().join("fixture");
    let before = head(&work).unwrap();
    let edit = MockProvider::tool_call(
        "edit",
        "write_file",
        json!({"path":"src/a.txt","content":"unexpected"}),
    );
    let command = MockProvider::tool_call(
        "shell",
        "run_command",
        json!({"argv":["git","commit","--allow-empty","-m","goal fixture"]}),
    );
    let provider = MockProvider::new(vec![MockProvider::tool_calls(
        [edit.tool_calls, command.tool_calls].concat(),
    )]);
    let outcome = Runtime::run_goal_task(
        &mut manager,
        "T",
        &digest,
        false,
        &contract,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &provider,
        &CancellationToken::new(),
    );
    assert_eq!(
        std::fs::read_to_string(work.join("src/a.txt")).unwrap(),
        "red\n"
    );
    assert_eq!(head(&work).unwrap(), before);
    let receipt = outcome.unwrap();
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert_eq!(provider.request_count(), 1);
    let journal = Journal::read_entries(Path::new(&receipt.journal_path)).unwrap();
    assert!(journal
        .iter()
        .any(|e| e.payload["reason"] == "model_command_not_admitted"));
    let state = Runtime::reconcile_managed_task(&mut manager, "T").unwrap();
    assert_eq!(state["goal_progress"]["tool_dispatches_used"], 0);
}

#[test]
fn goal_mode_pause_reserves_slice_and_resume_requires_fresh_operator_action() {
    for max_attempts in [1, 2] {
        let (tmp, mut manager, contract, digest) = goal_fixture([max_attempts, 1, 5]);
        let work = tmp.path().join("fixture");
        let dir = tmp.path().join("sessions");
        let id = manager.session_id().to_owned();
        let run = |manager: &mut SessionStore,
                   resume,
                   provider: &dyn ModelProvider,
                   cancel: &CancellationToken| {
            Runtime::run_goal_task(
                manager,
                "T",
                &digest,
                resume,
                &contract,
                cfg(&work),
                &json!({"fixture":true}),
                vec![],
                provider,
                cancel,
            )
        };
        let provider = PauseAfterEdit(AtomicUsize::new(0));
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let beginning = std::fs::read(manager.jsonl_path()).unwrap();
        assert!(run(&mut manager, false, &provider, &cancelled)
            .unwrap_err()
            .contains("admission cancelled"));
        assert_eq!(provider.0.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read(manager.jsonl_path()).unwrap(), beginning);
        assert_eq!(
            run(&mut manager, false, &provider, &CancellationToken::new())
                .unwrap()
                .verdict,
            Verdict::Incomplete
        );
        let identity = manager.tasks.attempt("T").unwrap().0.clone();
        assert_eq!(provider.0.load(Ordering::SeqCst), 2);
        drop(manager);
        let mut manager = SessionStore::open_for_resume(&dir, &id, &work).unwrap();
        let board = Runtime::reconcile_managed_task(&mut manager, "T").unwrap();
        assert_eq!(board["tasks"][0]["state"], "paused");
        assert_eq!(board["tasks"][0]["goal"]["attempts_reserved"], 1);
        assert_eq!(board["goal_progress"]["tool_dispatches_used"], 1);
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("review", "git_diff", json!({})),
            MockProvider::text("Ready"),
        ]);
        if max_attempts == 1 {
            let bytes = std::fs::read(manager.jsonl_path()).unwrap();
            assert!(
                run(&mut manager, true, &provider, &CancellationToken::new())
                    .unwrap_err()
                    .contains("attempt limit reached")
            );
            assert_eq!(provider.request_count(), 0);
            assert_eq!(std::fs::read(manager.jsonl_path()).unwrap(), bytes);
            assert_eq!(
                Runtime::retire_managed_task(&mut manager, "T", &identity.run_id).unwrap()["tasks"]
                    [0]["state"],
                "cancelled"
            );
        } else {
            let receipt = run(&mut manager, true, &provider, &CancellationToken::new()).unwrap();
            assert_eq!(receipt.verdict, Verdict::Complete);
            let journal = Journal::read_entries(Path::new(&receipt.journal_path)).unwrap();
            assert!(journal
                .iter()
                .any(|e| e.payload["verdict"] == "BASELINE_REUSED"));
            assert_eq!(provider.request_count(), 2);
            let after = Runtime::reconcile_managed_task(&mut manager, "T").unwrap();
            assert_eq!(after["tasks"][0]["goal"]["attempts_reserved"], 2);
            assert_eq!(after["tasks"][0]["state"], "succeeded");
        }
    }
}

#[test]
fn goal_mode_no_progress_stops_before_another_model_call() {
    let (tmp, mut manager, contract, digest) = goal_fixture([1, 3, 4]);
    let work = tmp.path().join("fixture");
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "modify",
            "write_file",
            json!({"path":"src/a.txt","content":"changed\n"}),
        ),
        MockProvider::text("done"),
        MockProvider::text("done again"),
        MockProvider::text("must not be requested"),
    ]);
    let receipt = Runtime::run_goal_task(
        &mut manager,
        "T",
        &digest,
        false,
        &contract,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &provider,
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert_eq!(provider.request_count(), 3);
    let journal = Journal::read_entries(Path::new(&receipt.journal_path)).unwrap();
    assert!(journal
        .iter()
        .any(|e| e.payload["event"] == "goal_continuation_refused"
            && e.payload["reason"] == "no_progress"));
    assert_eq!(
        journal.last().unwrap().payload["goal_progress"]["continuations_used"],
        1
    );
}

#[test]
fn goal_mode_enforces_zero_continuations_and_tool_budget_before_dispatch() {
    for (limits, expected_reason) in [
        ([1, 0, 4], "continuation_limit"),
        ([1, 1, 1], "tool_dispatch_limit"),
    ] {
        let (tmp, mut manager, contract, digest) = goal_fixture(limits);
        let work = tmp.path().join("fixture");
        let edit = |id, content| {
            MockProvider::tool_call(
                id,
                "write_file",
                json!({"path":"src/a.txt","content":content}),
            )
        };
        let second = if limits[1] == 0 {
            MockProvider::text("done without required review")
        } else {
            edit("extra", "exceeded permitted changes\n")
        };
        let provider = MockProvider::new(vec![
            edit("allowed", "candidate\n"),
            second,
            MockProvider::text("not admitted"),
        ]);
        let receipt = Runtime::run_goal_task(
            &mut manager,
            "T",
            &digest,
            false,
            &contract,
            cfg(&work),
            &json!({"fixture":true}),
            vec![],
            &provider,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        assert_eq!(
            std::fs::read_to_string(work.join("src/a.txt")).unwrap(),
            "candidate\n"
        );
        assert_eq!(provider.request_count(), 2);
        let journal = Journal::read_entries(Path::new(&receipt.journal_path)).unwrap();
        assert!(journal
            .iter()
            .any(|e| e.payload["reason"] == expected_reason));
        let progress = &journal.last().unwrap().payload["goal_progress"];
        assert_eq!(progress["continuations_used"], 0);
        assert_eq!(progress["tool_dispatches_used"], 1);
    }
}

#[test]
fn goal_mode_terminal_verifier_failure_stops_without_continuing() {
    for (pattern, exit, verifier_verdict, verdict, state) in [
        ("absent", 1, "FAIL", Verdict::Incomplete, "incomplete"),
        ("red", 0, "PASS", Verdict::Complete, "succeeded"),
    ] {
        // Only the search pattern changes. The missing text fails the actual
        // exit_0 check (not admission, baseline setup, or review).
        let (tmp, mut manager, contract, digest) = goal_fixture_with_verifier(
            [1, 2, 4],
            &["git", "grep", "-q", "-F", pattern, "--", "src/a.txt"],
        );
        let provider = MockProvider::new(vec![
            MockProvider::text("Ready for verification"),
            MockProvider::text("Unexpected extra request"),
        ]);
        let receipt = Runtime::run_goal_task(
            &mut manager,
            "T",
            &digest,
            false,
            &contract,
            cfg(&tmp.path().join("fixture")),
            &json!({"fixture":true}),
            vec![],
            &provider,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(receipt.verdict, verdict);
        let journal = Journal::read_entries(Path::new(&receipt.journal_path)).unwrap();
        let checks: Vec<_> = journal
            .iter()
            .filter(|e| e.kind == KIND_VERIFIER && e.payload["verifier_run_id"].is_number())
            .collect();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].payload["step_exits"], json!({"v":exit}));
        assert_eq!(checks[0].payload["verdict"], verifier_verdict);
        assert!(checks[0].payload["diagnostics"]
            .as_str()
            .unwrap()
            .contains("expected=exit_0 baseline=None OUTCOME=NORMAL"));
        let board = Runtime::reconcile_managed_task(&mut manager, "T").unwrap();
        assert_eq!(board["tasks"][0]["state"], state);
        assert_eq!(board["goal_progress"]["continuations_used"], 0);
        assert_eq!(provider.request_count(), 1);
    }
}

#[test]
fn goal_mode_omitted_usage_refuses_the_next_tool_batch_and_stops() {
    for omitted in [true, false] {
        let (tmp, mut manager, contract, digest) = goal_fixture_with_verifier(
            [1, 2, 4],
            &["git", "grep", "-q", "-F", "red", "--", "src/a.txt"],
        );
        let work = tmp.path().join("fixture");
        let mut edit = MockProvider::tool_call(
            "edit",
            "write_file",
            json!({"path":"src/a.txt","content":"red changed\n"}),
        );
        // The chat adapter normalizes an omitted wire `usage` to zero counts
        // with estimated=true. Mock at that typed boundary, without transport.
        edit.usage.estimated = omitted;
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("status", "goal_status", json!({})),
            edit,
            MockProvider::tool_call("review", "git_diff", json!({})),
            MockProvider::text("Ready for verification"),
        ]);
        let receipt = Runtime::run_goal_task(
            &mut manager,
            "T",
            &digest,
            false,
            &contract,
            cfg(&work),
            &json!({"fixture":true}),
            vec![],
            &provider,
            &CancellationToken::new(),
        )
        .unwrap();
        let journal = Journal::read_entries(Path::new(&receipt.journal_path)).unwrap();
        let edit_reply = journal
            .iter()
            .find(|e| e.kind == KIND_MODEL && e.payload["tool_calls"][0]["id"] == "edit")
            .expect("the edit reply reached Runtime");
        assert_eq!(edit_reply.usage_estimated, omitted);
        assert_eq!(receipt.used_budget.output_tokens_unknown, omitted);
        let refusal = journal
            .iter()
            .find(|e| e.payload["event"] == "goal_batch_refused");
        let board = Runtime::reconcile_managed_task(&mut manager, "T").unwrap();
        assert_eq!(board["goal_progress"]["continuations_used"], 0);
        let file = std::fs::read_to_string(work.join("src/a.txt")).unwrap();
        if omitted {
            let refusal = refusal.expect("unknown usage must refuse the batch");
            assert_eq!(refusal.payload["reason"], "output_usage_unavailable");
            assert!(refusal.seq > edit_reply.seq);
            assert_eq!(receipt.verdict, Verdict::Incomplete);
            assert_eq!(board["tasks"][0]["state"], "incomplete");
            assert_eq!(board["goal_progress"]["tool_dispatches_used"], 1);
            assert_eq!(file, "red\n");
            assert_eq!(provider.request_count(), 2);
        } else {
            assert!(refusal.is_none());
            assert_eq!(receipt.verdict, Verdict::Complete);
            assert_eq!(board["tasks"][0]["state"], "succeeded");
            assert_eq!(board["goal_progress"]["tool_dispatches_used"], 3);
            assert_eq!(file, "red changed\n");
            assert_eq!(provider.request_count(), 4);
        }
    }
}

#[test]
fn task_recovery_correction_head_conflict_preserves_complete_receipt_without_success() {
    let (tmp, mut manager, mut contract, _) = fixture();
    let work = tmp.path().join("fixture");
    let plan = contract.verification.as_mut().unwrap();
    plan.steps[0].command = vec!["git".into(), "version".into()];
    plan.steps[0].expect = "exit_0".into();
    plan.steps[0].discriminating = false;
    plan.baseline_capture.clear();
    plan.at_least_one_discriminating_improves = false;
    let digest = Runtime::bind_managed_task(
        &mut manager,
        "T",
        contract.clone(),
        &cfg(&work),
        &json!({"fixture":true}),
        &[],
    )
    .unwrap();
    let initial_head = head(&work).unwrap().trim().to_owned();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "move-head",
            "run_command",
            json!({"argv":["git","commit","--allow-empty","-m","fixture moves HEAD"]}),
        ),
        MockProvider::text("Ready for verification"),
    ]);
    let error = Runtime::run_managed_task(
        &mut manager,
        "T",
        &digest,
        false,
        &contract,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &provider,
        &CancellationToken::new(),
    )
    .unwrap_err();
    assert_eq!(provider.request_count(), 2);
    let observed = head(&work).unwrap().trim().to_owned();
    assert_ne!(initial_head, observed);
    let attempt = manager.tasks.attempt("T").unwrap().0.clone();
    let child = manager
        .open_managed_child(&attempt.execution_session_id)
        .unwrap();
    let record = child
        .managed
        .final_record
        .as_ref()
        .expect("a conclusive blocked marker must preserve the original receipt");
    assert_eq!(record.outcome, Outcome::Blocked);
    assert!(!record.session_clean);
    let original = record.validate(&attempt).unwrap();
    assert_eq!(original.verdict, Verdict::Complete);
    let wire = json!(record);
    assert_eq!(wire["conflict"]["code"], "head_changed");
    assert_eq!(wire["conflict"]["expected_head"], initial_head);
    assert_eq!(wire["conflict"]["observed_head"], observed);
    assert!(error.contains("HEAD_CHANGED"), "{error}");
    drop(child);
    assert_eq!(
        Runtime::reconcile_managed_task(&mut manager, "T").unwrap()["tasks"][0]["state"],
        "blocked"
    );
    let retired = Runtime::retire_managed_task(&mut manager, "T", &attempt.run_id).unwrap();
    assert_eq!(retired["tasks"][0]["state"], "cancelled");
    assert_eq!(
        Runtime::retire_managed_task(&mut manager, "T", &attempt.run_id).unwrap(),
        retired
    );
    assert_eq!(provider.request_count(), 2);
}

#[test]
fn task_recovery_correction_managed_commit_screens_nested_env_literals() {
    const KEY: &str = "VB_CORRECTION_FIXTURE_TOKEN";
    const SECRET: &str = "synthetic-only\\quoted\"fixture";
    const EXPLICIT_NAME: &str = "VB_CORRECTION_FIXTURE_DATA";
    const EXPLICIT_VALUE: &str = "custom-only\\quoted\"fixture";
    if std::env::var_os(KEY).is_none() {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "task_recovery_correction_managed_commit_screens_nested_env_literals",
                "--nocapture",
            ])
            .env(KEY, SECRET)
            .env(EXPLICIT_NAME, EXPLICIT_VALUE)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{} {}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let (_tmp, mut manager, _, _) = fixture();
    let before = std::fs::read(manager.jsonl_path()).unwrap();
    let mut spec = manager.tasks.binding("T").unwrap().clone();
    spec.revision += 1;
    spec.execution_session_id = crate::session::generate_session_id();
    assert!(!crate::policy::contains_credential(EXPLICIT_VALUE, &[]));
    for (secret, names) in [
        (SECRET, vec![]),
        (EXPLICIT_VALUE, vec![EXPLICIT_NAME.into()]),
    ] {
        let mut candidate = spec.clone();
        candidate.admitted_config_binding = json!({"fixture":secret}).to_string();
        candidate.config_hash = sha256_hex(candidate.admitted_config_binding.as_bytes());
        let error = manager
            .commit_managed_event(ManagedEvent::Bind { spec: candidate }, &names)
            .unwrap_err()
            .to_string();
        assert!(error.contains("configured credential") && !error.contains(secret));
        assert_eq!(std::fs::read(manager.jsonl_path()).unwrap(), before);
    }
    let error = manager
        .append_compaction(SECRET, vec![])
        .unwrap_err()
        .to_string();
    assert!(error.contains("configured credential") && !error.contains(SECRET));
    assert_eq!(std::fs::read(manager.jsonl_path()).unwrap(), before);
    manager
        .commit_managed_event(ManagedEvent::Bind { spec }, &[EXPLICIT_NAME.into()])
        .unwrap();
}

impl ModelProvider for PauseAfterEdit {
    fn complete(
        &self,
        _req: &CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        match self.0.fetch_add(1, Ordering::SeqCst) {
            0 => Ok(MockProvider::tool_call(
                "edit",
                "write_file",
                json!({"path":"src/a.txt","content":"green\n"}),
            )),
            1 => {
                cancel.cancel();
                Err(ProviderError::Cancelled)
            }
            _ => panic!("managed pause unexpectedly requested another completion"),
        }
    }
}

#[test]
fn task_recovery_correction_operator_can_retire_a_proven_predispatch_interruption() {
    let (tmp, mut manager, contract, digest) = fixture();
    let work = tmp.path().join("fixture");
    let dir = tmp.path().join("sessions");
    let manager_id = manager.session_id().to_owned();
    let spec = manager.tasks.binding("T").unwrap().clone();
    let identity = AttemptAdmitted {
        manager_id: manager_id.clone(),
        task_id: "T".into(),
        spec_rev: spec.revision,
        spec_hash: digest.clone(),
        attempt: 1,
        run_id: crate::session::generate_session_id(),
        execution_session_id: spec.execution_session_id,
        admission_budget: contract.max_budget.clone(),
        contract_hash: spec.contract_hash,
        config_hash: spec.config_hash,
        goal_limits: None,
    };
    manager
        .commit_managed_event(
            ManagedEvent::Admit {
                identity: identity.clone(),
            },
            &[],
        )
        .unwrap();
    let mut child = manager
        .create_managed_child(&identity.execution_session_id)
        .unwrap();
    child.begin_managed_child(identity.clone(), &[]).unwrap();
    let child_path = child.jsonl_path().to_owned();
    drop(child);
    let mut next = contract;
    next.task_id = "U".into();
    next.verification.as_mut().unwrap().steps[0].expect = "exit_0".into();
    next.verification.as_mut().unwrap().steps[0].discriminating = false;
    next.verification
        .as_mut()
        .unwrap()
        .at_least_one_discriminating_improves = false;
    manager
        .commit_task_change(TaskChange::Create {
            id: "U".into(),
            objective: "Next task".into(),
            handoff: Handoff::default(),
        })
        .unwrap();
    manager
        .commit_task_change(TaskChange::Ready { id: "U".into() })
        .unwrap();
    let next_digest = Runtime::bind_managed_task(
        &mut manager,
        "U",
        next.clone(),
        &cfg(&work),
        &json!({"fixture":true}),
        &[],
    )
    .unwrap();
    let unused = MockProvider::new(vec![MockProvider::text("not admitted")]);
    assert!(Runtime::run_managed_task(
        &mut manager,
        "U",
        &next_digest,
        false,
        &next,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &unused,
        &CancellationToken::new()
    )
    .is_err());
    assert_eq!(unused.request_count(), 0);
    assert_eq!(
        Runtime::reconcile_managed_task(&mut manager, "T").unwrap()["phase"],
        "interrupted"
    );
    drop(manager);
    let mut manager = SessionStore::open_for_resume(&dir, &manager_id, &work).unwrap();
    assert!(manager
        .commit_task_change(TaskChange::Cancel { id: "T".into() })
        .is_err());
    assert!(
        Runtime::retire_managed_task(&mut manager, "T", "stale-run-id")
            .unwrap_err()
            .contains("exact admitted run ID")
    );
    let child_bytes = std::fs::read(&child_path).unwrap();
    let retired = Runtime::retire_managed_task(&mut manager, "T", &identity.run_id).unwrap();
    assert_eq!(retired["tasks"][0]["state"], "cancelled");
    assert_eq!(std::fs::read(&child_path).unwrap(), child_bytes);
    let before = std::fs::read(manager.jsonl_path()).unwrap();
    assert_eq!(
        Runtime::retire_managed_task(&mut manager, "T", &identity.run_id).unwrap(),
        retired
    );
    assert_eq!(std::fs::read(manager.jsonl_path()).unwrap(), before);
    drop(manager);
    let mut manager = SessionStore::open_for_resume(&dir, &manager_id, &work).unwrap();
    assert_eq!(
        Runtime::reconcile_managed_task(&mut manager, "T").unwrap(),
        retired
    );
    let receipt = Runtime::run_managed_task(
        &mut manager,
        "U",
        &next_digest,
        false,
        &next,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &unused,
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(receipt.verdict, Verdict::Complete);
}

#[test]
fn task_recovery_correction_third_attempt_is_refused_after_two_real_pauses() {
    struct Pause;
    impl ModelProvider for Pause {
        fn complete(
            &self,
            _: &CompletionRequest,
            cancel: &CancellationToken,
        ) -> Result<CompletionResponse, ProviderError> {
            cancel.cancel();
            Err(ProviderError::Cancelled)
        }
    }
    let (tmp, mut manager, contract, digest) = fixture();
    let work = tmp.path().join("fixture");
    for (attempt, resume) in [(1, false), (2, true)] {
        let receipt = Runtime::run_managed_task(
            &mut manager,
            "T",
            &digest,
            resume,
            &contract,
            cfg(&work),
            &json!({"fixture":true}),
            vec![],
            &Pause,
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        let (identity, projection) = manager.tasks.attempt("T").unwrap();
        assert_eq!(identity.attempt, attempt);
        assert_eq!(projection.unwrap().0, Outcome::Paused);
    }
    let before = std::fs::read(manager.jsonl_path()).unwrap();
    let unused = MockProvider::new(vec![MockProvider::text("should not run")]);
    let error = Runtime::run_managed_task(
        &mut manager,
        "T",
        &digest,
        true,
        &contract,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &unused,
        &CancellationToken::new(),
    )
    .unwrap_err();
    assert!(error.contains("attempt limit reached"), "{error}");
    assert_eq!(unused.request_count(), 0);
    assert_eq!(std::fs::read(manager.jsonl_path()).unwrap(), before);
}

#[test]
fn task_recovery_explicit_resume_reuses_red_baseline_on_live_green_tree() {
    let (tmp, mut manager, contract, digest) = fixture();
    let work = tmp.path().join("fixture");
    let dir = tmp.path().join("sessions");
    let id = manager.session_id().to_owned();
    let provider = PauseAfterEdit(AtomicUsize::new(0));
    let result = Runtime::run_managed_task(
        &mut manager,
        "T",
        &digest,
        false,
        &contract,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &provider,
        &CancellationToken::new(),
    )
    .unwrap();
    assert_eq!(result.verdict, Verdict::Incomplete);
    assert_eq!(
        std::fs::read_to_string(work.join("src/a.txt")).unwrap(),
        "green\n",
        "{:?}",
        Journal::read_entries(Path::new(&result.journal_path))
            .unwrap()
            .iter()
            .map(|e| &e.payload)
            .collect::<Vec<_>>()
    );
    assert_eq!(
        manager.tasks.attempt("T").unwrap().1.unwrap().0,
        Outcome::Paused
    );
    let child_id = manager
        .tasks
        .binding("T")
        .unwrap()
        .execution_session_id
        .clone();
    drop(manager);
    let mut manager = SessionStore::open_for_resume(&dir, &id, &work).unwrap();
    let child = manager.open_managed_child(&child_id).unwrap();
    let baseline = child.managed.baseline.as_ref().unwrap();
    assert_eq!(baseline.observations["v"].exit, 0);
    assert!(!baseline.observations["v"].expected);
    let log_path = child.jsonl_path().to_owned();
    drop(child);
    let paused_log = std::fs::read_to_string(&log_path).unwrap();
    let (prefix, tail) = paused_log.trim_end_matches('\n').rsplit_once('\n').unwrap();
    let crate::session::SessionRecord::ManagedRunSettled { final_record, .. } =
        serde_json::from_str(tail).unwrap()
    else {
        panic!("missing paused final")
    };
    // Replay from a transcript replacement between the original witness and
    // settlement. The consumed ID and typed baseline cannot live in the transcript.
    std::fs::write(&log_path, format!("{prefix}\n")).unwrap();
    let mut child = manager.open_managed_child(&child_id).unwrap();
    child
        .append_compaction_with_origins(
            "trace-fold",
            vec![json!({"role":"assistant","content":"Stopped after editing"})],
            vec![crate::session::MessageOrigin::Assistant],
        )
        .unwrap();
    child.finish_managed_child(final_record, &[]).unwrap();
    drop(child);
    let child = manager.open_managed_child(&child_id).unwrap();
    assert!(child
        .resumed()
        .unwrap()
        .consumed_tool_call_ids
        .iter()
        .any(|id| id == "edit"));
    assert_eq!(
        child.managed.baseline.as_ref().unwrap().observations["v"].exit,
        0
    );
    drop(child);
    git::git_run(&work, &["add", "src/a.txt"], None).unwrap();
    let unused = MockProvider::new(vec![MockProvider::text("must not dispatch")]);
    let refused = Runtime::run_managed_task(
        &mut manager,
        "T",
        &digest,
        true,
        &contract,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &unused,
        &CancellationToken::new(),
    );
    assert!(refused
        .unwrap_err()
        .contains("paused worktree index changed"));
    assert_eq!(unused.request_count(), 0);
    assert_eq!(manager.tasks.attempt("T").unwrap().0.attempt, 1);
    git::git_run(&work, &["reset", "--", "src/a.txt"], None).unwrap();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("review", "git_diff", json!({})),
        MockProvider::text("Ready"),
    ]);
    let result = Runtime::run_managed_task(
        &mut manager,
        "T",
        &digest,
        true,
        &contract,
        cfg(&work),
        &json!({"fixture":true}),
        vec![],
        &provider,
        &CancellationToken::new(),
    )
    .unwrap();
    let journal = Journal::read_entries(Path::new(&result.journal_path)).unwrap();
    assert!(journal
        .iter()
        .any(|e| e.payload["verdict"] == "BASELINE_REUSED"));
    assert!(!journal.iter().any(|e| e.payload["verdict"] == "BASELINE"));
    assert_eq!(
        result.verdict,
        Verdict::Complete,
        "{:?}",
        journal
            .iter()
            .filter(|e| e.kind == KIND_VERIFIER || e.kind == KIND_ENGINE)
            .map(|e| &e.payload)
            .collect::<Vec<_>>()
    );
    assert_eq!(manager.tasks.attempt("T").unwrap().0.attempt, 2);

    // Fault the exact final append with a real Runtime-produced marker and an
    // intact pre-append transcript. No second Runtime is called to recover it.
    let child_path = dir.join(format!("{child_id}.jsonl"));
    let intact = std::fs::read_to_string(&child_path).unwrap();
    let mut rows: Vec<_> = intact.lines().collect();
    let crate::session::SessionRecord::ManagedRunSettled { final_record, .. } =
        serde_json::from_str(rows.pop().unwrap()).unwrap()
    else {
        panic!("missing typed final record")
    };
    let prefix = format!("{}\n", rows.join("\n"));
    std::fs::write(&child_path, &prefix).unwrap();
    let mut child = manager.open_managed_child(&child_id).unwrap();
    child.set_write_fault_for_test(SessionWriteFault::FailNextOnce);
    assert!(child
        .finish_managed_child(final_record, &[])
        .unwrap_err()
        .to_string()
        .contains("injected session write fault"));
    assert!(child.managed.final_record.is_none());
    assert_eq!(std::fs::read_to_string(&child_path).unwrap(), prefix);
    drop(child);
    assert!(Runtime::reconcile_managed_task(&mut manager, "T")
        .unwrap_err()
        .contains("no conclusive child outcome"));
}
