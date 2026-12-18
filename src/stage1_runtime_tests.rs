// Included in runtime::tracefold_runtime_tests to exercise the private seam.

#[test]
fn compactor_plugin_cancellation_after_propose_settles_and_never_dispatches() {
    let tmp = TempDir::new().unwrap();
    let script = r#"
import json, sys, time
from pathlib import Path
assert json.loads(sys.stdin.readline())['method'] == 'init'
print('{"id":0,"ok":true}', flush=True)
assert json.loads(sys.stdin.readline())['method'] == 'compact.propose'
assert sys.stdin.read() == ''
Path('waiting').touch()
time.sleep(15)
"#;
    let mut rt = tf_rt(&tmp, 500);
    tf_seed(&mut rt);
    rt.compactor = compactor_plugin_binding(&tmp, script);
    let cancel = CancellationToken::new();
    let worker_cancel = cancel.clone();
    let marker = tmp.path().join("waiting");
    let monitor = std::thread::spawn(move || {
        let until = Instant::now() + Duration::from_secs(4);
        while !marker.is_file() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            marker.is_file(),
            "child never received propose and stdin EOF"
        );
        worker_cancel.cancel();
    });
    let provider = MockProvider::new(vec![MockProvider::text("never")]);
    assert!(rt.complete(&tf_contract(), &provider, &cancel).is_none());
    monitor.join().unwrap();
    assert_eq!(provider.request_count(), 0);
    assert!(rt.compactor_terminal_failure());
    let end = rt
        .journal
        .entries()
        .iter()
        .find(|e| e.payload["event"] == "compactor_invocation")
        .unwrap();
    assert_eq!(end.payload["reason"], "cancelled");
    assert_eq!(end.payload["cleanup"], "Closed");
    assert_eq!(end.payload["stdio_settled"], true);
    #[cfg(windows)]
    assert_eq!(end.payload["settlement"]["observed_active_processes"], 0);
}

#[test]
fn compactor_plugin_changed_entry_bytes_refuse_before_spawn() {
    let tmp = TempDir::new().unwrap();
    let mut rt = tf_rt(&tmp, 500);
    tf_seed(&mut rt);
    rt.compactor = compactor_plugin_binding(&tmp, "# initial bytes\n");
    std::fs::write(
        tmp.path().join("entry.py"),
        "raise AssertionError('must not run')\n",
    )
    .unwrap();
    let provider = MockProvider::new(vec![MockProvider::text("never")]);
    assert!(rt
        .complete(&tf_contract(), &provider, &CancellationToken::new())
        .is_none());
    assert_eq!(provider.request_count(), 0);
    let end = rt
        .journal
        .entries()
        .iter()
        .find(|e| e.payload["event"] == "compactor_invocation")
        .unwrap();
    assert_eq!(end.payload["spawned"], false);
    assert_eq!(
        end.payload["reason"],
        "compactor_plugin_failed: compactor descriptor deployment changed"
    );
}

fn compactor_plugin_binding(tmp: &TempDir, script: &str) -> BoundCompactorV1 {
    std::fs::write(tmp.path().join("entry.py"), script).unwrap();
    std::fs::write(
        tmp.path().join("plugin.json"),
        json!({"id":"probe", "version":"1",
        "protocol_version":"1", "backend":"subprocess", "roles":["compactor"],
        "entry":{"command":["python","-B","entry.py"]}})
        .to_string(),
    )
    .unwrap();
    BoundCompactorV1::load_plugin("probe", Some(tmp.path()), 500).unwrap()
}

#[test]
fn stage1_direct_completion_nonfinite_wall_is_unbounded_but_prepare_refuses() {
    for wall in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN] {
        let tmp = TempDir::new().unwrap();
        let mut rt = tf_rt(&tmp, 500);
        tf_seed(&mut rt);
        let mut contract = tf_contract();
        contract.max_budget.max_wall_seconds = wall;
        let provider = MockProvider::new(vec![MockProvider::text("direct")]);
        assert!(rt
            .complete(&contract, &provider, &CancellationToken::new())
            .is_some());
        assert_eq!(provider.request_count(), 1);
        contract.verification = Some(crate::types::VerificationPlan {
            steps: vec![],
            baseline_capture: vec![],
            all_must_pass: true,
            at_least_one_discriminating_improves: false,
        });
        assert!(rt.prepare(&contract, &CancellationToken::new()).is_err());
        assert!(rt.journal.entries().iter().any(|e| e.payload["reason"]
            == "wall/tool budgets must be finite, non-negative and representable"));
    }
}

#[test]
fn stage1_redirect_rejects_invalid_proposals_before_dispatch() {
    type Redirect = fn(&ProjectionInput<'_>, &Limits<'_>) -> Result<Proposal, FoldRejection>;
    let cases: [(&str, Redirect); 6] = [
        ("stale_source", |i, _| {
            Ok(Proposal::Replace {
                revision: SourceRevision {
                    attempt: i.revision.attempt + 1,
                    ..i.revision
                },
                input_digest: i.digest.into(),
                edits: vec![i.units[2].reference.clone()],
            })
        }),
        ("source_changed", |i, _| {
            Ok(Proposal::Replace {
                revision: i.revision,
                input_digest: "different bytes".into(),
                edits: vec![i.units[2].reference.clone()],
            })
        }),
        ("invalid_proposal", |i, _| {
            let mut edit = i.units[2].reference.clone();
            edit.digest = "forged source digest".into();
            Ok(Proposal::Replace {
                revision: i.revision,
                input_digest: i.digest.into(),
                edits: vec![edit],
            })
        }),
        ("invalid_proposal", |i, _| {
            Ok(Proposal::Replace {
                revision: i.revision,
                input_digest: i.digest.into(),
                edits: vec![i.units[0].reference.clone()], // pinned system role
            })
        }),
        ("invalid_proposal", |i, _| {
            assert_eq!(i.units[2].messages.len(), 3); // cannot address only one tool result
            let mut edit = i.units[2].reference.clone();
            edit.index += 1;
            Ok(Proposal::Replace {
                revision: i.revision,
                input_digest: i.digest.into(),
                edits: vec![edit],
            })
        }),
        ("invalid_proposal", |_, _| Ok(Proposal::TruncatePrefix(3))),
    ];
    for (reason, propose) in cases {
        let tmp = TempDir::new().unwrap();
        let mut rt = tf_rt(&tmp, 500);
        tf_seed(&mut rt);
        rt.extend_history_for_test(tf_batch_entries(tf_batch())).unwrap();
        rt.push_message_with_origin(
            json!({"role":"user", "content":"tail"}),
            crate::session::MessageOrigin::HostInstruction,
        );
        rt.compactor.redirect(propose);
        tf_assert_refused(&mut rt, reason);
        assert!(!has_event(&rt, "context_projection_applied"));
        assert!(rt.issued_envelopes.is_empty());
    }
}

#[test]
fn stage1_review_evidence_batch_is_not_eligible_even_without_marker() {
    let tmp = TempDir::new().unwrap();
    let mut rt = tf_rt(&tmp, 500);
    tf_seed(&mut rt);
    let batch = tf_batch();
    let path = "src/lib.rs".to_owned();
    rt.unreviewed_edit_paths.insert(path.clone());
    rt.pending_diffs.push(PendingDiff {
        tool_id: batch[1]["tool_call_id"].as_str().unwrap().to_owned(),
        paths: vec![path.clone()],
        content_hash: hash_json(&batch[1]["content"]),
        gen: rt.evidence_gen,
        covered: HashMap::new(),
    });
    rt.extend_history_for_test(tf_batch_entries(batch)).unwrap();
    rt.push_message_with_origin(
        json!({"role":"user", "content":"tail"}),
        crate::session::MessageOrigin::HostInstruction,
    );
    tf_assert_refused(&mut rt, "no_eligible_unit");
    rt.compactor.redirect(|i, _| {
        Ok(Proposal::Replace {
            revision: i.revision,
            input_digest: i.digest.into(),
            edits: vec![i.units[2].reference.clone()],
        })
    });
    tf_assert_refused(&mut rt, "invalid_proposal");
    assert!(rt.unreviewed_edit_paths.contains(&path));
    assert_eq!(rt.pending_diffs.len(), 1);
    assert!(rt.witnessed.is_empty());
}

#[test]
fn stage1_cancellation_after_proposal_and_expired_deadline_are_terminal() {
    thread_local! { static TEST_CANCEL: CancellationToken = CancellationToken::new(); }
    let tmp = TempDir::new().unwrap();
    let mut rt = tf_rt(&tmp, 500);
    tf_seed(&mut rt);
    rt.extend_history_for_test([
        (
            json!({"role":"user", "content":"x".repeat(4000)}),
            crate::session::MessageOrigin::HostInstruction,
        ),
        (
            json!({"role":"user", "content":"tail"}),
            crate::session::MessageOrigin::HostInstruction,
        ),
    ])
    .unwrap();
    let before = rt.messages.clone();
    let provider = MockProvider::new(vec![MockProvider::text("not dispatched")]);
    rt.compactor.redirect(|i, l| {
        let proposal = trace_fold::propose_trace(i, l)?;
        assert!(matches!(proposal, Proposal::Replace { .. }));
        TEST_CANCEL.with(CancellationToken::cancel);
        Ok(proposal)
    });
    TEST_CANCEL.with(|cancel| assert!(rt.complete(&tf_contract(), &provider, cancel).is_none()));
    assert!(rt.trace_last_rejection().unwrap().starts_with("cancelled:"));
    assert_eq!(rt.messages, before);
    let mut contract = tf_contract();
    contract.max_budget.max_wall_seconds = 0.0;
    assert!(rt
        .complete(&contract, &provider, &CancellationToken::new())
        .is_none());
    assert!(rt
        .trace_last_rejection()
        .unwrap()
        .starts_with("deadline_exceeded:"));
    assert_eq!(provider.request_count(), 0);
    assert_eq!(rt.messages, before);
    assert_eq!(rt.trace_sources.len(), 0);
    assert!(!has_event(&rt, "context_projection_applied"));
}

#[test]
fn stage1_prepare_and_checkpoint_restart_drop_attempt_source_bindings() {
    let tmp = super::recovery_tests::make_git_repo();
    let mut rt = tf_rt(&tmp, 1500);
    let mut c = tf_contract();
    c.verification = Some(crate::types::VerificationPlan {
        steps: vec![],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let provider = MockProvider::new(vec![
        MockProvider::text("first"),
        MockProvider::text("second"),
    ]);
    let cancel = CancellationToken::new();
    tf_seed(&mut rt);
    let mut before = Vec::new();
    for checkpoint in [false, true] {
        rt.extend_history_for_test([
            (
                json!({"role":"user", "content":"x".repeat(8000)}),
                crate::session::MessageOrigin::HostInstruction,
            ),
            (
                json!({"role":"user", "content":"tail"}),
                crate::session::MessageOrigin::HostInstruction,
            ),
        ])
        .unwrap();
        assert!(rt.complete(&c, &provider, &cancel).is_some());
        let (stub_idx, stub) = rt
            .messages
            .iter()
            .enumerate()
            .find(|(_, m)| m.get(STUB_FIELD).is_some())
            .map(|(idx, m)| (idx, m.clone()))
            .unwrap();
        let stub_origin = rt.message_origins[stub_idx];
        assert_eq!(rt.trace_sources.len(), 1);
        let revision = rt.trace_revision;
        if checkpoint {
            let failure = VerifierResult { baseline_green: false,
                passed: false,
                verdict: "FAIL".into(),
                failing_steps: vec!["tests".into()],
                improved: false,
                inconclusive: false,
                diagnostics: "fixture".into(),
                step_exits: HashMap::new(),
            };
            assert!(matches!(
                rt.handle_verifier_failure(&c, &failure),
                FailureAction::Continue
            ));
            assert!(matches!(
                rt.handle_verifier_failure(&c, &failure),
                FailureAction::Restarted
            ));
        } else {
            rt.prepare(&c, &cancel).unwrap();
        }
        assert_eq!(rt.trace_revision, revision + 1);
        assert_eq!(rt.trace_sources.len(), 0);
        assert!(rt.trace_positions.is_empty());
        assert!(rt.messages.iter().all(|m| m.get(STUB_FIELD).is_none()));
        before.push((stub, stub_origin));
    }
    assert_ne!(
        before[0].0[STUB_FIELD]["source_id"],
        before[1].0[STUB_FIELD]["source_id"]
    );
    let (stale_stub, stale_origin) = before.remove(0);
    rt.push_message_with_origin(stale_stub, stale_origin);
    tf_assert_refused(&mut rt, "missing_source");
}

#[test]
fn stage1_offline_projection_rejects_rehashed_unknown_plugin_settlement() {
    let tmp = TempDir::new().unwrap();
    let mut rt = tf_rt(&tmp, 500);
    tf_seed(&mut rt);
    rt.compactor = compactor_plugin_binding(
        &tmp,
        include_str!("../tests/fixtures/stage2/compactor_alpha.py"),
    );
    let descriptor = rt.compactor.evidence().unwrap();
    rt.extend_history_for_test([
        (
            json!({"role":"user", "content":"x".repeat(4000)}),
            crate::session::MessageOrigin::HostInstruction,
        ),
        (
            json!({"role":"user", "content":"tail"}),
            crate::session::MessageOrigin::HostInstruction,
        ),
    ])
    .unwrap();
    let provider = MockProvider::new(vec![MockProvider::text("folded")]);
    assert!(
        rt.complete(&tf_contract(), &provider, &CancellationToken::new())
            .is_some(),
        "{:?}",
        rt.trace_last_rejection()
    );
    let mut record = rt
        .journal
        .entries()
        .iter()
        .find(|e| e.payload["event"] == "context_projection_applied")
        .unwrap()
        .payload
        .clone();
    let head = rt.trace_evidence_head.as_deref().unwrap();
    assert_eq!(record["invocation"]["cleanup"], "Closed");
    assert!(compactor::verify_projection_records_with_descriptor(
        std::slice::from_ref(&record),
        head,
        &descriptor
    ));

    record["invocation"]["settlement"]["outcome"] = json!("unknown");
    record.as_object_mut().unwrap().remove("evidence_sha256");
    let forged_head = compactor::sha256_json(&record);
    record["evidence_sha256"] = json!(forged_head);
    assert!(
        !compactor::verify_projection_records_with_descriptor(&[record], &forged_head, &descriptor),
        "rehashed Closed plugin invocation with unknown settlement was accepted"
    );
}

#[test]
fn stage1_offline_projection_evidence_refuses_tampered_source_order_and_bytes() {
    let tmp = TempDir::new().unwrap();
    let mut rt = tf_rt(&tmp, 500);
    tf_seed(&mut rt);
    let provider = MockProvider::new(vec![MockProvider::text("one"), MockProvider::text("two")]);
    for suffix in ["one", "two"] {
        rt.extend_history_for_test([
            (
                json!({"role":"user", "content":"x".repeat(4000)}),
                crate::session::MessageOrigin::HostInstruction,
            ),
            (
                json!({"role":"user", "content":suffix}),
                crate::session::MessageOrigin::HostInstruction,
            ),
        ])
        .unwrap();
        assert!(rt
            .complete(&tf_contract(), &provider, &CancellationToken::new())
            .is_some());
    }
    let journal = Journal::read_entries(&rt.cfg.journal_path).unwrap();
    let records: Vec<_> = journal
        .into_iter()
        .map(|e| e.payload)
        .filter(|p| p["event"] == "context_projection_applied")
        .collect();
    let head = rt.trace_evidence_head.as_deref().unwrap();
    assert_eq!(records.len(), 2);
    assert!(compactor::verify_projection_records(&records, head));
    let mut reordered = records.clone();
    reordered.swap(0, 1);
    assert!(!compactor::verify_projection_records(&reordered, head));
    assert!(!compactor::verify_projection_records(&records[1..], head));
    let mut tampered = records;
    tampered[1]["edits"][0]["digest"] = json!("forged");
    let p = tampered[1].as_object_mut().unwrap();
    p.remove("evidence_sha256");
    let forged_head = compactor::sha256_json(&tampered[1]);
    tampered[1]["evidence_sha256"] = json!(forged_head);
    // Rehashed tampering still fails structural recovery.
    assert!(!compactor::verify_projection_records(
        &tampered,
        &forged_head
    ));
}

#[test]
fn stage1_changed_stub_role_ids_and_missing_occurrence_are_not_admitted() {
    let tmp = TempDir::new().unwrap();
    let mut rt = tf_rt(&tmp, 500);
    tf_seed(&mut rt);
    rt.extend_history_for_test(tf_batch_entries(tf_batch())).unwrap();
    rt.push_message_with_origin(
        json!({"role":"user", "content":"tail"}),
        crate::session::MessageOrigin::HostInstruction,
    );
    let provider = MockProvider::new(vec![MockProvider::text("folded")]);
    assert!(rt
        .complete(&tf_contract(), &provider, &CancellationToken::new())
        .is_some());
    let committed = rt.messages.clone();
    let committed_origins = rt.message_origins.clone();
    assert!(committed[2].get(STUB_FIELD).is_some());
    rt.messages[2]["role"] = json!("tool");
    tf_assert_refused(&mut rt, "malformed_stub");
    rt.messages = committed.clone();
    rt.message_origins = committed_origins.clone();
    rt.messages[2][STUB_FIELD]["tool_call_ids"] = json!(["forged-id"]);
    tf_assert_refused(&mut rt, "malformed_stub");
    rt.messages = committed;
    rt.message_origins = committed_origins;
    rt.messages.remove(2);
    rt.message_origins.remove(2);
    tf_assert_refused(&mut rt, "malformed_stub");
}

#[test]
fn compactor_v1_projection_refuses_oversized_evidence_record() {
    // Positive control: a >4 MiB history (above the removed 4 MiB ceiling, but
    // whose v1 journal record fits within MAX_V1_EVIDENCE_RECORD_BYTES = 32 MiB)
    // still stages and verifies cleanly.
    {
        let tmp = TempDir::new().unwrap();
        let mut rt = tf_rt(&tmp, 2_000);
        tf_seed(&mut rt);
        rt.extend_history_for_test([
            (
                json!({"role":"user", "content":"x".repeat(4_500_000)}),
                crate::session::MessageOrigin::HostInstruction,
            ),
            (
                json!({"role":"user", "content":"tail"}),
                crate::session::MessageOrigin::HostInstruction,
            ),
        ])
        .unwrap();
        let provider = MockProvider::new(vec![MockProvider::text("folded >4 MiB")]);
        assert!(
            rt.complete(&tf_contract(), &provider, &CancellationToken::new())
                .is_some(),
            "v1 projection >4 MiB within 32 MiB record cap must succeed: {:?}",
            rt.trace_last_rejection()
        );
        let records: Vec<_> = Journal::read_entries(&rt.cfg.journal_path)
            .unwrap()
            .into_iter()
            .map(|e| e.payload)
            .filter(|p| p["event"] == "context_projection_applied")
            .collect();
        let head = rt.trace_evidence_head.as_deref().unwrap();
        assert_eq!(records.len(), 1);
        assert!(compactor::verify_projection_records(&records, head));
    }

    // Oversized v1 evidence: two 11.5 MiB messages (each below MAX_MESSAGE_BYTES = 16 MiB)
    // produce ~23 MiB input_json + ~23 MiB origin_json + ~11.5 MiB projection_json (~57.5 MiB),
    // which exceeds MAX_V1_EVIDENCE_RECORD_BYTES - 128 and must fail closed with limit_exceeded.
    {
        let tmp = TempDir::new().unwrap();
        let mut rt = tf_rt(&tmp, 3_500_000);
        tf_seed(&mut rt);
        rt.extend_history_for_test([
            (
                json!({"role":"user", "content":"a".repeat(11_500_000)}),
                crate::session::MessageOrigin::HostInstruction,
            ),
            (
                json!({"role":"user", "content":"b".repeat(11_500_000)}),
                crate::session::MessageOrigin::HostInstruction,
            ),
        ])
        .unwrap();
        tf_assert_refused(&mut rt, "compaction_limit");
        let applied = Journal::read_entries(&rt.cfg.journal_path)
            .unwrap()
            .into_iter()
            .any(|e| e.payload["event"] == "context_projection_applied");
        assert!(
            !applied,
            "oversized v1 projection evidence must not be journaled"
        );
    }
}
