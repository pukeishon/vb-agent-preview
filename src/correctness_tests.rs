//! Regression oracles derived from Sol's preserved 3d947a5 counterexamples.
//! Exercise provider-issued calls, native Git and the real completion seal.
use crate::{
    loops::LoopKind,
    policy::{AllowedCommand, PolicyManifest},
    provider::MockProvider,
    runtime::{default_generated_roots, ContextPolicy, EngineConfig, Runtime},
    types::*,
};
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

fn git(root: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap().trim().into()
}
fn put(root: &Path, path: &str, bytes: &str) {
    let p = root.join(path);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, bytes).unwrap();
}
struct Fixture {
    repo: tempfile::TempDir,
    meta: tempfile::TempDir,
}
impl Fixture {
    fn new(files: &[(&str, &str)]) -> Self {
        let f = Self {
            repo: tempfile::tempdir().unwrap(),
            meta: tempfile::tempdir().unwrap(),
        };
        git(f.root(), &["init", "-q"]);
        git(f.root(), &["config", "user.name", "correctness fixture"]);
        git(f.root(), &["config", "user.email", "fixture@localhost"]);
        git(f.root(), &["config", "core.autocrlf", "false"]);
        git(f.root(), &["config", "core.filemode", "false"]);
        for (p, s) in files {
            put(f.root(), p, s);
        }
        git(f.root(), &["add", "-A"]);
        git(f.root(), &["commit", "--allow-empty", "-qm", "fixture"]);
        f
    }
    fn root(&self) -> &Path {
        self.repo.path()
    }
    fn rt(&self) -> Runtime {
        self.rt_for_loop(LoopKind::React, None)
    }
    fn rt_for_loop(&self, loop_kind: LoopKind, plugin_dir: Option<std::path::PathBuf>) -> Runtime {
        Runtime::new(EngineConfig {
            model_id: "mock-offline".into(),
            worktree: self.root().into(),
            index_path: self.meta.path().join("index"),
            journal_path: self.meta.path().join("journal.jsonl"),
            policy: PolicyManifest {
                allowed_commands: vec![
                    AllowedCommand::new("git", vec![]),
                    AllowedCommand::new("sh", vec![]),
                ],
                env_allowlist: vec![],
                env_overrides: vec![],
                ..PolicyManifest::default()
            },
            scope_paths: vec![".".into()],
            loop_kind,
            plugin_dir,
            tool_plugins: vec![],
            context_budget_tokens: 1_000_000,
            context_policy: ContextPolicy::Truncate,
            generated_roots: default_generated_roots(),
            candidate_overrides: vec![],
        })
    }
    fn prepared(&self, c: &TaskContract) -> Runtime {
        let mut r = self.rt();
        assert!(r.prepare(c, &CancellationToken::new()).is_ok());
        r
    }
}
fn contract(command: Vec<String>) -> TaskContract {
    TaskContract {
        task_id: "correctness".into(),
        goal: "review the exact candidate".into(),
        scope_paths: vec![".".into()],
        test_command: command.clone(),
        verification: Some(VerificationPlan {
            steps: vec![VerificationStep {
                id: "check".into(),
                command,
                expect: "exit_0".into(),
                discriminating: false,
            }],
            baseline_capture: vec![],
            all_must_pass: true,
            at_least_one_discriminating_improves: false,
        }),
        max_budget: Budget {
            max_steps: 200,
            max_wall_seconds: 600.,
            max_tool_seconds: 400.,
            max_output_tokens: 1_000_000,
        },
        base_ref: "HEAD".into(),
    }
}
fn benign() -> TaskContract {
    contract(vec!["git".into(), "--version".into()])
}
fn ack(r: &mut Runtime, c: &TaskContract) {
    assert!(r
        .complete(
            c,
            &MockProvider::new(vec![MockProvider::text("ack")]),
            &CancellationToken::new()
        )
        .is_some());
}
fn deliver(r: &mut Runtime, c: &TaskContract, name: &str, args: Value) -> crate::tools::ToolResult {
    static N: AtomicUsize = AtomicUsize::new(0);
    let p = MockProvider::new(vec![MockProvider::tool_call(
        &format!("reg-{}", N.fetch_add(1, Ordering::SeqCst)),
        name,
        args,
    )]);
    let response = r.complete(c, &p, &CancellationToken::new()).unwrap();
    r.append_last_assistant().unwrap();
    let t = r.execute_tool(&response.tool_calls[0], &CancellationToken::new());
    assert!(t.ok, "{}", t.output);
    ack(r, c);
    t
}
fn seal(r: &mut Runtime, c: &TaskContract) -> Option<Receipt> {
    let v = r.verify(c.verification.as_ref().unwrap(), &CancellationToken::new());
    assert!(v.passed, "{}", v.diagnostics);
    r.seal_verified_complete(c, &CancellationToken::new())
}
fn fresh(r: &Runtime) -> String {
    r.classification_ctx(&r.current_tree)
        .projection(&r.cfg.worktree, &r.current_tree)
        .unwrap()
}

#[test]
fn unrelated_space_path_cannot_witness_an_unseen_promotion() {
    let edited = "notes target/out.bin";
    let f = Fixture::new(&[("src/base.txt", "base\n"), (edited, "old note\n")]);
    put(f.root(), "target/out.bin", "HIDDEN_PROMOTED_CONTENT\n");
    let c = benign();
    let mut r = f.rt();
    // Stop the script only after the loop responds to the deliberate final
    // answer below. Otherwise MockProvider repeats "done" until the budget,
    // doing the same Git reconciliation on every unwanted final answer.
    let mut stop = MockProvider::text("");
    stop.finish_reason = Some("length".into());
    let p = MockProvider::new(vec![
        MockProvider::tool_call(
            "stage",
            "run_command",
            json!({"argv":["git","add","-f","target/out.bin"]}),
        ),
        MockProvider::tool_call(
            "edit",
            "write_file",
            json!({"path":edited,"content":"visible unrelated edit\n"}),
        ),
        MockProvider::tool_call("diff", "git_diff", json!({})),
        MockProvider::tool_call("read", "read_file", json!({"path":edited})),
        MockProvider::text("done"),
        stop,
    ]);
    let receipt = r.run(&c, &p, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(r.unreviewed_edit_paths.contains("target/out.bin"));
    let requests = p.requests.lock().unwrap();
    assert_eq!(requests.len(), 6, "expected feedback after one final answer");
    assert!(
        requests[5].messages.iter().any(|m| {
            m["role"] == "user"
                && m["content"].as_str().is_some_and(|text| {
                    text.contains("Unreviewed changed paths:") && text.contains("target/out.bin")
                })
        }),
        "the loop must explicitly refuse completion on the unseen promotion"
    );
}
#[test]
fn delivered_diff_cannot_be_relabelled_as_another_version() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    put(f.root(), "src/base.txt", "OBLIGATED_V1_NOT_IN_DIFF\n");
    r.track_worktree_mutations();
    put(f.root(), "src/base.txt", "DELIVERED_V2_ONLY\n");
    let t = deliver(&mut r, &c, "git_diff", json!({}));
    assert!(t.output.contains("DELIVERED_V2_ONLY"));
    assert!(!t.output.contains("OBLIGATED_V1_NOT_IN_DIFF"));
    put(f.root(), "src/base.txt", "OBLIGATED_V1_NOT_IN_DIFF\n");
    assert!(seal(&mut r, &c).is_none());
    assert!(r.unreviewed_edit_paths.contains("src/base.txt"));
}
#[test]
fn delivered_read_cannot_be_relabelled_as_another_version() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    put(f.root(), "src/base.txt", "obligated V1\n");
    r.track_worktree_mutations();
    put(f.root(), "src/base.txt", "delivered V2\n");
    let t = deliver(&mut r, &c, "read_file", json!({"path":"src/base.txt"}));
    assert!(t.output.contains("delivered V2"));
    put(f.root(), "src/base.txt", "obligated V1\n");
    assert!(seal(&mut r, &c).is_none());
    assert!(r.unreviewed_edit_paths.contains("src/base.txt"));
}
#[test]
fn paged_reads_of_equal_line_count_versions_do_not_combine() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    put(f.root(), "src/base.txt", "V1 first\nV1 second\n");
    r.track_worktree_mutations();
    deliver(
        &mut r,
        &c,
        "read_file",
        json!({"path":"src/base.txt","offset":1,"limit":1}),
    );
    put(f.root(), "src/base.txt", "V2 first\nV2 second\n");
    deliver(
        &mut r,
        &c,
        "read_file",
        json!({"path":"src/base.txt","offset":2,"limit":1}),
    );
    put(f.root(), "src/base.txt", "V1 first\nV1 second\n");
    assert!(seal(&mut r, &c).is_none());
}
#[test]
fn repromotion_with_existing_verify_debt_advances_identity_and_generation() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(f.root(), "target/out.bin", "hidden\n");
    let c = contract(vec!["sh".into(), "-c".into(), "if [ ! -f .git/demoted ]; then git rm --cached -f --ignore-unmatch target/out.bin; printf once > .git/demoted; fi".into()]);
    let mut r = f.prepared(&c);
    let initial = r.candidate_tree.clone();
    git(f.root(), &["add", "-f", "target/out.bin"]);
    r.track_worktree_mutations();
    assert!(
        r.verify(c.verification.as_ref().unwrap(), &CancellationToken::new())
            .passed
    );
    assert!(r.unreviewed_edit_paths.contains("target/out.bin"));
    assert_eq!(r.candidate_tree, initial);
    let generation = r.evidence_gen;
    git(f.root(), &["add", "-f", "target/out.bin"]);
    r.track_worktree_mutations();
    assert_eq!(r.candidate_tree, fresh(&r));
    assert_ne!(r.candidate_tree, initial);
    assert!(r.evidence_gen > generation);
    deliver(&mut r, &c, "read_file", json!({"path":"target/out.bin"}));
    assert!(seal(&mut r, &c).is_some());
}
#[test]
fn ordinary_space_and_unicode_paths_are_reviewable_by_their_own_diff() {
    for name in [
        "src/a file.txt",
        "src/é file.txt",
        "src/ leading.txt",
        "src/[glob].txt",
    ] {
        let f = Fixture::new(&[(name, "old\n")]);
        let c = benign();
        let mut r = f.prepared(&c);
        put(f.root(), name, "new\n");
        r.track_worktree_mutations();
        deliver(&mut r, &c, "git_diff", json!({}));
        assert!(r.unreviewed_edit_paths.is_empty(), "{name}");
        assert!(seal(&mut r, &c).is_some(), "{name}");
    }
}
#[test]
fn demotion_clears_obsolete_version_witnesses_without_blocking_seal() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(f.root(), "target/out.bin", "initial artifact\n");
    let c = benign();
    let mut r = f.prepared(&c);
    git(f.root(), &["add", "-f", "target/out.bin"]);
    put(f.root(), "target/out.bin", "reviewed candidate\n");
    r.track_worktree_mutations();
    deliver(&mut r, &c, "git_diff", json!({}));
    assert!(r.unreviewed_edit_paths.is_empty());
    git(f.root(), &["rm", "--cached", "-f", "target/out.bin"]);
    r.track_worktree_mutations();
    put(f.root(), "target/out.bin", "artifact churn\n");
    r.track_worktree_mutations();
    assert!(r.unreviewed_edit_paths.is_empty());
    assert!(seal(&mut r, &c).is_some());
}
#[test]
fn deletion_invalidates_prior_partial_read_coverage() {
    let f = Fixture::new(&[("src/base.txt", "old\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    put(f.root(), "src/base.txt", "first\nsecond\n");
    r.track_worktree_mutations();
    deliver(
        &mut r,
        &c,
        "read_file",
        json!({"path":"src/base.txt","offset":1,"limit":1}),
    );
    fs::remove_file(f.root().join("src/base.txt")).unwrap();
    r.track_worktree_mutations();
    assert!(!r.acked_reads.contains_key("src/base.txt"));
    deliver(&mut r, &c, "git_diff", json!({}));
    assert!(seal(&mut r, &c).is_some());
}

#[test]
fn seal_requires_an_actual_successful_verification() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    assert!(r
        .seal_verified_complete(&c, &CancellationToken::new())
        .is_none());
}

fn empty_plan_contract() -> TaskContract {
    let mut c = benign();
    c.verification.as_mut().unwrap().steps.clear();
    c
}

fn assert_empty_plan_rejected(c: &TaskContract) {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let mut r = f.prepared(c);
    let cancel = CancellationToken::new();
    let result = r.verify(c.verification.as_ref().unwrap(), &cancel);
    let sealed = r.seal_verified_complete(c, &cancel).map(|r| r.verdict);
    assert!(
        !result.passed && result.verdict != "PASS" && sealed.is_none(),
        "zero steps must not certify: {result:?}; seal={sealed:?}"
    );
    assert_eq!(result.verdict, "EMPTY_PLAN");
    assert!(result.diagnostics.contains("no steps"), "{result:?}");
    assert!(result.step_exits.is_empty());
    assert!(r.verified_candidate_tree.is_none());
    assert!(r.verified_plan_hash.is_none());
}

#[test]
fn j2_empty_plan_clean_runtime_cannot_certify() {
    assert_empty_plan_rejected(&empty_plan_contract());
}

#[test]
fn j2_empty_plan_requires_discriminating_improvement() {
    let mut c = empty_plan_contract();
    let plan = c.verification.as_mut().unwrap();
    plan.at_least_one_discriminating_improves = true;
    assert_empty_plan_rejected(&c);
}

#[test]
fn j2_empty_plan_baseline_capture_is_not_verification() {
    let mut c = empty_plan_contract();
    c.verification.as_mut().unwrap().baseline_capture = vec!["check".into()];
    assert_empty_plan_rejected(&c);
}

#[test]
fn j2_empty_plan_nonempty_control_verifies_and_seals() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    let cancel = CancellationToken::new();
    let result = r.verify(c.verification.as_ref().unwrap(), &cancel);
    assert!(result.passed, "{result:?}");
    assert_eq!(result.verdict, "PASS");
    assert_eq!(result.step_exits.get("check"), Some(&0));
    let receipt = r.seal_verified_complete(&c, &cancel).unwrap();
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert_eq!(receipt.diff_sha, r.current_tree);
}

#[test]
fn j2_empty_plan_retry_clears_prior_verification_authority() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    let cancel = CancellationToken::new();
    assert!(r.verify(c.verification.as_ref().unwrap(), &cancel).passed);
    assert!(r.verified_candidate_tree.is_some());
    assert!(r.verified_plan_hash.is_some());
    // An empty retry must clear existing authority, even when the tree and
    // the runtime's effective (previously verified) plan have not changed.
    let empty = empty_plan_contract().verification.unwrap();
    let result = r.verify(&empty, &cancel);
    assert!(!result.passed, "{result:?}");
    assert_eq!(result.verdict, "EMPTY_PLAN");
    assert!(r.verified_candidate_tree.is_none());
    assert!(r.verified_plan_hash.is_none());
    assert!(r.seal_verified_complete(&c, &cancel).is_none());
}

#[test]
fn j2_empty_plan_reserve_cannot_certify() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = empty_plan_contract();
    let mut r = f.prepared(&c);
    r.steps = 1;
    // Set the elapsed clock directly instead of back-dating `started`: a past
    // `Instant` cannot be represented on a host whose monotonic clock starts at
    // boot when the uptime is shorter than the offset (Windows QPC panics with
    // "overflow when subtracting duration from instant" on a fresh runner).
    r.elapsed_override = Some(580.0);
    assert!(r.in_final_verification_reserve(&c));
    let provider = MockProvider::new(vec![]);
    let receipt = match crate::loops::AgentLoop::run(
        &mut crate::loops::ReactLoop,
        &mut r,
        &c,
        &provider,
        &CancellationToken::new(),
    ) {
        crate::loops::LoopOutcome::Verified(r) => r,
        crate::loops::LoopOutcome::General(o) => panic!("Execute loop must not return General: {o:?}"),
    };
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert_eq!(provider.request_count(), 0);
    assert_empty_plan_journal(&r, 1);
}

fn assert_empty_plan_journal(r: &Runtime, expected_attempts: usize) {
    let attempts: Vec<_> = r
        .get_journal()
        .entries()
        .iter()
        .filter(|e| {
            e.kind == crate::journal::KIND_VERIFIER && e.payload["verifier_run_id"].is_u64()
        })
        .collect();
    assert_eq!(attempts.len(), expected_attempts);
    for e in attempts {
        assert_eq!(e.payload["verdict"], "EMPTY_PLAN");
        assert_eq!(e.payload["passed"], false);
        assert_eq!(e.payload["step_exits"], json!({}));
    }
}

fn passing_tool_turn() -> CompletionResponse {
    MockProvider::tool_call(
        "green",
        "run_command",
        json!({"argv": ["git", "--version"]}),
    )
}

#[test]
fn j2_empty_plan_builtin_green_tool_tail_cannot_certify() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let mut c = empty_plan_contract();
    c.max_budget.max_steps = 1;
    let mut r = f.rt();
    let provider = MockProvider::new(vec![passing_tool_turn()]);
    let receipt = r.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(r.get_journal().entries().iter().any(|e| {
        e.kind == crate::journal::KIND_TOOL
            && e.payload["id"] == "green"
            && e.payload["output"]
                .as_str()
                .unwrap_or_default()
                .starts_with("exit_code=0\n")
    }));
    // An empty plan cannot match even a successful tool running test_command.
    assert_empty_plan_journal(&r, 0);
}

#[test]
fn j2_empty_plan_plugin_rpc_cannot_certify() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(
        f.meta.path(),
        "empty-plan/plugin.json",
        &json!({
            "id": "empty-plan", "version": "0.1.0", "protocol_version": "1",
            "roles": ["loop"], "backend": "subprocess",
            "entry": {"command": ["python", "loop.py"]}
        })
        .to_string(),
    );
    put(
        f.meta.path(),
        "empty-plan/loop.py",
        r#"
import json, sys

def send(frame):
    print(json.dumps(frame), flush=True)

def call(i, method, params=None):
    send({"id": i, "method": method, "params": params or {}})
    return json.loads(sys.stdin.readline())

init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
turn = call(1, "llm.complete")["result"]
call(2, "session.messages.append_assistant")
tail = call(3, "tools.execute", turn["tool_calls"][0])
ordinary = call(4, "finish.try_complete")
reserve = call(5, "finish.final_verify")
with open("replies.json", "w") as f:
    json.dump([tail, ordinary, reserve], f)
call(6, "loop.done")
"#,
    );
    let mut r = f.rt_for_loop(
        LoopKind::Plugin("empty-plan".into()),
        Some(f.meta.path().into()),
    );
    let provider = MockProvider::new(vec![passing_tool_turn()]);
    let receipt = r.run(&empty_plan_contract(), &provider, &CancellationToken::new());
    assert_eq!(
        receipt.verdict,
        Verdict::Incomplete,
        "empty plan via plugin RPC"
    );
    let replies: Vec<Value> =
        serde_json::from_slice(&fs::read(f.meta.path().join("empty-plan/replies.json")).unwrap())
            .unwrap();
    let [tail, ordinary, reserve] = replies.as_slice() else {
        panic!("{replies:?}")
    };
    assert_eq!(tail["ok"], true, "{tail}");
    assert_eq!(tail["result"]["ok"], true, "{tail}");
    assert!(tail["result"]["output"]
        .as_str()
        .unwrap()
        .starts_with("exit_code=0\n"));
    assert!(tail["result"].get("receipt").is_none());
    assert_eq!(ordinary["result"]["complete"], false, "{ordinary}");
    assert!(ordinary["result"].get("receipt").is_none());
    assert_eq!(reserve["result"]["complete"], false, "{reserve}");
    let reserve_receipt: Receipt =
        serde_json::from_value(reserve["result"]["receipt"].clone()).unwrap();
    assert_eq!(reserve_receipt.verdict, Verdict::Incomplete);
    assert_empty_plan_journal(&r, 2);
}

#[test]
fn failed_verification_cannot_leave_a_reusable_success_seal() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = contract(vec!["sh".into(), "-c".into(), "test ! -f .git/fail".into()]);
    let mut r = f.prepared(&c);
    assert!(
        r.verify(c.verification.as_ref().unwrap(), &CancellationToken::new())
            .passed
    );
    put(f.root(), ".git/fail", "fail");
    assert!(
        !r.verify(c.verification.as_ref().unwrap(), &CancellationToken::new())
            .passed
    );
    assert!(r
        .seal_verified_complete(&c, &CancellationToken::new())
        .is_none());
}
#[test]
fn reviewing_verifier_mutation_does_not_retroactively_verify_its_output() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = contract(vec![
        "sh".into(),
        "-c".into(),
        "if [ ! -f .git/once ]; then printf changed > src/base.txt; printf once > .git/once; fi"
            .into(),
    ]);
    let mut r = f.prepared(&c);
    assert!(
        r.verify(c.verification.as_ref().unwrap(), &CancellationToken::new())
            .passed
    );
    deliver(&mut r, &c, "read_file", json!({"path":"src/base.txt"}));
    assert!(r.unreviewed_edit_paths.is_empty());
    assert!(r
        .seal_verified_complete(&c, &CancellationToken::new())
        .is_none());
    assert!(seal(&mut r, &c).is_some());
}
#[test]
fn snapshot_never_contains_its_own_index_or_live_lock() {
    let f = Fixture::new(&[
        ("src/base.txt", "base\n"),
        ("src/index-neighbor.lock", "real candidate\n"),
    ]);
    let index = f.root().join("meta[1].index");
    let user_index = fs::read(f.root().join(".git/index")).unwrap();
    let tree = crate::git::snapshot(f.root(), &index).unwrap();
    let names = crate::git::ls_tree_names(f.root(), &tree).unwrap();
    assert!(
        !names
            .iter()
            .any(|p| p == "meta[1].index" || p == "meta[1].index.lock"),
        "metadata leaked into tree: {names:?}"
    );
    assert!(names.iter().any(|p| p == "src/index-neighbor.lock"));
    assert_eq!(fs::read(f.root().join(".git/index")).unwrap(), user_index);
}

#[test]
fn read_file_delivers_the_bound_path_mode_and_blob_identity() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    let oid = git(
        f.root(),
        &["rev-parse", &format!("{}:src/base.txt", r.current_tree)],
    );
    let t = deliver(&mut r, &c, "read_file", json!({"path":"src/base.txt"}));
    assert!(t.output.contains(&oid));
    assert!(t.output.contains("100644"));
    assert!(t.output.contains("src/base.txt"));
}
#[test]
fn read_file_can_inspect_ignored_non_candidate_files_without_witnessing_them() {
    let f = Fixture::new(&[("src/base.txt", "base\n"), (".gitignore", "ignored/\n")]);
    let mut c = benign();
    // Astra #3: enforced and recorded scopes must agree; narrow both here.
    c.scope_paths = vec!["src".into()];
    let mut r = f.rt();
    // Select a narrow scope before prepare: ignored/info.txt is outside
    // the immutable run's snapshot enumeration promise.
    r.cfg.scope_paths = vec!["src".into()];
    r.executor.scope_paths = r.cfg.scope_paths.clone();
    assert!(r.prepare(&c, &CancellationToken::new()).is_ok());
    put(
        f.root(),
        "ignored/info.txt",
        "inspectable but outside snapshot promise\n",
    );
    let t = deliver(&mut r, &c, "read_file", json!({"path":"ignored/info.txt"}));
    assert!(t.output.contains("inspectable"));
    assert!(!r.witnessed.contains_key("ignored/info.txt"));
}

#[test]
fn exploratory_artifact_read_does_not_block_completion_after_artifact_churn() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(f.root(), "target/out.bin", "initial artifact\n");
    let c = benign();
    let mut r = f.prepared(&c);
    deliver(&mut r, &c, "read_file", json!({"path":"target/out.bin"}));
    put(f.root(), "target/out.bin", "artifact churn\n");
    assert!(!r.track_worktree_mutations());
    assert!(r.unreviewed_edit_paths.is_empty());
    assert!(seal(&mut r, &c).is_some());
}

#[test]
fn exploratory_artifact_read_without_churn_can_complete() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(f.root(), "target/out.bin", "initial artifact\n");
    let c = benign();
    let mut r = f.prepared(&c);
    deliver(&mut r, &c, "read_file", json!({"path":"target/out.bin"}));
    assert!(seal(&mut r, &c).is_some());
}

#[test]
fn artifact_churn_without_exploratory_read_can_complete() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(f.root(), "target/out.bin", "initial artifact\n");
    let c = benign();
    let mut r = f.prepared(&c);
    put(f.root(), "target/out.bin", "artifact churn\n");
    assert!(!r.track_worktree_mutations());
    assert!(seal(&mut r, &c).is_some());
}

#[test]
fn verify_origin_artifact_read_still_discharges_review_debt() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(f.root(), "target/out.bin", "initial artifact\n");
    git(f.root(), &["add", "-f", "target/out.bin"]);
    let c = contract(vec![
        "git".into(),
        "rm".into(),
        "--cached".into(),
        "-f".into(),
        "--ignore-unmatch".into(),
        "target/out.bin".into(),
    ]);
    let mut r = f.prepared(&c);
    let v = r.verify(c.verification.as_ref().unwrap(), &CancellationToken::new());
    assert!(v.passed);
    assert!(r.unreviewed_edit_paths.contains("target/out.bin"));
    deliver(&mut r, &c, "read_file", json!({"path":"target/out.bin"}));
    assert!(r.unreviewed_edit_paths.is_empty());
    assert!(r.witnessed.contains_key("target/out.bin"));
    assert!(seal(&mut r, &c).is_some());
}

#[test]
fn verify_origin_artifact_read_then_artifact_churn_can_seal() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(f.root(), "target/out.bin", "initial artifact\n");
    git(f.root(), &["add", "-f", "target/out.bin"]);
    let c = contract(vec![
        "git".into(),
        "rm".into(),
        "--cached".into(),
        "-f".into(),
        "--ignore-unmatch".into(),
        "target/out.bin".into(),
    ]);
    let mut r = f.prepared(&c);
    let v = r.verify(c.verification.as_ref().unwrap(), &CancellationToken::new());
    assert!(v.passed);
    assert!(r.unreviewed_edit_paths.contains("target/out.bin"));
    deliver(&mut r, &c, "read_file", json!({"path":"target/out.bin"}));
    assert!(r.unreviewed_edit_paths.is_empty());
    assert!(r.witnessed.contains_key("target/out.bin"));
    // Ordinary artifact churn after the obligation is discharged must retire
    // the stale witness instead of deadlocking the completion seal.
    put(f.root(), "target/out.bin", "artifact churn\n");
    assert!(!r.track_worktree_mutations());
    assert!(!r.witnessed.contains_key("target/out.bin"));
    assert!(seal(&mut r, &c).is_some());
}

#[test]
fn artifact_churn_recovery_preserves_candidate_debt_gate() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    put(f.root(), "target/out.bin", "initial artifact\n");
    git(f.root(), &["add", "-f", "target/out.bin"]);
    let c = contract(vec![
        "git".into(),
        "rm".into(),
        "--cached".into(),
        "-f".into(),
        "--ignore-unmatch".into(),
        "target/out.bin".into(),
    ]);
    let mut r = f.prepared(&c);
    assert!(
        r.verify(c.verification.as_ref().unwrap(), &CancellationToken::new())
            .passed
    );
    deliver(&mut r, &c, "read_file", json!({"path":"target/out.bin"}));
    assert!(r.unreviewed_edit_paths.is_empty());
    put(f.root(), "target/out.bin", "artifact churn\n");
    assert!(!r.track_worktree_mutations());
    // A real candidate edit still creates debt and blocks the seal; the
    // artifact-witness recovery must not weaken candidate verification.
    put(f.root(), "src/base.txt", "candidate edit\n");
    assert!(r.track_worktree_mutations());
    assert!(r.unreviewed_edit_paths.contains("src/base.txt"));
    assert!(seal(&mut r, &c).is_none());
}

#[test]
fn deletion_and_identical_recreation_require_a_new_delivered_witness() {
    let f = Fixture::new(&[("src/base.txt", "base\n")]);
    let c = benign();
    let mut r = f.prepared(&c);
    deliver(
        &mut r,
        &c,
        "write_file",
        json!({"path":"src/task.txt","content":"same bytes\n"}),
    );
    deliver(&mut r, &c, "read_file", json!({"path":"src/task.txt"}));
    fs::remove_file(f.root().join("src/task.txt")).unwrap();
    r.track_worktree_mutations();
    assert!(r.unreviewed_edit_paths.is_empty());
    assert!(!r.witnessed.contains_key("src/task.txt"));
    put(f.root(), "src/task.txt", "same bytes\n");
    r.track_worktree_mutations();
    assert!(r.unreviewed_edit_paths.contains("src/task.txt"));
    assert!(seal(&mut r, &c).is_none());
    deliver(&mut r, &c, "read_file", json!({"path":"src/task.txt"}));
    assert!(seal(&mut r, &c).is_some());
}

// ===========================================================================
// Memory M2-C: Real issued-dispatch failure, lost-reply delivery loss,
// restart/reconcile, source-bound repo dedup, and review/retirement survival.
// Uses internal `#[cfg(test)]` fault seam (`SmartSaveFaultPlan`) through the
// actual `Runtime` + `GovernedMemoryPort` + `NativeMemoryStore` pipeline.
// ===========================================================================

fn m2c_smart_policy(scope: &str, store_dir: &Path) -> crate::memory::MemoryPolicy {
    crate::memory::MemoryPolicy {
        enabled: true,
        backend: crate::memory::MemoryBackendKind::Native,
        mode: crate::memory::MemoryMode::Smart,
        scope: scope.into(),
        store_dir: store_dir.to_string_lossy().into_owned(),
        max_search_results: 8,
    }
}

fn m2c_runtime(
    wt: &Path,
    side: &Path,
    tag: &str,
    mem: crate::memory::MemoryPolicy,
    session: Option<crate::session::SessionStore>,
) -> (Runtime, std::path::PathBuf) {
    fs::create_dir_all(side).unwrap();
    let jp = side.join(format!("journal-{tag}.jsonl"));
    let mut policy = PolicyManifest::default();
    policy.allowed_commands = vec![AllowedCommand::new("git", vec![])];
    policy.memory = Some(mem);
    let cfg = EngineConfig {
        model_id: "mock-m2c".into(),
        worktree: wt.to_path_buf(),
        index_path: side.join(format!("idx-{tag}")),
        journal_path: jp.clone(),
        policy,
        scope_paths: vec![".".into()],
        loop_kind: LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        context_budget_tokens: 32_768,
        context_policy: ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
    };
    let rt = Runtime::with_bound_context_and_session(cfg, vec![], None, None, session);
    (rt, jp)
}

fn m2c_contract(task_id: &str, goal: &str) -> TaskContract {
    TaskContract {
        task_id: task_id.into(),
        goal: goal.into(),
        scope_paths: vec![".".into()],
        test_command: vec!["git".into(), "status".into(), "--short".into()],
        verification: Some(VerificationPlan {
            baseline_capture: vec![],
            steps: vec![VerificationStep {
                id: "git-ok".into(),
                command: vec!["git".into(), "status".into(), "--short".into()],
                expect: "exit_0".into(),
                discriminating: false,
            }],
            all_must_pass: true,
            at_least_one_discriminating_improves: false,
        }),
        max_budget: Budget {
            max_steps: 10,
            max_wall_seconds: 60.0,
            max_tool_seconds: 60.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn m2c_journal_entries(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}

fn m2c_save_tool_outputs(path: &Path) -> Vec<(String, bool, Value)> {
    m2c_journal_entries(path)
        .into_iter()
        .filter(|e| e["kind"] == "TOOL" && e["payload"]["name"] == "memory_save")
        .map(|e| {
            let id = e["payload"]["id"].as_str().unwrap_or("").to_string();
            let ok = e["payload"]["ok"].as_bool().unwrap_or(false);
            let out: Value = serde_json::from_str(e["payload"]["output"].as_str().unwrap_or(""))
                .expect("memory_save tool output must be strict JSON");
            (id, ok, out)
        })
        .collect()
}

fn m2c_session_jsonl_records(sess_dir: &Path, sid: &str) -> Vec<Value> {
    let p = sess_dir.join(format!("{sid}.jsonl"));
    fs::read_to_string(&p)
        .unwrap_or_default()
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect()
}

#[test]
fn m2c_before_mutation_and_after_commit_before_response_restart_reconcile_and_repo_dedup() {
    use crate::loops::{AgentLoop, ReactLoop};
    use crate::memory::{
        native::NativeMemoryStore, GovernedMemoryPort, MemoryError, MutationFault, OpenSelector,
        ReconcileOutcome, RecordStatus, TrustLevel,
    };
    use crate::runtime::SmartSaveFaultPlan;
    use crate::session::SessionStore;

    let f = Fixture::new(&[(
        "pyproject.toml",
        "[tool.ruff]\nline-length = 100\ntarget-version = \"py311\"\n",
    )]);
    let side = f.meta.path().join("side");
    let sess_dir = f.meta.path().join("sessions");

    // --- Part 0: Paired negative (`MutationFault::BeforeMutation`) ---
    let store_before = f.meta.path().join("store-before");
    let (mut rt_before, jp_before) = m2c_runtime(
        f.root(),
        &side,
        "before",
        m2c_smart_policy("project:m2c", &store_before),
        None,
    );
    rt_before.set_smart_save_fault_for_test(SmartSaveFaultPlan {
        target_call_id: Some("save_before".into()),
        mutation_fault: MutationFault::BeforeMutation,
        drop_reply_before_history: false,
    });
    let c_before = m2c_contract("m2c-before", "Inspect pyproject.toml.");
    assert!(rt_before
        .prepare(&c_before, &CancellationToken::new())
        .is_ok());
    let prov_before = MockProvider::new(vec![
        MockProvider::tool_call("obs_before", "read_file", json!({"path": "pyproject.toml"})),
        MockProvider::tool_call(
            "save_before",
            "memory_save",
            json!({
                "kind": "convention",
                "key": "formatter.ruff",
                "note": "pyproject.toml sets ruff line-length to 100.",
                "evidence_refs": [{"source": "observation", "call_id": "obs_before"}]
            }),
        ),
        MockProvider::text("done"),
    ]);
    let _ = ReactLoop.run(
        &mut rt_before,
        &c_before,
        &prov_before,
        &CancellationToken::new(),
    );
    let outs_before = m2c_save_tool_outputs(&jp_before);
    assert_eq!(outs_before.len(), 1);
    assert!(!outs_before[0].1);
    assert_eq!(
        outs_before[0].2,
        json!({"status": "unavailable", "reason": "store_unavailable"}),
        "BeforeMutation is proven pre-effect unavailability, not outcome_unknown"
    );
    assert!(!store_before.join("fence.json").exists());
    let sb_json: Value =
        serde_json::from_slice(&fs::read(store_before.join("store.json")).unwrap()).unwrap();
    assert_eq!(sb_json["store_epoch"], 0);
    assert_eq!(sb_json["records"].as_object().unwrap().len(), 0);

    // --- Part 1: Case (a) `MutationFault::AfterCommitBeforeResponse` + end before paired reply ---
    let store_a = f.meta.path().join("store-a");
    let sess_a = SessionStore::create(&sess_dir, f.root()).unwrap();
    let sid_a = sess_a.session_id().to_string();
    let (mut rt_a, jp_a) = m2c_runtime(
        f.root(),
        &side,
        "case-a-1",
        m2c_smart_policy("project:m2c", &store_a),
        Some(sess_a),
    );
    rt_a.set_smart_save_fault_for_test(SmartSaveFaultPlan {
        target_call_id: Some("save_g2".into()),
        mutation_fault: MutationFault::AfterCommitBeforeResponse,
        drop_reply_before_history: true,
    });
    let c_a = m2c_contract("m2c-a", "Inspect pyproject.toml formatter convention.");
    assert!(rt_a.prepare(&c_a, &CancellationToken::new()).is_ok());
    let prov_a = MockProvider::new(vec![
        MockProvider::tool_call("obs_g2", "read_file", json!({"path": "pyproject.toml"})),
        MockProvider::tool_call(
            "save_g2",
            "memory_save",
            json!({
                "kind": "convention",
                "key": "formatter.ruff",
                "note": "pyproject.toml sets ruff line-length to 100.",
                "evidence_refs": [{"source": "observation", "call_id": "obs_g2"}]
            }),
        ),
        MockProvider::text("should never run after simulated interruption"),
    ]);
    let cancel_a = CancellationToken::new();
    let _ = ReactLoop.run(&mut rt_a, &c_a, &prov_a, &cancel_a);
    assert!(cancel_a.is_cancelled());
    drop(rt_a); // simulate process exit before paired reply persistence

    // Independent durable inspection (do NOT rely only on returned tool output):
    let entries_a = m2c_journal_entries(&jp_a);
    let bound_ev = entries_a
        .iter()
        .find(|e| e["kind"] == "ENGINE" && e["payload"]["event"] == "memory_save_bound")
        .expect("pre-effect memory_save_bound association must be journaled");
    let op_id = bound_ev["payload"]["operation_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mutation_fp = bound_ev["payload"]["mutation_fingerprint"]
        .as_str()
        .unwrap()
        .to_string();
    let target_id = bound_ev["payload"]["target_id"]
        .as_str()
        .unwrap()
        .to_string();

    let outs_a = m2c_save_tool_outputs(&jp_a);
    assert_eq!(outs_a.len(), 1);
    assert!(!outs_a[0].1);
    assert_eq!(
        outs_a[0].2,
        json!({"status": "outcome_unknown", "operation_id": op_id})
    );

    // Verify durable session consumption & absence of paired tool reply on disk
    let sess_recs_a = m2c_session_jsonl_records(&sess_dir, &sid_a);
    assert!(
        sess_recs_a
            .iter()
            .any(|r| r["kind"] == "tool_call_dispatched" && r["tool_call_id"] == "save_g2"),
        "issued call save_g2 must be durably marked consumed in SessionStore; records={sess_recs_a:?}"
    );
    assert!(
        !sess_recs_a.iter().any(|r| {
            r["kind"] == "message"
                && r["message"]["role"] == "tool"
                && r["message"]["tool_call_id"] == "save_g2"
        }),
        "paired tool reply for save_g2 must NOT be persisted in SessionStore"
    );

    // Verify native store on disk: committed record + op receipt + active fence, NO confirm audit
    let fence_j: Value =
        serde_json::from_slice(&fs::read(store_a.join("fence.json")).unwrap()).unwrap();
    assert_eq!(fence_j["operation_id"], op_id);
    assert_eq!(fence_j["request_fingerprint"], mutation_fp);
    assert_eq!(fence_j["target_id"], target_id);
    let store_a_j: Value =
        serde_json::from_slice(&fs::read(store_a.join("store.json")).unwrap()).unwrap();
    assert_eq!(store_a_j["store_epoch"], 1);
    assert_eq!(store_a_j["records"][&target_id]["revision"], 1);
    assert_eq!(store_a_j["records"][&target_id]["status"], "active");
    assert_eq!(store_a_j["records"][&target_id]["trust"], "provisional");
    assert!(store_a_j["operations"].get(&op_id).is_some());
    let audit_a = fs::read_to_string(store_a.join("audit.jsonl")).unwrap_or_default();
    assert!(
        !audit_a.contains("memory_commit_confirmed"),
        "host audit settlement must NOT have completed under AfterCommitBeforeResponse"
    );
    {
        let st = NativeMemoryStore::open_existing(&store_a).unwrap();
        let port =
            GovernedMemoryPort::new(Box::new(st), "project:m2c", Some(f.root().into())).unwrap();
        assert!(matches!(
            port.open_verified(&OpenSelector::Id(target_id.clone())),
            Err(MemoryError::Fenced { .. })
        ));
    }

    // Negative control: default NewRequest refuses interrupted nonterminal history before dispatch.
    {
        let neg_sess_dir = side.join("sessions-neg-a");
        fs::create_dir_all(&neg_sess_dir).unwrap();
        fs::copy(
            sess_dir.join(format!("{sid_a}.jsonl")),
            neg_sess_dir.join(format!("{sid_a}.jsonl")),
        )
        .unwrap();
        let sess_neg = SessionStore::open_for_resume(&neg_sess_dir, &sid_a, f.root()).unwrap();
        let (mut rt_neg, jp_neg) = m2c_runtime(
            f.root(),
            &side,
            "case-a-neg",
            m2c_smart_policy("project:m2c", &store_a),
            Some(sess_neg),
        );
        assert!(rt_neg.prepare(&c_a, &CancellationToken::new()).is_err());
        assert_eq!(
            rt_neg.last_stop_cause(),
            Some(crate::runtime::StopCause::ResumeNonterminalHistory),
            "default NewRequest must refuse interrupted nonterminal history"
        );
        assert!(m2c_journal_entries(&jp_neg)
            .iter()
            .any(|e| e["payload"]["event"] == "session_resume_nonterminal_history"));
    }

    // --- Part 2: Reopen via normal SessionStore/Runtime: reject consumed ID + fail closed while fenced ---
    let sess_a2 = SessionStore::open_for_resume(&sess_dir, &sid_a, f.root()).unwrap();
    let (mut rt_a2, jp_a2) = m2c_runtime(
        f.root(),
        &side,
        "case-a-2",
        m2c_smart_policy("project:m2c", &store_a),
        Some(sess_a2),
    );
    rt_a2.set_resume_mode(crate::runtime::ResumeMode::ContinueActiveRequest);
    assert!(rt_a2.prepare(&c_a, &CancellationToken::new()).is_ok());

    // Resumed history must NOT contain a synthesized success result for save_g2
    let resumed_save_reply = rt_a2
        .messages()
        .iter()
        .find(|m| m["role"] == "tool" && m["tool_call_id"] == "save_g2")
        .expect("M1 dangling tool repair inserts interrupted marker for dangling call");
    let reply_str = resumed_save_reply["content"].as_str().unwrap_or("");
    assert!(
        !reply_str.contains("saved_provisional")
            && !reply_str.contains("unchanged")
            && !reply_str.contains(&target_id),
        "reopening must NEVER synthesize a success reply from store receipts: {reply_str}"
    );
    assert!(
        reply_str.contains("interrupted by previous process exit"),
        "expected M1 explicit interrupted-tool-result marker: {reply_str}"
    );

    // 2a. Re-issuing consumed call ID `save_g2` MUST be rejected before any execution!
    let prov_replay = MockProvider::new(vec![MockProvider::tool_call(
        "save_g2",
        "memory_save",
        json!({
            "kind": "convention",
            "key": "formatter.ruff",
            "note": "pyproject.toml sets ruff line-length to 100.",
            "evidence_refs": [{"source": "observation", "call_id": "obs_g2"}]
        }),
    )]);
    assert!(
        rt_a2
            .complete(&c_a, &prov_replay, &CancellationToken::new())
            .is_none(),
        "re-issuing consumed call_id save_g2 after restart must be rejected"
    );
    assert!(
        m2c_journal_entries(&jp_a2)
            .iter()
            .any(|e| e["payload"]["event"] == "completion_batch_rejected"),
        "expected completion_batch_rejected for consumed ID replay"
    );

    // 2b. Fresh issued attempt while fenced MUST fail closed without clearing the fence!
    let prov_fenced = MockProvider::new(vec![
        MockProvider::tool_call("obs_fenced", "read_file", json!({"path": "pyproject.toml"})),
        MockProvider::tool_call(
            "save_fenced",
            "memory_save",
            json!({
                "kind": "convention",
                "key": "formatter.ruff",
                "note": "pyproject.toml sets ruff line-length to 100.",
                "evidence_refs": [{"source": "observation", "call_id": "obs_fenced"}]
            }),
        ),
        MockProvider::text("done"),
    ]);
    let _ = ReactLoop.run(&mut rt_a2, &c_a, &prov_fenced, &CancellationToken::new());
    let fenced_outs = m2c_save_tool_outputs(&jp_a2);
    assert_eq!(fenced_outs.len(), 1);
    assert!(!fenced_outs[0].1);
    assert_eq!(
        fenced_outs[0].2,
        json!({"status": "unavailable", "reason": "store_unavailable"}),
        "fresh save while fenced must fail closed as pre-effect unavailable"
    );
    assert!(
        m2c_journal_entries(&jp_a2)
            .iter()
            .any(|e| e["payload"]["event"] == "memory_save_call"
                && e["payload"]["code"] == "MEMORY_FENCED"),
        "journal must record MEMORY_FENCED on fenced attempt"
    );
    // Original fence MUST remain untouched
    let fence_still: Value =
        serde_json::from_slice(&fs::read(store_a.join("fence.json")).unwrap()).unwrap();
    assert_eq!(fence_still["operation_id"], op_id);
    drop(rt_a2);

    // --- Part 3: Reconcile original (op_id, mutation_fp) via existing operator path ---
    {
        let st = NativeMemoryStore::open_existing(&store_a).unwrap();
        let mut port =
            GovernedMemoryPort::new(Box::new(st), "project:m2c", Some(f.root().into())).unwrap();
        // Wrong op_id and wrong fingerprint MUST refuse and retain fence
        assert!(matches!(
            port.reconcile("wrong-op-id", &mutation_fp),
            Err(MemoryError::OperationConflict { .. })
        ));
        assert!(matches!(
            port.reconcile(&op_id, "wrong-fingerprint"),
            Err(MemoryError::OperationConflict { .. })
        ));
        assert!(port.active_fence().unwrap().is_some());

        // Exact original op_id + fingerprint reconciles as Committed and clears fence
        let rec_out = port.reconcile(&op_id, &mutation_fp).unwrap();
        match rec_out {
            ReconcileOutcome::Committed { record } => {
                assert_eq!(record.id, target_id);
                assert_eq!(record.revision, 1);
                assert_eq!(record.status, RecordStatus::Active);
                assert_eq!(record.trust, TrustLevel::Provisional);
            }
            other => panic!("expected ReconcileOutcome::Committed, got {other:?}"),
        }
        assert!(port.active_fence().unwrap().is_none());
        let opened = port
            .open_verified(&OpenSelector::Id(target_id.clone()))
            .unwrap();
        assert_eq!(opened.record.revision, 1);
        assert_eq!(opened.record.trust, TrustLevel::Provisional);
    }

    // --- Part 4: Fresh post-reconcile Runtime issues fresh equivalent repo-backed save ---
    // Must independently re-read pyproject.toml, match same repo source occurrence,
    // return `unchanged` with NO second effect, NO epoch advance, NO new write receipt, NO trust lift!
    let (mut rt_a3, jp_a3) = m2c_runtime(
        f.root(),
        &side,
        "case-a-3",
        m2c_smart_policy("project:m2c", &store_a),
        None,
    );
    assert!(rt_a3.prepare(&c_a, &CancellationToken::new()).is_ok());
    let prov_after = MockProvider::new(vec![
        MockProvider::tool_call("obs_after", "read_file", json!({"path": "pyproject.toml"})),
        MockProvider::tool_call(
            "save_after",
            "memory_save",
            json!({
                "kind": "convention",
                "key": "formatter.ruff",
                "note": "pyproject.toml sets ruff line-length to 100.",
                "evidence_refs": [{"source": "observation", "call_id": "obs_after"}]
            }),
        ),
        MockProvider::text("done"),
    ]);
    let _ = ReactLoop.run(&mut rt_a3, &c_a, &prov_after, &CancellationToken::new());
    let after_outs = m2c_save_tool_outputs(&jp_a3);
    assert_eq!(after_outs.len(), 1);
    assert!(after_outs[0].1);
    assert_eq!(
        after_outs[0].2,
        json!({"status": "unchanged", "id": target_id, "revision": 1}),
        "fresh equivalent repo-backed save after reconcile must return unchanged with no second effect"
    );
    let store_a_after: Value =
        serde_json::from_slice(&fs::read(store_a.join("store.json")).unwrap()).unwrap();
    assert_eq!(
        store_a_after["store_epoch"], 1,
        "unchanged must not advance store_epoch"
    );
    assert_eq!(
        store_a_after["operations"].as_object().unwrap().len(),
        1,
        "unchanged must not add a second write receipt"
    );
    assert_eq!(store_a_after["records"][&target_id]["trust"], "provisional");

    // Contrast: modifying pyproject.toml (different source snapshot) creates a DISTINCT occurrence!
    put(
        f.root(),
        "pyproject.toml",
        "[tool.ruff]\nline-length = 100\ntarget-version = \"py312\"\n",
    );
    let (mut rt_snap, jp_snap) = m2c_runtime(
        f.root(),
        &side,
        "case-a-snap",
        m2c_smart_policy("project:m2c", &store_a),
        None,
    );
    assert!(rt_snap.prepare(&c_a, &CancellationToken::new()).is_ok());
    let prov_snap = MockProvider::new(vec![
        MockProvider::tool_call("obs_snap", "read_file", json!({"path": "pyproject.toml"})),
        MockProvider::tool_call(
            "save_snap",
            "memory_save",
            json!({
                "kind": "convention",
                "key": "formatter.ruff",
                "note": "pyproject.toml sets ruff line-length to 100.",
                "evidence_refs": [{"source": "observation", "call_id": "obs_snap"}]
            }),
        ),
        MockProvider::text("done"),
    ]);
    let _ = ReactLoop.run(&mut rt_snap, &c_a, &prov_snap, &CancellationToken::new());
    let snap_outs = m2c_save_tool_outputs(&jp_snap);
    assert_eq!(snap_outs.len(), 1);
    assert!(snap_outs[0].1 && snap_outs[0].2["status"] == "saved_provisional");
    assert_ne!(
        snap_outs[0].2["id"].as_str().unwrap(),
        target_id,
        "different repo file snapshot must be a distinct occurrence even with identical note text"
    );
}

#[test]
fn m2c_delivery_loss_after_audit_settle_no_spurious_fence_or_synthetic_reply() {
    use crate::loops::{AgentLoop, ReactLoop};
    use crate::memory::{
        native::NativeMemoryStore, GovernedMemoryPort, MutationFault, OpenSelector, RecordStatus,
        TrustLevel,
    };
    use crate::runtime::SmartSaveFaultPlan;
    use crate::session::SessionStore;

    let f = Fixture::new(&[(
        "pyproject.toml",
        "[tool.ruff]\nline-length = 100\ntarget-version = \"py311\"\n",
    )]);
    let side = f.meta.path().join("side");
    let sess_dir = f.meta.path().join("sessions");
    let store_b = f.meta.path().join("store-b");
    let sess_b = SessionStore::create(&sess_dir, f.root()).unwrap();
    let sid_b = sess_b.session_id().to_string();

    let (mut rt_b, jp_b) = m2c_runtime(
        f.root(),
        &side,
        "case-b-1",
        m2c_smart_policy("project:m2cb", &store_b),
        Some(sess_b),
    );
    // Let read-back and host audit settle normally (`MutationFault::None`),
    // then drop the paired reply BEFORE history persistence!
    rt_b.set_smart_save_fault_for_test(SmartSaveFaultPlan {
        target_call_id: Some("save_dl".into()),
        mutation_fault: MutationFault::None,
        drop_reply_before_history: true,
    });
    let c_b = m2c_contract("m2c-b", "Inspect pyproject.toml formatter convention.");
    assert!(rt_b.prepare(&c_b, &CancellationToken::new()).is_ok());
    let prov_b = MockProvider::new(vec![
        MockProvider::tool_call("obs_dl", "read_file", json!({"path": "pyproject.toml"})),
        MockProvider::tool_call(
            "save_dl",
            "memory_save",
            json!({
                "kind": "convention",
                "key": "formatter.ruff",
                "note": "pyproject.toml sets ruff line-length to 100.",
                "evidence_refs": [{"source": "observation", "call_id": "obs_dl"}]
            }),
        ),
        MockProvider::text("should not run after delivery loss interruption"),
    ]);
    let cancel_b = CancellationToken::new();
    let _ = ReactLoop.run(&mut rt_b, &c_b, &prov_b, &cancel_b);
    assert!(cancel_b.is_cancelled());
    drop(rt_b);

    // Verify native operation IS settled: NO fence, NO outcome_unknown, audit confirmed, record readable!
    assert!(
        !store_b.join("fence.json").exists(),
        "settled delivery-loss control must NOT invent a spurious fence"
    );
    let outs_b = m2c_save_tool_outputs(&jp_b);
    assert_eq!(outs_b.len(), 1);
    assert!(outs_b[0].1);
    assert_eq!(outs_b[0].2["status"], "saved_provisional");
    let dl_id = outs_b[0].2["id"].as_str().unwrap().to_string();
    let audit_b = fs::read_to_string(store_b.join("audit.jsonl")).unwrap();
    assert!(
        audit_b.contains("memory_commit_confirmed"),
        "host audit settlement must have completed before reply drop"
    );
    assert!(
        !m2c_journal_entries(&jp_b)
            .iter()
            .any(|e| e["payload"]["status"] == "outcome_unknown"),
        "settled delivery-loss control must NOT invent outcome_unknown"
    );

    // Verify durable session consumption & absence of paired reply on disk
    let sess_recs_b = m2c_session_jsonl_records(&sess_dir, &sid_b);
    assert!(sess_recs_b
        .iter()
        .any(|r| r["kind"] == "tool_call_dispatched" && r["tool_call_id"] == "save_dl"));
    assert!(!sess_recs_b.iter().any(|r| {
        r["kind"] == "message"
            && r["message"]["role"] == "tool"
            && r["message"]["tool_call_id"] == "save_dl"
    }));

    // Negative control: default NewRequest refuses nonterminal delivery-loss history before dispatch.
    {
        let neg_sess_dir = side.join("sessions-neg-b");
        fs::create_dir_all(&neg_sess_dir).unwrap();
        fs::copy(
            sess_dir.join(format!("{sid_b}.jsonl")),
            neg_sess_dir.join(format!("{sid_b}.jsonl")),
        )
        .unwrap();
        let sess_neg = SessionStore::open_for_resume(&neg_sess_dir, &sid_b, f.root()).unwrap();
        let (mut rt_neg, jp_neg) = m2c_runtime(
            f.root(),
            &side,
            "case-b-neg",
            m2c_smart_policy("project:m2cb", &store_b),
            Some(sess_neg),
        );
        assert!(rt_neg.prepare(&c_b, &CancellationToken::new()).is_err());
        assert_eq!(
            rt_neg.last_stop_cause(),
            Some(crate::runtime::StopCause::ResumeNonterminalHistory),
            "default NewRequest must refuse interrupted nonterminal history"
        );
        assert!(m2c_journal_entries(&jp_neg)
            .iter()
            .any(|e| e["payload"]["event"] == "session_resume_nonterminal_history"));
    }

    // Reopen via normal SessionStore/Runtime: NO synthesized success reply, consumed ID still rejected,
    // store remains cleanly settled and readable!
    let sess_b2 = SessionStore::open_for_resume(&sess_dir, &sid_b, f.root()).unwrap();
    let (mut rt_b2, jp_b2) = m2c_runtime(
        f.root(),
        &side,
        "case-b-2",
        m2c_smart_policy("project:m2cb", &store_b),
        Some(sess_b2),
    );
    rt_b2.set_resume_mode(crate::runtime::ResumeMode::ContinueActiveRequest);
    assert!(rt_b2.prepare(&c_b, &CancellationToken::new()).is_ok());

    let repaired = rt_b2
        .messages()
        .iter()
        .find(|m| m["role"] == "tool" && m["tool_call_id"] == "save_dl")
        .expect("dangling call gets explicit interrupted-tool-result marker");
    let rep_str = repaired["content"].as_str().unwrap_or("");
    assert!(
        !rep_str.contains("saved_provisional") && !rep_str.contains(&dl_id),
        "reopening after delivery loss must NOT synthesize the lost success reply: {rep_str}"
    );
    assert!(rep_str.contains("interrupted by previous process exit"));

    // Consumed call ID `save_dl` remains rejected across restart
    let prov_b_replay = MockProvider::new(vec![MockProvider::tool_call(
        "save_dl",
        "memory_save",
        json!({
            "kind": "convention",
            "key": "formatter.ruff",
            "note": "pyproject.toml sets ruff line-length to 100.",
            "evidence_refs": [{"source": "observation", "call_id": "obs_dl"}]
        }),
    )]);
    assert!(rt_b2
        .complete(&c_b, &prov_b_replay, &CancellationToken::new())
        .is_none());
    assert!(m2c_journal_entries(&jp_b2)
        .iter()
        .any(|e| e["payload"]["event"] == "completion_batch_rejected"));

    // Store remains unfenced and readable
    let st = NativeMemoryStore::open_existing(&store_b).unwrap();
    let port =
        GovernedMemoryPort::new(Box::new(st), "project:m2cb", Some(f.root().into())).unwrap();
    assert!(port.active_fence().unwrap().is_none());
    let opened = port.open_verified(&OpenSelector::Id(dl_id)).unwrap();
    assert_eq!(opened.record.revision, 1);
    assert_eq!(opened.record.status, RecordStatus::Active);
    assert_eq!(opened.record.trust, TrustLevel::Provisional);
}

#[test]
fn m2c_restart_pending_review_exact_correction_and_retirement_no_revival() {
    use crate::loops::{AgentLoop, ReactLoop};
    use crate::memory::{
        native::NativeMemoryStore, ContentPayload, GovernedMemoryPort, MemoryError, MutationFault,
        OpenSelector, RecordStatus, TransitionKind, TransitionRequest, TrustLevel,
    };

    let f = Fixture::new(&[(
        "pyproject.toml",
        "[tool.ruff]\nline-length = 100\ntarget-version = \"py311\"\n",
    )]);
    let side = f.meta.path().join("side");
    let store_dir = f.meta.path().join("store-rev");

    // 1. Fresh Smart run saves one pending `needs_review` preference + one `active/provisional` repo convention
    let (mut rt1, jp1) = m2c_runtime(
        f.root(),
        &side,
        "rev-1",
        m2c_smart_policy("project:rev", &store_dir),
        None,
    );
    let c1 = m2c_contract(
        "m2c-rev-1",
        "Show me the diff before the explanation for this change.",
    );
    assert!(rt1.prepare(&c1, &CancellationToken::new()).is_ok());
    let prov1 = MockProvider::new(vec![
        MockProvider::tool_call("obs_r1", "read_file", json!({"path": "pyproject.toml"})),
        MockProvider::tool_call(
            "save_nr",
            "memory_save",
            json!({
                "kind": "preference",
                "key": "style.pending_oneoff",
                "note": "I prefer to see the diff before the explanation.",
                "evidence_refs": [{"source": "current_user"}]
            }),
        ),
        MockProvider::tool_call(
            "save_conv",
            "memory_save",
            json!({
                "kind": "convention",
                "key": "formatter.ruff",
                "note": "pyproject.toml sets ruff line-length to 100.",
                "evidence_refs": [{"source": "observation", "call_id": "obs_r1"}]
            }),
        ),
        MockProvider::text("done"),
    ]);
    let _ = ReactLoop.run(&mut rt1, &c1, &prov1, &CancellationToken::new());
    let outs1 = m2c_save_tool_outputs(&jp1);
    assert_eq!(outs1.len(), 2);
    assert_eq!(outs1[0].2["status"], "needs_review");
    assert_eq!(outs1[1].2["status"], "saved_provisional");
    let nr_id = outs1[0].2["id"].as_str().unwrap().to_string();
    let conv_id = outs1[1].2["id"].as_str().unwrap().to_string();
    drop(rt1);

    // 2. Fresh restart: pending review survives non-recallable; `correct` cannot lift `needs_review`;
    //    owner `confirm` + exact-revision `correct` + pre-retirement export + logical `retire`!
    let pre_retire_bundle = {
        let st = NativeMemoryStore::open_existing(&store_dir).unwrap();
        let mut port =
            GovernedMemoryPort::new(Box::new(st), "project:rev", Some(f.root().into())).unwrap();

        let nr_rec = port.inspect(&nr_id).unwrap();
        assert_eq!(nr_rec.status, RecordStatus::NeedsReview);
        assert!(port
            .open_verified(&OpenSelector::Id(nr_id.clone()))
            .is_err());
        assert!(port
            .search("diff before explanation", None, 5)
            .unwrap()
            .is_empty());

        // `correct` MUST refuse `needs_review` (cannot lift into recall)
        assert!(matches!(
            port.transition(
                &TransitionRequest {
                    operation_id: "op-lift-attempt".into(),
                    scope: "project:rev".into(),
                    id: nr_id.clone(),
                    expected_revision: 1,
                    expected_digest: None,
                    kind: TransitionKind::Correct {
                        new_payload: ContentPayload::inline_note("Attempt to lift").unwrap(),
                    },
                },
                MutationFault::None,
            ),
            Err(MemoryError::InvalidTransition(_))
        ));

        // Owner confirms `needs_review` -> rev 2, active, owner_confirmed
        let confirmed = port
            .transition(
                &TransitionRequest {
                    operation_id: "op-conf-nr".into(),
                    scope: "project:rev".into(),
                    id: nr_id.clone(),
                    expected_revision: 1,
                    expected_digest: None,
                    kind: TransitionKind::Confirm,
                },
                MutationFault::None,
            )
            .unwrap();
        assert_eq!(confirmed.revision, 2);
        assert_eq!(confirmed.status, RecordStatus::Active);
        assert_eq!(confirmed.trust, TrustLevel::OwnerConfirmed);

        // Stale revision `correct` refuses; exact rev 2 `correct` succeeds preserving owner_confirmed
        assert!(matches!(
            port.transition(
                &TransitionRequest {
                    operation_id: "op-corr-stale".into(),
                    scope: "project:rev".into(),
                    id: nr_id.clone(),
                    expected_revision: 1,
                    expected_digest: None,
                    kind: TransitionKind::Correct {
                        new_payload: ContentPayload::inline_note("Stale body").unwrap(),
                    },
                },
                MutationFault::None,
            ),
            Err(MemoryError::RevisionMismatch { .. })
        ));
        let corrected = port
            .transition(
                &TransitionRequest {
                    operation_id: "op-corr-exact".into(),
                    scope: "project:rev".into(),
                    id: nr_id.clone(),
                    expected_revision: 2,
                    expected_digest: None,
                    kind: TransitionKind::Correct {
                        new_payload: ContentPayload::inline_note(
                            "Owner-confirmed refined diff preference.",
                        )
                        .unwrap(),
                    },
                },
                MutationFault::None,
            )
            .unwrap();
        assert_eq!(corrected.revision, 3);
        assert_eq!(corrected.trust, TrustLevel::OwnerConfirmed);

        // Export bundle BEFORE retirement to prove import cannot resurrect retired records
        let bundle = port.export_bundle().unwrap();

        // Logically retire both records
        let ret_nr = port
            .transition(
                &TransitionRequest {
                    operation_id: "op-ret-nr".into(),
                    scope: "project:rev".into(),
                    id: nr_id.clone(),
                    expected_revision: 3,
                    expected_digest: None,
                    kind: TransitionKind::Retire,
                },
                MutationFault::None,
            )
            .unwrap();
        assert_eq!(ret_nr.status, RecordStatus::Retired);
        let ret_conv = port
            .transition(
                &TransitionRequest {
                    operation_id: "op-ret-conv".into(),
                    scope: "project:rev".into(),
                    id: conv_id.clone(),
                    expected_revision: 1,
                    expected_digest: None,
                    kind: TransitionKind::Retire,
                },
                MutationFault::None,
            )
            .unwrap();
        assert_eq!(ret_conv.status, RecordStatus::Retired);
        bundle
    };

    // 3. Reopen fresh after retirement: search, open (id + key), import, AND retry memory_save
    //    must ALL refuse to revive retired records!
    {
        let st = NativeMemoryStore::open_existing(&store_dir).unwrap();
        let mut port =
            GovernedMemoryPort::new(Box::new(st), "project:rev", Some(f.root().into())).unwrap();
        assert!(port
            .search("pyproject.toml ruff", None, 5)
            .unwrap()
            .is_empty());
        assert!(port.search("diff preference", None, 5).unwrap().is_empty());
        assert!(matches!(
            port.open_verified(&OpenSelector::Id(nr_id.clone())),
            Err(MemoryError::Revoked(_))
        ));
        assert!(matches!(
            port.open_verified(&OpenSelector::Id(conv_id.clone())),
            Err(MemoryError::Revoked(_))
        ));
        assert!(matches!(
            port.open_verified(&OpenSelector::Key("formatter.ruff".into())),
            Err(MemoryError::NotFound(_))
        ));

        let imp = port
            .import_bundle(&pre_retire_bundle, "op-import-old-snap")
            .unwrap();
        assert!(
            imp.skipped_revoked >= 2,
            "import of pre-retirement bundle must skip both retired records, got {imp:?}"
        );
        assert!(matches!(
            port.open_verified(&OpenSelector::Id(conv_id.clone())),
            Err(MemoryError::Revoked(_))
        ));
    }

    // Fresh Runtime retrying exact same repo-backed save MUST return denied("revoked")!
    let (mut rt2, jp2) = m2c_runtime(
        f.root(),
        &side,
        "rev-2",
        m2c_smart_policy("project:rev", &store_dir),
        None,
    );
    assert!(rt2.prepare(&c1, &CancellationToken::new()).is_ok());
    let prov2 = MockProvider::new(vec![
        MockProvider::tool_call("obs_r2", "read_file", json!({"path": "pyproject.toml"})),
        MockProvider::tool_call(
            "retry_conv",
            "memory_save",
            json!({
                "kind": "convention",
                "key": "formatter.ruff",
                "note": "pyproject.toml sets ruff line-length to 100.",
                "evidence_refs": [{"source": "observation", "call_id": "obs_r2"}]
            }),
        ),
        MockProvider::text("done"),
    ]);
    let _ = ReactLoop.run(&mut rt2, &c1, &prov2, &CancellationToken::new());
    let outs2 = m2c_save_tool_outputs(&jp2);
    assert_eq!(outs2.len(), 1);
    assert!(!outs2[0].1);
    assert_eq!(
        outs2[0].2,
        json!({"status": "denied", "reason": "revoked"}),
        "retrying retired repo-backed convention must be denied(revoked), never revived"
    );
}

#[test]
fn m2c_planning_route_never_advertises_or_saves_memory() {
    use crate::planning::Depth;
    use crate::session::SessionStore;

    let f = Fixture::new(&[("src/lib.rs", "pub fn x() -> i32 { 1 }\n")]);
    let side = f.meta.path().join("side");
    let sess_dir = f.meta.path().join("plan-sessions");
    let plan_store = f.meta.path().join("plan-store");
    fs::create_dir_all(&side).unwrap();
    let store =
        SessionStore::create_planning_with_depth(&sess_dir, f.root(), Depth::Normal).unwrap();
    let mut policy = PolicyManifest::default();
    policy.memory = Some(m2c_smart_policy("project:plan", &plan_store));
    let cfg = EngineConfig {
        model_id: "mock-plan".into(),
        worktree: f.root().to_path_buf(),
        index_path: side.join("idx-plan"),
        journal_path: side.join("journal-plan.jsonl"),
        policy,
        scope_paths: vec![".".into()],
        loop_kind: LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        context_budget_tokens: 32_768,
        context_policy: ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut rt = Runtime::new_planning(cfg, vec![], store, Depth::Normal).unwrap();
    assert!(
        !rt.all_tool_schemas()
            .iter()
            .any(|s| s["function"]["name"] == "memory_save"),
        "planning/read-only route must NEVER advertise memory_save"
    );
    let prov = MockProvider::new(vec![
        MockProvider::tool_call(
            "plan_save_1",
            "memory_save",
            json!({
                "kind": "preference",
                "key": "style.diff_first",
                "note": "I prefer to see the diff before the explanation.",
                "evidence_refs": [{"source": "current_user"}]
            }),
        ),
        MockProvider::text("Plan complete."),
    ]);
    let _ = rt.draft_plan(
        "I prefer to see the diff before the explanation.",
        &prov,
        &CancellationToken::new(),
    );
    assert!(
        !plan_store.exists(),
        "planning/read-only route must NEVER write or create memory store"
    );
}
