//! Regression tests for the Sol consolidation audit (2026-11-08),
//! finding 1: mutation accounting. Every mutation-capable operation must
//! register its actual filesystem effects as review obligations,
//! including multi-file V4A patches, shell->builtin sequences, and
//! partial failures.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use tempfile::TempDir;

use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::policy::{default_policy, shell_policy};
use vb_agent::provider::MockProvider;
use vb_agent::types::{Budget, CancellationToken, TaskContract, Verdict, VerificationPlan, VerificationStep};

static NEXT: AtomicUsize = AtomicUsize::new(0);

const BROKEN: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n";

const V4A_FIX: &str = "*** Begin Patch\n*** Update File: src/lib.rs\n@@ fn add\n-    0\n+    a + b\n*** End Patch\n";

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C").arg(dir).args(args).output().expect("git spawn");
    assert!(out.status.success(), "git {:?}: {}", args,
            String::from_utf8_lossy(&out.stderr));
}

fn make_repo() -> TempDir {
    let d = tempfile::tempdir().expect("tempdir");
    let root = d.path();
    // Unique crate name per fixture repo avoids parallel target/deps collisions
    // when CARGO_TARGET_DIR is shared by the storage-lifecycle wrapper.
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let pkg_name = format!("fixture_sol_{}_{}", std::process::id(), n);
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("Cargo.toml"),
              format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", pkg_name)).unwrap();
    fs::write(root.join("src/lib.rs"), BROKEN).unwrap();
    git(root, &["init", "-q"]);
    git(root, &["config", "user.email", "t@t"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);
    d
}

fn contract() -> TaskContract {
    TaskContract {
        task_id: "sol-f1".into(),
        goal: "Fix add".into(),
        scope_paths: vec!["src".into()],
        test_command: vec!["cargo".into(), "test".into()],
        verification: Some(VerificationPlan {
            steps: vec![VerificationStep {
                id: "tests".into(),
                command: vec!["cargo".into(), "test".into()],
                expect: "exit_0".into(),
                discriminating: true,
            }],
            baseline_capture: vec!["tests".into()],
            all_must_pass: true,
            at_least_one_discriminating_improves: true,
        }),
        max_budget: Budget {
            max_steps: 10,
            max_wall_seconds: 300.0,
            max_tool_seconds: 120.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn run_with(provider: MockProvider, policy: vb_agent::policy::PolicyManifest, root: &Path) -> vb_agent::types::Receipt {
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.to_path_buf(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy,
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let mut engine = Engine::new(cfg);
    engine.run(&contract(), &provider, &CancellationToken::new())
}

/// Sol F1 core scenario: V4A edit, no read-back, no git_diff, final
/// answer. Review debt must block COMPLETE.
#[test]
fn v4a_edit_without_review_is_incomplete() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "apply_patch_v4a", json!({"patch": V4A_FIX})),
        MockProvider::text("done"),
    ]);
    let receipt = run_with(provider, default_policy(), &root);
    let src = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    assert!(src.contains("a + b"), "V4A patch was not applied: {src}");
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "unreviewed V4A edit must not certify COMPLETE");
}

/// Same V4A edit, followed by a delivered git_diff review: the review
/// obligation discharges and verification may certify COMPLETE.
#[test]
fn v4a_edit_with_git_diff_review_completes() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "apply_patch_v4a", json!({"patch": V4A_FIX})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let receipt = run_with(provider, default_policy(), &root);
    assert_eq!(receipt.verdict, Verdict::Complete,
               "reviewed V4A edit + passing verification must complete");
}

/// Sol F1 composition variant: a shell command mutates file A, then a
/// builtin write_file edits B. Reviewing only B (via git_diff, which
/// cannot see the untracked-but-in-scope A created by the shell) must
/// not absorb A into the checkpoint. A must remain unreviewed.
#[test]
fn shell_mutation_is_not_absorbed_by_later_builtin_edit() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "run_command",
            json!({"argv": ["sh", "-lc", "printf 'extra\\n' > src/extra.rs"]})),
        MockProvider::tool_call("2", "write_file",
            json!({"path": "src/lib.rs", "content": BROKEN.replace("    0\n", "    a + b\n")})),
        MockProvider::tool_call("3", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let receipt = run_with(provider, shell_policy(), &root);
    assert!(root.join("src/extra.rs").exists(), "shell mutation missing");
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "shell-created file A must remain an unreviewed obligation after builtin edit + git_diff of B");
}

/// V4A partial failure: first change applies, second fails context
/// verification. The partial effect must be registered immediately, so
/// a following git_diff discharges it and completion can proceed.
/// Without immediate registration the diff runs before the obligation
/// exists and the run ends INCOMPLETE despite a reviewed candidate.
#[test]
fn v4a_partial_failure_registers_applied_change() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let partial = "*** Begin Patch\n*** Update File: src/lib.rs\n@@ fn add\n-    0\n+    a + b\n*** Update File: src/lib.rs\n@@\n-    999\n+    1\n*** End Patch\n";
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "apply_patch_v4a", json!({"patch": partial})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let receipt = run_with(provider, default_policy(), &root);
    let src = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    assert!(src.contains("a + b"), "first V4A change should have applied: {src}");
    assert_eq!(receipt.verdict, Verdict::Complete,
               "partial V4A effect reviewed via git_diff must be able to complete");
}

/// Sol F2 scenario (ordinary path): the reviewed candidate passes
/// host verification, but verification itself mutates the candidate
/// file before exiting successfully. The completion seal must not
/// certify the mutated artifact — it was neither reviewed nor tested.
#[test]
fn verifier_time_mutation_blocks_complete() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "src/lib.rs", "content": BROKEN.replace("    0\n", "    a + b\n")})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal.clone(),
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    // Verification plan: a shell step that passes (exit 0) but rewrites
    // the candidate file — e.g. a test/build side effect.
    let mut c = contract();
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "mutating".into(),
            command: vec!["sh".into(), "-lc".into(), "echo mutated-by-verifier > src/lib.rs".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    let src = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    assert!(src.contains("mutated-by-verifier"), "verifier mutation missing: {src}");
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "COMPLETE must not certify an artifact mutated during verification");
}

/// Related F2/budget scenario: a zero tool budget is an allowance of
/// zero, not infinity. When verification itself is the only tool
/// usage, the seal must refuse COMPLETE because measured tool usage
/// is positive.
#[test]
fn zero_tool_budget_cannot_complete_with_positive_tool_usage() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    // No edits at all: the final answer goes straight to try_complete,
    // whose host verification is the only tool-time consumer.
    let provider = MockProvider::new(vec![MockProvider::text("done")]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let mut c = contract();
    c.max_budget.max_tool_seconds = 0.0;
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "noop".into(),
            command: vec!["sh".into(), "-lc".into(), "exit 0".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert!(receipt.used_budget.tool_seconds > 0.0,
            "verification must have consumed tool time: {:?}", receipt.used_budget);
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "zero tool budget must not certify COMPLETE with positive tool usage");
}

/// Policy-aware schema disclosure is generic (Sol consolidation): a
/// custom policy admitting only `bash -c` must be disclosed as such,
/// not as the cargo-only default.
#[test]
fn custom_policy_run_command_schema_disclosure() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let policy = vb_agent::policy::PolicyManifest {
        allowed_commands: vec![vb_agent::policy::AllowedCommand::new(
            "bash",
            vec![vec!["-c".to_string()]],
        )],
        env_allowlist: vb_agent::policy::default_env_allowlist(),
        env_overrides: vec![],
        ..Default::default()
    };
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: root.join("journal.jsonl"),
        policy,
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let engine = Engine::new(cfg);
    let schemas = engine.all_tool_schemas();
    let desc = schemas.iter()
        .find(|s| s["function"]["name"] == "run_command")
        .and_then(|s| s["function"]["description"].as_str())
        .unwrap_or("");
    assert!(desc.contains("bash -c"), "custom policy must disclose bash -c: {desc}");
    assert!(desc.contains("Admitted commands"), "disclosure must list admitted set: {desc}");
}

/// P2 (Sol's exact scenario): a pytest-only policy must be disclosed as
/// such — manifest-derived, not probe/guess-based.
#[test]
fn pytest_only_policy_disclosed_from_manifest() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let policy = vb_agent::policy::PolicyManifest {
        allowed_commands: vec![vb_agent::policy::AllowedCommand::new(
            "pytest",
            vec![vec!["tests".to_string()]],
        )],
        env_allowlist: vb_agent::policy::default_env_allowlist(),
        env_overrides: vec![],
        ..Default::default()
    };
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: root.join("journal.jsonl"),
        policy,
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let engine = Engine::new(cfg);
    let schemas = engine.all_tool_schemas();
    let desc = schemas.iter()
        .find(|s| s["function"]["name"] == "run_command")
        .and_then(|s| s["function"]["description"].as_str())
        .unwrap_or("");
    assert!(desc.contains("pytest tests"), "manifest must be the disclosure source: {desc}");
    assert!(!desc.contains("allowlisted cargo command"),
            "pytest-only policy must not be advertised as cargo-only: {desc}");
}

/// Verification 2, P2: disclosure renders EFFECTIVE admission — the
/// first entry per executable shadows later same-executable entries,
/// exactly as PolicyManifest::check decides.
#[test]
fn shadowed_policy_entries_not_disclosed() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let policy = vb_agent::policy::PolicyManifest {
        allowed_commands: vec![
            vb_agent::policy::AllowedCommand::new("cargo", vec![vec!["test".to_string()]]),
            vb_agent::policy::AllowedCommand::new("cargo", vec![vec!["clippy".to_string()]]),
        ],
        env_allowlist: vb_agent::policy::default_env_allowlist(),
        env_overrides: vec![],
        ..Default::default()
    };
    // Execution side: clippy is denied by the first cargo entry.
    assert!(matches!(
        policy.check(&["cargo".to_string(), "clippy".to_string()]),
        vb_agent::policy::PolicyDecision::Denied(_)
    ));
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: root.join("journal.jsonl"),
        policy,
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let engine = Engine::new(cfg);
    let schemas = engine.all_tool_schemas();
    let desc = schemas.iter()
        .find(|s| s["function"]["name"] == "run_command")
        .and_then(|s| s["function"]["description"].as_str())
        .unwrap_or("");
    assert!(desc.contains("cargo test"), "effective entry disclosed: {desc}");
    assert!(!desc.contains("clippy"),
            "shadowed entry must not be disclosed: {desc}");
}

// ---------------------------------------------------------------------------
// Sol re-verification P2: incoming batch validation against retained
// history before any side effects; whitespace identifiers.
// ---------------------------------------------------------------------------

/// P2: a later response reusing an already-answered tool-call id must be
/// rejected before dispatch — the second (reverting) write must never
/// execute.
#[test]
fn cross_turn_duplicate_id_rejected_before_dispatch() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let fix = BROKEN.replace("    0\n", "    a + b\n");
    let call_fix = vb_agent::types::ToolCall { extra_content: None,
        id: "dup".into(),
        name: "write_file".into(),
        args: json!({"path": "src/lib.rs", "content": fix}),
        args_raw: String::new(),
    };
    let call_revert = vb_agent::types::ToolCall { extra_content: None,
        id: "dup".into(),
        name: "write_file".into(),
        args: json!({"path": "src/lib.rs", "content": BROKEN}),
        args_raw: String::new(),
    };
    let provider = MockProvider::new(vec![
        MockProvider::tool_calls(vec![call_fix]),
        MockProvider::tool_calls(vec![call_revert]),
    ]);
    let receipt = run_with(provider, default_policy(), &root);
    let src = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    assert!(src.contains("a + b"),
            "reused-id call must not execute (file was reverted!): {src}");
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let journal = fs::read_to_string(root.join("journal.jsonl")).unwrap();
    assert!(journal.contains("completion_batch_rejected"),
            "rejection must be journaled: {journal}");
}

/// P2: Git quoted-path output must not break review identity. Editing a
/// tracked non-ASCII path registers debt under its exact path, and
/// git_diff review discharges it.
#[test]
fn unicode_path_review_identity_exact() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join("src/é.rs"), "pub fn e() -> i32 { 0 }\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "unicode file"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "src/é.rs", "content": "pub fn e() -> i32 { 1 }\n"})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let mut c = contract();
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "noop".into(),
            command: vec!["sh".into(), "-lc".into(), "exit 0".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete,
               "reviewed unicode-path edit must complete (exact path identity)");
}

/// P2: a whitespace-only tool-call id must be rejected before dispatch.
#[test]
fn whitespace_tool_call_id_rejected_before_dispatch() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("  ", "write_file",
            json!({"path": "src/lib.rs", "content": "broken\n"})),
    ]);
    let receipt = run_with(provider, default_policy(), &root);
    let src = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    assert!(src.contains("    0\n"),
            "whitespace-id call must not execute: {src}");
    assert_eq!(receipt.verdict, Verdict::Incomplete);
}

// ---------------------------------------------------------------------------
// Sol re-verification P1s: consistent artifact boundary (candidate =
// tracked ∪ in-scope; untracked out-of-scope build paths = artifact).
// ---------------------------------------------------------------------------

fn make_repo_with_tracked_target() -> TempDir {
    let d = make_repo();
    let root = d.path();
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/candidate.rs"), "pub fn v() -> i32 { 0 }\n").unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "tracked target"]);
    d
}

fn target_scope_engine(root: &Path, journal: PathBuf, policy: vb_agent::policy::PolicyManifest) -> Engine {
    Engine::new(EngineConfig {
        model_id: "mock".into(),
        worktree: root.to_path_buf(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy,
        scope_paths: vec!["target".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    })
}

fn target_contract() -> TaskContract {
    let mut c = contract();
    c.scope_paths = vec!["target".into()];
    c
}

/// P1: a tracked, in-scope file under target/ is candidate state. Editing
/// it without review must not complete.
#[test]
fn tracked_target_candidate_edit_requires_review() {
    let repo = make_repo_with_tracked_target();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "target/candidate.rs", "content": "pub fn v() -> i32 { 1 }\n"})),
        MockProvider::text("done"),
    ]);
    let mut engine = target_scope_engine(&root, root.join("journal.jsonl"), shell_policy());
    let mut c = target_contract();
    // Passing verification so review debt is the only possible blocker.
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "noop".into(),
            command: vec!["sh".into(), "-lc".into(), "exit 0".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "tracked in-scope target/ edit must register review debt");
}

/// P1 control: the same tracked target/ edit WITH git_diff review and a
/// passing (no-op) verification completes.
#[test]
fn tracked_target_candidate_reviewed_completes() {
    let repo = make_repo_with_tracked_target();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "target/candidate.rs", "content": "pub fn v() -> i32 { 1 }\n"})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let mut engine = target_scope_engine(&root, root.join("journal.jsonl"), shell_policy());
    let mut c = target_contract();
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "noop".into(),
            command: vec!["sh".into(), "-lc".into(), "exit 0".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete,
               "reviewed tracked target/ edit + passing verification must complete");
}

/// P1 seal direction: verification rewrites the tracked target candidate
/// and exits 0 — the seal must refuse to certify the mutated artifact.
#[test]
fn verifier_rewrite_of_tracked_target_blocks_complete() {
    let repo = make_repo_with_tracked_target();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![MockProvider::text("done")]);
    let mut engine = target_scope_engine(&root, root.join("journal.jsonl"), shell_policy());
    let mut c = target_contract();
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "mutating".into(),
            command: vec!["sh".into(), "-lc".into(), "echo mutated-target > target/candidate.rs".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    let content = fs::read_to_string(root.join("target/candidate.rs")).unwrap();
    assert!(content.contains("mutated-target"), "verifier mutation missing: {content}");
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "seal must see tracked target/ mutations during verification");
}

/// P1: an untracked but in-scope target/ file is candidate state too.
#[test]
fn untracked_in_scope_target_file_registers_debt() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    // The directory must exist for the executor's resolved-scope check.
    fs::create_dir_all(root.join("target")).unwrap();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "target/new.txt", "content": "hello\n"})),
        MockProvider::text("done"),
    ]);
    let mut engine = target_scope_engine(&root, root.join("journal.jsonl"), shell_policy());
    let mut c = target_contract();
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "noop".into(),
            command: vec!["sh".into(), "-lc".into(), "exit 0".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "untracked in-scope target/ file must register review debt");
}

/// P1 baseline direction: a baseline verification side effect that
/// creates a source file becomes review debt (not silently adopted).
#[test]
fn baseline_source_side_effect_becomes_review_debt() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![MockProvider::text("done")]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let mut c = contract();
    c.verification = Some(VerificationPlan {
        steps: vec![
            VerificationStep {
                id: "setup".into(),
                command: vec!["sh".into(), "-lc".into(), "echo side > src/bytest.txt".into()],
                expect: "exit_0".into(),
                discriminating: false,
            },
            VerificationStep {
                id: "noop".into(),
                command: vec!["sh".into(), "-lc".into(), "exit 0".into()],
                expect: "exit_0".into(),
                discriminating: false,
            },
        ],
        baseline_capture: vec!["setup".into()],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert!(root.join("src/bytest.txt").exists(), "baseline side effect missing");
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "baseline-created source file must be review debt, not adopted silently");
}

/// Verification 2, P1: gitignored candidates are still candidate state —
/// force-tracked files under an ignored target/ and ignored in-scope
/// files must appear in snapshot trees (snapshot seeding must not lose
/// them to `git add -A`'s ignore handling).
#[test]
fn ignored_candidates_are_snapshot_visible() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join(".gitignore"), "target/\n").unwrap();
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join("target/candidate.rs"), "pub fn v() -> i32 { 0 }\n").unwrap();
    // Force-add: tracked despite the ignore rule.
    git(&root, &["add", "-f", "target/candidate.rs"]);
    git(&root, &["add", ".gitignore"]);
    git(&root, &["commit", "-qm", "ignored tracked target"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "target/candidate.rs", "content": "pub fn v() -> i32 { 1 }\n"})),
        MockProvider::text("done"),
    ]);
    let mut engine = target_scope_engine(&root, root.join("journal.jsonl"), shell_policy());
    let mut c = target_contract();
    c.verification = Some(noop_plan());
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "ignored force-tracked target candidate must register debt");
}

#[test]
fn ignored_in_scope_new_file_registers_debt() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join(".gitignore"), "target/\n").unwrap();
    fs::create_dir_all(root.join("target")).unwrap();
    git(&root, &["add", ".gitignore"]);
    git(&root, &["commit", "-qm", "ignore target"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "target/new.txt", "content": "hello\n"})),
        MockProvider::text("done"),
    ]);
    let mut engine = target_scope_engine(&root, root.join("journal.jsonl"), shell_policy());
    let mut c = target_contract();
    c.verification = Some(noop_plan());
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert!(root.join("target/new.txt").exists());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "ignored in-scope file must register debt");
}

fn noop_plan() -> VerificationPlan {
    VerificationPlan {
        steps: vec![VerificationStep {
            id: "noop".into(),
            command: vec!["sh".into(), "-lc".into(), "exit 0".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    }
}

/// Verification 2, P1: rename detection must not erase the deletion side
/// of a rename. Moving a tracked source file to an out-of-scope artifact
/// path registers the tracked deletion as debt.
#[test]
fn shell_rename_deletion_registers_debt() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join("src/helper.rs"), "pub fn h() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "helper"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "run_command",
            json!({"argv": ["sh", "-lc", "mkdir -p target && mv src/helper.rs target/helper.rs"]})),
        MockProvider::text("done"),
    ]);
    // Engine scope is src: the rename source is in scope, the artifact
    // destination is out of scope.
    let mut engine = Engine::new(EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: root.join("journal.jsonl"),
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    });
    let mut c = target_contract();
    c.scope_paths = vec!["src".into()];
    c.verification = Some(noop_plan());
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert!(!root.join("src/helper.rs").exists());
    assert!(root.join("target/helper.rs").exists());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "rename must register the tracked source deletion as debt");
}

/// Verification 2, P1: Cargo.lock follows the same boundary — tracked
/// and/or in-scope lockfiles are candidates, not unconditional artifacts.
#[test]
fn tracked_in_scope_cargo_lock_registers_debt() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join("Cargo.lock"), "# lock v1\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "lock"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "Cargo.lock", "content": "# lock v2\n"})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec![".".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let mut c = contract();
    c.scope_paths = vec![".".into()];
    c.verification = Some(noop_plan());
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "tracked in-scope Cargo.lock must register review debt");
}

/// Verification 2, P1: pathspec glob characters must not confuse tracked
/// identity — an untracked file matching a tracked sibling by glob must
/// not be discharged by git_diff.
#[test]
fn glob_char_filename_not_falsely_tracked() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join("src/a.rs"), "pub fn a() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "a"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "src/[ab].rs", "content": "pub fn g() {}\n"})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let mut c = contract();
    c.verification = Some(noop_plan());
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "untracked glob-named file must not be discharged by git_diff");
}

/// Invariants §1: a staged tracked deletion (`git rm`) keeps review debt —
/// the file left the real index but not the before-tree provenance.
#[test]
fn staged_tracked_deletion_keeps_debt() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join("src/helper.rs"), "pub fn h() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "helper"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "run_command",
            json!({"argv": ["sh", "-lc", "git rm -q src/helper.rs"]})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut c = contract();
    c.verification = Some(noop_plan());
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert!(!root.join("src/helper.rs").exists());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "staged tracked deletion must keep review debt");
}

/// Invariants §3: scope normalization binds admission and visibility —
/// `" src "` is both writable and snapshot-visible.
#[test]
fn whitespace_scope_stays_visible() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join(".gitignore"), "src/\n").unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/new.rs"), "pub fn n() {}\n").unwrap();
    git(&root, &["add", ".gitignore"]);
    git(&root, &["commit", "-qm", "ws scope fixture"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "src/new2.rs", "content": "pub fn n2() {}\n"})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec![" src ".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut c = contract();
    c.scope_paths = vec![" src ".into()];
    c.verification = Some(noop_plan());
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert!(root.join("src/new2.rs").exists(), "whitespace scope must still admit writes");
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "ignored in-scope file under whitespace scope must be snapshot-visible debt");
}

/// Invariants §1: root-wide scope stays practical with declared default
/// generated roots — build output is absorbed, edits still review.
#[test]
fn root_scope_generated_output_absorbed() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::create_dir_all(root.join("target")).unwrap();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "run_command",
            json!({"argv": ["sh", "-lc", "echo artifact > target/out.bin"]})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec![".".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut c = contract();
    c.scope_paths = vec![".".into()];
    c.verification = Some(noop_plan());
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete,
               "root-scoped build output must be absorbed as generated artifact");
}

/// Invariants §3: a path-bearing manifest entry admits bare commands and
/// is disclosed by its normalized executable, exactly as admission
/// decides it.
#[test]
fn path_bearing_manifest_entry_disclosed_normalized() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let policy = vb_agent::policy::PolicyManifest {
        allowed_commands: vec![vb_agent::policy::AllowedCommand {
            argv0: "C:/tools/cargo.exe".to_string(),
            arg_prefixes: vec![vec!["test".to_string()]],
            ..vb_agent::policy::AllowedCommand::new("", vec![])
        }],
        env_allowlist: vb_agent::policy::default_env_allowlist(),
        env_overrides: vec![],
        ..Default::default()
    };
    // Precondition: admission normalizes C:/tools/cargo.exe -> cargo.
    assert!(matches!(
        policy.check(&["cargo".to_string(), "test".to_string()]),
        vb_agent::policy::PolicyDecision::Admitted(_)
    ));
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: root.join("journal.jsonl"),
        policy,
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let engine = Engine::new(cfg);
    let schemas = engine.all_tool_schemas();
    let desc = schemas.iter()
        .find(|s| s["function"]["name"] == "run_command")
        .and_then(|s| s["function"]["description"].as_str())
        .unwrap_or("");
    assert!(desc.contains("cargo test"), "normalized executable disclosed: {desc}");
    assert!(!desc.contains("C:/tools") && !desc.contains("cargo.exe"),
            "forbidden manifest path must not be advertised: {desc}");
}

/// Invariants §1 (pinned review reference): shell-committing an edit moves
/// HEAD, but the review must still show the change — `git_diff` is pinned
/// to the baseline tree, so a post-commit diff can never be empty by
/// construction. The journaled tool result must contain the edit.
#[test]
fn commit_does_not_hide_review_delta() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "src/lib.rs", "content": BROKEN.replace("    0\n", "    a + b\n")})),
        MockProvider::tool_call("2", "run_command",
            json!({"argv": ["sh", "-lc", "git add -A && git commit -qm agent-commit"]})),
        MockProvider::tool_call("3", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal.clone(),
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut c = contract();
    c.verification = Some(noop_plan());
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    // The delivered git_diff TOOL RESULT itself must show the edit (a
    // HEAD-pinned diff would be empty after the commit; the pinned
    // review reference must not be).
    let text = fs::read_to_string(journal).unwrap();
    let diff_shows_edit = text.lines().any(|l| {
        let v: serde_json::Value = serde_json::from_str(l).unwrap_or(serde_json::json!({}));
        v.get("kind").and_then(|k| k.as_str()) == Some("TOOL")
            && v.get("payload").and_then(|pl| pl.get("name")).and_then(|n| n.as_str()) == Some("git_diff")
            && v.get("payload").and_then(|pl| pl.get("output")).and_then(|o| o.as_str())
                .map(|o| o.contains("a + b")).unwrap_or(false)
    });
    assert!(diff_shows_edit, "post-commit git_diff must still show the edit; journal: {}", &text[..text.len().min(3000)]);
    assert_eq!(receipt.verdict, Verdict::Complete,
               "reviewed post-commit change must complete honestly");
}

/// Invariants §1: a staged tracked deletion is reviewable and
/// dischargeable — the pinned diff shows it and index membership is no
/// longer required once deletion provenance exists.
#[test]
fn staged_deletion_reviews_and_completes() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::write(root.join("src/helper.rs"), "pub fn h() {}\n").unwrap();
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-qm", "helper"]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "run_command",
            json!({"argv": ["sh", "-lc", "git rm -q src/helper.rs"]})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut c = contract();
    c.verification = Some(noop_plan());
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete,
               "staged tracked deletion reviewed via pinned diff must complete");
}

/// Invariants §1 (verifier identity gate): a passing verifier deleting
/// a task-created candidate leaves review debt — the seal cannot certify
/// the reduced artifact.
#[test]
fn verifier_deletion_of_candidate_blocks_complete() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file",
            json!({"path": "src/x.rs", "content": "pub fn x() {}\n"})),
        MockProvider::tool_call("2", "read_file", json!({"path": "src/x.rs"})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut c = contract();
    c.verification = Some(VerificationPlan {
        steps: vec![VerificationStep {
            id: "deleter".into(),
            command: vec!["sh".into(), "-lc".into(), "rm -f src/x.rs".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    });
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert!(!root.join("src/x.rs").exists());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "verifier-deleted candidate must block completion");
}

/// Invariants §1: staging an already-snapshotted artifact promotes it to
/// Candidate (trackedness transition), even with no content change.
#[test]
fn staging_existing_artifact_promotes_debt() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    fs::create_dir_all(root.join("target/debug")).unwrap();
    let provider = MockProvider::new(vec![
        // Step 1: create the file; the snapshot adopts it as artifact.
        MockProvider::tool_call("1", "run_command",
            json!({"argv": ["sh", "-lc", "echo blob > target/debug/out.bin"]})),
        // Step 2: stage it — a trackedness transition with NO content
        // change. It must still promote to review debt.
        MockProvider::tool_call("2", "run_command",
            json!({"argv": ["sh", "-lc", "git add target/debug/out.bin"]})),
        MockProvider::text("done"),
    ]);
    let journal = root.join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("tmp-index"),
        journal_path: journal,
        policy: shell_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut c = contract();
    c.verification = Some(noop_plan());
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Incomplete,
               "staged artifact must promote to review debt (trackedness transition)");
}
