//! Cross-combination test: native ReAct loop (no plugin) with the newly
//! introduced generic capabilities — shell policy preset, V4A patch
//! backend, and policy-aware tool schemas. Proves the port capabilities
//! are rack-level, not Codex-loop-specific.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;
use tempfile::TempDir;

use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::policy::shell_policy;
use vb_agent::provider::MockProvider;
use vb_agent::types::{Budget, CancellationToken, TaskContract, VerificationPlan, VerificationStep};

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
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("Cargo.toml"),
              "[package]\nname = \"fixture-task\"\nversion = \"0.1.0\"\nedition = \"2021\"\n").unwrap();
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
        task_id: "cross-capability".into(),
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

#[test]
fn react_loop_with_shell_and_v4a_capabilities() {
    let repo = make_repo();
    let root = repo.path().to_path_buf();
    let journal = root.join("journal.jsonl");
    let index = root.join("tmp-index");
    // Native ReAct (no plugin), shell policy preset, MockProvider scripted
    // to use the NEW capabilities: V4A patch + shell echo + git_diff review.
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "apply_patch_v4a", json!({"patch": V4A_FIX})),
        MockProvider::tool_call("2", "run_command",
            json!({"argv": ["sh", "-lc", "echo shell-ok"]})),
        MockProvider::text("done"),
    ]);
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: index,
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
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(&contract(), &provider, &CancellationToken::new());
    // V4A edit landed through the native loop with shell policy.
    let src = fs::read_to_string(root.join("src/lib.rs")).unwrap();
    assert!(src.contains("a + b"), "V4A patch was not applied: {src}");
    // Journal shows both new-capability tools executed under ReAct.
    let journal_text = fs::read_to_string(&journal).unwrap();
    assert!(journal_text.contains("apply_patch_v4a"), "journal missing V4A tool");
    assert!(journal_text.contains("shell-ok") || journal_text.contains("run_command"),
            "journal missing shell tool evidence");
    // Policy-aware schema: shell preset must disclose sh capability.
    let schemas = vb_agent::tools::tool_schemas();
    // Runtime policy-aware disclosure: shell preset rewrites the
    // run_command description to disclose sh -lc admission.
    {
        let index2 = root.join("tmp-index2");
        let cfg2 = EngineConfig {
            model_id: "mock".into(),
            worktree: root.clone(),
            index_path: index2,
            journal_path: root.join("journal2.jsonl"),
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
        let engine2 = Engine::new(cfg2);
        let schemas2 = engine2.all_tool_schemas();
        let shell_desc = schemas2.iter()
            .find(|s| s["function"]["name"] == "run_command")
            .and_then(|s| s["function"]["description"].as_str()).unwrap_or("");
        assert!(shell_desc.contains("sh"), "shell schema should disclose sh: {shell_desc}");
    }
    let cargo_desc = schemas.iter()
        .find(|s| s["function"]["name"] == "run_command")
        .and_then(|s| s["function"]["description"].as_str()).unwrap_or("");
    assert!(cargo_desc.contains("cargo"), "default schema should stay cargo-only: {cargo_desc}");
    // Receipt is a valid host verdict. The script applies a V4A edit
    // and never reviews it (no git_diff / read-back), so the review
    // gate must refuse COMPLETE: this is Sol consolidation finding F1 —
    // the mutation-effects contract, not just capability composition.
    assert_eq!(receipt.schema_version, "1");
    assert!(receipt.journal_durable);
    assert_eq!(receipt.verdict, vb_agent::Verdict::Incomplete,
               "unreviewed V4A edit must not certify COMPLETE");
    let journal_text = fs::read_to_string(&journal).unwrap();
    assert!(journal_text.contains("post_edit_review_required"),
            "journal must record the review demand: {journal_text}");
    let _ = root;
}
