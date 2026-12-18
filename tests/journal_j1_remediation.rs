//! Focused regression tests for J1: non-destructive exclusive journal
//! initialization, per-run side-directory allocation, receipt path reporting,
//! failed-admission protection of pre-existing `journal.jsonl`, and legacy
//! read inspection.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde_json::json;
use tempfile::TempDir;

use vb_agent::git::{ls_tree_names, restore};
use vb_agent::journal::{
    legacy_journal_path, Journal, JournalEntry, KIND_CHECKPOINT, KIND_ENGINE,
};
use vb_agent::policy::default_policy;
use vb_agent::runtime::default_generated_roots;
use vb_agent::{
    CancellationToken, ContextPolicy, Engine, EngineConfig, LoopKind, MockProvider, Receipt,
    TaskContract, Verdict,
};

mod common;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vb-agent"))
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_fixture_repo(root: &Path) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"j1-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n",
    )
    .unwrap();
    fs::write(root.join(".gitignore"), "/target\n").unwrap();
    git(root, &["init", "-q"]);
    git(root, &["config", "core.autocrlf", "false"]);
    git(root, &["config", "user.email", "j1@example.com"]);
    git(root, &["config", "user.name", "j1"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);
}

fn write_manifest(path: &Path, include_verification: bool) {
    let verification = if include_verification {
        json!({
            "steps": [
                {
                    "id": "tests",
                    "command": ["cargo", "test", "--offline"],
                    "expect": "exit_0",
                    "discriminating": true
                }
            ],
            "baseline_capture": ["tests"],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": true
        })
    } else {
        serde_json::Value::Null
    };
    let manifest = json!({
        "task_id": "j1-regression",
        "goal": "fix add",
        "scope_paths": ["src"],
        "test_command": ["cargo", "test", "--offline"],
        "verification": verification,
        "max_budget": {
            "max_steps": 4,
            "max_wall_seconds": 60.0,
            "max_tool_seconds": 60.0,
            "max_output_tokens": 100000
        },
        "base_ref": "HEAD"
    });
    fs::write(path, serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
}

fn parse_cli_output(out: &Output) -> (Receipt, PathBuf) {
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut json_lines = Vec::new();
    let mut journal_line = None;
    for line in stdout.lines() {
        if let Some(p) = line.strip_prefix("journal: ") {
            journal_line = Some(PathBuf::from(p.trim()));
            break;
        }
        json_lines.push(line);
    }
    let receipt: Receipt = serde_json::from_str(&common::cli_json_document(&json_lines.join("\n"))).unwrap_or_else(|e| {
        panic!(
            "failed to parse CLI receipt ({}):\nstdout:\n{}\nstderr:\n{}",
            e,
            stdout,
            String::from_utf8_lossy(&out.stderr)
        )
    });
    let printed_journal = journal_line.unwrap_or_else(|| {
        panic!("missing 'journal: ' line in CLI stdout:\n{}", stdout);
    });
    assert_eq!(
        PathBuf::from(&receipt.journal_path),
        printed_journal,
        "receipt.journal_path must match printed journal path"
    );
    (receipt, printed_journal)
}

#[test]
fn cli_two_consecutive_runs_produce_two_distinct_readable_journals() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    make_fixture_repo(&worktree);
    let manifest = d.path().join("manifest.json");
    write_manifest(&manifest, true);

    let run1 = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
            "mock",
        ])
        .output()
        .expect("run 1");
    assert!(
        matches!(run1.status.code(), Some(0) | Some(1)),
        "unexpected exit for run 1: {:?}\nstderr: {}",
        run1.status.code(),
        String::from_utf8_lossy(&run1.stderr)
    );
    let (receipt1, jpath1) = parse_cli_output(&run1);
    assert!(receipt1.journal_durable);
    assert!(!jpath1.starts_with(&worktree), "journal 1 must be outside worktree");
    assert!(
        jpath1.starts_with(d.path().join("wt.vb-agent").join("runs")),
        "journal 1 must live under side_dir/runs: {:?}",
        jpath1
    );
    assert!(!worktree.join("journal.jsonl").exists());

    let j1_bytes_before = fs::read(&jpath1).unwrap();
    let entries1 = Journal::read_entries(&jpath1).unwrap();
    assert!(!entries1.is_empty());
    Engine::replay_capability_journal(&jpath1).unwrap();

    let run2 = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
            "mock",
        ])
        .output()
        .expect("run 2");
    assert!(
        matches!(run2.status.code(), Some(0) | Some(1)),
        "unexpected exit for run 2: {:?}\nstderr: {}",
        run2.status.code(),
        String::from_utf8_lossy(&run2.stderr)
    );
    let (receipt2, jpath2) = parse_cli_output(&run2);
    assert!(receipt2.journal_durable);
    assert!(!jpath2.starts_with(&worktree), "journal 2 must be outside worktree");
    assert!(
        jpath2.starts_with(d.path().join("wt.vb-agent").join("runs")),
        "journal 2 must live under side_dir/runs: {:?}",
        jpath2
    );
    assert_ne!(jpath1, jpath2, "consecutive runs must get distinct journal paths");
    assert!(!worktree.join("journal.jsonl").exists());

    // Run 1's journal bytes must remain completely untouched after Run 2.
    assert_eq!(fs::read(&jpath1).unwrap(), j1_bytes_before);

    let entries2 = Journal::read_entries(&jpath2).unwrap();
    assert!(!entries2.is_empty());
    Engine::replay_capability_journal(&jpath2).unwrap();
}

#[test]
fn runtime_and_journal_refuse_existing_path_collision_without_truncating() {
    let d = TempDir::new().unwrap();
    let existing = d.path().join("colliding-journal.jsonl");
    let sentinel = b"{\"seq\":1,\"preserved\":\"original\"}\nKEEP-ME-INTACT\n";
    fs::write(&existing, sentinel).unwrap();

    // Direct exclusive constructor fails closed with AlreadyExists.
    let err = match Journal::create_new(existing.clone()) {
        Ok(_) => panic!("Journal::create_new must fail on existing path"),
        Err(e) => e,
    };
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&existing).unwrap(), sentinel);

    // Journal::new + append never truncates or appends into an existing file.
    let mut j = Journal::new(Some(existing.clone()));
    assert!(!j.is_durable());
    assert_eq!(j.write_failures, 1);
    j.append(
        KIND_ENGINE,
        json!({"event": "collided_append"}),
        0,
        "mock",
        0,
        0,
        false,
        0.0,
        None,
        "c",
        "p",
    );
    assert!(!j.is_durable());
    assert!(j.write_failures >= 2);
    assert_eq!(fs::read(&existing).unwrap(), sentinel);

    // Engine/Runtime fails closed at construction and reports durability failure in receipt.
    let wt = d.path().join("wt");
    make_fixture_repo(&wt);
    let mut engine = Engine::new(EngineConfig {
        model_id: "mock".into(),
        worktree: wt.clone(),
        index_path: d.path().join("tmp.idx"),
        journal_path: existing.clone(),
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        loop_kind: LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
    });
    assert!(engine.startup_error().is_some());
    let contract: TaskContract = serde_json::from_value(json!({
        "task_id": "collision-test",
        "goal": "g",
        "scope_paths": ["src"],
        "test_command": ["cargo", "test"],
        "verification": null,
        "max_budget": {
            "max_steps": 1,
            "max_wall_seconds": 10.0,
            "max_tool_seconds": 10.0,
            "max_output_tokens": 100
        },
        "base_ref": "HEAD"
    }))
    .unwrap();
    let receipt = engine.run(
        &contract,
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(!receipt.journal_durable);
    assert!(
        receipt.journal_path.is_empty(),
        "collided receipt must not report foreign path: {}",
        receipt.journal_path
    );
    assert!(receipt.journal_write_failures > 0);
    assert!(receipt.journal_warning.is_some());
    assert_eq!(fs::read(&existing).unwrap(), sentinel);
}

#[test]
fn cli_failed_task_admission_preserves_preexisting_worktree_journal_jsonl() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    make_fixture_repo(&worktree);

    let sentinel: &[u8] = b"PREEXISTING-PROJECT-FILE\n\x00\xff\nDO-NOT-DESTROY\n";
    let worktree_journal = worktree.join("journal.jsonl");
    fs::write(&worktree_journal, sentinel).unwrap();

    // 1) Invalid task contract (missing verification plan) fails in Runtime::prepare.
    let invalid_manifest = d.path().join("invalid-manifest.json");
    write_manifest(&invalid_manifest, false);
    let out_invalid = Command::new(bin())
        .args([
            "--manifest",
            invalid_manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
            "mock",
        ])
        .output()
        .expect("run invalid manifest");
    assert_eq!(out_invalid.status.code(), Some(1));
    let (r_invalid, j_invalid) = parse_cli_output(&out_invalid);
    assert_eq!(r_invalid.verdict, Verdict::Incomplete);
    assert!(!j_invalid.starts_with(&worktree));
    assert_eq!(fs::read(&worktree_journal).unwrap(), sentinel);
    let invalid_entries = Journal::read_entries(&j_invalid).unwrap();
    assert!(invalid_entries
        .iter()
        .any(|e| e.payload["event"] == "contract_error"));

    // 2) Valid manifest on a non-git directory fails git admission in Runtime::prepare.
    let non_git = d.path().join("nongit");
    fs::create_dir_all(&non_git).unwrap();
    let non_git_journal = non_git.join("journal.jsonl");
    fs::write(&non_git_journal, sentinel).unwrap();
    let valid_manifest = d.path().join("valid-manifest.json");
    write_manifest(&valid_manifest, true);
    let out_nongit = Command::new(bin())
        .args([
            "--manifest",
            valid_manifest.to_str().unwrap(),
            "--worktree",
            non_git.to_str().unwrap(),
            "--provider",
            "mock",
        ])
        .output()
        .expect("run non-git worktree");
    assert_eq!(out_nongit.status.code(), Some(1));
    let (r_nongit, j_nongit) = parse_cli_output(&out_nongit);
    assert_eq!(r_nongit.verdict, Verdict::Incomplete);
    assert!(!j_nongit.starts_with(&non_git));
    assert_eq!(fs::read(&non_git_journal).unwrap(), sentinel);
    let nongit_entries = Journal::read_entries(&j_nongit).unwrap();
    assert!(nongit_entries.iter().any(|e| {
        e.payload["event"] == "contract_error"
            && e.payload["reason"]
                .as_str()
                .unwrap_or("")
                .contains("non-git worktree")
    }));

    // 3) Startup refusal (unknown tool plugin) preserves the worktree file.
    let out_plugin = Command::new(bin())
        .args([
            "--manifest",
            valid_manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--tool-plugin",
            "no-such-plugin-j1",
            "--provider",
            "mock",
        ])
        .output()
        .expect("run startup refusal");
    assert_eq!(out_plugin.status.code(), Some(2));
    let (r_plugin, j_plugin) = parse_cli_output(&out_plugin);
    assert_eq!(r_plugin.verdict, Verdict::Incomplete);
    assert!(!j_plugin.starts_with(&worktree));
    assert_eq!(fs::read(&worktree_journal).unwrap(), sentinel);
    let plugin_entries = Journal::read_entries(&j_plugin).unwrap();
    assert!(plugin_entries
        .iter()
        .any(|e| e.payload["event"] == "startup_refused"));

    // 4) Committed project file named `journal.jsonl` survives a full run AND
    //    is included in the runtime's initial snapshot tree.
    git(&worktree, &["add", "journal.jsonl"]);
    git(&worktree, &["commit", "-qm", "track project journal.jsonl"]);
    let out_valid = Command::new(bin())
        .args([
            "--manifest",
            valid_manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
            "mock",
        ])
        .output()
        .expect("run valid manifest");
    assert!(matches!(out_valid.status.code(), Some(0) | Some(1)));
    let (_r_valid, j_valid) = parse_cli_output(&out_valid);
    assert!(!j_valid.starts_with(&worktree));
    assert_eq!(fs::read(&worktree_journal).unwrap(), sentinel);
    let valid_entries = Journal::read_entries(&j_valid).unwrap();
    let initial_sha = valid_entries
        .iter()
        .find(|e| e.kind == KIND_CHECKPOINT && e.payload["label"] == "initial")
        .and_then(|e| e.payload["tree_sha"].as_str())
        .expect("initial checkpoint tree_sha");
    let tree_names = ls_tree_names(&worktree, initial_sha).expect("ls-tree");
    assert!(
        tree_names.iter().any(|n| n == "journal.jsonl"),
        "project file journal.jsonl must remain part of snapshot coverage: {:?}",
        tree_names
    );
    fs::write(&worktree_journal, b"MODIFIED-PROJECT-FILE\n").unwrap();
    restore(&worktree, &d.path().join("restore-idx.tmp"), initial_sha).unwrap();
    assert_eq!(
        fs::read(&worktree_journal).unwrap(),
        sentinel,
        "tracked project file named journal.jsonl must restore from checkpoint"
    );
}

#[test]
fn legacy_worktree_journal_remains_readable_before_and_after_new_cli_run() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    make_fixture_repo(&worktree);
    let manifest = d.path().join("manifest.json");
    write_manifest(&manifest, true);

    let legacy_path = legacy_journal_path(&worktree);
    let e1 = JournalEntry {
        seq: 1,
        kind: KIND_CHECKPOINT.into(),
        payload: json!({"tree_sha": "deadbeef", "label": "initial"}),
        workspace_epoch: 0,
        timestamp_ms: 1700000000000,
        model_id: "legacy-model".into(),
        prompt_tokens: 0,
        completion_tokens: 0,
        usage_estimated: false,
        tool_wall_seconds: 0.0,
        estimated_cost_usd: None,
        task_contract_hash: "legacy-c".into(),
        policy_hash: "legacy-p".into(),
    };
    let e2 = JournalEntry {
        seq: 2,
        kind: KIND_ENGINE.into(),
        payload: json!({"event": "legacy_run_complete"}),
        workspace_epoch: 1,
        timestamp_ms: 1700000000100,
        model_id: "legacy-model".into(),
        prompt_tokens: 12,
        completion_tokens: 7,
        usage_estimated: false,
        tool_wall_seconds: 0.25,
        estimated_cost_usd: None,
        task_contract_hash: "legacy-c".into(),
        policy_hash: "legacy-p".into(),
    };
    let legacy_bytes = format!(
        "{}\n{}\n",
        serde_json::to_string(&e1).unwrap(),
        serde_json::to_string(&e2).unwrap()
    );
    fs::write(&legacy_path, legacy_bytes.as_bytes()).unwrap();

    // Readable via dedicated inspection APIs and replay before a new run.
    let read_before = Journal::read_legacy_worktree(&worktree).unwrap();
    assert_eq!(read_before.len(), 2);
    assert_eq!(read_before[1].payload["event"], "legacy_run_complete");
    let replay_before = Engine::replay_capability_journal(&legacy_path).unwrap();
    assert_eq!(replay_before.total_journal_entries, 2);

    // A new CLI run writes outside the worktree and preserves the legacy file byte-for-byte.
    let out = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
            "mock",
        ])
        .output()
        .expect("run vb-agent");
    assert!(matches!(out.status.code(), Some(0) | Some(1)));
    let (receipt, new_journal) = parse_cli_output(&out);
    assert!(receipt.journal_durable);
    assert_ne!(new_journal, legacy_path);
    assert!(!new_journal.starts_with(&worktree));
    assert_eq!(fs::read(&legacy_path).unwrap(), legacy_bytes.as_bytes());

    let new_entries = Journal::read_entries(&new_journal).unwrap();
    assert!(!new_entries.is_empty());

    // Legacy journal remains untouched and readable after the new run.
    let read_after = Journal::read_legacy_worktree(&worktree).unwrap();
    assert_eq!(read_after.len(), 2);
    assert_eq!(read_after[0].model_id, "legacy-model");
    let replay_after = Engine::replay_capability_journal(&legacy_path).unwrap();
    assert_eq!(replay_after.total_journal_entries, 2);
}

#[test]
fn cli_run_id_writes_verified_identity_and_refuses_reuse() {
    let d = TempDir::new().unwrap();
    let worktree = d.path().join("wt");
    make_fixture_repo(&worktree);
    let manifest = d.path().join("manifest.json");
    write_manifest(&manifest, true);

    let out1 = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
            "mock",
            "--run-id",
            "run_d6_alpha",
        ])
        .output()
        .expect("run with explicit --run-id");
    assert!(
        matches!(out1.status.code(), Some(0) | Some(1)),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let (receipt1, jpath1) = parse_cli_output(&out1);
    assert!(receipt1.journal_durable);
    let expected_run_dir = d.path().join("wt.vb-agent").join("runs").join("run_d6_alpha");
    assert_eq!(jpath1, expected_run_dir.join("journal.jsonl"));

    let stderr1 = String::from_utf8_lossy(&out1.stderr);
    let id_line = stderr1
        .lines()
        .find_map(|l| l.strip_prefix("vb-agent-run: "))
        .expect("vb-agent-run identity line on stderr");
    let id_json: serde_json::Value = serde_json::from_str(id_line).unwrap();
    assert_eq!(id_json["run_id"], "run_d6_alpha");
    assert_eq!(id_json["task_id"], "j1-regression");
    assert_eq!(PathBuf::from(id_json["journal_path"].as_str().unwrap()), jpath1);

    let meta_path = expected_run_dir.join("run-identity.json");
    assert!(meta_path.is_file(), "run-identity.json must exist");
    let meta: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
    assert_eq!(meta["run_id"], "run_d6_alpha");
    assert_eq!(meta["task_id"], "j1-regression");

    let j1_bytes = fs::read(&jpath1).unwrap();

    // Reusing the same --run-id must fail closed without touching the first journal.
    let out_dup = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
            "mock",
            "--run-id",
            "run_d6_alpha",
        ])
        .output()
        .expect("duplicate --run-id");
    assert_eq!(out_dup.status.code(), Some(2));
    assert_eq!(fs::read(&jpath1).unwrap(), j1_bytes);

    // Path traversal --run-id is refused immediately with exit 2.
    let out_bad = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
            "mock",
            "--run-id",
            "../escape",
        ])
        .output()
        .expect("invalid --run-id");
    assert_eq!(out_bad.status.code(), Some(2));
}
