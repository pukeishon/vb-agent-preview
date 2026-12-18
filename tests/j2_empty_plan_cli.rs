use std::{fs, path::Path, process::Command};

use serde_json::json;
use vb_agent::{
    journal::{JournalEntry, KIND_VERIFIER},
    Receipt, Verdict,
};

mod common;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {:?}", out);
}

#[test]
fn j2_empty_plan_builtin_cli_cannot_certify() {
    let fixture = tempfile::tempdir().unwrap();
    let repo = fixture.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn fixture() {}\n").unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "core.autocrlf", "false"]);
    git(&repo, &["add", "src/lib.rs"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@localhost",
            "commit",
            "-qm",
            "fixture",
        ],
    );
    // No writable scope: the built-in mock's attempted edit is denied, so
    // its final answer reaches verification on an unchanged candidate.
    let manifest = fixture.path().join("manifest.json");
    fs::write(
        &manifest,
        json!({
            "task_id": "j2-cli", "goal": "Verify without any edits", "scope_paths": [],
            "test_command": ["cargo", "test"],
            "verification": {"steps": [], "baseline_capture": [], "all_must_pass": true,
                             "at_least_one_discriminating_improves": false},
            "max_budget": {"max_steps": 2, "max_wall_seconds": 120.,
                           "max_tool_seconds": 60., "max_output_tokens": 10000}
        })
        .to_string(),
    )
    .unwrap();
    let temp = fixture.path();
    let out = Command::new(env!("CARGO_BIN_EXE_vb-agent"))
        .args(["--provider", "mock", "--loop", "react", "--manifest"])
        .arg(&manifest)
        .arg("--worktree")
        .arg(&repo)
        .env("TMP", temp)
        .env("TEMP", temp)
        .env("TMPDIR", temp)
        .env_remove("VB_CAPABILITY_POLICY")
        .env_remove("VB_RUN_ID")
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let receipt: Receipt = serde_json::from_str(&common::cli_json_document(&stdout)).unwrap_or_else(|e| {
        panic!(
            "CLI did not emit a parsable receipt ({e}): {stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    assert_eq!(
        receipt.verdict,
        Verdict::Incomplete,
        "empty plan via built-in CLI"
    );
    assert_eq!(out.status.code(), Some(1));
    let journal = fs::read_to_string(&receipt.journal_path).unwrap();
    let attempts: Vec<_> = journal
        .lines()
        .map(|line| serde_json::from_str::<JournalEntry>(line).unwrap())
        .filter(|e| e.kind == KIND_VERIFIER && e.payload["verifier_run_id"].is_u64())
        .collect();
    assert_eq!(
        attempts.len(),
        1,
        "expected ordinary verification; journal:\n{journal}"
    );
    assert_eq!(attempts[0].payload["verdict"], "EMPTY_PLAN");
    assert_eq!(attempts[0].payload["passed"], false);
    assert_eq!(attempts[0].payload["step_exits"], json!({}));
}
