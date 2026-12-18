use serde_json::{json, Value};
mod common;

use std::process::Command;

#[test]
fn stage1_cli_snapshot_journal_and_receipt_bind_the_same_opt_in_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    let manifest = tmp.path().join("task.json");
    // Missing verification is a deliberate non-success run; descriptor
    // binding precedes prepare. No provider or tool should be invoked.
    std::fs::write(&manifest, json!({
        "task_id":"stage1", "goal":"local probe", "scope_paths":[], "test_command":[],
        "max_budget":{"max_steps":2,"max_wall_seconds":60.0,"max_tool_seconds":10.0,"max_output_tokens":1000},
        "base_ref":"HEAD"
    }).to_string()).unwrap();
    let profile = tmp.path().join("profiles.yml");
    std::fs::write(
        &profile,
        "profiles:\n  default:\n    compactor: trace-fold\n",
    )
    .unwrap();

    for (run_id, cli, env, file, selected) in [
        ("omitted", None, None, false, false),
        ("file", None, None, true, true),
        ("env", None, Some("truncate"), true, false),
        ("env-trace-fold", None, Some("trace-fold"), false, true),
        ("cli", Some("trace-fold"), Some("truncate"), true, true),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
        cmd.args([
            "--run-id",
            run_id,
            "--provider",
            "mock",
            "--loop",
            "react",
            "--manifest",
        ])
        .arg(&manifest)
        .arg("--worktree")
        .arg(&repo)
        .env_remove("VB_COMPACTOR")
        .env_remove("VB_CAPABILITY_POLICY");
        if let Some(v) = cli {
            cmd.args(["--compactor", v]);
        }
        if let Some(v) = env {
            cmd.env("VB_COMPACTOR", v);
        }
        if file {
            cmd.arg("--config").arg(&profile);
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let receipt: Value =
            serde_json::from_str(stdout.split_once("\njournal: ").unwrap().0).unwrap();
        let identity_line = String::from_utf8(out.stderr)
            .unwrap()
            .lines()
            .find_map(|line| line.strip_prefix("vb-agent-run: "))
            .unwrap()
            .to_owned();
        let identity: Value = serde_json::from_str(&identity_line).unwrap();
        let hash = identity["effective_config_sha256"].as_str().unwrap();
        let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
        let snapshot_bytes =
            std::fs::read(side.join(format!("effective-config-{hash}.json"))).unwrap();
        assert_eq!(vb_agent::types::sha256_hex(&snapshot_bytes), hash);
        let snapshot: Value = serde_json::from_slice(&snapshot_bytes).unwrap();
        let entries = vb_agent::journal::Journal::read_entries(std::path::Path::new(
            receipt["journal_path"].as_str().unwrap(),
        ))
        .unwrap();
        let binding = entries
            .iter()
            .find(|e| e.payload["event"] == "compactor_bound");
        assert!(entries
            .iter()
            .all(|e| e.kind != "MODEL" && e.kind != "TOOL"));
        if selected {
            let desc = &snapshot["compactor"];
            assert_eq!(desc["id"], "trace-fold");
            assert_eq!(desc["version"], "1.0.0");
            assert_eq!(desc["contract"], "vbag-bound-compactor/1");
            assert_eq!(desc["config_sha256"].as_str().unwrap().len(), 64);
            assert_eq!(binding.unwrap().payload["compactor"], *desc);
            assert_eq!(receipt["compactor"]["descriptor"], *desc);
            assert_eq!(receipt["compactor"]["effective_config_sha256"], hash);
        } else {
            assert!(snapshot.get("compactor").is_none());
            assert!(receipt.get("compactor").is_none());
            assert!(binding.is_none());
        }
    }
}

#[test]
fn stage1_cli_admits_progressive_summary_only_with_a_session() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    std::fs::write(repo.join("README.md"), "probe\n").unwrap();
    for args in [
        vec!["init"],
        vec!["config", "user.email", "t@e.com"],
        vec!["config", "user.name", "T"],
        vec!["add", "."],
        vec!["commit", "-m", "init"],
    ] {
        assert!(Command::new("git")
            .args(&args)
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success());
    }
    let sessions = tmp.path().join("sessions");
    let manifest = tmp.path().join("task.json");
    std::fs::write(&manifest, json!({
        "task_id":"progressive", "goal":"local probe", "scope_paths":[], "test_command":[],
        "verification":{"steps":[{"id":"probe","command":["cargo","--version"],"expect":"exit_0","discriminating":false}],"baseline_capture":[],"all_must_pass":true,"at_least_one_discriminating_improves":false},
        "max_budget":{"max_steps":2,"max_wall_seconds":60.0,"max_tool_seconds":10.0,"max_output_tokens":1000},
        "base_ref":"HEAD"
    }).to_string()).unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    cmd.args([
        "run", "--run-id", "progressive", "--provider", "mock", "--loop", "react",
        "--compactor", "progressive-summary", "--session-dir",
    ])
    .arg(&sessions)
    .arg("--manifest").arg(&manifest)
    .arg("--worktree").arg(&repo)
    .args(["--authorize-verification", "yes"])
    .env_remove("VB_COMPACTOR");
    let out = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(matches!(out.status.code(), Some(0) | Some(1)), "{stderr}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let receipt: Value = serde_json::from_str(&common::cli_json_document(&stdout)).unwrap();
    let identity_line = stderr
        .lines()
        .find_map(|line| line.strip_prefix("vb-agent-run: "))
        .unwrap()
        .to_owned();
    let identity: Value = serde_json::from_str(&identity_line).unwrap();
    let hash = identity["effective_config_sha256"].as_str().unwrap();
    let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
    let snapshot_bytes = std::fs::read(side.join(format!("effective-config-{hash}.json"))).unwrap();
    assert_eq!(vb_agent::types::sha256_hex(&snapshot_bytes), hash);
    let snapshot: Value = serde_json::from_slice(&snapshot_bytes).unwrap();
    let desc = &snapshot["compactor"];
    assert_eq!(desc["id"], "progressive-summary");
    assert_eq!(desc["version"], "2.0.0");
    assert_eq!(desc["contract"], "vbag-progressive-summary/2");
    assert_eq!(receipt["compactor"]["descriptor"], *desc);
    assert_eq!(receipt["compactor"]["effective_config_sha256"], hash);
    assert!(receipt["compactor"]["summary_projection_evidence_head"].is_null());
    assert!(receipt["compactor"].get("projection_evidence_head").is_none());
    let entries = vb_agent::journal::Journal::read_entries(std::path::Path::new(
        receipt["journal_path"].as_str().unwrap(),
    ))
    .unwrap();
    assert!(entries.iter().any(|e| e.payload["event"] == "compactor_bound"
        && e.payload["compactor"] == *desc));

    // Session-backed ask is an admitted execution mode, not a legacy path.
    let ask_sessions = tmp.path().join("ask-sessions");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    cmd.args(["ask", "--provider", "mock", "--worktree"])
        .arg(&repo)
        .args(["--compactor", "progressive-summary", "--session-dir"])
        .arg(&ask_sessions)
        .arg("hello");
    let out = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains("available only in an execution mode with a durable session"),
        "{stderr}"
    );
    assert!(matches!(out.status.code(), Some(0) | Some(1)), "{stderr}");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    cmd.args([
        "run", "--provider", "mock", "--loop", "react", "--compactor", "progressive-summary",
        "--no-session", "--manifest",
    ])
    .arg(&manifest)
    .arg("--worktree").arg(&repo)
    .env_remove("VB_COMPACTOR");
    let out = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("available only in an execution mode with a durable session"), "{stderr}");

    // An opt-in early trigger must reach the actual ask runtime, not just the snapshot.
    let profile = tmp.path().join("early.yaml");
    std::fs::write(&profile, "profiles:\n  default:\n    summary_trigger_tokens: 1\n").unwrap();
    let mut early = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    early.args(["ask", "--json", "--provider", "mock", "--worktree"]).arg(&repo)
        .args(["--compactor", "progressive-summary", "--session-dir"]).arg(&ask_sessions)
        .arg("--config").arg(&profile).arg("hello").env("VB_CONTEXT_BUDGET", "12000");
    let out = early.output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let outcome: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(outcome["delivered"], true);
    let entries = vb_agent::journal::Journal::read_entries(std::path::Path::new(
        outcome["journal_path"].as_str().unwrap(),
    )).unwrap();
    assert!(entries.iter().any(|e| e.payload["event"] == "context_summary_deferred"
        && e.payload["reason_code"] == "no_eligible_unit"
        && e.payload["summary_trigger_tokens"] == 1 && e.payload["budget_tokens"] == 12000));
    let invalid = early.env("VB_CONTEXT_BUDGET", "1").output().unwrap();
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("summary_trigger_tokens"));

    // Legacy invocation is not an execution mode for PC-5 admission.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    cmd.args(["--provider", "mock", "--loop", "react", "--compactor", "progressive-summary", "--manifest"])
        .arg(&manifest)
        .arg("--worktree").arg(&repo)
        .env_remove("VB_COMPACTOR");
    let out = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("available only in an execution mode with a durable session"), "{stderr}");

    // An inherited selector must not reach the --list-models provider path.
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    cmd.arg("--list-models")
        .env("VB_COMPACTOR", "progressive-summary")
        .env_remove("VB_POLICY");
    let out = cmd.output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("available only in an execution mode with a durable session"), "{stderr}");
}

#[test]
fn stage1_cli_rejects_invalid_effective_selection_before_execution() {
    let tmp = tempfile::tempdir().unwrap();
    let profile = tmp.path().join("profiles.yml");
    std::fs::write(&profile, "profiles:\n  default:\n    compactor: bogus\n").unwrap();
    for (cli, env, file) in [
        (&["--compactor", "bogus"][..], Some("trace-fold"), false),
        (&["--compactor", ""], Some("trace-fold"), false),
        (&["--compactor="], Some("trace-fold"), false),
        (&["--compactor", "trace-fold@2"], None, false),
        (&["--compactor", "summarize"], None, false),
        (
            &["--compactor", "truncate", "--compactor=trace-fold"],
            None,
            false,
        ),
        (&["--compactor"], None, false),
        (&[], Some(""), true),
        (&[], None, true),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
        cmd.current_dir(tmp.path())
            .env_remove("VB_COMPACTOR")
            .args([
                "--manifest",
                "unreachable-manifest.json",
                "--provider",
                "mock",
            ]);
        cmd.args(cli);
        if let Some(v) = env {
            cmd.env("VB_COMPACTOR", v);
        }
        if file {
            cmd.arg("--config").arg(&profile);
        }
        let out = cmd.output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{stderr}");
        assert!(out.stdout.is_empty());
        assert!(stderr.contains("compactor"), "wrong gate: {stderr}");
        assert!(
            !stderr.contains("unreachable-manifest"),
            "manifest gate ran first: {stderr}"
        );
    }
}
