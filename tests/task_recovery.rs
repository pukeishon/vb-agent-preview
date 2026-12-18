use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use vb_agent::{
    managed_tasks::{Handoff, TaskChange},
    session::SessionStore,
};

fn task(workspace: &Path, dir: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    for (key, _) in std::env::vars_os() {
        if key
            .to_string_lossy()
            .to_ascii_uppercase()
            .starts_with("OPENAI_")
        {
            cmd.env_remove(key);
        }
    }
    cmd.arg("task")
        .args(args)
        .arg("--worktree")
        .arg(workspace)
        .arg("--session-dir")
        .arg(dir);
    cmd
}

fn ok(out: Output) -> Value {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn refused(out: Output, reason: &str) {
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains(reason),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn task_recovery_one_lane_keeps_its_designated_manager_across_processes() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let one = tmp.path().join("one");
    let two = tmp.path().join("two");
    fs::create_dir(&work).unwrap();
    let initial = ok(task(&work, &one, &["init"]).output().unwrap());
    let id = initial["manager_id"].as_str().unwrap();
    ok(task(
        &work,
        &one,
        &[
            "create",
            "--manager",
            id,
            "--id",
            "A",
            "--objective",
            "Fixture",
        ],
    )
    .output()
    .unwrap());
    let same = ok(task(&work.join("."), &one, &["init"]).output().unwrap());
    assert_eq!(same["manager_id"], id);
    assert_eq!(same["tasks"][0]["id"], "A");
    refused(
        task(&work, &two, &["init"]).output().unwrap(),
        "lane already has a designated manager",
    );
    assert!(!two.exists());
}

#[test]
fn task_recovery_correction_legacy_adoption_refuses_implicit_replacement() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let dir = tmp.path().join("sessions");
    fs::create_dir(&work).unwrap();
    let board = ok(task(&work, &dir, &["init"]).output().unwrap());
    let id = board["manager_id"].as_str().unwrap();
    ok(task(
        &work,
        &dir,
        &[
            "create",
            "--manager",
            id,
            "--id",
            "T",
            "--objective",
            "Keep this task",
        ],
    )
    .output()
    .unwrap());
    let before = ok(task(&work, &dir, &["list", "--manager", id])
        .output()
        .unwrap());
    let log = dir.join(format!("{id}.jsonl"));
    let bytes = fs::read(&log).unwrap();
    // Model an older ledger in an idle lane. Only the fixture's lock file is removed.
    fs::remove_file(tmp.path().join("work.vb-agent/managed-worktree-lane.lock")).unwrap();
    refused(
        task(&work, &dir, &["init"]).output().unwrap(),
        "use task init --manager",
    );
    let adopted = ok(task(&work, &dir, &["init", "--manager", id])
        .output()
        .unwrap());
    assert_eq!(adopted, before);
    assert_eq!(fs::read(log).unwrap(), bytes);
    assert_eq!(ok(task(&work, &dir, &["init"]).output().unwrap()), adopted);
}

#[test]
fn task_recovery_public_store_rejects_configured_credentials() {
    const MARKER: &str = "VB_TASK_RECOVERY_CREDENTIAL_TEST";
    const TOKEN: &str = "synthetic-task-credential-293b7";
    if std::env::var_os(MARKER).is_none() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "task_recovery_public_store_rejects_configured_credentials",
                "--nocapture",
            ])
            .env(MARKER, "1")
            .env("OPENAI_API_KEY", TOKEN)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    fs::create_dir(&work).unwrap();
    let mut store = SessionStore::create_task_manager(&tmp.path().join("sessions"), &work).unwrap();
    let before = fs::read(store.jsonl_path()).unwrap();
    let change = |objective: &str| TaskChange::Create {
        id: "T".into(),
        objective: objective.into(),
        handoff: Handoff::default(),
    };
    let error = store
        .commit_task_change(change(TOKEN))
        .unwrap_err()
        .to_string();
    assert!(error.contains("configured credential") && !error.contains(TOKEN));
    assert_eq!(fs::read(store.jsonl_path()).unwrap(), before);
    assert_eq!(
        store.commit_task_change(change("local fixture")).unwrap(),
        1
    );
}

#[test]
fn task_recovery_bind_and_start_need_exact_operator_grant() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    let dir = tmp.path().join("sessions");
    fs::create_dir(&work).unwrap();
    let initial = ok(task(&work, &dir, &["init"]).output().unwrap());
    let id = initial["manager_id"].as_str().unwrap();
    ok(task(
        &work,
        &dir,
        &[
            "create",
            "--manager",
            id,
            "--id",
            "A",
            "--objective",
            "Fixture",
        ],
    )
    .output()
    .unwrap());
    ok(task(&work, &dir, &["ready", "--manager", id, "--id", "A"])
        .output()
        .unwrap());
    refused(
        task(&work, &dir, &["start", "--manager", id, "--id", "A"])
            .output()
            .unwrap(),
        "explicit managed start requires",
    );
}
