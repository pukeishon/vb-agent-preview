mod common;

use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn fixture(root: &Path, mode: &str, role: &str) {
    fs::write(
        root.join("fixture.py"),
        include_str!("fixtures/stage2/compactor_faults.py"),
    )
    .unwrap();
    fs::write(
        root.join("plugin.json"),
        json!({
            "id":"probe", "version":"1.0.0", "roles":[role], "protocol_version":"1",
            "backend":"subprocess", "entry":{"command":["python","fixture.py",mode]}
        })
        .to_string(),
    )
    .unwrap();
}

fn check_compactor(root: &Path, id: &str) -> (Option<i32>, Value) {
    let out = Command::new(env!("CARGO_BIN_EXE_vb-agent"))
        .args(["plugin", "check", id, "--role", "compactor", "--plugin-dir"])
        .arg(root)
        .arg("--json")
        .output()
        .unwrap();
    let report = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "{id}: {err}; stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), report)
}

#[test]
fn plugin_check_compactor_round_trip_and_refusals() {
    let root = tempfile::tempdir().unwrap();
    for (mode, role, error) in [
        ("good", "compactor", None),
        ("good", "loop", Some("does not declare")),
        ("bad_init", "compactor", Some("init")),
        ("malformed", "compactor", Some("response")),
        ("refusal", "compactor", Some("refused")),
        ("duplicate", "compactor", Some("extra frame")),
        ("exit_nonzero", "compactor", Some("clean exit")),
    ] {
        fixture(root.path(), mode, role);
        let (code, report) = check_compactor(root.path(), "probe");
        assert_eq!(code, Some(i32::from(error.is_some())), "{mode}: {report}");
        assert_eq!(report["passed"], error.is_none(), "{mode}: {report}");
        if let Some(reason) = error {
            assert!(report.to_string().contains(reason), "{mode}: {report}");
        }
    }
}

#[test]
fn plugin_check_compactor_accepts_keep_and_valid_replace() {
    let root = tempfile::tempdir().unwrap();
    for (id, program) in [
        (
            "compactor_alpha",
            include_str!("fixtures/stage2/compactor_alpha.py"),
        ),
        (
            "compactor_beta",
            include_str!("fixtures/stage2/compactor_beta.py"),
        ),
    ] {
        install_stage2_plugin(root.path(), id, "compactor", program);
        let (code, report) = check_compactor(root.path(), id);
        assert_eq!(code, Some(0), "{id}: {report}");
        assert_eq!(report["passed"], true);
        assert_eq!(
            report["roles"][0]["observations"],
            json!([
                "ready; one proposal; EOF and clean settlement",
                "over-budget probe: Replace accepted"
            ]),
            "{id}: checker did not accept a Replace in addition to Keep"
        );
    }
}

#[test]
fn plugin_check_compactor_rejects_invalid_over_budget_proposals() {
    let root = tempfile::tempdir().unwrap();
    for (mode, reason) in [
        ("replace_index", "invalid_proposal"),
        ("replace_keep", "over_budget"),
        ("replace_digest", "proposal input digest differs"),
        ("replace_revision", "proposal revision differs from input"),
        ("replace_descriptor", "response descriptor mismatch"),
        ("replace_forged", "malformed propose response"),
        ("replace_duplicate", "extra frame"),
        ("replace_exit_nonzero", "clean exit"),
    ] {
        fixture(root.path(), mode, "compactor");
        let (code, report) = check_compactor(root.path(), "probe");
        assert_eq!(code, Some(1), "{mode}: {report}");
        assert_eq!(report["passed"], false, "{mode}: {report}");
        let role = &report["roles"][0];
        assert_eq!(
            role["observations"],
            json!(["ready; one proposal; EOF and clean settlement"]),
            "the pinned Keep case should pass before {mode} is refused"
        );
        assert!(
            role["diagnostics"][0]["message"]
                .as_str()
                .unwrap()
                .contains(reason),
            "{mode}: expected {reason}: {report}"
        );
    }
}

#[test]
fn compactor_selector_rejects_invalid_missing_and_wrong_role() {
    let root = tempfile::tempdir().unwrap();
    let probe = root.path().join("probe");
    fs::create_dir(&probe).unwrap();
    fixture(&probe, "good", "loop");
    for (selector, expected) in [
        ("plugin:bad/id", "selector"),
        ("plugin:absent", "not found"),
        ("plugin:probe", "does not declare"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_vb-agent"))
            .args(["--compactor", selector, "--plugin-dir"])
            .arg(root.path())
            .args(["--provider", "mock", "--manifest", "unreachable.json"])
            .env_remove("VB_PLUGIN_DIR")
            .env_remove("VB_PLUGIN_PATH")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected) && !stderr.contains("unreachable"),
            "{selector}: {stderr}"
        );
    }
}

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {:?}", out.stderr);
}

fn repo_contract(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let repo = root.join("repo");
    fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@local.invalid",
            "commit",
            "-qm",
            "seed",
            "--allow-empty",
        ],
    );
    let manifest = root.join("task.json");
    fs::write(&manifest, json!({
        "task_id":"stage2", "goal":"local probe", "scope_paths":["src"], "test_command":[],
        "verification":{"steps":[],"baseline_capture":[],"all_must_pass":true,"at_least_one_discriminating_improves":false},
        "max_budget":{"max_steps":4,"max_wall_seconds":20.0,"max_tool_seconds":5.0,"max_output_tokens":1000},
        "base_ref":"HEAD"
    }).to_string()).unwrap();
    (repo, manifest)
}

#[test]
fn compactor_runtime_refuses_before_dispatch_including_delayed_duplicate() {
    for (mode, reason) in [
        ("duplicate", "extra frame"),
        ("forged", "response"),
        ("callback", "response"),
        ("descriptor", "descriptor"),
        ("revision", "revision"),
        ("digest", "digest"),
        ("id", "response id"),
        ("oversize", "oversize"),
        ("crash", "response"),
        ("refusal", "refused"),
        ("late", "deadline"),
    ] {
        let root = tempfile::tempdir().unwrap();
        let (repo, manifest) = repo_contract(root.path());
        fixture(root.path(), mode, "compactor");
        let out = Command::new(env!("CARGO_BIN_EXE_vb-agent"))
            .args([
                "--provider",
                "mock",
                "--compactor",
                "plugin:probe",
                "--plugin-dir",
            ])
            .arg(root.path())
            .arg("--manifest")
            .arg(manifest)
            .arg("--worktree")
            .arg(&repo)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "{mode}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let receipt: Value =
            serde_json::from_str(stdout.split_once("\njournal: ").unwrap().0).unwrap();
        assert_ne!(receipt["verdict"], "COMPLETE");
        assert!(receipt["compactor"]["projection_evidence_head"].is_null());
        let journal = vb_agent::journal::Journal::read_entries(Path::new(
            receipt["journal_path"].as_str().unwrap(),
        ))
        .unwrap();
        assert!(
            journal
                .iter()
                .all(|e| e.kind != "MODEL" && e.kind != "TOOL"),
            "{mode} unexpectedly dispatched"
        );
        assert!(!repo.join("src/lib.rs").exists());
        let end = &journal
            .iter()
            .find(|e| e.payload["event"] == "compactor_invocation")
            .expect("actual invocation")
            .payload;
        assert_eq!(end["outcome"], "refused");
        assert_eq!(end["cleanup"], "Closed", "{mode}: {end}");
        assert!(
            end["reason"].as_str().unwrap().contains(reason),
            "{mode}: {end}"
        );
    }
}

fn install_stage2_plugin(plugins: &Path, id: &str, role: &str, program: &str) {
    let dir = plugins.join(id);
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        json!({"id":id,"version":"1.0.0",
        "roles":[role],"backend":"subprocess","protocol_version":"1",
        "entry":{"command":["python","-B","entry.py"]}})
        .to_string(),
    )
    .unwrap();
    fs::write(dir.join("entry.py"), program).unwrap();
}

#[test]
fn direct_snapshot_omits_unbound_plugin_compactor_descriptor() {
    use vb_agent::config::{resolve, CliInput, ResolvedConfig, Snapshot};

    let resolve_selector = |selector: &str| {
        resolve(
            &CliInput {
                compactor: Some(selector.into()),
                ..Default::default()
            },
            None,
            |_| None,
        )
        .unwrap()
    };
    let manifest_hash = "0".repeat(64);
    let snapshot =
        |resolved: &ResolvedConfig| Snapshot::from_resolved(resolved, false, &manifest_hash);
    let truncate = snapshot(&resolve_selector("truncate"));
    assert!(truncate.compactor.is_none());
    let trace_fold = snapshot(&resolve_selector("trace-fold"));
    assert_eq!(trace_fold.compactor.unwrap().id, "trace-fold");

    let selected = resolve_selector("plugin:compactor_alpha");
    assert_eq!(
        selected.compactor_plugin.as_deref(),
        Some("compactor_alpha")
    );
    assert_eq!(selected.context_policy, vb_agent::ContextPolicy::TraceFold);
    let external = snapshot(&selected);
    assert_eq!(
        external.compactor, None,
        "an unbound external selection must not advertise built-in TraceFold"
    );
    let json: Value = serde_json::from_str(&external.to_json()).unwrap();
    assert!(json.get("compactor").is_none());
}

#[test]
fn plugin_loop_compactor_refusal_stops_before_followup_rpc() {
    let root = tempfile::tempdir().unwrap();
    let (repo, manifest) = repo_contract(root.path());
    install_stage2_plugin(
        root.path(),
        "refusal_loop",
        "loop",
        include_str!("fixtures/stage2/refusal_loop.py"),
    );
    install_stage2_plugin(
        root.path(),
        "refusing_compactor",
        "compactor",
        include_str!("fixtures/stage2/refusing_compactor.py"),
    );
    let out = Command::new(env!("CARGO_BIN_EXE_vb-agent"))
        .args([
            "--provider",
            "mock",
            "--loop",
            "plugin:refusal_loop",
            "--compactor",
            "plugin:refusing_compactor",
            "--plugin-dir",
        ])
        .arg(root.path())
        .arg("--manifest")
        .arg(manifest)
        .arg("--worktree")
        .arg(repo)
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let receipt: Value = serde_json::from_str(stdout.split_once("\njournal: ").unwrap().0).unwrap();
    assert_eq!(receipt["verdict"], "INCOMPLETE");
    let journal = vb_agent::journal::Journal::read_entries(Path::new(
        receipt["journal_path"].as_str().unwrap(),
    ))
    .unwrap();
    let event = |name| {
        &journal
            .iter()
            .find(|e| e.payload["event"] == name)
            .unwrap_or_else(|| panic!("missing {name}"))
            .payload
    };
    let invocation = event("compactor_invocation");
    assert_eq!(invocation["compactor"]["id"], "refusing_compactor");
    assert_eq!(invocation["request_written"], true);
    assert_eq!(invocation["outcome"], "refused");
    assert_eq!(
        invocation["reason"],
        "compactor_plugin_failed: proposal refused"
    );
    assert!(journal
        .iter()
        .all(|e| e.kind != "MODEL" && e.kind != "TOOL"));
    assert_eq!(
        event("plugin_rpc_stats")["by_method"],
        json!({"llm.complete": 1}),
        "the pump dispatched a follow-up RPC after compactor refusal"
    );
    assert_eq!(event("plugin_end")["reason"], "compactor_refused");
}

#[test]
fn frozen_binary_admits_second_independent_compactor_and_verifies_receipts() {
    use vb_agent::compactor::{
        verify_projection_records, verify_projection_records_with_descriptor, CompactorDescriptor,
    };
    use vb_agent::types::sha256_hex;
    let scratch = tempfile::tempdir().unwrap();
    let retain = std::env::var_os("VB_STAGE2_PROOF_DIR").map(std::path::PathBuf::from);
    let root = retain.as_deref().unwrap_or(scratch.path());
    if retain.is_some() {
        fs::create_dir(root).unwrap();
    }
    let (repo, manifest) = repo_contract(root);
    let mut task: Value = serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    task["verification"]["steps"] = json!([{"id":"check", "command":["sh", "-lc", "test -d .git"], "expect":"exit_0", "discriminating":false}]);
    fs::write(&manifest, task.to_string()).unwrap();
    let plugins = root.join("plugins");
    fs::create_dir(&plugins).unwrap();
    install_stage2_plugin(
        &plugins,
        "fixture_loop",
        "loop",
        include_str!("fixtures/stage2/fixture_loop.py"),
    );
    install_stage2_plugin(
        &plugins,
        "compactor_alpha",
        "compactor",
        include_str!("fixtures/stage2/compactor_alpha.py"),
    );
    let frozen = root.join(format!("frozen-vb-agent{}", std::env::consts::EXE_SUFFIX));
    fs::copy(env!("CARGO_BIN_EXE_vb-agent"), &frozen).unwrap();
    let hash = || sha256_hex(&fs::read(&frozen).unwrap());
    let before = hash();
    fs::write(root.join("binary-before.sha256"), &before).unwrap();
    assert!(!plugins.join("compactor_beta").exists());
    install_stage2_plugin(
        &plugins,
        "compactor_beta",
        "compactor",
        include_str!("fixtures/stage2/compactor_beta.py"),
    );
    let mut results = Vec::new();
    for id in ["compactor_alpha", "compactor_beta"] {
        let mut cmd = Command::new(&frozen);
        cmd.args([
            "--provider",
            "mock",
            "--loop",
            "plugin:fixture_loop",
            "--compactor",
        ])
        .arg(format!("plugin:{id}"))
        .args(["--run-id", id, "--plugin-dir"])
        .arg(&plugins)
        .arg("--manifest")
        .arg(&manifest)
        .arg("--worktree")
        .arg(&repo)
        .env("VB_CONTEXT_BUDGET", "2800")
        .env("VB_POLICY", "shell")
        .env_remove("VB_CAPABILITY_POLICY");
        let out = cmd.output().unwrap();
        fs::write(root.join(format!("{id}.stderr")), &out.stderr).unwrap();
        fs::write(root.join(format!("{id}.stdout")), &out.stdout).unwrap();
        assert!(
            out.status.success(),
            "{id}: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8(out.stdout).unwrap();
        let receipt: Value =
            serde_json::from_str(&common::cli_json_document(&stdout)).unwrap();
        assert_eq!(receipt["verdict"], "COMPLETE");
        assert_eq!(receipt["journal_durable"], true);
        let identity = &receipt["compactor"];
        let hash = identity["effective_config_sha256"].as_str().unwrap();
        let snapshot_path = vb_agent::journal::side_dir_for_worktree(&repo)
            .unwrap()
            .join(format!("effective-config-{hash}.json"));
        let snapshot = fs::read(snapshot_path).unwrap();
        assert_eq!(&sha256_hex(&snapshot), hash);
        let snapshot: Value = serde_json::from_slice(&snapshot).unwrap();
        let descriptor: CompactorDescriptor =
            serde_json::from_value(snapshot["compactor"].clone()).unwrap();
        assert_eq!(descriptor.id, id);
        assert_eq!(snapshot["compactor"], identity["descriptor"]);
        let journal = vb_agent::journal::Journal::read_entries(Path::new(
            receipt["journal_path"].as_str().unwrap(),
        ))
        .unwrap();
        let invocations: Vec<_> = journal
            .iter()
            .map(|e| &e.payload)
            .filter(|e| e["event"] == "compactor_invocation")
            .collect();
        assert_eq!(invocations.len(), 1);
        let records: Vec<_> = journal
            .iter()
            .filter(|e| e.payload["event"] == "context_projection_applied")
            .map(|e| e.payload.clone())
            .collect();
        assert_eq!(records.len(), 1);
        assert_eq!(&records[0]["invocation"], invocations[0]);
        assert_eq!(invocations[0]["request_written"], true);
        assert!(journal
            .iter()
            .any(|e| e.payload["event"] == "compactor_bound"
                && e.payload["compactor"] == snapshot["compactor"]));
        assert_eq!(journal.iter().filter(|e| e.kind == "MODEL").count(), 1);
        assert!(journal.iter().all(|e| e.kind != "TOOL"));
        let head = identity["projection_evidence_head"].as_str().unwrap();
        assert!(!verify_projection_records(&records, head));
        assert!(verify_projection_records_with_descriptor(
            &records,
            head,
            &descriptor
        ));
        let mut wrong = descriptor.clone();
        wrong.config_sha256 = "1".repeat(64);
        assert!(!verify_projection_records_with_descriptor(
            &records, head, &wrong
        ));
        let mut tampered = records.clone();
        tampered[0]["invocation"]["request_written"] = json!(false);
        tampered[0]
            .as_object_mut()
            .unwrap()
            .remove("evidence_sha256");
        let forged = sha256_hex(tampered[0].to_string().as_bytes());
        tampered[0]["evidence_sha256"] = json!(forged);
        assert!(!verify_projection_records_with_descriptor(
            &tampered,
            &forged,
            &descriptor
        ));
        fs::write(
            root.join(format!("{id}.receipt.json")),
            serde_json::to_vec_pretty(&receipt).unwrap(),
        )
        .unwrap();
        fs::write(
            root.join(format!("{id}.projection.json")),
            serde_json::to_vec_pretty(&records).unwrap(),
        )
        .unwrap();
        results.push((
            descriptor,
            records[0]["edits"].clone(),
            records[0]["input_sha256"].clone(),
            snapshot["resolved_manifest_sha256"].clone(),
        ));
    }
    assert_ne!(results[0].0.config_sha256, results[1].0.config_sha256);
    assert_ne!(results[0].1, results[1].1);
    assert_eq!(results[0].2, results[1].2);
    assert_eq!(results[0].3, results[1].3);
    let after = hash();
    fs::write(root.join("binary-after.sha256"), &after).unwrap();
    assert_eq!(before, after);
}
