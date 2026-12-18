use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    for (key, _) in std::env::vars_os() {
        // Windows environment names are case-insensitive.
        let name = key.to_string_lossy().to_ascii_uppercase();
        if name.starts_with("VB_") || name.starts_with("OPENAI_") {
            cmd.env_remove(key);
        }
    }
    cmd
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[test]
fn help_prints_usage_without_resolving_config() {
    for flag in ["--help", "help"] {
        let out = cli()
            .arg(flag)
            .env("VB_POLICY", "invalid")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        let usage = String::from_utf8(out.stdout).unwrap();
        for command in ["vb-agent run", "vb-agent demo", "vb-agent plugin check"] {
            assert!(usage.contains(command), "missing {command}: {usage}");
        }
    }
}

fn assert_rejected(out: &Output, reason: &str) {
    assert_eq!(out.status.code(), Some(2), "{}", stderr(out));
    assert!(out.stdout.is_empty());
    assert!(stderr(out).contains(reason), "{}", stderr(out));
    assert!(!stderr(out).contains("vb-agent-run:"));
}

#[test]
fn unknown_command_does_not_enter_the_run_path() {
    let out = cli()
        .args(["typo", "--manifest", "unreachable.json"])
        .output()
        .unwrap();
    assert_rejected(&out, "unknown command");
}

#[test]
fn missing_required_inputs_never_fall_back_to_demo() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().to_str().unwrap();
    for (args, missing) in [
        (&["run"][..], "--worktree"),
        (&["run", "--worktree", path][..], "--goal"),
        (
            &["run", "--worktree", path, "--goal", "fix add"][..],
            "--verify",
        ),
        (&[], "missing command"),
    ] {
        let out = cli()
            .args(args)
            .env("TEMP", path)
            .env("TMP", path)
            .env("TMPDIR", path)
            .output()
            .unwrap();
        assert_rejected(&out, missing);
        assert_eq!(tmp.path().read_dir().unwrap().count(), 0);
    }
}

#[test]
fn worktree_must_be_an_existing_git_root_with_head() {
    let tmp = tempfile::tempdir().unwrap();
    let plain = tmp.path().join("plain");
    std::fs::create_dir(&plain).unwrap();
    let file = plain.join("file");
    std::fs::write(&file, "unchanged").unwrap();
    for path in [plain.join("missing"), file, plain] {
        let out = cli()
            .args(["run", "--provider", "openai", "--worktree"])
            .arg(&path)
            .args(["--goal", "fix add", "--verify", "--", "cargo", "test"])
            .env_remove("OPENAI_API_KEY")
            .output()
            .unwrap();
        assert_rejected(&out, "invalid --worktree");
        assert!(!path.with_extension("vb-agent").exists());
    }
    assert_eq!(tmp.path().read_dir().unwrap().count(), 1);
}

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", stderr(&out));
}

fn fixture(repo: &Path) {
    fixture_with_package(repo, "run-cli-fixture");
}

// A Cargo wrapper can select a shared target even after env_remove. Give
// concurrent verifiers distinct package names so an older, edited source
// cannot reuse another fixture's newer binary for the broken baseline.
fn fixture_with_package(repo: &Path, package: &str) {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { 0 }\n#[test]\nfn add_works() { assert_eq!(add(1, 2), 3); }\n").unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        format!("[package]\nname = \"{package}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    fs::write(repo.join(".gitignore"), "/target\n/Cargo.lock\n").unwrap();
    git(repo, &["init"]);
    git(repo, &["config", "core.autocrlf", "false"]);
    git(repo, &["add", "-A"]);
    git(
        repo,
        &[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-m",
            "fixture",
        ],
    );
}

#[test]
fn invalid_flag_and_verify_syntax_are_usage_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    let cases: &[(&[&str], &str)] = &[
        (
            &["--typo", "--verify", "--", "cargo", "test"],
            "unknown flag",
        ),
        (
            &["--provider", "--verify", "--", "cargo", "test"],
            "missing --provider",
        ),
        (&["--verify", "cargo", "test"], "--verify -- <command>"),
        (&["--verify", "--"], "--verify -- <command>"),
        (&["--verify", "--", " "], "--verify -- <command>"),
        (
            &["--verify", "--", "--provider", "mock"],
            "--verify -- <command>",
        ),
    ];
    for (tail, reason) in cases {
        let out = cli()
            .args(["run", "--worktree"])
            .arg(&repo)
            .args(["--goal", "fix add"])
            .args(*tail)
            .output()
            .unwrap();
        assert_rejected(&out, reason);
        assert!(!tmp.path().join("repo.vb-agent").exists());
    }
}

fn identity(out: &Output) -> serde_json::Value {
    let stderr = stderr(out);
    let line = stderr
        .lines()
        .find_map(|line| line.strip_prefix("vb-agent-run: "))
        .unwrap_or_else(|| panic!("missing run identity: {stderr}"));
    serde_json::from_str(line).unwrap()
}

fn correction_run(repo: &Path) -> Command {
    let mut cmd = cli();
    cmd.args(["run", "--worktree"]).arg(repo).args(["--goal", "fixture"]);
    cmd
}

#[test]
fn correction_selector_contract() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    let profile = tmp.path().join("profile.yaml");
    fs::write(&profile, "profiles:\n  default:\n    policy: full\n").unwrap();
    let mut failures = Vec::new();
    let mut probe = |label: &str, cmd: &mut Command| {
        let out = cmd.args(["--verify", "--", "git", "version"]).output().unwrap();
        if out.status.code() != Some(2) || stderr(&out).contains("vb-agent-run:") {
            failures.push(format!("{label}: {:?}", out.status.code()));
        }
    };
    probe("explicit default", correction_run(&repo).env("VB_POLICY", "default"));
    probe("blank environment", correction_run(&repo).env("VB_POLICY", ""));
    probe("blank flag over profile", correction_run(&repo).arg("--config").arg(&profile).args(["--approval-mode", " "]));
    fs::write(&profile, "profiles:\n  default:\n    policy: shell\n").unwrap();
    probe("explicit profile shell", correction_run(&repo).arg("--config").arg(&profile));
    let demo = cli().arg("demo").env("VB_POLICY", "ask").output().unwrap();
    if demo.status.code() != Some(2) || stderr(&demo).contains("--authorize-verification yes") {
        failures.push("demo gives impossible authorization guidance".into());
    }
    let replay = cli().args(["--manifest", "unused.json", "--worktree"]).arg(&repo).env("VB_DENY_PROGRAMS", "[invalid").output().unwrap();
    if !stderr(&replay).contains("VB_DENY_PROGRAMS") { failures.push("legacy ignored malformed prohibitions".into()); }
    assert!(failures.is_empty(), "{}", failures.join("; "));
}

#[test]
fn correction_conflicting_authority() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    let out = correction_run(&repo).args(["--authorize-verification", "no", "--verify", "--", "git", "version"]).output().unwrap();
    assert_rejected(&out, "--authorize-verification");
    assert!(!tmp.path().join("repo.vb-agent").exists());
}

fn correction_snapshot(mode: Option<&str>) -> serde_json::Value {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    let mut cmd = correction_run(&repo);
    if let Some(mode) = mode { cmd.args(["--approval-mode", mode]); }
    let id = identity(&cmd.args(["--verify", "--", "git", "version"]).output().unwrap());
    let hash = id["effective_config_sha256"].as_str().unwrap();
    let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
    serde_json::from_slice(&fs::read(side.join(format!("effective-config-{hash}.json"))).unwrap()).unwrap()
}

#[test]
fn correction_digest() {
    let policy = vb_agent::PolicyManifest::for_mode(vb_agent::policy::CommandMode::Full);
    let expected = vb_agent::types::sha256_hex(serde_json::to_value(policy).unwrap().to_string().as_bytes());
    assert_eq!(correction_snapshot(Some("yolo"))["command_policy_sha256"], expected);
}

#[test]
fn correction_safe_default() {
    assert_eq!(correction_snapshot(None)["policy"], "ask");
}

#[test]
fn rereview_approval_model_scoping() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);

    // Non-Smart modes reject VB_APPROVAL_MODEL (ask, full, demo).
    for mode in ["ask", "full"] {
        let out = correction_run(&repo)
            .args(["--approval-mode", mode, "--verify", "--", "git", "version"])
            .env("VB_APPROVAL_MODEL", "reviewer-x")
            .output()
            .unwrap();
        assert_rejected(&out, "VB_APPROVAL_MODEL");
    }
    let demo = cli()
        .arg("demo")
        .env("VB_APPROVAL_MODEL", "reviewer-x")
        .output()
        .unwrap();
    assert_rejected(&demo, "VB_APPROVAL_MODEL");

    // Non-UTF-8 VB_APPROVAL_MODEL outside Smart mode must also fail closed (N3).
    #[cfg(windows)]
    let bad_utf8: std::ffi::OsString = {
        use std::os::windows::ffi::OsStringExt;
        std::ffi::OsString::from_wide(&[0xD800])
    };
    #[cfg(unix)]
    let bad_utf8: std::ffi::OsString = {
        use std::os::unix::ffi::OsStringExt;
        std::ffi::OsString::from_vec(vec![0xff])
    };
    let non_utf8_ask = correction_run(&repo)
        .args(["--approval-mode", "ask", "--verify", "--", "git", "version"])
        .env("VB_APPROVAL_MODEL", &bad_utf8)
        .output()
        .unwrap();
    assert_rejected(&non_utf8_ask, "VB_APPROVAL_MODEL");

    // Smart mode rejects blank VB_APPROVAL_MODEL and non-openai provider with VB_APPROVAL_MODEL.
    let blank_smart = correction_run(&repo)
        .args(["--approval-mode", "smart", "--provider", "openai", "--verify", "--", "git", "version"])
        .env("OPENAI_API_KEY", "vb-cli-test-key")
        .env("VB_APPROVAL_MODEL", "   ")
        .output()
        .unwrap();
    assert_rejected(&blank_smart, "VB_APPROVAL_MODEL");

    let mock_smart = correction_run(&repo)
        .args(["--approval-mode", "smart", "--provider", "mock", "--verify", "--", "git", "version"])
        .env("VB_APPROVAL_MODEL", "reviewer-x")
        .output()
        .unwrap();
    assert_rejected(&mock_smart, "VB_APPROVAL_MODEL");

    // Smart + openai + nonblank VB_APPROVAL_MODEL accepts config and records trimmed approval_model in snapshot.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            use std::io::{Read, Write};
            let mut buf = [0u8; 8192];
            let _ = stream.read(&mut buf);
            let body = serde_json::json!({
                "choices": [{"message": {"role": "assistant", "content": "done"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1}
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    let ok_smart = correction_run(&repo)
        .args(["--approval-mode", "smart", "--provider", "openai", "--max-steps", "1", "--verify", "--", "git", "version"])
        .env("OPENAI_API_KEY", "vb-cli-test-key")
        .env("OPENAI_BASE_URL", format!("http://{addr}/v1"))
        .env("VB_APPROVAL_MODEL", "  reviewer-x  ")
        .output()
        .unwrap();
    let _ = server.join();
    let id = identity(&ok_smart);
    let hash = id["effective_config_sha256"].as_str().unwrap();
    let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
    let snap: serde_json::Value = serde_json::from_slice(&fs::read(side.join(format!("effective-config-{hash}.json"))).unwrap()).unwrap();
    assert_eq!(snap["approval_model"], "reviewer-x");
}

#[cfg(windows)]
#[test]
fn correction_windows_name_floor() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    let mut admitted = Vec::new();
    for spelling in ["git.exe.", "git.exe ", "C:git.exe", "C:/fixture/git.exe."] {
        let out = correction_run(&repo).args(["--approval-mode", "full", "--verify", "--", spelling, "version"])
            .env("VB_DENY_PROGRAMS", "[\"git\"]").output().unwrap();
        if out.status.code() != Some(2) || stderr(&out).contains("vb-agent-run:") {
            admitted.push(spelling);
        }
    }
    assert!(admitted.is_empty(), "Windows spellings escaped basename prohibition: {admitted:?}");
}

fn resolved_bytes(repo: &Path, identity: &serde_json::Value) -> Vec<u8> {
    let hash = identity["resolved_manifest_sha256"].as_str().unwrap();
    let side = vb_agent::journal::side_dir_for_worktree(repo).unwrap();
    let bytes = fs::read(side.join(format!("resolved-manifest-{hash}.json"))).unwrap();
    assert_eq!(vb_agent::types::sha256_hex(&bytes), hash);
    bytes
}

#[test]
fn run_publishes_generated_contract_with_exact_verifier_argv() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture_with_package(&repo, "run-cli-generated");
    let profile = tmp.path().join("profile.yaml");
    fs::write(&profile, "profiles:\n  default:\n    scope_paths: [not_selected]\n    budget: {max_steps: 4, max_wall_seconds: 71.5, max_tool_seconds: 30, max_output_tokens: 2048}\n").unwrap();
    let argv = [
        "cargo",
        "test",
        "--offline",
        "--",
        "--test-threads=1",
        "a filter",
        "",
    ];
    let out = cli()
        .env_remove("CARGO_TARGET_DIR")
        .args(["run", "--worktree"])
        .arg(&repo)
        .arg("--config")
        .arg(&profile)
        .args([
            "--goal",
            "Fix the add fixture",
            "--task-id",
            "fix-add",
            "--scope",
            "src",
            "--scope",
            "docs",
            "--base-ref",
            "HEAD~0",
            "--max-steps",
            "1",
            "--max-tool-seconds",
            "31.25",
            "--max-output-tokens",
            "2049",
            "--run-id",
            "generated",
            "--verify",
            "--",
        ])
        .args(argv)
        .output()
        .unwrap();
    let identity = identity(&out);
    let task: serde_json::Value =
        serde_json::from_slice(&resolved_bytes(&repo, &identity)).unwrap();
    assert_eq!(identity["run_id"], "generated");
    assert_eq!(
        task,
        serde_json::json!({
            "task_id": "fix-add", "goal": "Fix the add fixture", "scope_paths": ["src", "docs"],
            "test_command": argv, "base_ref": "HEAD~0",
            "max_budget": {"max_steps": 1, "max_wall_seconds": 71.5, "max_tool_seconds": 31.25, "max_output_tokens": 2049},
            "verification": {"steps": [{"id": "verify", "command": argv, "expect": "exit_0", "discriminating": true}],
                             // Ordinary coding runs observe improvement but do
                             // not require it (7a90d98): the generated contract
                             // carries false while the receipt records the
                             // observed transition.
                             "baseline_capture": ["verify"], "all_must_pass": true, "at_least_one_discriminating_improves": false}
        })
    );
}

#[test]
fn invalid_effective_task_is_rejected_before_startup() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    let original = fs::read(repo.join("src/lib.rs")).unwrap();
    let cases: &[(&[&str], &str)] = &[
        (&["--scope", "../outside"], "invalid --scope"),
        (&["--scope", " "], "invalid --scope"),
        (&["--scope", "C:/outside"], "invalid --scope"),
        (&["--scope", "src/../src"], "invalid --scope"),
        (&["--max-steps", "0"], "invalid --max-steps"),
        (&["--max-steps", "1.5"], "invalid --max-steps"),
        (&["--max-wall-seconds", "NaN"], "invalid --max-wall-seconds"),
        (
            &["--max-tool-seconds", "1e300"],
            "invalid --max-tool-seconds",
        ),
        (&["--max-tool-seconds", "-1"], "invalid --max-tool-seconds"),
        (&["--max-output-tokens", "0"], "invalid --max-output-tokens"),
        (&["--model", "bad"], "--model requires --provider openai"),
    ];
    for (flags, error) in cases {
        let out = cli()
            .args([
                "run",
                "--provider",
                "mock",
                "--compactor",
                "plugin:must-not-load",
                "--worktree",
            ])
            .arg(&repo)
            .args(["--goal", "fix add"])
            .args(*flags)
            .args(["--verify", "--", "cargo", "test", "--offline"])
            .output()
            .unwrap();
        assert_rejected(&out, error);
        assert!(!tmp.path().join("repo.vb-agent").exists());
        assert_eq!(fs::read(repo.join("src/lib.rs")).unwrap(), original);
    }
}

#[test]
fn manifest_run_preserves_source_and_resolved_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture_with_package(&repo, "run-cli-manifest");
    let manifest = tmp.path().join("contract.json");
    let source = br#"{ "task_id":"advanced", "goal":"Replay the task", "scope_paths":[],
      "max_budget":{"max_steps":1,"max_wall_seconds":60,"max_tool_seconds":20,"max_output_tokens":1000},
      "verification":{"steps":[{"id":"custom","command":["cargo","test","--offline"],"expect":"exit_nonzero","discriminating":false}],"baseline_capture":["custom"],"all_must_pass":true,"at_least_one_discriminating_improves":false} }
"#;
    fs::write(&manifest, source).unwrap();
    let expected = serde_json::to_vec_pretty(
        &serde_json::from_slice::<vb_agent::types::TaskContract>(source).unwrap(),
    )
    .unwrap();
    let invoke = |prefix: &[&str], at: &Path, run_id: &str| {
        let mut cmd = cli();
        cmd.args(prefix);
        if prefix == ["run"] { cmd.args(["--authorize-verification", "yes"]); }
        cmd
            .args(["--provider", "mock", "--manifest"])
            .arg(&manifest)
            .arg("--worktree")
            .arg(at)
            .args(["--run-id", run_id])
            .env_remove("CARGO_TARGET_DIR")
            .output()
            .unwrap()
    };
    let unapproved = cli().args(["run", "--provider", "mock", "--manifest"]).arg(&manifest)
        .arg("--worktree").arg(&repo).output().unwrap();
    assert_rejected(&unapproved, "--authorize-verification yes");
    assert!(!tmp.path().join("repo.vb-agent").exists());
    let invalid = invoke(&["run"], &repo.join("src"), "invalid");
    assert_rejected(&invalid, "invalid --worktree");
    assert!(!repo.join("src.vb-agent").exists());
    let mut invalid_contract: serde_json::Value = serde_json::from_slice(source).unwrap();
    invalid_contract["verification"] = serde_json::Value::Null;
    fs::write(&manifest, serde_json::to_vec(&invalid_contract).unwrap()).unwrap();
    assert_rejected(&invoke(&["run"], &repo, "invalid"), "verification");
    assert!(!tmp.path().join("repo.vb-agent").exists());
    fs::write(&manifest, source).unwrap();
    for (prefix, id) in [(&[][..], "legacy"), (&["run"][..], "advanced")] {
        let out = invoke(prefix, &repo, id);
        assert_eq!(resolved_bytes(&repo, &identity(&out)), expected);
        assert_eq!(fs::read(&manifest).unwrap(), source);
    }
}

#[test]
fn mock_run_completes_via_the_engine_and_binds_evidence() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture_with_package(&repo, "run-cli-mock");
    let out = cli()
        .env_remove("CARGO_TARGET_DIR")
        .args(["run", "--provider", "mock", "--worktree"])
        .arg(&repo)
        .args([
            "--goal",
            "Fix add",
            "--scope",
            "src",
            "--verify",
            "--",
            "cargo",
            "test",
            "--offline",
            "--",
            "add_works",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout.clone()).unwrap();
    assert_eq!(out.status.code(), Some(0), "{}\n{stdout}", stderr(&out));
    assert!(fs::read_to_string(repo.join("src/lib.rs"))
        .unwrap()
        .contains("a + b"));
    let identity = identity(&out);
    let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
    let hash = identity["effective_config_sha256"].as_str().unwrap();
    let snapshot = fs::read(side.join(format!("effective-config-{hash}.json"))).unwrap();
    assert_eq!(vb_agent::types::sha256_hex(&snapshot), hash);
    let config: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
    assert_eq!(
        config["resolved_manifest_sha256"],
        identity["resolved_manifest_sha256"]
    );
    let _ = resolved_bytes(&repo, &identity);
    let journal = fs::read_to_string(identity["journal_path"].as_str().unwrap()).unwrap();
    for evidence in [
        "BASELINE",
        "\"kind\":\"MODEL\"",
        "\"kind\":\"TOOL\"",
        "\"verdict\":\"PASS\"",
    ] {
        assert!(journal.contains(evidence), "journal missing {evidence}");
    }
}

fn context_run(repo: &Path, config: &Path) -> Command {
    let mut cmd = correction_run(repo);
    cmd.args(["--provider", "mock", "--config"]).arg(config);
    cmd
}

#[test]
fn operator_prompt_is_bound_to_cli_run() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    let config = tmp.path().join("profile.yaml");
    let soul = b"Operator fixture guidance, not a verifier grant.\r\n";
    fs::write(tmp.path().join("SOUL.md"), soul).unwrap();
    let config_bytes = b"profiles:\n  default:\n    prompt:\n      system_file: absent-by-design.md\n  selected:\n    prompt:\n      system_file: SOUL.md\n";
    fs::write(&config, config_bytes).unwrap();
    let out = context_run(&repo, &config)
        .current_dir(&repo)
        .args(["--profile", "selected", "--verify", "--", "git", "version"])
        .output().unwrap();
    let id = identity(&out);
    let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
    let hash = id["effective_config_sha256"].as_str().unwrap();
    let bytes = fs::read(side.join(format!("effective-config-{hash}.json"))).unwrap();
    assert_eq!(vb_agent::types::sha256_hex(&bytes), hash);
    let snap: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(snap["config_file_sha256"], vb_agent::types::sha256_hex(config_bytes));
    let context = &snap["prompt_context"];
    assert_eq!(context["sources"][0]["sha256"], vb_agent::types::sha256_hex(soul));
    assert_eq!(context["sources"][0]["slot"], "operator");
    assert_eq!(context["renderer"], "vb-agent-context-prefix/1");
    let journal = fs::read_to_string(id["journal_path"].as_str().unwrap()).unwrap();
    assert!(journal.contains("prompt_context_bound"));

    let invalid = context_run(&repo, &config)
        .args(["--verify", "--", "git", "version"]).output().unwrap();
    assert_rejected(&invalid, "system prompt");
}

fn capture_context_request(mut cmd: Command, responses_wire: bool) -> (Output, serde_json::Value) {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let mut child = cmd
        .args(["--provider", "openai", "--max-steps", "1", "--verify", "--", "git", "version"])
        .env("OPENAI_BASE_URL", url)
        .env("OPENAI_MODEL", "fixture-model")
        .env("OPENAI_WIRE_API", if responses_wire { "responses" } else { "chat" })
        .env("OPENAI_API_KEY", "fixture-key-context-not-a-real-credential")
        .env("OPENAI_TIMEOUT_SECS", "4")
        .env("NO_PROXY", "127.0.0.1")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn().unwrap();
    let cutoff = std::time::Instant::now() + Duration::from_secs(12);
    let mut stream = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if child.try_wait().unwrap().is_some() {
                    panic!("CLI exited before request: {}", stderr(&child.wait_with_output().unwrap()));
                }
                if std::time::Instant::now() >= cutoff {
                    let _ = child.kill();
                    panic!("CLI did not reach local endpoint: {}", stderr(&child.wait_with_output().unwrap()));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("fixture listener: {e}"),
        }
    };
    // Accepted sockets on Windows can inherit the listener's nonblocking mode.
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
    let mut reader = BufReader::new(&mut stream);
    let mut len = None;
    loop {
        let mut line = String::new();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" { break; }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            len = Some(value.trim().parse::<usize>().unwrap());
        }
    }
    let mut raw = vec![0; len.unwrap()];
    reader.read_exact(&mut raw).unwrap();
    // No need for a model response to verify the actual outbound request.
    stream.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
    drop(stream);
    (child.wait_with_output().unwrap(), serde_json::from_slice(&raw).unwrap())
}

#[test]
fn project_instructions_follow_the_explicit_worktree_chain() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    let nested = repo.join("src/nested");
    fs::create_dir_all(&nested).unwrap();
    for (path, text) in [
        (tmp.path().join("AGENTS.md"), "EXCLUDED_PARENT"),
        (repo.join("AGENTS.md"), "ADMITTED_ROOT"),
        (repo.join("CLAUDE.md"), "SHADOWED_CLAUDE"),
        (repo.join("src/AGENTS.md"), "ADMITTED_SRC"),
        (nested.join("AGENTS.md"), "EXCLUDED_DESCENDANT"),
    ] { fs::write(path, text).unwrap(); }
    let config = tmp.path().join("profile.yaml");
    fs::write(tmp.path().join("SOUL.md"), "OPERATOR_STYLE").unwrap();
    fs::write(&config, "profiles:\n  default:\n    prompt:\n      system_file: SOUL.md\n      project_instructions: true\n      instruction_dir: src\n").unwrap();
    for responses in [false, true] {
        let mut cmd = correction_run(&repo);
        cmd.current_dir(tmp.path()).arg("--config").arg(&config);
        let (out, request) = capture_context_request(cmd, responses);
        let rows = if responses { &request["input"] } else { &request["messages"] };
        assert_eq!(rows[0]["role"], if responses { "developer" } else { "system" });
        assert!(rows[0].to_string().contains("OPERATOR_STYLE"));
        assert!(rows[0].to_string().contains("Command approval mode: ask."));
        assert!(!rows[0].to_string().contains("Subprocess plugin tools:"));
        assert!(!rows[0].to_string().contains("load_skill"));
        assert!(rows[0].to_string().contains("green tests alone"));
        assert!(!rows[0].to_string().contains("ADMITTED_"));
        assert_eq!(rows[1]["role"], "user");
        let user = rows[1].to_string();
        assert!(user.contains("ADMITTED_ROOT"), "{user}");
        assert!(user.find("ADMITTED_ROOT") < user.find("ADMITTED_SRC"));
        for excluded in ["EXCLUDED_PARENT", "SHADOWED_CLAUDE", "EXCLUDED_DESCENDANT"] {
            assert!(!user.contains(excluded), "{user}");
        }
        if !responses {
            let id = identity(&out);
            let journal = fs::read_to_string(id["journal_path"].as_str().unwrap()).unwrap();
            let bound = journal.lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .find(|entry| entry["payload"]["event"] == "prompt_context_bound").unwrap();
            // Only the system and user prefix are bound before baseline capture.
            let (baseline, prefix) = rows.as_array().unwrap().split_last().unwrap();
            assert_eq!(prefix.len(), 2);
            assert_eq!(bound["payload"]["prefix_sha256"], vb_agent::types::hash_json(&serde_json::json!(prefix)));
            assert_eq!(baseline, &serde_json::json!({"role":"user", "content":"[HOST BASELINE] Captured before any edit (setup calibration, not agent work). All verification steps exited 0."}));
        }
    }
}

#[test]
fn cli_advertises_only_admitted_skill_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fixture(&repo);
    for (path, name, description) in [
        (tmp.path().join("shared/demo"), "demo", "OPERATOR_DESCRIPTION"),
        (repo.join(".agents/skills/demo"), "demo", "PROJECT_DEMO_DESCRIPTION"),
        (tmp.path().join("shared/repair"), "mismatch", "REJECTED_OPERATOR_DESCRIPTION"),
        (repo.join(".agents/skills/repair"), "repair", "PROJECT_REPAIR_DESCRIPTION"),
        (repo.join(".agents/skills/other"), "other", "PROJECT_DESCRIPTION"),
        (repo.join(".agents/skills/bad"), "wrong-name", "INVALID_DESCRIPTION"),
    ] {
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("SKILL.md"), format!("---\nname: {name}\ndescription: {description}\n---\nBODY_NOT_IN_PREFIX\n")).unwrap();
    }
    let config = tmp.path().join("profile.yaml");
    fs::write(&config, "profiles:\n  default:\n    prompt:\n      skills_dir: shared\n      project_skills: true\n").unwrap();
    let mut cmd = correction_run(&repo);
    cmd.arg("--config").arg(&config)
        .args(["--tool-plugin", "poc-tool-wordcount", "--plugin-dir"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("plugins"));
    let (out, request) = capture_context_request(cmd, false);
    let user = request["messages"][1]["content"].as_str().unwrap();
    assert!(user.contains("lowest-precedence procedure"), "{user}");
    let system = request["messages"][0]["content"].as_str().unwrap();
    assert!(system.contains("load_skill") && system.contains("Subprocess plugin tools: word_count"), "{system}");
    for present in ["- operator:demo: \"OPERATOR_DESCRIPTION\"", "- project:demo: \"PROJECT_DEMO_DESCRIPTION\"",
        "- project:other: \"PROJECT_DESCRIPTION\"", "- project:repair: \"PROJECT_REPAIR_DESCRIPTION\"",
        "- operator:repair: file missing or invalid, or frontmatter invalid", "- project:bad: file missing or invalid, or frontmatter invalid",
        "- demo: operator:demo, project:demo", "- repair: operator:repair, project:repair"] {
        assert!(user.contains(present), "missing {present}: {user}");
    }
    for absent in ["INVALID_DESCRIPTION", "REJECTED_OPERATOR_DESCRIPTION", "BODY_NOT_IN_PREFIX"] {
        assert!(!user.contains(absent), "unexpected {absent}: {user}");
    }
    let tools = request["tools"].as_array().unwrap();
    assert!(tools.iter().any(|tool| tool["function"]["name"] == "load_skill"));
    assert!(tools.iter().any(|tool| tool["function"]["name"] == "read_file"
        && tool["function"]["parameters"]["properties"]["skill"].is_object()));
    let run = identity(&out);
    let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
    let digest = run["effective_config_sha256"].as_str().unwrap();
    let snapshot: serde_json::Value = serde_json::from_slice(&fs::read(side.join(format!("effective-config-{digest}.json"))).unwrap()).unwrap();
    let context = &snapshot["prompt_context"];
    assert_eq!(context["skill_collisions"]["demo"], serde_json::json!(["operator:demo", "project:demo"]));
    assert_eq!(context["skill_collisions"]["repair"], serde_json::json!(["operator:repair", "project:repair"]));
    assert_eq!(context["unusable_skills"]["operator:repair"], "file missing or invalid, or frontmatter invalid");
    assert_eq!(context["skill_catalog"][0]["id"], "operator:demo");
    assert_eq!(context["skill_catalog"][0]["slot"], "skills");
    let log = fs::read_to_string(run["journal_path"].as_str().unwrap()).unwrap();
    let entry = log.lines().map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
        .find(|entry| entry["payload"]["event"] == "prompt_context_bound").unwrap();
    assert_eq!(&entry["payload"]["context"], context);
}

#[test]
fn project_context_empty_primary_prevents_fallback_and_catalog_is_bounded() {
    let work = tempfile::tempdir().unwrap();
    let repo = work.path().join("repo");
    fixture(&repo);
    let config = work.path().join("profile.yaml");
    fs::write(&config, "profiles:\n  default:\n    prompt:\n      project_instructions: true\n      project_skills: true\n").unwrap();
    let claude = repo.join("CLAUDE.md");
    fs::write(&claude, "LEGACY_FALLBACK").unwrap();
    let request = || {
        let mut cmd = correction_run(&repo);
        cmd.arg("--config").arg(&config);
        capture_context_request(cmd, false).1
    };
    assert!(request()["messages"][1].to_string().contains("LEGACY_FALLBACK"));
    fs::write(repo.join("AGENTS.md"), "").unwrap();
    assert!(!request()["messages"][1].to_string().contains("LEGACY_FALLBACK"));
    for n in 0..33 {
        let name = format!("skill-{n}");
        let path = repo.join(".agents/skills").join(&name);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("SKILL.md"), format!("---\nname: {name}\ndescription: Example\n---\nBody\n")).unwrap();
    }
    let out = context_run(&repo, &config).args(["--verify", "--", "git", "version"]).output().unwrap();
    assert_rejected(&out, "skill catalog size limit exceeded");
}

#[cfg(windows)]
#[test]
fn project_instruction_focus_rejects_a_real_windows_junction() {
    let work = tempfile::tempdir().unwrap();
    let repo = work.path().join("repo");
    fixture(&repo);
    let outside = work.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("AGENTS.md"), "OUTSIDE_GUIDANCE").unwrap();
    let junction = repo.join("linked");
    let created = Command::new("cmd.exe").args(["/d", "/c", "mklink", "/J"]).arg(&junction).arg(&outside).output().unwrap();
    assert!(created.status.success(), "failed to create junction: {}", stderr(&created));
    assert_eq!(fs::read_to_string(junction.join("AGENTS.md")).unwrap(), "OUTSIDE_GUIDANCE");
    let config = work.path().join("profile.yaml");
    fs::write(&config, "profiles:\n  default:\n    prompt:\n      project_instructions: true\n      instruction_dir: linked\n").unwrap();
    let out = context_run(&repo, &config).args(["--verify", "--", "git", "version"]).output().unwrap();
    fs::remove_dir(junction).unwrap();
    assert_rejected(&out, "instruction_dir must name a regular directory");
    assert!(!stderr(&out).contains("OUTSIDE_GUIDANCE"));
}
