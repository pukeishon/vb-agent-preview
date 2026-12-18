//! E3 regression tests: selector validation and invalid-input handling.
//!
//! Every case pins a previously confirmed failure mode: a panic, or a silent
//! substitution/default. The binary must exit 2 with a clear `error:` message
//! and never panic.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

mod common;
fn bin() -> PathBuf {
    common::vb_agent_bin()
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().expect("run binary")
}

fn run_with(env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut cmd = Command::new(bin());
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run binary")
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn assert_rejected(out: &Output, needle: &str) {
    assert_eq!(
        out.status.code(),
        Some(2),
        "exit 2 expected: {}",
        stderr(out)
    );
    let err = stderr(out);
    assert!(
        err.contains(needle),
        "stderr must contain {:?}: {}",
        needle,
        err
    );
    assert!(!err.contains("panicked"), "must not panic: {}", err);
    assert!(!err.contains("RUST_BACKTRACE"), "must not panic: {}", err);
}

const MINIMAL_MANIFEST: &str = r#"{
  "task_id": "cfg-val-fixture",
  "goal": "fix add",
  "scope_paths": ["src"],
  "test_command": ["cargo", "test"],
  "verification": {"steps": [{"id": "tests", "command": ["cargo", "test"], "expect": "exit_0", "discriminating": true}], "baseline_capture": ["tests"], "all_must_pass": true, "at_least_one_discriminating_improves": true},
  "max_budget": {"max_steps": 8, "max_wall_seconds": 60.0, "max_tool_seconds": 60.0, "max_output_tokens": 100000},
  "base_ref": "HEAD"
}"#;

#[test]
fn unknown_loop_is_rejected_not_panicked() {
    assert_rejected(&run(&["--loop", "bogus"]), "unknown --loop");
}

#[test]
fn empty_plugin_loop_id_is_rejected() {
    assert_rejected(&run(&["--loop", "plugin:"]), "unknown --loop");
}

#[test]
fn unknown_provider_is_rejected_not_silently_mocked() {
    assert_rejected(&run(&["--provider", "bogus"]), "unknown --provider");
}

#[test]
fn model_without_openai_provider_is_rejected() {
    assert_rejected(
        &run(&["--provider", "mock", "--model", "some-model"]),
        "--model requires --provider openai",
    );
}

#[test]
fn invalid_policy_preset_is_rejected() {
    assert_rejected(
        &run_with(&[("VB_POLICY", "bogus")], &[]),
        "unknown VB_POLICY",
    );
}

#[test]
fn invalid_context_budget_is_rejected() {
    assert_rejected(
        &run_with(&[("VB_CONTEXT_BUDGET", "bogus")], &[]),
        "invalid VB_CONTEXT_BUDGET",
    );
    assert_rejected(
        &run_with(&[("VB_CONTEXT_BUDGET", "0")], &[]),
        "invalid VB_CONTEXT_BUDGET",
    );
}

#[test]
fn invalid_wire_api_is_rejected() {
    assert_rejected(
        &run_with(
            &[("OPENAI_API_KEY", "dummy"), ("OPENAI_WIRE_API", "bogus")],
            &["--provider", "openai"],
        ),
        "unknown OPENAI_WIRE_API",
    );
}

#[test]
fn invalid_timeout_is_rejected() {
    assert_rejected(
        &run_with(
            &[
                ("OPENAI_API_KEY", "dummy"),
                ("OPENAI_TIMEOUT_SECS", "bogus"),
            ],
            &["--provider", "openai"],
        ),
        "invalid OPENAI_TIMEOUT_SECS",
    );
}

#[test]
fn invalid_provider_strict_is_rejected() {
    assert_rejected(
        &run_with(
            &[
                ("OPENAI_API_KEY", "dummy"),
                ("OPENAI_PROVIDER_STRICT", "yes"),
            ],
            &["--provider", "openai"],
        ),
        "invalid OPENAI_PROVIDER_STRICT",
    );
}

#[test]
fn invalid_provider_order_is_rejected() {
    assert_rejected(
        &run_with(
            &[
                ("OPENAI_API_KEY", "dummy"),
                ("OPENAI_PROVIDER_ORDER", "a,,b"),
            ],
            &["--provider", "openai"],
        ),
        "invalid OPENAI_PROVIDER_ORDER",
    );
}

#[test]
fn missing_manifest_is_rejected() {
    assert_rejected(
        &run(&["--manifest", "no-such-manifest.json", "--worktree", "."]),
        "file not found",
    );
}

#[test]
fn unparseable_manifest_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let m = dir.path().join("manifest.json");
    std::fs::write(&m, "{ not json").unwrap();
    assert_rejected(
        &run(&[
            "--manifest",
            m.to_str().unwrap(),
            "--worktree",
            dir.path().to_str().unwrap(),
        ]),
        "invalid manifest",
    );
}

#[test]
fn manifest_without_worktree_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let m = dir.path().join("manifest.json");
    std::fs::write(&m, MINIMAL_MANIFEST).unwrap();
    assert_rejected(&run(&["--manifest", m.to_str().unwrap()]), "--worktree");
}

#[test]
fn demo_path_still_runs() {
    // Regression: the default mock/demo path must be unaffected by validation.
    // The hardcoded mock provider never inspects the diff, so the demo has
    // always ended INCOMPLETE (exit 1) — pre-existing, not a validation change.
    let out = run(&["demo"]);
    let code = out.status.code();
    assert_eq!(
        code,
        Some(1),
        "demo should run to INCOMPLETE: {}",
        stderr(&out)
    );
    let err = stderr(&out);
    assert!(!err.contains("panicked"), "must not panic: {}", err);
    assert!(
        !err.starts_with("error:"),
        "must not be a config error: {}",
        err
    );
}

// --- E1+E2 integration: config resolution, manifest preservation, snapshot ---

fn make_fixture(root: &Path) {
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"cfg-val\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    // Already-correct content, matching the demo mock provider's write.
    std::fs::write(
        root.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n",
    )
    .unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "core.autocrlf", "false"]);
    git(&["config", "user.email", "t@t.t"]);
    git(&["config", "user.name", "t"]);
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "init"]);
}

fn side_dir_from_stdout(stdout: &str) -> PathBuf {
    let worktree = stdout
        .lines()
        .find_map(|l| l.strip_prefix("worktree: "))
        .expect("worktree line");
    let stem = Path::new(worktree)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("run");
    Path::new(worktree)
        .parent()
        .unwrap()
        .join(format!("{}.vb-agent", stem))
}

fn single_file(dir: &Path, prefix: &str) -> PathBuf {
    let mut matches: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.starts_with(prefix) && n.ends_with(".json"))
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "expected exactly one {}*.json in {:?}",
        prefix,
        dir
    );
    matches.remove(0)
}

fn config_path_and_hash(stdout: &str) -> (PathBuf, String) {
    let line = stdout
        .lines()
        .find_map(|l| l.strip_prefix("config: "))
        .expect("config line");
    let (path, hash) = line
        .rsplit_once(" (sha256 ")
        .expect("config path/hash split");
    (PathBuf::from(path), hash.trim_end_matches(')').to_string())
}

#[test]
fn config_patches_manifest_in_memory_and_preserves_source() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(
        &manifest,
        r#"{
  "task_id": "cfg-val",
  "goal": "fix",
  "scope_paths": ["src"],
  "test_command": ["cargo", "test"],
  "verification": {"steps": [{"id": "tests", "command": ["cargo", "test"], "expect": "exit_0", "discriminating": true}], "baseline_capture": ["tests"], "all_must_pass": true, "at_least_one_discriminating_improves": true},
  "max_budget": {"max_steps": 8, "max_wall_seconds": 60.0, "max_tool_seconds": 60.0, "max_output_tokens": 100000},
  "base_ref": "HEAD"
}"#,
    )
    .unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        r#"
version: 1
profile: default
profiles:
  default:
    provider: {kind: mock}
    budget: {max_steps: 42, max_wall_seconds: 60.0, max_tool_seconds: 60.0, max_output_tokens: 100000}
    scope_paths: ["src", "Cargo.toml"]
"#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    // Source manifest is untouched.
    let src = std::fs::read_to_string(&manifest).unwrap();
    assert!(
        src.contains("\"max_steps\": 8"),
        "source preserved: {}",
        src
    );
    assert!(
        !src.contains("\"max_steps\": 42"),
        "source not mutated: {}",
        src
    );

    // Resolved artifact carries the patch.
    let side = dir.path().join("worktree.vb-agent");
    let resolved = std::fs::read_to_string(single_file(&side, "resolved-manifest-")).unwrap();
    assert!(
        resolved.contains("\"max_steps\": 42"),
        "resolved manifest patched: {}",
        resolved
    );
    assert!(
        resolved.contains("Cargo.toml"),
        "scope patched: {}",
        resolved
    );

    // Snapshot written and secret-free.
    let snap = std::fs::read_to_string(single_file(&side, "effective-config-")).unwrap();
    assert!(!snap.contains("SUPER-SECRET"));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("(sha256 "),
        "config line with hash: {}",
        stdout
    );
    let (config_path, config_hash) = config_path_and_hash(stdout.as_ref());
    assert!(
        config_path.exists(),
        "snapshot path exists: {:?}",
        config_path
    );
    let published = std::fs::read(&config_path).unwrap();
    assert_eq!(
        vb_agent::types::sha256_hex(&published),
        config_hash,
        "printed path bytes hash to the printed value"
    );
}

#[test]
fn snapshot_is_written_for_cli_env_only_runs_and_is_stable() {
    let run = || {
        let out = Command::new(bin())
            .env("OPENAI_API_KEY", "SUPER-SECRET-VALUE")
            .env("VB_POLICY", "default")
            .args(["demo", "--provider", "mock"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let a = run();
    let b = run();
    let hash_a = a
        .lines()
        .find_map(|l| l.strip_prefix("config: "))
        .and_then(|l| l.rsplit("sha256 ").next())
        .unwrap()
        .trim_end_matches(')')
        .to_string();
    let hash_b = b
        .lines()
        .find_map(|l| l.strip_prefix("config: "))
        .and_then(|l| l.rsplit("sha256 ").next())
        .unwrap()
        .trim_end_matches(')')
        .to_string();
    assert_eq!(hash_a, hash_b, "snapshot hash is reproducible");
    assert_eq!(hash_a.len(), 64, "sha256 hex");

    let side = side_dir_from_stdout(&a);
    let snap = std::fs::read_to_string(single_file(&side, "effective-config-")).unwrap();
    assert!(
        !snap.contains("SUPER-SECRET-VALUE"),
        "secret value never in snapshot: {}",
        snap
    );
    assert!(snap.contains("OPENAI_API_KEY"));
    assert!(snap.contains("\"api_key_present\":true"));
}

#[test]
fn invalid_config_file_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        "version: 1\nprofile: default\nprofiles:\n  default:\n    provider: {kind: bogus}\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["--config", cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("unknown --provider"));
}

#[test]
fn unknown_profile_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        "version: 1\nprofile: default\nprofiles:\n  default:\n    provider: {kind: mock}\n",
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["--config", cfg.to_str().unwrap(), "--profile", "nope"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("profile"), "stderr: {}", stderr(&out));
}

#[test]
fn missing_config_file_is_rejected() {
    let out = run(&["--config", "no-such-config.yaml"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("invalid manifest"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn snapshot_reports_configured_api_key_env() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        r#"
version: 1
profile: default
profiles:
  default:
    provider: {kind: mock, api_key_env: MY_API_KEY}
"#,
    )
    .unwrap();

    let out = Command::new(bin())
        .env("MY_API_KEY", "present-value")
        .env("OPENAI_API_KEY", "other-value")
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "stderr: {}",
        stderr(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let side = side_dir_from_stdout(&stdout);
    let snap = std::fs::read_to_string(single_file(&side, "effective-config-")).unwrap();
    assert!(snap.contains("\"api_key_env\":\"MY_API_KEY\""), "{}", snap);
    assert!(snap.contains("\"MY_API_KEY\":\"present\""), "{}", snap);
    assert!(!snap.contains("other-value"), "{}", snap);
}

#[test]
fn publication_refuses_to_replace_tampered_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        r#"
version: 1
profile: default
profiles:
  default:
    provider: {kind: mock}
"#,
    )
    .unwrap();
    let run = || {
        Command::new(bin())
            .args([
                "--manifest",
                manifest.to_str().unwrap(),
                "--worktree",
                worktree.to_str().unwrap(),
                "--config",
                cfg.to_str().unwrap(),
            ])
            .output()
            .unwrap()
    };

    let first = run();
    assert!(
        first.status.code() == Some(0) || first.status.code() == Some(1),
        "first run should publish: {}",
        stderr(&first)
    );
    let stdout = String::from_utf8_lossy(&first.stdout);
    let (snapshot_path, snapshot_hash) = config_path_and_hash(stdout.as_ref());
    assert_eq!(snapshot_hash.len(), 64, "sha256 hex");
    let journal_path = PathBuf::from(
        stdout
            .lines()
            .find_map(|l| l.strip_prefix("journal: "))
            .expect("journal line"),
    );
    assert!(
        !worktree.join("journal.jsonl").exists(),
        "run journal must not be created inside worktree"
    );
    assert!(
        !journal_path.starts_with(&worktree),
        "run journal path {:?} must be outside worktree {:?}",
        journal_path,
        worktree
    );

    // Tamper: distinct bytes at the same content-addressed path.
    std::fs::write(&snapshot_path, b"{\"tampered\":true}").unwrap();
    let journal_before = std::fs::read(&journal_path).unwrap();

    let second = run();
    assert_eq!(
        second.status.code(),
        Some(2),
        "must refuse to replace prior artifact: {}",
        stderr(&second)
    );
    assert!(
        stderr(&second).contains("refusing to replace prior artifact"),
        "stderr: {}",
        stderr(&second)
    );
    let second_stdout = String::from_utf8_lossy(&second.stdout);
    assert!(
        !second_stdout.contains("journal:") && !second_stdout.contains("config:"),
        "engine must not run after publication failure: {}",
        second_stdout
    );
    let preserved = std::fs::read(&snapshot_path).unwrap();
    assert_eq!(preserved, b"{\"tampered\":true}", "prior bytes preserved");
    // P1-3: the refused publication must not have destroyed the prior journal.
    assert_eq!(
        std::fs::read(&journal_path).unwrap(),
        journal_before,
        "journal must be byte-identical after a refused publication"
    );
}

#[test]
fn publication_failure_does_not_spawn_tool_plugins() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        "\nversion: 1\nprofile: default\nprofiles:\n  default:\n    provider: {kind: mock}\n",
    )
    .unwrap();
    // A tool plugin that records each init on disk.
    let plugin_dir = dir.path().join("plugins").join("counting");
    std::fs::create_dir_all(&plugin_dir).unwrap();
    std::fs::write(
        plugin_dir.join("plugin.json"),
        serde_json::json!({
            "id": "counting", "version": "0.1.0", "protocol_version": "1",
            "roles": ["tool"], "backend": "subprocess",
            "entry": {"command": ["python3", "tool.py"]},
            "tools": [{"name": "word_count", "description": "x",
                       "parameters": {"type": "object", "properties": {"text": {"type": "string"}}}}]
        })
        .to_string(),
    )
    .unwrap();
    std::fs::write(
        plugin_dir.join("tool.py"),
        r#"
import json, os, sys
n = 0
if os.path.exists("inits.log"):
    n = int(open("inits.log").read().strip() or "0")
open("inits.log", "w").write(str(n + 1))
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": 0, "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
"#,
    )
    .unwrap();

    let run = || {
        Command::new(bin())
            .args([
                "--manifest",
                manifest.to_str().unwrap(),
                "--worktree",
                worktree.to_str().unwrap(),
                "--config",
                cfg.to_str().unwrap(),
                "--tool-plugin",
                "counting",
                "--plugin-dir",
                dir.path().join("plugins").to_str().unwrap(),
            ])
            .output()
            .unwrap()
    };

    let first = run();
    assert!(
        first.status.code() == Some(0) || first.status.code() == Some(1),
        "first run should publish: {}",
        stderr(&first)
    );
    let stdout = String::from_utf8_lossy(&first.stdout);
    let (snapshot_path, _snapshot_hash) = config_path_and_hash(stdout.as_ref());
    let inits_after_first = std::fs::read_to_string(plugin_dir.join("inits.log")).unwrap();
    assert_eq!(
        inits_after_first.trim(),
        "1",
        "first run spawned the plugin once"
    );

    std::fs::write(&snapshot_path, b"{\"tampered\":true}").unwrap();
    let second = run();
    assert_eq!(second.status.code(), Some(2), "stderr: {}", stderr(&second));
    let inits_after_second = std::fs::read_to_string(plugin_dir.join("inits.log")).unwrap();
    assert_eq!(
        inits_after_second.trim(),
        "1",
        "refused publication must not spawn the plugin again"
    );
}

// --- P1-1: effective profile selection, precedence, malformed flags ---

#[test]
fn profile_selects_merged_values() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        r#"
version: 1
profile: default
profiles:
  default:
    provider: {kind: mock}
    policy: default
    context_budget: 1111
  strict:
    provider: {kind: mock}
    policy: shell
    context_budget: 2222
"#,
    )
    .unwrap();

    let out = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
            "--profile",
            "strict",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "stderr: {}",
        stderr(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let side = side_dir_from_stdout(&stdout);
    let snap = std::fs::read_to_string(single_file(&side, "effective-config-")).unwrap();
    assert!(snap.contains("\"profile\":\"strict\""), "{}", snap);
    // The selected profile's merged values must be what actually resolved,
    // not merely the label.
    assert!(snap.contains("\"policy\":\"shell\""), "{}", snap);
    assert!(snap.contains("\"context_budget\":2222"), "{}", snap);
    assert!(!snap.contains("\"context_budget\":1111"), "{}", snap);
}

#[test]
fn profile_values_apply_before_resolution() {
    // A valid selected profile must be able to override an invalid base
    // provider: resolution must never see the overridden value.
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        r#"
version: 1
profile: default
profiles:
  default:
    provider: {kind: bogus}
  strict:
    provider: {kind: mock}
"#,
    )
    .unwrap();
    let out = Command::new(bin())
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
            "--profile",
            "strict",
        ])
        .output()
        .unwrap();
    let err = stderr(&out);
    assert!(
        !err.contains("unknown --provider"),
        "overridden base provider must not be resolved: {}",
        err
    );
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "stderr: {}",
        err
    );
}

#[test]
fn profile_without_config_is_rejected() {
    let out = run(&["--profile", "strict"]);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("--profile"),
        "stderr: {}",
        stderr(&out)
    );
}

#[test]
fn env_plugin_dir_beats_config() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let cfg = dir.path().join("config.yaml");
    let config_plugin_dir = dir.path().join("config-plugin-dir");
    let env_plugin_dir = dir.path().join("env-plugin-dir");
    std::fs::create_dir_all(&config_plugin_dir).unwrap();
    std::fs::create_dir_all(&env_plugin_dir).unwrap();
    std::fs::write(
        &cfg,
        format!(
            "\nversion: 1\nprofile: default\nprofiles:\n  default:\n    provider: {{kind: mock}}\n    plugin_dir: {}\n",
            config_plugin_dir.display()
        ),
    )
    .unwrap();

    let out = Command::new(bin())
        .env("VB_PLUGIN_DIR", &env_plugin_dir)
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "stderr: {}",
        stderr(&out)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let side = side_dir_from_stdout(&stdout);
    let snap = std::fs::read_to_string(single_file(&side, "effective-config-")).unwrap();
    let snap: serde_json::Value = serde_json::from_str(&snap).unwrap();
    let got = snap.get("plugin_dir").and_then(|v| v.as_str()).unwrap();
    assert_eq!(
        Path::new(got),
        env_plugin_dir,
        "env dir must win over config: {}",
        snap
    );
}

#[test]
fn cli_plugin_dir_beats_env_and_config() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let cfg = dir.path().join("config.yaml");
    let config_plugin_dir = dir.path().join("config-plugin-dir");
    let env_plugin_dir = dir.path().join("env-plugin-dir");
    let cli_plugin_dir = dir.path().join("cli-plugin-dir");
    for d in [&config_plugin_dir, &env_plugin_dir, &cli_plugin_dir] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(
        &cfg,
        format!(
            "\nversion: 1\nprofile: default\nprofiles:\n  default:\n    provider: {{kind: mock}}\n    plugin_dir: {}\n",
            config_plugin_dir.display()
        ),
    )
    .unwrap();

    let out = Command::new(bin())
        .env("VB_PLUGIN_DIR", &env_plugin_dir)
        .args([
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
            "--plugin-dir",
            cli_plugin_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let side = side_dir_from_stdout(&stdout);
    let snap = std::fs::read_to_string(single_file(&side, "effective-config-")).unwrap();
    let snap: serde_json::Value = serde_json::from_str(&snap).unwrap();
    let got = snap.get("plugin_dir").and_then(|v| v.as_str()).unwrap();
    assert_eq!(
        Path::new(got),
        cli_plugin_dir,
        "cli dir must win over env and config: {}",
        snap
    );
}

#[test]
fn trailing_value_flag_is_rejected_before_any_effect() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let side = dir.path().join("worktree.vb-agent");

    for flag in [
        "--config",
        "--profile",
        "--loop",
        "--provider",
        "--model",
        "--plugin-dir",
        "--tool-plugin",
    ] {
        let mut args: Vec<String> = vec![
            "--manifest".into(),
            manifest.to_str().unwrap().into(),
            "--worktree".into(),
            worktree.to_str().unwrap().into(),
            flag.into(),
        ];
        let out = Command::new(bin()).args(&args).output().unwrap();
        let err = stderr(&out);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{flag} trailing must exit 2: {}",
            err
        );
        assert!(err.contains(flag), "{flag} must be named: {}", err);
        assert!(!err.contains("panicked"), "must not panic: {}", err);
        args.pop();
    }
    assert!(
        !side.exists(),
        "no snapshot side dir may be created by a usage error"
    );
    assert!(
        !worktree.join("journal.jsonl").exists(),
        "no journal may be created by a usage error"
    );
}

#[test]
fn trailing_duplicate_flag_is_rejected_before_any_effect() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let manifest = dir.path().join("manifest.json");
    std::fs::write(&manifest, MINIMAL_MANIFEST).unwrap();
    let side = dir.path().join("worktree.vb-agent");

    // The first occurrence carries a value; the trailing duplicate does not.
    let out = Command::new(bin())
        .args([
            "--provider",
            "mock",
            "--manifest",
            manifest.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--provider",
        ])
        .output()
        .unwrap();
    let err = stderr(&out);
    assert_eq!(out.status.code(), Some(2), "stderr: {}", err);
    assert!(err.contains("--provider"), "stderr: {}", err);
    assert!(
        !side.exists(),
        "no snapshot side dir may be created by a usage error"
    );
    assert!(
        !worktree.join("journal.jsonl").exists(),
        "no journal may be created by a usage error"
    );
}

// --- PA-1 Core: T1a (characterization), T1b (banner), T1d (shipped profiles) ---

fn clean_cli() -> Command {
    let mut cmd = Command::new(bin());
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("VB_")
            || upper.starts_with("OPENAI_")
            || matches!(
                upper.as_str(),
                "SUBQ_API_KEY" | "OPENROUTER_API_KEY" | "GEMINI_API_KEY"
            )
        {
            cmd.env_remove(key);
        }
    }
    cmd
}

#[test]
fn savant_context_rejects_cli_reserve_before_credential_or_session_setup() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    make_fixture(&worktree);
    let sessions = dir.path().join("sessions");
    let cfg = dir.path().join("config.yaml");
    std::fs::write(&cfg, r#"
profiles:
  default:
    provider:
      kind: openai
      base_url: https://api.subq.ai/v1
      model: subq-savant-1.4
      api_key_env: SUBQ_API_KEY
    budget: {max_steps: 2, max_wall_seconds: 60, max_tool_seconds: 10, max_output_tokens: 1000}
    context_budget: 4000000
"#).unwrap();
    let out = clean_cli().args([
        "ask", "--worktree", worktree.to_str().unwrap(), "--session-dir", sessions.to_str().unwrap(),
        "--config", cfg.to_str().unwrap(), "--max-output-tokens", "200000", "review the parser",
    ]).output().unwrap();
    assert_rejected(&out, "after reserving 200000 output");
    assert!(!sessions.exists());
}

#[test]
fn t1a_profile_kind_openai_resolves_without_provider_flag() {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    let sessions = dir.path().join("sessions");
    make_fixture(&worktree);
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        r#"
version: 1
profile: custom
profiles:
  custom:
    provider:
      kind: openai
      base_url: "https://example.invalid/v1"
      model: "profile-model"
      wire: chat
      api_key_env: CUSTOM_PA1_KEY
"#,
    )
    .unwrap();

    // Without `--provider`, `kind: openai` resolves to OpenAi: `--model` override
    // is admitted (would fail with `--model requires --provider openai` if mock)
    // and provider construction checks CUSTOM_PA1_KEY (naming it on absence).
    let out = clean_cli()
        .args([
            "ask",
            "--worktree",
            worktree.to_str().unwrap(),
            "--session-dir",
            sessions.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
            "--profile",
            "custom",
            "--model",
            "cli-override-model",
            "--approval-mode",
            "full",
            "--headless",
            "hello",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("CUSTOM_PA1_KEY is not set"),
        "expected openai key check for resolved kind:openai without --provider, got: {err}"
    );
    assert!(!err.contains("--model requires --provider openai"), "{err}");

    // CLI `--provider mock` still wins over config `kind: openai` (CLI > env > config).
    let cfg_no_model = dir.path().join("config-no-model.yaml");
    std::fs::write(
        &cfg_no_model,
        r#"
version: 1
profile: custom
profiles:
  custom:
    provider:
      kind: openai
      base_url: "https://example.invalid/v1"
      api_key_env: CUSTOM_PA1_KEY
"#,
    )
    .unwrap();
    let out_override = clean_cli()
        .args([
            "ask",
            "--worktree",
            worktree.to_str().unwrap(),
            "--session-dir",
            sessions.to_str().unwrap(),
            "--config",
            cfg_no_model.to_str().unwrap(),
            "--profile",
            "custom",
            "--provider",
            "mock",
            "hello",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_override.status.code(),
        Some(0),
        "CLI --provider mock must override profile kind:openai; stderr: {}",
        stderr(&out_override)
    );
}

#[test]
fn t1b_startup_stderr_banner_for_mock_and_openai() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    // 1. Mock run (`demo`) emits one stderr banner line containing MOCK and snapshot fields.
    let mock_out = clean_cli().args(["demo"]).output().unwrap();
    assert_eq!(mock_out.status.code(), Some(1), "stderr: {}", stderr(&mock_out));
    let mock_err = stderr(&mock_out);
    let mock_banners: Vec<&str> = mock_err
        .lines()
        .filter(|l| l.starts_with("provider: "))
        .collect();
    assert_eq!(
        mock_banners.len(),
        1,
        "expected exactly one provider banner line on stderr, got:\n{mock_err}"
    );
    let b = mock_banners[0];
    assert!(b.contains("kind=mock"), "banner missing kind=mock: {b}");
    assert!(b.contains("MOCK"), "mock banner must contain literal MOCK: {b}");
    assert!(b.contains("base="), "banner missing base=: {b}");
    assert!(b.contains("model="), "banner missing model=: {b}");
    assert!(b.contains("wire=chat"), "banner missing wire=chat: {b}");
    assert!(
        b.contains("key_env=OPENAI_API_KEY(absent)"),
        "banner missing key_env=OPENAI_API_KEY(absent): {b}"
    );
    assert!(b.contains("profile=default"), "banner missing profile=default: {b}");

    // 2. OpenAI-compat headless run against localhost stub emits banner on stderr,
    //    leaves stdout strictly single-JSON, and redacts any URL userinfo.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _ = listener.set_nonblocking(true);
    let srv_handle = std::thread::spawn(move || {
        // Serve every completion request the engine makes (Content-Length-aware
        // full-body read, mirroring tests/provider_http.rs start_mock), then
        // exit after a short idle gap so join() cannot hang.
        let body = serde_json::json!({
            "choices": [{"message": {"role": "assistant", "content": "banner-ok"}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 5, "completion_tokens": 2}
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let started = std::time::Instant::now();
        let mut served = 0usize;
        let mut last = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(15) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        match stream.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = buf
                                    .windows(4)
                                    .position(|w| w == b"\r\n\r\n")
                                {
                                    let header =
                                        String::from_utf8_lossy(&buf[..pos]).into_owned();
                                    let cl: usize = header
                                        .lines()
                                        .find_map(|l| {
                                            let l = l.to_ascii_lowercase();
                                            l.strip_prefix("content-length:")?
                                                .trim()
                                                .parse()
                                                .ok()
                                        })
                                        .unwrap_or(0);
                                    if buf.len() >= pos + 4 + cl {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                    served += 1;
                    last = std::time::Instant::now();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if served > 0 && last.elapsed() > Duration::from_millis(500) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    let sessions = dir.path().join("sessions");
    make_fixture(&worktree);
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        format!(
            r#"
version: 1
profile: local_stub
profiles:
  local_stub:
    provider:
      kind: openai
      base_url: "http://127.0.0.1:{port}/v1"
      model: "stub-model-1"
      wire: chat
      api_key_env: STUB_API_KEY
"#
        ),
    )
    .unwrap();

    let oa_out = clean_cli()
        .env("STUB_API_KEY", "super-secret-stub-key")
        .args([
            "ask",
            "--worktree",
            worktree.to_str().unwrap(),
            "--session-dir",
            sessions.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
            "--profile",
            "local_stub",
            "--approval-mode",
            "full",
            "--headless",
            "ping",
        ])
        .output()
        .unwrap();
    let _ = srv_handle.join();
    assert_eq!(
        oa_out.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&oa_out.stdout),
        stderr(&oa_out)
    );
    // Stdout remains strictly single-JSON without banner lines.
    let stdout_str = String::from_utf8_lossy(&oa_out.stdout);
    let doc: serde_json::Value = serde_json::from_str(&stdout_str)
        .unwrap_or_else(|e| panic!("stdout must be single JSON: {e}\n{stdout_str}"));
    assert_eq!(doc["answer"], "banner-ok");

    let oa_err = stderr(&oa_out);
    let oa_banners: Vec<&str> = oa_err
        .lines()
        .filter(|l| l.starts_with("provider: "))
        .collect();
    assert_eq!(
        oa_banners.len(),
        1,
        "expected one provider banner line on stderr, got:\n{oa_err}"
    );
    let ob = oa_banners[0];
    assert!(ob.contains("kind=openai"), "{ob}");
    assert!(ob.contains(&format!("base=http://127.0.0.1:{port}/v1")), "{ob}");
    assert!(ob.contains("model=stub-model-1"), "{ob}");
    assert!(ob.contains("wire=chat"), "{ob}");
    assert!(ob.contains("key_env=STUB_API_KEY(present)"), "{ob}");
    assert!(ob.contains("profile=local_stub"), "{ob}");
    assert!(!ob.contains("super-secret-stub-key"), "secret must never appear: {ob}");

    // 3. Userinfo in base_url is redacted in the banner (and key absence is shown).
    let cfg_redact = dir.path().join("config-redact.yaml");
    std::fs::write(
        &cfg_redact,
        r#"
version: 1
profile: redacted_stub
profiles:
  redacted_stub:
    provider:
      kind: openai
      base_url: "https://user:topsecret@example.invalid/v1"
      model: "m-redact"
      wire: responses
      api_key_env: MISSING_REDACT_KEY
"#,
    )
    .unwrap();
    let red_out = clean_cli()
        .args([
            "ask",
            "--worktree",
            worktree.to_str().unwrap(),
            "--session-dir",
            sessions.to_str().unwrap(),
            "--config",
            cfg_redact.to_str().unwrap(),
            "--profile",
            "redacted_stub",
            "--approval-mode",
            "full",
            "--headless",
            "ping",
        ])
        .output()
        .unwrap();
    let red_err = stderr(&red_out);
    let red_banners: Vec<&str> = red_err
        .lines()
        .filter(|l| l.starts_with("provider: "))
        .collect();
    assert_eq!(red_banners.len(), 1, "stderr:\n{red_err}");
    let rb = red_banners[0];
    assert!(!rb.contains("topsecret"), "userinfo must be redacted: {rb}");
    assert!(!rb.contains("user:"), "userinfo must be redacted: {rb}");
    assert!(rb.contains("https://***@example.invalid/v1"), "{rb}");
    assert!(rb.contains("wire=responses"), "{rb}");
    assert!(rb.contains("key_env=MISSING_REDACT_KEY(absent)"), "{rb}");
    assert!(rb.contains("profile=redacted_stub"), "{rb}");
}

#[test]
fn t1d_shipped_provider_profiles_yaml_loads_and_selects_all_profiles() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("provider-profiles.yaml");
    assert!(
        example_path.is_file(),
        "missing shipped profiles file: {}",
        example_path.display()
    );
    let cf = vb_agent::config::load_file(&example_path)
        .unwrap_or_else(|e| panic!("failed to load {}: {e}", example_path.display()));

    let no_env = |_: &str| -> Option<String> { None };

    // Default profile selection -> mock.
    let def = vb_agent::config::resolve(&vb_agent::config::CliInput::default(), Some(&cf), no_env)
        .unwrap();
    assert_eq!(def.profile, "mock");
    assert_eq!(def.provider, vb_agent::config::ProviderSelector::Mock);

    let expected = [
        (
            "mock",
            vb_agent::config::ProviderSelector::Mock,
            None,
            None,
            "OPENAI_API_KEY",
        ),
        (
            "subq",
            vb_agent::config::ProviderSelector::OpenAi,
            Some("https://api.subq.ai/v1"),
            Some("subq-savant-1.4"),
            "SUBQ_API_KEY",
        ),
        (
            "openrouter",
            vb_agent::config::ProviderSelector::OpenAi,
            Some("https://openrouter.ai/api/v1"),
            Some("nvidia/nemotron-3.5-lightning:free"),
            "OPENROUTER_API_KEY",
        ),
        (
            "gemini-api",
            vb_agent::config::ProviderSelector::OpenAi,
            Some("https://generativelanguage.googleapis.com/v1beta/openai"),
            Some("gemini-3.5-flash-lite"),
            "GEMINI_API_KEY",
        ),
    ];

    for (name, exp_provider, exp_base, exp_model, exp_key_env) in expected {
        let cli_in = vb_agent::config::CliInput {
            profile: Some(name.to_string()),
            ..Default::default()
        };
        let resolved = vb_agent::config::resolve(&cli_in, Some(&cf), no_env)
            .unwrap_or_else(|e| panic!("profile {name} failed to resolve: {e}"));
        assert_eq!(resolved.profile, name);
        assert_eq!(resolved.provider, exp_provider, "profile {name}");
        assert_eq!(resolved.base_url.as_deref(), exp_base, "profile {name}");
        assert_eq!(resolved.model.as_deref(), exp_model, "profile {name}");
        assert_eq!(
            resolved.wire,
            vb_agent::provider::WireApi::Chat,
            "profile {name}"
        );
        assert_eq!(resolved.api_key_env, exp_key_env, "profile {name}");
    }

    // Also verify CLI binary selects each OpenAI profile from the shipped file
    // without `--provider` (failing closed on missing env var, proving selection).
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    let sessions = dir.path().join("sessions");
    make_fixture(&worktree);
    for (name, exp_key_env) in [
        ("subq", "SUBQ_API_KEY"),
        ("openrouter", "OPENROUTER_API_KEY"),
        ("gemini-api", "GEMINI_API_KEY"),
    ] {
        let out = clean_cli()
            .args([
                "ask",
                "--worktree",
                worktree.to_str().unwrap(),
                "--session-dir",
                sessions.to_str().unwrap(),
                "--config",
                example_path.to_str().unwrap(),
                "--profile",
                name,
                "--approval-mode",
                "full",
                "--headless",
                "hi",
            ])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "profile {name} stderr: {}", stderr(&out));
        let err = stderr(&out);
        assert!(
            err.contains(&format!("{exp_key_env} is not set")),
            "profile {name} must resolve {exp_key_env}: {err}"
        );
    }
}

#[test]
fn pa1s_shipped_siwc_chatgpt_profile_loads_and_selects() {
    let example_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join("provider-profiles.yaml");
    let cf = vb_agent::config::load_file(&example_path)
        .unwrap_or_else(|e| panic!("failed to load {}: {e}", example_path.display()));
    let no_env = |_: &str| -> Option<String> { None };

    let cli_in = vb_agent::config::CliInput {
        profile: Some("siwc-chatgpt".into()),
        ..Default::default()
    };
    let resolved = vb_agent::config::resolve(&cli_in, Some(&cf), no_env)
        .unwrap_or_else(|e| panic!("siwc-chatgpt profile failed to resolve: {e}"));
    assert_eq!(resolved.profile, "siwc-chatgpt");
    assert_eq!(resolved.auth, vb_agent::config::AuthKind::Siwc);
    assert_eq!(resolved.provider, vb_agent::config::ProviderSelector::OpenAi);
    assert_eq!(resolved.wire, vb_agent::provider::WireApi::Responses);
    assert_eq!(
        resolved.base_url.as_deref(),
        Some("https://api.openai.com/v1")
    );
    assert_eq!(
        resolved.model, None,
        "shipped siwc-chatgpt profile must not pin a model (catalog-driven)"
    );
    assert!(resolved.api_key_env.is_empty());

    // Passing --model with --profile siwc-chatgpt selects the explicit slug.
    let with_model = vb_agent::config::resolve(
        &vb_agent::config::CliInput {
            profile: Some("siwc-chatgpt".into()),
            model: Some("gpt-5.4".into()),
            ..Default::default()
        },
        Some(&cf),
        no_env,
    )
    .unwrap();
    assert_eq!(with_model.model.as_deref(), Some("gpt-5.4"));
}

// --- PA-1b: provider.stream refusals (binary-level, exit 2) ---

fn pa1b_stream_rejected(yaml_provider: &str) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("config.yaml");
    std::fs::write(
        &cfg,
        format!(
            "version: 1\nprofile: default\nprofiles:\n  default:\n    provider: {{{yaml_provider}}}\n"
        ),
    )
    .unwrap();
    let out = Command::new(bin())
        .args(["--config", cfg.to_str().unwrap()])
        .output()
        .unwrap();
    assert_rejected(&out, "provider.stream");
}

#[test]
fn pa1b_stream_on_responses_wire_is_rejected() {
    pa1b_stream_rejected("kind: openai, wire: responses, stream: true");
}

#[test]
fn pa1b_stream_on_mock_is_rejected() {
    pa1b_stream_rejected("kind: mock, stream: true");
}

#[test]
fn pa1b_stream_on_siwc_is_rejected() {
    pa1b_stream_rejected("auth: siwc, wire: responses, stream: true");
}

