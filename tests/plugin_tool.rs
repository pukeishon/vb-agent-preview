//! End-to-end: `tool`-role plugins through the binary. The demo model never
//! calls `word_count`, so this pins registration/shutdown/journaling and the
//! startup-refusal path; actual execution is covered by runtime unit tests.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde_json::json;

mod common;

fn bin() -> PathBuf {
    common::vb_agent_bin()
}

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

#[test]
fn demo_with_tool_plugin_journals_registration_and_shutdown() {
    let out = Command::new(bin())
        .arg("demo")
        .arg("--tool-plugin")
        .arg("poc-tool-wordcount")
        .arg("--plugin-dir")
        .arg(plugins_dir())
        .output()
        .expect("run binary");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let journal_path = stdout
        .lines()
        .find_map(|l| l.strip_prefix("journal: "))
        .expect("journal line in stdout");
    let text = std::fs::read_to_string(journal_path).expect("read journal");
    assert!(
        text.contains("\"plugin_spawned\"") && text.contains("poc-tool-wordcount"),
        "plugin_spawned in journal"
    );
    assert!(text.contains("\"role\":\"tool\""), "tool role recorded");
    assert!(text.contains("\"word_count\""), "declared tool recorded");
    assert!(text.contains("manifest_sha256"), "identity recorded");
    assert!(text.contains("\"plugin_end\""), "plugin_end recorded");
    assert!(text.contains("host_shutdown"), "clean shutdown reason");
}

#[test]
fn unknown_tool_plugin_exits_2() {
    let out = Command::new(bin())
        .arg("demo")
        .arg("--tool-plugin")
        .arg("no-such-plugin-xyz")
        .arg("--plugin-dir")
        .arg(plugins_dir())
        .output()
        .expect("run binary");
    assert_eq!(
        out.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("tool plugin startup refused"),
        "refusal message"
    );
}

#[test]
fn no_tool_plugin_is_default_safe() {
    // Regression: without --tool-plugin the demo path still runs.
    let out = Command::new(bin())
        .arg("demo")
        .output()
        .expect("run binary");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(1),
        "demo should run to INCOMPLETE: {err}"
    );
    assert!(
        !err.starts_with("error:"),
        "must not be a config error: {err}"
    );
}

fn run_envdump_plugin(envs: &[(&str, &str)]) -> serde_json::Map<String, serde_json::Value> {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("envdump");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        serde_json::to_string_pretty(&json!({
            "id": "envdump", "version": "0.1.0", "protocol_version": "1",
            "roles": ["tool"], "backend": "subprocess",
            "entry": {"command": ["python3", "tool.py"]},
            "tools": [{"name": "word_count", "description": "x",
                       "parameters": {"type": "object", "properties": {"text": {"type": "string"}}}}]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("tool.py"),
        r#"
import json, os, sys
init = json.loads(sys.stdin.readline())
with open("env.json", "w") as f:
    json.dump(dict(os.environ), f)
sys.stdout.write(json.dumps({"id": 0, "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
"#,
    )
    .unwrap();
    let cfg = d.path().join("config.yaml");
    fs::write(
        &cfg,
        "\nversion: 1\nprofile: default\nprofiles:\n  default:\n    provider: {kind: mock, api_key_env: VB_AUTH}\n",
    )
    .unwrap();

    let mut cmd = Command::new(bin());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .args([
            "demo",
            "--tool-plugin",
            "envdump",
            "--plugin-dir",
            dir.to_str().unwrap(),
            "--config",
            cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.code().is_some(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let env: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("env.json")).expect("env dump")).unwrap();
    env.as_object().unwrap().clone()
}

#[test]
fn configured_credential_env_is_not_forwarded_to_plugins() {
    // Exact case: valid on every platform.
    let vars = run_envdump_plugin(&[
        ("VB_AUTH", "super-secret-value"),
        ("OPENAI_API_KEY", "other-secret-value"),
    ]);
    assert!(
        !vars.contains_key("VB_AUTH"),
        "configured credential env leaked to plugin: {:?}",
        vars.keys().collect::<Vec<_>>()
    );
    assert!(
        !vars.contains_key("OPENAI_API_KEY"),
        "heuristic-stripped credential leaked to plugin"
    );
}

#[cfg(windows)]
#[test]
fn credential_env_is_stripped_case_insensitively_on_windows() {
    // Windows env names are case-insensitive, so the configured `VB_AUTH` must
    // also strip `vb_auth`. On Unix those are distinct names and `vb_auth` is
    // not the configured credential.
    let vars = run_envdump_plugin(&[
        ("vb_auth", "super-secret-value"),
        ("OPENAI_API_KEY", "other-secret-value"),
    ]);
    assert!(
        !vars.contains_key("vb_auth") && !vars.contains_key("VB_AUTH"),
        "credential env leaked case-insensitively: {:?}",
        vars.keys().collect::<Vec<_>>()
    );
    assert!(
        !vars.contains_key("OPENAI_API_KEY"),
        "heuristic-stripped credential leaked to plugin"
    );
}
