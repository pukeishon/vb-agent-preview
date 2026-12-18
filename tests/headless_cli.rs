use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;

const BROKEN_LIB: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n";

fn cli() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy().to_ascii_uppercase();
        if name.starts_with("VB_") || name.starts_with("OPENAI_") {
            cmd.env_remove(key);
        }
    }
    cmd
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn run_with_stdin(mut cmd: Command, input: Option<Vec<u8>>) -> Output {
    cmd.stdin(if input.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn vb-agent");
    let writer = input.map(|bytes| {
        let mut stdin = child.stdin.take().expect("piped stdin");
        thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
            let _ = stdin.flush();
            drop(stdin);
        })
    });
    let out = child.wait_with_output().expect("wait vb-agent");
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    out
}

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {}", stderr_str(&out));
}

fn fixture(repo: &Path) {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), BROKEN_LIB).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"headless-cli-fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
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

fn python_executable() -> String {
    for candidate in ["python", "python3"] {
        if let Ok(out) = Command::new(candidate)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
        {
            if out.status.success() {
                let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !path.is_empty() {
                    return path;
                }
            }
        }
    }
    panic!("python interpreter required for fixture verifier");
}

/// Write a disposable subprocess loop plugin that records every invocation
/// (file-backed hit counter + captured session messages JSONL) and completes
/// via `llm.complete` + `finish.general` (General) or `finish.try_complete` (Execute).
/// Works 100% offline inside sandboxes without TCP loopback.
struct RecordingLoopPlugin {
    plugin_dir: PathBuf,
    plugin_id: String,
    hits_file: PathBuf,
    log_file: PathBuf,
}

impl RecordingLoopPlugin {
    fn create(root: &Path, id: &str) -> Self {
        let plugin_dir = root.join("plugins");
        let dir = plugin_dir.join(id);
        fs::create_dir_all(&dir).unwrap();
        let hits_file = root.join(format!("{id}-hits.txt"));
        let log_file = root.join(format!("{id}-log.jsonl"));
        let py = python_executable();

        let script = format!(
            r#"import json, pathlib, sys
hits_path = pathlib.Path(r"{hits}")
log_path = pathlib.Path(r"{log}")
count = int(hits_path.read_text().strip()) if hits_path.exists() else 0
hits_path.write_text(str(count + 1))

_next = [1]
def send(o):
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()

def call(method, params=None):
    rid = _next[0]; _next[0] += 1
    send({{"id": rid, "method": method, "params": params or {{}}}})
    resp = json.loads(sys.stdin.readline())
    if not resp.get("ok"):
        raise SystemExit("host error " + str(resp.get("error")))
    return resp.get("result", {{}})

init = json.loads(sys.stdin.readline())
send({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}})

intent = init["params"].get("intent", "execute")
msgs = call("session.messages.get", {{}})
with log_path.open("a", encoding="utf-8") as f:
    f.write(json.dumps({{"intent": intent, "messages": msgs}}) + "\n")

for _ in range(4):
    r = call("llm.complete", {{}})
    call("session.messages.append_assistant", {{}})
    tcs = r.get("tool_calls", [])
    if tcs:
        for tc in tcs:
            call("tools.execute", tc)
        continue
    if intent == "general":
        call("finish.general", {{}})
    else:
        call("finish.try_complete", {{}})
    break
call("loop.done")
"#,
            hits = hits_file.display(),
            log = log_file.display(),
        );
        fs::write(dir.join("loop.py"), script).unwrap();
        let manifest = serde_json::json!({
            "id": id,
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["loop"],
            "backend": "subprocess",
            "entry": {"command": [py, "loop.py"]},
        });
        fs::write(
            dir.join("plugin.json"),
            serde_json::to_string_pretty(&manifest).unwrap(),
        )
        .unwrap();

        Self {
            plugin_dir,
            plugin_id: id.to_string(),
            hits_file,
            log_file,
        }
    }

    fn hits(&self) -> usize {
        fs::read_to_string(&self.hits_file)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0)
    }

    fn reset_hits(&self) {
        let _ = fs::remove_file(&self.hits_file);
    }

    fn recorded_entries(&self) -> Vec<serde_json::Value> {
        let text = fs::read_to_string(&self.log_file).unwrap_or_default();
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    fn loop_arg(&self) -> String {
        format!("plugin:{}", self.plugin_id)
    }
}

fn assert_rejected(out: &Output, reason: &str) {
    assert_eq!(
        out.status.code(),
        Some(2),
        "expected exit 2, got {:?}\nstdout={}\nstderr={}",
        out.status.code(),
        stdout_str(out),
        stderr_str(out)
    );
    assert!(
        out.stdout.is_empty(),
        "expected empty stdout on exit 2, got: {}",
        stdout_str(out)
    );
    assert!(
        stderr_str(out).contains(reason),
        "expected stderr to contain {reason:?}, got: {}",
        stderr_str(out)
    );
    assert!(
        !stderr_str(out).contains("vb-agent-run:"),
        "expected no vb-agent-run identity line on exit 2, got: {}",
        stderr_str(out)
    );
}

fn parse_single_json_stdout(out: &Output) -> serde_json::Value {
    let text = stdout_str(out);
    serde_json::from_str::<serde_json::Value>(&text).unwrap_or_else(|e| {
        panic!(
            "stdout must parse as exactly one JSON document: {e}\nstdout:\n{text}\nstderr:\n{}",
            stderr_str(out)
        )
    })
}

fn parse_identity(out: &Output) -> serde_json::Value {
    let err = stderr_str(out);
    let line = err
        .lines()
        .find_map(|l| l.strip_prefix("vb-agent-run: "))
        .unwrap_or_else(|| panic!("missing vb-agent-run identity line in stderr:\n{err}"));
    serde_json::from_str(line).unwrap_or_else(|e| panic!("invalid identity JSON {line}: {e}"))
}

fn load_snapshot(repo: &Path, identity: &serde_json::Value) -> serde_json::Value {
    let hash = identity["effective_config_sha256"].as_str().unwrap();
    let side = vb_agent::journal::side_dir_for_worktree(repo).unwrap();
    let bytes = fs::read(side.join(format!("effective-config-{hash}.json"))).unwrap();
    assert_eq!(vb_agent::types::sha256_hex(&bytes), hash);
    serde_json::from_slice(&bytes).unwrap()
}

/// Criterion §6.1: Ask happy path under --headless --prompt-stdin (+ orthogonal --prompt-stdin without --headless).
#[test]
fn headless_ask_stdin_happy_path() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);
    let recorder = RecordingLoopPlugin::create(tmp.path(), "rec-ask");

    let mut cmd = cli();
    cmd.args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        &recorder.loop_arg(),
        "--plugin-dir",
        recorder.plugin_dir.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--prompt-stdin",
    ]);
    let out = run_with_stdin(cmd, Some(b"Summarize this fixture\n".to_vec()));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );
    assert_eq!(recorder.hits(), 1);
    let doc = parse_single_json_stdout(&out);
    assert_eq!(doc["schema_version"], "1");
    assert_eq!(doc["intent"], "general");
    assert_eq!(doc["termination"], "answered");
    assert_eq!(doc["delivered"], true);
    assert_eq!(doc["cancelled"], false);
    assert_eq!(doc["answer"], "fixed add; verification should pass");
    assert!(doc.get("verdict").is_none());
    assert!(
        !stdout_str(&out).contains("COMPLETE"),
        "General stdout must never contain COMPLETE"
    );

    let id = parse_identity(&out);
    assert_eq!(id["schema_version"], "1");
    assert_eq!(id["intent"], "general");
    assert_eq!(id["headless"], true);
    assert!(id["session_id"].as_str().is_some_and(|s| !s.is_empty()));

    let entries = recorder.recorded_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["intent"], "general");
    assert!(entries[0]["messages"]
        .to_string()
        .contains("Summarize this fixture"));

    // Orthogonal check: --prompt-stdin works without --headless (keeps raw answer + JSON, no headless marker).
    let mut cmd2 = cli();
    cmd2.args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--prompt-stdin",
    ]);
    let out2 = run_with_stdin(cmd2, Some(b"Plain stdin prompt".to_vec()));
    assert_eq!(out2.status.code(), Some(0), "stderr={}", stderr_str(&out2));
    let raw_out = stdout_str(&out2);
    assert!(
        raw_out.starts_with("fixed add; verification should pass\n{"),
        "non-headless ask without --json should emit raw answer before JSON:\n{raw_out}"
    );
    let id2 = parse_identity(&out2);
    assert!(
        id2.get("headless").is_none(),
        "non-headless identity must not include headless key: {id2}"
    );
}

/// Criterion §6.2: Run happy path under --headless --prompt-stdin (Complete -> 0, non-Complete -> 1, --json alone).
#[test]
fn headless_run_stdin_happy_path_and_non_complete() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);
    let py = python_executable();
    let check_fixed = "import sys; sys.exit(0 if 'a + b' in open('src/lib.rs').read() else 1)";

    // Part A: Headless Run with --prompt-stdin completing to COMPLETE -> exit 0, single JSON receipt.
    let mut cmd = cli();
    cmd.args([
        "run",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--approval-mode",
        "full",
        "--headless",
        "--prompt-stdin",
        "--scope",
        "src",
        "--verify",
        "--",
        &py,
        "-c",
        check_fixed,
    ]);
    let out = run_with_stdin(cmd, Some(b"Fix add in src/lib.rs".to_vec()));
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        stdout_str(&out),
        stderr_str(&out)
    );
    let receipt = parse_single_json_stdout(&out);
    assert_eq!(receipt["verdict"], "COMPLETE");
    let id = parse_identity(&out);
    assert_eq!(id["headless"], true);
    assert!(id["session_id"].as_str().is_some_and(|s| !s.is_empty()));

    // Verify resolved manifest actually captured the stdin goal text.
    let manifest_hash = id["resolved_manifest_sha256"].as_str().unwrap();
    let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
    let manifest_doc: serde_json::Value =
        serde_json::from_slice(&fs::read(side.join(format!("resolved-manifest-{manifest_hash}.json"))).unwrap())
            .unwrap();
    assert_eq!(manifest_doc["goal"], "Fix add in src/lib.rs");

    // Part B: Run --json (without --headless) also emits a single JSON receipt and omits headless marker.
    let repo_b = tmp.path().join("repo_b");
    fixture(&repo_b);
    let mut cmd_b = cli();
    cmd_b.args([
        "run",
        "--worktree",
        repo_b.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--approval-mode",
        "full",
        "--json",
        "--prompt-stdin",
        "--scope",
        "src",
        "--verify",
        "--",
        &py,
        "-c",
        check_fixed,
    ]);
    let out_b = run_with_stdin(cmd_b, Some(b"Fix add via --json".to_vec()));
    assert_eq!(out_b.status.code(), Some(0), "stderr={}", stderr_str(&out_b));
    let receipt_b = parse_single_json_stdout(&out_b);
    assert_eq!(receipt_b["verdict"], "COMPLETE");
    let id_b = parse_identity(&out_b);
    assert!(id_b.get("headless").is_none());

    // Part C: Non-Complete completion under --headless -> exit 1, still single JSON receipt.
    let repo_c = tmp.path().join("repo_c");
    fixture(&repo_c);
    let mut cmd_c = cli();
    cmd_c.args([
        "run",
        "--worktree",
        repo_c.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--allow-mock",
        "--prompt-stdin",
        "--max-steps",
        "1",
        "--verify",
        "--",
        &py,
        "-c",
        "import sys; sys.exit(1)",
    ]);
    let out_c = run_with_stdin(cmd_c, Some(b"Try to fix".to_vec()));
    assert_eq!(
        out_c.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        stdout_str(&out_c),
        stderr_str(&out_c)
    );
    let receipt_c = parse_single_json_stdout(&out_c);
    assert_eq!(receipt_c["verdict"], "INCOMPLETE");
    let id_c = parse_identity(&out_c);
    assert_eq!(id_c["headless"], true);
}

/// Design §4.3 & §4.7: Startup/prepare refusal paths preserve Run exit-2 vs General exit-1 asymmetry
/// and emit a single JSON document (no trailing human lines) under --headless / --json.
#[test]
fn headless_run_and_general_startup_refusal_preserve_asymmetry_and_json_singularity() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    let empty_plugins = tmp.path().join("empty_plugins");
    fs::create_dir_all(&empty_plugins).unwrap();
    fixture(&repo);
    let py = python_executable();

    // Run startup refusal under --headless -> exit 2, single JSON receipt (no human lines), headless:true.
    let mut run_cmd = cli();
    run_cmd.args([
        "run",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--allow-mock",
        "--plugin-dir",
        empty_plugins.to_str().unwrap(),
        "--tool-plugin",
        "missing-tool-plugin",
        "--goal",
        "startup refusal test",
        "--verify",
        "--",
        &py,
        "-c",
        "import sys; sys.exit(1)",
    ]);
    let run_out = run_with_stdin(run_cmd, None);
    assert_eq!(
        run_out.status.code(),
        Some(2),
        "Run startup refusal must preserve exit 2; stdout={}\nstderr={}",
        stdout_str(&run_out),
        stderr_str(&run_out)
    );
    let receipt = parse_single_json_stdout(&run_out);
    assert_eq!(receipt["verdict"], "INCOMPLETE");
    assert_eq!(parse_identity(&run_out)["headless"], true);

    // Run startup refusal under --json (without --headless) -> exit 2, single JSON receipt, no headless key.
    let mut run_json_cmd = cli();
    run_json_cmd.args([
        "run",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--json",
        "--plugin-dir",
        empty_plugins.to_str().unwrap(),
        "--tool-plugin",
        "missing-tool-plugin",
        "--goal",
        "startup refusal json test",
        "--verify",
        "--",
        &py,
        "-c",
        "import sys; sys.exit(1)",
    ]);
    let run_json_out = run_with_stdin(run_json_cmd, None);
    assert_eq!(run_json_out.status.code(), Some(2));
    let _ = parse_single_json_stdout(&run_json_out);
    assert!(parse_identity(&run_json_out).get("headless").is_none());

    // General prepare-time refusal under --headless (e.g., over context budget) -> exit 1,
    // single JSON GeneralOutcome, headless:true.
    fs::write(tmp.path().join("SOUL.md"), "Concise operator instruction.\n").unwrap();
    let cfg = tmp.path().join("profile.yaml");
    fs::write(
        &cfg,
        "profiles:\n  default:\n    prompt:\n      system_file: SOUL.md\n",
    )
    .unwrap();
    let mut ask_cmd = cli();
    ask_cmd.env("VB_CONTEXT_BUDGET", "1").args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--approval-mode",
        "full",
        "--headless",
        "refused by prepare budget gate",
    ]);
    let ask_out = run_with_stdin(ask_cmd, None);
    assert_eq!(
        ask_out.status.code(),
        Some(1),
        "General constructed refusal outcome must preserve exit 1; stdout={}\nstderr={}",
        stdout_str(&ask_out),
        stderr_str(&ask_out)
    );
    let outcome = parse_single_json_stdout(&ask_out);
    assert_eq!(outcome["termination"], "refused");
    assert_eq!(outcome["delivered"], false);
    let ask_id = parse_identity(&ask_out);
    assert_eq!(ask_id["intent"], "general");
    assert_eq!(ask_id["headless"], true);
}

/// Criterion §6.3 + §4.1/4.2/4.4: Pre-run refusal set (exit 2, empty stdout, no identity, zero provider/loop calls)
/// paired with a matched positive control on the exact same fixture + recording loop plugin.
#[test]
fn headless_prerun_refusal_set_zero_provider_calls() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);
    let py = python_executable();
    let recorder = RecordingLoopPlugin::create(tmp.path(), "rec-refuse");

    let ask_manifest = tmp.path().join("ask-manifest.json");
    fs::write(
        &ask_manifest,
        serde_json::json!({
            "task_id": "ask-m",
            "goal": "from manifest",
            "scope_paths": [],
            "verification": serde_json::Value::Null,
            "max_budget": {"max_steps": 2, "max_wall_seconds": 30, "max_tool_seconds": 10, "max_output_tokens": 1000}
        })
        .to_string(),
    )
    .unwrap();

    let run_manifest = tmp.path().join("run-manifest.json");
    fs::write(
        &run_manifest,
        serde_json::json!({
            "task_id": "run-m",
            "goal": "from run manifest",
            "scope_paths": ["src"],
            "test_command": [&py, "-c", "import sys; sys.exit(1)"],
            "verification": {
                "steps": [{"id": "v", "command": [&py, "-c", "import sys; sys.exit(1)"], "expect": "exit_0", "discriminating": true}],
                "baseline_capture": ["v"],
                "all_must_pass": true,
                "at_least_one_discriminating_improves": true
            },
            "max_budget": {"max_steps": 2, "max_wall_seconds": 30, "max_tool_seconds": 10, "max_output_tokens": 1000}
        })
        .to_string(),
    )
    .unwrap();

    let ask_profile = tmp.path().join("ask-profile.yaml");
    fs::write(&ask_profile, "profiles:\n  default:\n    policy: ask\n").unwrap();

    // Matched positive control: reaches terminal answered state on the same fixture & plugin.
    let mut control = cli();
    control.args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        &recorder.loop_arg(),
        "--plugin-dir",
        recorder.plugin_dir.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--prompt-stdin",
    ]);
    let control_out = run_with_stdin(control, Some(b"control prompt".to_vec()));
    assert_eq!(
        control_out.status.code(),
        Some(0),
        "positive control must succeed: {}",
        stderr_str(&control_out)
    );
    assert_eq!(recorder.hits(), 1);
    recorder.reset_hits();

    // Fresh clean repo for zero-side-effect refusal checks.
    let clean_repo = tmp.path().join("clean_repo");
    fixture(&clean_repo);
    let wt = clean_repo.to_str().unwrap();
    let sdir = sessions.to_str().unwrap();
    let pdir = recorder.plugin_dir.to_str().unwrap();
    let loop_arg = recorder.loop_arg();
    let am = ask_manifest.to_str().unwrap();
    let rm = run_manifest.to_str().unwrap();
    let ap = ask_profile.to_str().unwrap();

    let check = |label: &str, args: &[&str], extra_env: &[(&str, &str)], stdin: Option<Vec<u8>>, needle: &str| {
        let mut cmd = cli();
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.args(args);
        let out = run_with_stdin(cmd, stdin);
        assert_eq!(
            out.status.code(),
            Some(2),
            "[{label}] expected exit 2, got {:?}\nstdout={}\nstderr={}",
            out.status.code(),
            stdout_str(&out),
            stderr_str(&out)
        );
        assert!(out.stdout.is_empty(), "[{label}] stdout must be empty");
        assert!(
            !stderr_str(&out).contains("vb-agent-run:"),
            "[{label}] must not emit identity line"
        );
        assert!(
            stderr_str(&out).contains(needle),
            "[{label}] stderr missing {needle:?}: {}",
            stderr_str(&out)
        );
        assert_eq!(recorder.hits(), 0, "[{label}] must make zero loop/provider calls");
        assert!(
            !tmp.path().join("clean_repo.vb-agent").exists(),
            "[{label}] must not publish snapshot/sidecar"
        );
    };

    // Prompt-source conflicts on ask.
    check(
        "ask stdin+goal",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin", "--goal", "dup"],
        &[],
        Some(b"from stdin".to_vec()),
        "--prompt-stdin",
    );
    check(
        "ask stdin+positional",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin", "positional"],
        &[],
        Some(b"from stdin".to_vec()),
        "--prompt-stdin",
    );
    check(
        "ask stdin+manifest",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin", "--manifest", am],
        &[],
        Some(b"from stdin".to_vec()),
        "--manifest",
    );

    // Prompt-source conflicts on run.
    check(
        "run stdin+goal",
        &["run", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin", "--goal", "dup", "--verify", "--", &py, "-c", "pass"],
        &[],
        Some(b"from stdin".to_vec()),
        "--prompt-stdin",
    );
    check(
        "run stdin+manifest",
        &["run", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin", "--manifest", rm, "--authorize-verification", "yes"],
        &[],
        Some(b"from stdin".to_vec()),
        "--manifest",
    );

    // Empty and whitespace stdin on ask and run.
    check(
        "ask empty stdin",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--allow-mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin"],
        &[],
        Some(Vec::new()),
        "missing",
    );
    check(
        "ask whitespace stdin",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--allow-mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin"],
        &[],
        Some(b"   \r\n\t  ".to_vec()),
        "missing",
    );
    check(
        "run empty stdin",
        &["run", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--allow-mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin", "--verify", "--", &py, "-c", "pass"],
        &[],
        Some(Vec::new()),
        "missing",
    );

    // Invalid UTF-8 stdin (never echoes bytes).
    check(
        "invalid utf8 stdin",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--allow-mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin"],
        &[],
        Some(vec![0xff, 0xfe, 0x80, b'S', b'E', b'C', b'R', b'E', b'T']),
        "UTF-8",
    );

    // Oversize stdin (> 16 MiB: 16 MiB + 1 byte).
    let oversize = vec![b'a'; 16 * 1024 * 1024 + 1];
    check(
        "oversize >16MiB stdin",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--allow-mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--approval-mode", "full", "--headless", "--prompt-stdin"],
        &[],
        Some(oversize),
        "16 MiB",
    );

    // Headless with resolved Ask (synthesized default, explicit flag, env, profile) on ask & run.
    check(
        "ask headless synthesized ask",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--headless", "hi"],
        &[],
        None,
        "--approval-mode full|smart",
    );
    check(
        "run headless synthesized ask",
        &["run", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--headless", "--goal", "hi", "--verify", "--", &py, "-c", "pass"],
        &[],
        None,
        "--approval-mode full|smart",
    );
    check(
        "ask headless explicit --approval-mode ask",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--headless", "--approval-mode", "ask", "hi"],
        &[],
        None,
        "--approval-mode full|smart",
    );
    check(
        "run headless explicit --approval-mode ask",
        &["run", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--headless", "--approval-mode", "ask", "--goal", "hi", "--verify", "--", &py, "-c", "pass"],
        &[],
        None,
        "--approval-mode full|smart",
    );
    check(
        "ask headless VB_POLICY=ask",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--headless", "hi"],
        &[("VB_POLICY", "ask")],
        None,
        "--approval-mode full|smart",
    );
    check(
        "ask headless profile policy: ask",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--loop", &loop_arg, "--plugin-dir", pdir, "--config", ap, "--headless", "hi"],
        &[],
        None,
        "--approval-mode full|smart",
    );

    // Disallowed modes: demo and legacy reject --headless, --prompt-stdin, and --json.
    for flag in ["--headless", "--prompt-stdin", "--json"] {
        check(&format!("demo {flag}"), &["demo", flag], &[], None, "unknown flag");
        check(
            &format!("legacy {flag}"),
            &["--manifest", rm, "--worktree", wt, flag],
            &[],
            None,
            "unknown flag",
        );
    }

    // Duplicate booleans rejected.
    check(
        "duplicate --headless",
        &["ask", "--worktree", wt, "--approval-mode", "full", "--headless", "--headless", "hi"],
        &[],
        None,
        "multiple occurrences",
    );
    check(
        "duplicate --prompt-stdin",
        &["ask", "--worktree", wt, "--approval-mode", "full", "--prompt-stdin", "--prompt-stdin"],
        &[],
        Some(b"hi".to_vec()),
        "multiple occurrences",
    );
    check(
        "duplicate --json on run",
        &["run", "--worktree", wt, "--approval-mode", "full", "--json", "--json", "--goal", "hi", "--verify", "--", &py, "-c", "pass"],
        &[],
        None,
        "multiple occurrences",
    );

    // Unknown selector regression pin (OM-1.V).
    check(
        "unknown --loop selector",
        &["ask", "--worktree", wt, "--session-dir", sdir, "--provider", "mock", "--approval-mode", "full", "--headless", "--loop", "nonexistent", "--prompt-stdin"],
        &[],
        Some(b"hi".to_vec()),
        "unknown --loop",
    );

    // Credential literal in stdin prompt is caught by prepare-time credential screening (never echoed).
    let mut cred_cmd = cli();
    cred_cmd
        .env("OPENAI_API_KEY", "fixture-secret-token-value-999")
        .args([
            "ask",
            "--worktree",
            wt,
            "--session-dir",
            sdir,
            "--provider",
            "mock",
            "--allow-mock",
            "--loop",
            &loop_arg,
            "--plugin-dir",
            pdir,
            "--approval-mode",
            "full",
            "--headless",
            "--prompt-stdin",
        ]);
    let cred_out = run_with_stdin(
        cred_cmd,
        Some(b"Please inspect fixture-secret-token-value-999".to_vec()),
    );
    assert_rejected(&cred_out, "credential");
    assert!(!stderr_str(&cred_out).contains("fixture-secret-token-value-999"));
    assert_eq!(recorder.hits(), 0);
}

/// Design §4.2 strengthened requirement: stdin 16 MiB cap is an admission ceiling only;
/// prompts still flow through existing downstream context-budget enforcement with no bypass.
#[test]
fn headless_stdin_respects_downstream_context_budget() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);
    let recorder = RecordingLoopPlugin::create(tmp.path(), "rec-budget");

    fs::write(tmp.path().join("SOUL.md"), "Concise operator instruction.\n").unwrap();
    let cfg = tmp.path().join("profile.yaml");
    fs::write(
        &cfg,
        "profiles:\n  default:\n    prompt:\n      system_file: SOUL.md\n",
    )
    .unwrap();

    // Positive control: small stdin prompt with generous context budget succeeds.
    let mut ok_cmd = cli();
    ok_cmd.env("VB_CONTEXT_BUDGET", "4096").args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        &recorder.loop_arg(),
        "--plugin-dir",
        recorder.plugin_dir.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--prompt-stdin",
    ]);
    let ok_out = run_with_stdin(ok_cmd, Some(b"short prompt".to_vec()));
    assert_eq!(ok_out.status.code(), Some(0), "stderr={}", stderr_str(&ok_out));
    assert_eq!(recorder.hits(), 1);
    recorder.reset_hits();

    // Prompt well under 16 MiB (2.7 KiB) but exceeding VB_CONTEXT_BUDGET=50 -> refused downstream with 0 loop/provider calls.
    let big_for_budget = "budget-test-token ".repeat(150);
    let mut over_cmd = cli();
    over_cmd.env("VB_CONTEXT_BUDGET", "50").args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        &recorder.loop_arg(),
        "--plugin-dir",
        recorder.plugin_dir.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--prompt-stdin",
    ]);
    let over_out = run_with_stdin(over_cmd, Some(big_for_budget.into_bytes()));
    assert_eq!(
        over_out.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        stdout_str(&over_out),
        stderr_str(&over_out)
    );
    assert_eq!(recorder.hits(), 0, "over-budget prompt must not reach loop/provider");
    let doc = parse_single_json_stdout(&over_out);
    assert_eq!(doc["termination"], "refused");
    assert_eq!(doc["delivered"], false);
    let journal = fs::read_to_string(doc["journal_path"].as_str().unwrap()).unwrap();
    assert!(
        journal.contains("pinned context exceeds context estimate budget"),
        "expected downstream context-budget refusal in journal:\n{journal}"
    );
}

/// Criterion §6.4: Permissions — CLI admission & snapshot binding for headless Smart/Full and
/// non-headless default Ask, plus Engine + ConsoleApproval off-TTY verification of Smart
/// (unflagged admitted, flagged -> APPROVAL_UNAVAILABLE), Full (admitted per policy + VB_DENY_PROGRAMS),
/// and Ask (denied APPROVAL_UNAVAILABLE off-TTY).
#[test]
fn headless_permissions_smart_and_full_and_nonheadless_default_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);

    // 1. CLI boundary: headless Smart resolves policy:"smart" (no escalation), reaches exit 0.
    let mut cmd_smart = cli();
    cmd_smart.args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--approval-mode",
        "smart",
        "--headless",
        "--prompt-stdin",
    ]);
    let out_smart = run_with_stdin(cmd_smart, Some(b"smart mode prompt".to_vec()));
    assert_eq!(out_smart.status.code(), Some(0), "stderr={}", stderr_str(&out_smart));
    assert_eq!(load_snapshot(&repo, &parse_identity(&out_smart))["policy"], "smart");

    // 2. CLI boundary: headless Full resolves policy:"full" and still enforces VB_DENY_PROGRAMS on verifier.
    let py = python_executable();
    let py_base = Path::new(&py).file_stem().unwrap().to_str().unwrap();
    let mut cmd_full_deny = cli();
    cmd_full_deny
        .env("VB_DENY_PROGRAMS", serde_json::json!([py_base]).to_string())
        .args([
            "run",
            "--worktree",
            repo.to_str().unwrap(),
            "--session-dir",
            sessions.to_str().unwrap(),
            "--provider",
            "mock",
            "--allow-mock",
            "--approval-mode",
            "full",
            "--headless",
            "--prompt-stdin",
            "--verify",
            "--",
            &py,
            "-c",
            "pass",
        ]);
    let out_full_deny = run_with_stdin(cmd_full_deny, Some(b"denied verifier".to_vec()));
    assert_rejected(&out_full_deny, "--verify");

    // 3. CLI boundary: non-headless ask without --approval-mode still synthesizes policy:"ask".
    let mut cmd_nonheadless = cli();
    cmd_nonheadless.args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--json",
        "default ask check",
    ]);
    let out_nonheadless = run_with_stdin(cmd_nonheadless, Some(Vec::new()));
    assert_eq!(out_nonheadless.status.code(), Some(0), "stderr={}", stderr_str(&out_nonheadless));
    let id_nh = parse_identity(&out_nonheadless);
    assert!(id_nh.get("headless").is_none());
    assert_eq!(load_snapshot(&repo, &id_nh)["policy"], "ask");

    // 4. Engine + ConsoleApproval (piped/off-TTY) command execution boundary:
    //    exercises the exact PolicyManifest::for_mode + ConsoleApproval wiring installed by main.rs.
    let run_engine_cmd = |label: &str,
                          mode: vb_agent::policy::CommandMode,
                          deny_programs: Vec<String>,
                          argv: Vec<&str>| {
        let mut policy = vb_agent::PolicyManifest::for_mode(mode);
        policy.deny_programs = deny_programs;
        let journal_path = tmp.path().join(format!("perm-{label}.jsonl"));
        let index_path = tmp.path().join(format!("perm-{label}.idx"));
        let cfg = vb_agent::EngineConfig {
            model_id: "mock".into(),
            worktree: repo.clone(),
            index_path,
            journal_path: journal_path.clone(),
            policy,
            scope_paths: vec![],
            context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
            context_policy: vb_agent::ContextPolicy::Truncate,
            generated_roots: vb_agent::runtime::default_generated_roots(),
            candidate_overrides: vec![],
            loop_kind: vb_agent::LoopKind::React,
            plugin_dir: None,
            tool_plugins: vec![],
        };
        let mut engine =
            vb_agent::Engine::new_general(cfg, vec![], None, None, None).unwrap();
        engine.set_command_approval(Box::new(
            vb_agent::command_approval::ConsoleApproval::default(),
        ));
        let contract = vb_agent::TaskContract {
            task_id: format!("perm-{label}"),
            goal: "run command".into(),
            scope_paths: vec![],
            test_command: vec![],
            verification: None,
            max_budget: vb_agent::Budget {
                max_steps: 4,
                max_wall_seconds: 30.0,
                max_tool_seconds: 10.0,
                max_output_tokens: 4000,
            },
            base_ref: "HEAD".into(),
        };
        let provider = vb_agent::MockProvider::new(vec![
            vb_agent::MockProvider::tool_call(
                "c1",
                "run_command",
                serde_json::json!({"argv": argv}),
            ),
            vb_agent::MockProvider::text("done"),
        ]);
        let outcome =
            engine.run_general(&contract, &provider, &vb_agent::CancellationToken::new());
        assert_eq!(outcome.exit_code(), 0, "[{label}] outcome={outcome:?}");
        fs::read_to_string(&journal_path).unwrap()
    };

    // Smart + unflagged command (`git version`) -> admitted and executed!
    let j_smart_ok = run_engine_cmd(
        "smart-unflagged",
        vb_agent::policy::CommandMode::Smart,
        vec![],
        vec!["git", "version"],
    );
    assert!(
        j_smart_ok.contains("git version"),
        "Smart unflagged command must execute:\n{j_smart_ok}"
    );
    assert!(!j_smart_ok.contains("APPROVAL_UNAVAILABLE"));

    // Smart + flagged command (`rm -f ...`) off-TTY -> denied APPROVAL_UNAVAILABLE!
    let j_smart_flag = run_engine_cmd(
        "smart-flagged",
        vb_agent::policy::CommandMode::Smart,
        vec![],
        vec!["rm", "-f", "nonexistent_target_xyz"],
    );
    assert!(
        j_smart_flag.contains("APPROVAL_UNAVAILABLE"),
        "Smart flagged command off-TTY must deny APPROVAL_UNAVAILABLE:\n{j_smart_flag}"
    );

    // Full + allowed command (`git version`) -> admitted and executed!
    let j_full_ok = run_engine_cmd(
        "full-allowed",
        vb_agent::policy::CommandMode::Full,
        vec![],
        vec!["git", "version"],
    );
    assert!(
        j_full_ok.contains("git version"),
        "Full allowed command must execute:\n{j_full_ok}"
    );

    // Full + policy-denied program (`git` in deny_programs) -> per-call POLICY_DENIED (no escalation)!
    let j_full_deny = run_engine_cmd(
        "full-denied",
        vb_agent::policy::CommandMode::Full,
        vec!["git".into()],
        vec!["git", "version"],
    );
    assert!(
        j_full_deny.contains("POLICY_DENIED") && !j_full_deny.contains("git version 2"),
        "Full mode must still enforce deny_programs (expected POLICY_DENIED):\n{j_full_deny}"
    );

    // Ask (non-headless default) off-TTY -> denied APPROVAL_UNAVAILABLE!
    let j_ask = run_engine_cmd(
        "ask-off-tty",
        vb_agent::policy::CommandMode::Ask,
        vec![],
        vec!["git", "version"],
    );
    assert!(
        j_ask.contains("APPROVAL_UNAVAILABLE"),
        "Ask mode off-TTY must deny APPROVAL_UNAVAILABLE:\n{j_ask}"
    );
}

/// Criterion §6.6: Session continuity via --session <id> captured from stderr vb-agent-run identity.
#[test]
fn headless_session_continuity_via_stderr_identity() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);
    let py = python_executable();
    let recorder = RecordingLoopPlugin::create(tmp.path(), "rec-sess");

    // Turn 1: headless invocation creates a new session (default mock emits a plain
    // text turn without hardcoded tool-call IDs so subsequent mock turns do not collide
    // on tool_call_id="1") and publishes `session_id` on the stderr identity line.
    let mut cmd1 = cli();
    cmd1.args([
        "run",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--no-checklist",
        "--approval-mode",
        "full",
        "--headless",
        "--allow-mock",
        "--prompt-stdin",
        "--max-steps",
        "1",
        "--verify",
        "--",
        &py,
        "-c",
        "import sys; sys.exit(1)",
    ]);
    let out1 = run_with_stdin(cmd1, Some(b"first headless turn".to_vec()));
    assert_eq!(
        out1.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        stdout_str(&out1),
        stderr_str(&out1)
    );
    let id1 = parse_identity(&out1);
    let sid = id1["session_id"].as_str().unwrap().to_string();
    assert!(!sid.is_empty());
    assert_eq!(id1["headless"], true);

    // Turn 2: resume by captured --session <id> in headless ask.
    let mut cmd2 = cli();
    cmd2.args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        &recorder.loop_arg(),
        "--plugin-dir",
        recorder.plugin_dir.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--prompt-stdin",
        "--session",
        &sid,
    ]);
    let out2 = run_with_stdin(cmd2, Some(b"second headless turn".to_vec()));
    assert_eq!(
        out2.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        stdout_str(&out2),
        stderr_str(&out2)
    );
    let id2 = parse_identity(&out2);
    assert_eq!(id2["session_id"], sid);
    assert_eq!(id2["intent"], "general");
    assert_eq!(id2["headless"], true);
    let doc2 = parse_single_json_stdout(&out2);
    assert_eq!(doc2["termination"], "answered");
    assert_eq!(doc2["delivered"], true);

    // Verify Turn 2 loaded Turn 1's persisted history alongside Turn 2's prompt,
    // and the session JSONL persisted both turns.
    let entries = recorder.recorded_entries();
    assert_eq!(entries.len(), 1);
    let turn2_msgs = entries[0]["messages"].to_string();
    assert!(
        turn2_msgs.contains("no live provider selected"),
        "resumed history must include Turn 1 persisted assistant turn: {turn2_msgs}"
    );
    assert!(turn2_msgs.contains("second headless turn"), "{turn2_msgs}");
    let session_jsonl = fs::read_to_string(id2["session_path"].as_str().unwrap()).unwrap();
    assert!(session_jsonl.contains("no live provider selected"));
    assert!(session_jsonl.contains("fixed add; verification should pass"));

    // Negative control: unknown --session id fails closed pre-run (exit 2, empty stdout).
    let mut bad = cli();
    bad.args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--approval-mode",
        "full",
        "--headless",
        "--prompt-stdin",
        "--session",
        "sess-does-not-exist",
    ]);
    let bad_out = run_with_stdin(bad, Some(b"should fail".to_vec()));
    assert_rejected(&bad_out, "session");
}

/// Criterion §6.8: Manifest forms (ask verification-None manifest, run manifest + --authorize-verification yes) under --headless.
#[test]
fn headless_manifest_forms_ask_and_run() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_ask = tmp.path().join("repo_ask");
    let repo_run = tmp.path().join("repo_run");
    let sessions = tmp.path().join("sessions");
    fixture(&repo_ask);
    fixture(&repo_run);
    let py = python_executable();
    let recorder = RecordingLoopPlugin::create(tmp.path(), "rec-manifest");

    // 1. ask --headless --manifest (verification: null) -> exit 0, single JSON GeneralOutcome.
    let ask_manifest = tmp.path().join("ask.json");
    fs::write(
        &ask_manifest,
        serde_json::json!({
            "task_id": "headless-ask-manifest",
            "goal": "Answer from ask manifest",
            "scope_paths": [],
            "verification": serde_json::Value::Null,
            "max_budget": {"max_steps": 4, "max_wall_seconds": 30, "max_tool_seconds": 10, "max_output_tokens": 2000}
        })
        .to_string(),
    )
    .unwrap();

    let mut cmd_ask = cli();
    cmd_ask.args([
        "ask",
        "--worktree",
        repo_ask.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        &recorder.loop_arg(),
        "--plugin-dir",
        recorder.plugin_dir.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--manifest",
        ask_manifest.to_str().unwrap(),
    ]);
    let out_ask = run_with_stdin(cmd_ask, None);
    assert_eq!(out_ask.status.code(), Some(0), "stderr={}", stderr_str(&out_ask));
    let doc_ask = parse_single_json_stdout(&out_ask);
    assert_eq!(doc_ask["task_id"], "headless-ask-manifest");
    assert_eq!(doc_ask["termination"], "answered");
    assert_eq!(doc_ask["delivered"], true);
    let id_ask = parse_identity(&out_ask);
    assert_eq!(id_ask["intent"], "general");
    assert_eq!(id_ask["headless"], true);
    assert!(recorder.recorded_entries()[0]["messages"]
        .to_string()
        .contains("Answer from ask manifest"));

    // 2. run --headless --manifest --authorize-verification yes -> exit 0, single JSON COMPLETE receipt.
    let run_manifest = tmp.path().join("run.json");
    fs::write(
        &run_manifest,
        serde_json::json!({
            "task_id": "headless-run-manifest",
            "goal": "Complete from run manifest",
            "scope_paths": [],
            "test_command": [&py, "-c", "import sys; sys.exit(0)"],
            "verification": {
                "steps": [{"id": "verify", "command": [&py, "-c", "import sys; sys.exit(0)"], "expect": "exit_0", "discriminating": false}],
                "baseline_capture": ["verify"],
                "all_must_pass": true,
                "at_least_one_discriminating_improves": false
            },
            "max_budget": {"max_steps": 6, "max_wall_seconds": 60, "max_tool_seconds": 30, "max_output_tokens": 10000}
        })
        .to_string(),
    )
    .unwrap();

    // Plan-bearing manifest on ask --headless is still refused (exit 2, zero loop calls).
    recorder.reset_hits();
    let mut bad_ask = cli();
    bad_ask.args([
        "ask",
        "--worktree",
        repo_ask.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        &recorder.loop_arg(),
        "--plugin-dir",
        recorder.plugin_dir.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--manifest",
        run_manifest.to_str().unwrap(),
    ]);
    let bad_ask_out = run_with_stdin(bad_ask, None);
    assert_rejected(&bad_ask_out, "verification: None");
    assert_eq!(recorder.hits(), 0);

    // Run manifest without --authorize-verification yes is still refused.
    let mut bad_run = cli();
    bad_run.args([
        "run",
        "--worktree",
        repo_run.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--allow-mock",
        "--manifest",
        run_manifest.to_str().unwrap(),
    ]);
    let bad_run_out = run_with_stdin(bad_run, None);
    assert_rejected(&bad_run_out, "--authorize-verification yes");

    // Authorized run manifest completes cleanly to COMPLETE with single JSON stdout.
    let mut cmd_run = cli();
    cmd_run.args([
        "run",
        "--worktree",
        repo_run.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--approval-mode",
        "full",
        "--headless",
        "--manifest",
        run_manifest.to_str().unwrap(),
        "--authorize-verification",
        "yes",
    ]);
    let out_run = run_with_stdin(cmd_run, None);
    assert_eq!(
        out_run.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        stdout_str(&out_run),
        stderr_str(&out_run)
    );
    let receipt = parse_single_json_stdout(&out_run);
    assert_eq!(receipt["task_id"], "headless-run-manifest");
    assert_eq!(receipt["verdict"], "COMPLETE");
    assert_eq!(parse_identity(&out_run)["headless"], true);
}

/// Criterion §6.7: Non-headless stdout and stderr identity remain unchanged.
#[test]
fn non_headless_stdout_and_identity_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);
    let py = python_executable();
    let check_fixed = "import sys; sys.exit(0 if 'a + b' in open('src/lib.rs').read() else 1)";

    let mut run_cmd = cli();
    run_cmd.args([
        "run",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--goal",
        "Fix add non-headless",
        "--scope",
        "src",
        "--verify",
        "--",
        &py,
        "-c",
        check_fixed,
    ]);
    let out = run_with_stdin(run_cmd, None);
    assert_eq!(out.status.code(), Some(0), "stderr={}", stderr_str(&out));
    let stdout = stdout_str(&out);
    assert!(
        stdout.contains("\njournal: "),
        "non-headless run must retain journal line:\n{stdout}"
    );
    assert!(
        stdout.contains("\nworktree: "),
        "non-headless run must retain worktree line:\n{stdout}"
    );
    assert!(
        stdout.contains("\nconfig: "),
        "non-headless run must retain config line:\n{stdout}"
    );
    assert!(
        stdout.contains("\nsession: "),
        "non-headless run must retain session line:\n{stdout}"
    );
    assert!(parse_identity(&out).get("headless").is_none());
}

/// Criterion §6.5 (Unix-only integration): first SIGINT cooperatively cancels a slow
/// loop plugin and prints a single JSON GeneralOutcome with cancelled:true, exit 1.
#[cfg(unix)]
#[test]
fn headless_unix_sigint_cooperative_cancel() {
    use std::time::{Duration, Instant};

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);

    let plugin_dir = tmp.path().join("slow_plugins");
    let dir = plugin_dir.join("slow-loop");
    fs::create_dir_all(&dir).unwrap();
    let marker = tmp.path().join("started.txt");
    let py = python_executable();
    let script = format!(
        r#"import json, pathlib, sys, time
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
pathlib.Path(r"{marker}").write_text("started")
time.sleep(10)
"#,
        marker = marker.display()
    );
    fs::write(dir.join("loop.py"), script).unwrap();
    fs::write(
        dir.join("plugin.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "id": "slow-loop",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["loop"],
            "backend": "subprocess",
            "entry": {"command": [py, "loop.py"]},
        }))
        .unwrap(),
    )
    .unwrap();

    let mut cmd = cli();
    cmd.args([
        "ask",
        "--worktree",
        repo.to_str().unwrap(),
        "--session-dir",
        sessions.to_str().unwrap(),
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        "plugin:slow-loop",
        "--plugin-dir",
        plugin_dir.to_str().unwrap(),
        "--approval-mode",
        "full",
        "--headless",
        "--prompt-stdin",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(b"wait for sigint").unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while !marker.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(marker.exists(), "slow loop did not start");
    unsafe {
        libc::kill(child.id() as i32, libc::SIGINT);
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1), "stderr={}", stderr_str(&out));
    let doc = parse_single_json_stdout(&out);
    assert_eq!(doc["cancelled"], true);
    assert_eq!(doc["delivered"], false);
}

/// PA-1 Core T1c: Under --headless, resolved Mock without --allow-mock must exit 2
/// before snapshot publication, worktree/journal creation, or any provider/loop call,
/// with empty stdout and stderr naming --allow-mock; with --allow-mock, headless mock
/// reaches terminal state on the exact same fixture; non-headless mock still works.
#[test]
fn t1c_headless_mock_guard_refuses_without_allow_mock_and_allows_with_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    fixture(&repo);
    let py = python_executable();
    let recorder = RecordingLoopPlugin::create(tmp.path(), "rec-t1c");

    let mock_cfg = tmp.path().join("mock-profile.yaml");
    fs::write(
        &mock_cfg,
        "version: 1\nprofile: mock\nprofiles:\n  mock:\n    provider:\n      kind: mock\n",
    )
    .unwrap();

    let assert_mock_refused = |label: &str, args: &[&str]| {
        let mut cmd = cli();
        cmd.args(args);
        let out = run_with_stdin(cmd, None);
        assert_eq!(
            out.status.code(),
            Some(2),
            "[{label}] expected exit 2, got {:?}\nstdout={}\nstderr={}",
            out.status.code(),
            stdout_str(&out),
            stderr_str(&out)
        );
        assert!(
            out.stdout.is_empty(),
            "[{label}] stdout must be empty on exit 2, got:\n{}",
            stdout_str(&out)
        );
        let err = stderr_str(&out);
        assert!(
            err.contains("--allow-mock"),
            "[{label}] stderr must name --allow-mock as remedy:\n{err}"
        );
        assert!(
            !err.contains("vb-agent-run:"),
            "[{label}] must not emit vb-agent-run identity line:\n{err}"
        );
        assert_eq!(
            recorder.hits(),
            0,
            "[{label}] must make zero provider/loop calls"
        );
        assert!(
            !tmp.path().join("repo.vb-agent").exists(),
            "[{label}] must not create snapshot/journal sidecar"
        );
        assert!(
            !sessions.exists(),
            "[{label}] must not create session dir"
        );
    };

    let wt = repo.to_str().unwrap();
    let sdir = sessions.to_str().unwrap();
    let pdir = recorder.plugin_dir.to_str().unwrap();
    let loop_arg = recorder.loop_arg();
    let cfg_path = mock_cfg.to_str().unwrap();

    // 1. Default mock (no --provider) under --headless ask -> refused exit 2.
    assert_mock_refused(
        "ask default mock without --allow-mock",
        &[
            "ask",
            "--worktree",
            wt,
            "--session-dir",
            sdir,
            "--loop",
            &loop_arg,
            "--plugin-dir",
            pdir,
            "--approval-mode",
            "full",
            "--headless",
            "hello",
        ],
    );

    // 2. Explicit `--provider mock` without `--allow-mock` under --headless ask -> refused exit 2.
    assert_mock_refused(
        "ask explicit --provider mock without --allow-mock",
        &[
            "ask",
            "--worktree",
            wt,
            "--session-dir",
            sdir,
            "--provider",
            "mock",
            "--loop",
            &loop_arg,
            "--plugin-dir",
            pdir,
            "--approval-mode",
            "full",
            "--headless",
            "hello",
        ],
    );

    // 3. Config profile `kind: mock` without `--allow-mock` under --headless ask -> refused exit 2.
    assert_mock_refused(
        "ask profile kind:mock without --allow-mock",
        &[
            "ask",
            "--worktree",
            wt,
            "--session-dir",
            sdir,
            "--config",
            cfg_path,
            "--profile",
            "mock",
            "--loop",
            &loop_arg,
            "--plugin-dir",
            pdir,
            "--approval-mode",
            "full",
            "--headless",
            "hello",
        ],
    );

    // 4. Headless `run` with default mock and no `--allow-mock` -> refused exit 2.
    assert_mock_refused(
        "run default mock without --allow-mock",
        &[
            "run",
            "--worktree",
            wt,
            "--session-dir",
            sdir,
            "--approval-mode",
            "full",
            "--headless",
            "--goal",
            "hello",
            "--verify",
            "--",
            &py,
            "-c",
            "import sys; sys.exit(0)",
        ],
    );

    // Positive control 1: non-headless mock without `--allow-mock` still works unchanged.
    let mut non_headless = cli();
    non_headless.args([
        "ask",
        "--worktree",
        wt,
        "--session-dir",
        sdir,
        "--provider",
        "mock",
        "non-headless check",
    ]);
    let nh_out = run_with_stdin(non_headless, None);
    assert_eq!(
        nh_out.status.code(),
        Some(0),
        "non-headless mock must remain unaffected: {}",
        stderr_str(&nh_out)
    );

    // Positive control 2: headless mock WITH `--allow-mock` proceeds on the exact same fixture.
    let mut allowed = cli();
    allowed.args([
        "ask",
        "--worktree",
        wt,
        "--session-dir",
        sdir,
        "--provider",
        "mock",
        "--allow-mock",
        "--loop",
        &loop_arg,
        "--plugin-dir",
        pdir,
        "--approval-mode",
        "full",
        "--headless",
        "allowed mock check",
    ]);
    let ok_out = run_with_stdin(allowed, None);
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "headless mock with --allow-mock must succeed: stdout={}\nstderr={}",
        stdout_str(&ok_out),
        stderr_str(&ok_out)
    );
    assert_eq!(recorder.hits(), 1, "positive control must reach loop/provider");
    let doc = parse_single_json_stdout(&ok_out);
    assert_eq!(doc["termination"], "answered");
    assert_eq!(doc["delivered"], true);
}

