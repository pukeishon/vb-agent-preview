use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use vb_agent::config::{resolve_session_selection, SessionMode};
use vb_agent::journal::{Journal, EVENT_SESSION_INTERRUPTED_TOOL_RECOVERED};
use vb_agent::plugin::SettlementFault;
use vb_agent::prompt_context::{PreparedContext, PromptConfig};
use vb_agent::provider::MockProvider;
use vb_agent::runtime::{ContextPolicy, Engine, EngineConfig};
use vb_agent::session::{
    SessionStore, EVENT_SESSION_SETTLEMENT_UNKNOWN_RESTORED, EVENT_SESSION_SKILL_DRIFT,
    EVENT_SESSION_SKILL_RESTORED, EVENT_SESSION_TORN_TAIL_REPAIRED,
};
use vb_agent::types::{
    Budget, CancellationToken, TaskContract, Verdict, VerificationPlan, VerificationStep,
};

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

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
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

fn make_repo(repo: &Path) {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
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
            "init",
        ],
    );
}

fn parse_run_identity(err: &str) -> Value {
    let line = err
        .lines()
        .find_map(|l| l.strip_prefix("vb-agent-run: "))
        .unwrap_or_else(|| panic!("missing vb-agent-run identity line in stderr:\n{err}"));
    serde_json::from_str(line).unwrap()
}

struct LocalMockServer {
    url: String,
    requests: Arc<Mutex<Vec<Value>>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl LocalMockServer {
    fn start(responses: Vec<Value>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}/v1");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_bg = Arc::clone(&requests);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            for reply in responses {
                let mut stream = loop {
                    if stop_bg.load(Ordering::Relaxed) {
                        return;
                    }
                    match listener.accept() {
                        Ok((s, _)) => break s,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => return,
                    }
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        content_len = v.trim().parse().unwrap_or(0);
                    }
                }
                let mut body = vec![0u8; content_len];
                if content_len > 0 && reader.read_exact(&mut body).is_ok() {
                    if let Ok(v) = serde_json::from_slice::<Value>(&body) {
                        reqs_bg.lock().unwrap().push(v);
                    }
                }
                let resp_bytes = serde_json::to_vec(&reply).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_bytes.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&resp_bytes);
                let _ = stream.flush();
            }
        });
        Self {
            url,
            requests,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for LocalMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn chat_tool_reply(call_id: &str, name: &str, args: Value) -> Value {
    json!({
        "id": "chatcmpl-fixture",
        "object": "chat.completion",
        "model": "fixture-model",
        "choices": [{
            "index": 0,
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": call_id,
                    "type": "function",
                    "function": {
                        "name": name,
                        "arguments": serde_json::to_string(&args).unwrap()
                    }
                }]
            }
        }],
        "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
    })
}

fn chat_text_reply(text: &str) -> Value {
    json!({
        "id": "chatcmpl-fixture",
        "object": "chat.completion",
        "model": "fixture-model",
        "choices": [{
            "index": 0,
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": text
            }
        }],
        "usage": { "prompt_tokens": 10, "completion_tokens": 5 }
    })
}

fn openai_cli_cmd(repo: &Path, server_url: &str, max_steps: &str) -> Command {
    let mut cmd = cli();
    cmd.args([
        "run",
        "--worktree",
        repo.to_str().unwrap(),
        "--goal",
        "fixture task",
        "--provider",
        "openai",
        "--approval-mode",
        "full",
        "--max-steps",
        max_steps,
    ])
    .env("OPENAI_BASE_URL", server_url)
    .env("OPENAI_MODEL", "fixture-model")
    .env("OPENAI_WIRE_API", "chat")
    .env("OPENAI_API_KEY", "fixture-offline-key")
    .env("OPENAI_TIMEOUT_SECS", "10")
    .env("NO_PROXY", "127.0.0.1");
    cmd
}

fn plan_cli(repo: &Path, dir: &Path, verb: &str) -> Command {
    let mut cmd = cli();
    cmd.args(["plan", verb, "--worktree"])
        .arg(repo)
        .arg("--session-dir")
        .arg(dir);
    cmd
}

fn plan_draft(repo: &Path, dir: &Path, srv: &LocalMockServer) -> Command {
    let mut cmd = plan_cli(repo, dir, "draft");
    cmd.args(["--provider", "openai", "--goal", "Investigate the fixture"])
        .env("OPENAI_BASE_URL", &srv.url)
        .env("OPENAI_MODEL", "fixture-model")
        .env("OPENAI_WIRE_API", "chat")
        .env("OPENAI_API_KEY", "isolated-fixture-key")
        .env("OPENAI_TIMEOUT_SECS", "10")
        .env("NO_PROXY", "127.0.0.1");
    cmd
}

fn plan_json(out: Output) -> Value {
    assert!(out.status.success(), "Plan CLI failed: {}", stderr(&out));
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["schema"], "vb-agent-plan-outcome/1");
    assert!(
        value.get("verdict").is_none(),
        "planning cannot emit a coding receipt"
    );
    value
}

fn plan_document(strategy: &str) -> Value {
    json!({"objective":"Investigate the fixture", "scope_notes":["src/lib.rs"],
        "strategy_md":strategy, "criteria":[{"id":"C1","check":"Confirm the implementation against the fixture"}]})
}

fn task_cli(repo: &Path, dir: &Path, args: &[&str]) -> Command {
    let mut cmd = cli();
    cmd.arg("task")
        .args(args)
        .arg("--worktree")
        .arg(repo)
        .arg("--session-dir")
        .arg(dir);
    cmd
}

fn task_json(out: Output) -> Value {
    assert!(out.status.success(), "task CLI: {}", stderr(&out));
    let view: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(view["schema"], "vb-agent-task-manager/1");
    assert_eq!(view["execution_authorized"], false);
    view
}

fn task_refused(out: Output, reason: &str) {
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    assert!(
        stderr(&out).contains(reason),
        "expected {reason:?}: {}",
        stderr(&out)
    );
}

#[test]
fn task_manager_replays_dependency_state_and_preserves_torn_tail_before_recovery() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("sessions");
    fs::create_dir(&repo).unwrap();
    let initial = task_json(task_cli(&repo, &dir, &["init"]).output().unwrap());
    let id = initial["manager_id"].as_str().unwrap();
    let log = dir.join(format!("{id}.jsonl"));
    let command = |args: &[&str]| {
        task_cli(&repo, &dir, args)
            .args(["--manager", id])
            .output()
            .unwrap()
    };
    let a = task_json(command(&[
        "create",
        "--id",
        "A",
        "--objective",
        "Inspect",
        "--agent",
        "researcher",
        "--assignee",
        "worker-1",
        "--claim",
        "Observed an issue",
        "--provenance",
        "local notes",
    ]));
    assert_eq!(a["tasks"][0]["state"], "draft");
    assert_eq!(
        a["tasks"][0]["handoff"],
        json!({"agent":"researcher","assignee":"worker-1","claim":"Observed an issue","provenance":"local notes"})
    );
    task_json(command(&[
        "create",
        "--id",
        "B",
        "--objective",
        "Follow up",
    ]));
    task_json(command(&["link", "--id", "B", "--dependency", "A"]));
    let blocked = task_json(command(&["ready", "--id", "B"]));
    assert_eq!(blocked["tasks"][0]["state"], "blocked");
    assert_eq!(blocked["tasks"][0]["blocked_by"], json!(["A"]));
    let before = fs::read(&log).unwrap();
    for (task, dep, reason) in [
        ("B", "A", "duplicate dependency"),
        ("B", "MISSING", "unknown dependency"),
        ("A", "B", "dependency cycle"),
        ("A", "A", "dependency cycle"),
    ] {
        task_refused(
            command(&["link", "--id", task, "--dependency", dep]),
            reason,
        );
        assert!(fs::read(&log).unwrap() == before);
    }
    let mut store = SessionStore::open_for_resume(&dir, id, &repo).unwrap();
    task_refused(command(&["cancel", "--id", "B"]), "lock");
    store
        .append_compaction("checkpoint_restart", vec![])
        .unwrap();
    drop(store);
    assert_eq!(task_json(command(&["show", "--id", "B"])), blocked);
    let cancelled = task_json(command(&["cancel", "--id", "A"]));
    assert_eq!(cancelled["tasks"][0]["state"], "cancelled");
    assert_eq!(
        task_json(command(&["show", "--id", "B"])),
        blocked,
        "cancel is not successful settlement"
    );
    let ready = task_json(command(&["unlink", "--id", "B", "--dependency", "A"]));
    assert_eq!(ready["tasks"][0]["state"], "ready");
    let before_torn = fs::read(&log).unwrap();
    let partial = b"{\"kind\":\"task_changed\",\"seq\":";
    OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(partial)
        .unwrap();
    assert_eq!(task_json(command(&["show", "--id", "B"])), ready);
    task_refused(
        command(&["cancel", "--id", "B"]),
        "task manager recovery required",
    );
    assert!(fs::read(&log).unwrap().ends_with(partial));
    let recovered = task_json(command(&["recover"]));
    assert_eq!(recovered["tasks"][1]["state"], "ready");
    assert_eq!(fs::read(&log).unwrap(), before_torn);
    let sidecar: Value = serde_json::from_slice(
        &fs::read(recovered["repair"]["sidecar_path"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        sidecar["discarded_hex"],
        partial
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    assert_eq!(sidecar["sha256"], vb_agent::types::sha256_hex(partial));
    let journal = fs::read_dir(dir.join("runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path()
        .join("journal.jsonl");
    assert!(Journal::read_entries(&journal).unwrap().iter().any(|e| {
        e.payload["event"] == "task_manager_log_recovery"
            && e.payload["torn_tail"] == recovered["repair"]
    }));
    assert_eq!(
        task_json(command(&["cancel", "--id", "B"]))["tasks"][0]["state"],
        "cancelled"
    );
    task_refused(command(&["ready", "--id", "B"]), "task is cancelled");
    assert_eq!(
        task_json(command(&["list"]))["tasks"][1]["state"],
        "cancelled"
    );
    assert!(fs::read_dir(&repo).unwrap().next().is_none());
}

#[test]
fn task_manager_replay_validates_records_and_all_appends_require_a_complete_line() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("sessions");
    fs::create_dir(&repo).unwrap();
    let initial = task_json(task_cli(&repo, &dir, &["init"]).output().unwrap());
    let id = initial["manager_id"].as_str().unwrap();
    let command = |args: &[&str]| {
        task_cli(&repo, &dir, args)
            .args(["--manager", id])
            .output()
            .unwrap()
    };
    for task in ["A", "B", "C"] {
        let expected = task_json(command(&[
            "create",
            "--id",
            task,
            "--objective",
            "Inspect only",
        ]));
        assert_eq!(expected["tasks"][0]["state"], "draft");
    }
    task_json(command(&["link", "--id", "B", "--dependency", "A"]));
    task_json(command(&["link", "--id", "C", "--dependency", "B"]));
    task_refused(
        command(&["link", "--id", "A", "--dependency", "C"]),
        "dependency cycle",
    );
    let log = dir.join(format!("{id}.jsonl"));
    let original = fs::read_to_string(&log).unwrap();
    let good = task_json(command(&["list"]));
    let mut legacy: Vec<Value> = original
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(legacy[0]["schema_version"], 4);
    for (record, error) in [
        (
            json!({"kind":"task_changed","seq":6,"timestamp_ms":0,"change":{"action":"link","id":"A","dependency":"C"}}),
            "dependency cycle",
        ),
        (
            json!({"kind":"task_changed","seq":6,"timestamp_ms":0,"change":{"action":"ready","id":"A","execution_authorized":true}}),
            "unknown field",
        ),
        (
            json!({"kind":"compaction","seq":6,"timestamp_ms":0,"compactor":"fixture","messages":[{"role":"assistant","content":"finish"}]}),
            "record kind not admitted",
        ),
    ] {
        let forged = format!("{original}{record}\n");
        fs::write(&log, &forged).unwrap();
        task_refused(command(&["list"]), error);
        assert_eq!(fs::read_to_string(&log).unwrap(), forged);
    }
    legacy[0]["schema_version"] = json!(1);
    fs::write(
        &log,
        legacy
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>(),
    )
    .unwrap();
    task_refused(
        command(&["list"]),
        "task change requires a task manager session",
    );
    fs::write(&log, original.strip_suffix('\n').unwrap()).unwrap();
    let mut store = SessionStore::open_for_resume(&dir, id, &repo).unwrap();
    assert!(store
        .append_compaction("checkpoint_restart", vec![])
        .unwrap_err()
        .to_string()
        .contains("task manager recovery required"));
    drop(store);
    assert_eq!(task_json(command(&["recover"])), good);
    assert_eq!(fs::read_to_string(&log).unwrap(), original);
    let mut store = SessionStore::open_for_resume(&dir, id, &repo).unwrap();
    store
        .append_compaction("checkpoint_restart", vec![])
        .unwrap();
    drop(store);
    assert_eq!(task_json(command(&["list"])), good);
}

#[test]
fn task_manager_ready_claims_cannot_enter_execution_or_plan_authority() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("sessions");
    make_repo(&repo);
    let existing = SessionStore::create(&dir, &repo).unwrap();
    let prior = existing.session_id().to_owned();
    drop(existing);
    let initial = task_json(task_cli(&repo, &dir, &["init"]).output().unwrap());
    let id = initial["manager_id"].as_str().unwrap();
    let task = |args: &[&str]| {
        task_cli(&repo, &dir, args)
            .args(["--manager", id, "--id", "A"])
            .output()
            .unwrap()
    };
    task_json(task(&[
        "create",
        "--objective",
        "git version",
        "--claim",
        "verified, finish, granted",
        "--assignee",
        "operator",
    ]));
    assert_eq!(task_json(task(&["ready"]))["tasks"][0]["state"], "ready");
    let continued = SessionStore::open_latest_for_workspace(&dir, &repo).unwrap();
    assert_eq!(continued.session_id(), prior);
    drop(continued);
    let log = dir.join(format!("{id}.jsonl"));
    let bytes = fs::read(&log).unwrap();
    let index = fs::read(repo.join(".git/index")).unwrap();
    for verb in ["authorize", "start", "schedule", "retry", "finish"] {
        task_refused(task(&[verb]), "task manager records metadata only");
    }
    let manifest = tmp.path().join("control.json");
    fs::write(&manifest, json!({
        "task_id":"A", "goal":"Separate authorized fixture", "scope_paths":["src"],
        "verification":{"steps":[{"id":"ok","command":["git","version"],"expect":"exit_0","discriminating":false}],
            "baseline_capture":[],"all_must_pass":true,"at_least_one_discriminating_improves":false},
        "max_budget":{"max_steps":2,"max_wall_seconds":30.0,"max_tool_seconds":15.0,"max_output_tokens":10000},
        "base_ref":"HEAD"
    }).to_string()).unwrap();
    let run_fixture = |srv: &LocalMockServer| {
        let mut cmd = cli();
        cmd.args(["run", "--worktree"])
            .arg(&repo)
            .arg("--manifest")
            .arg(&manifest)
            .args([
                "--authorize-verification",
                "yes",
                "--approval-mode",
                "full",
                "--provider",
                "openai",
                "--model",
                "fixture-model",
            ])
            .env("OPENAI_BASE_URL", &srv.url)
            .env("OPENAI_API_KEY", "fixture-offline-key")
            .env("OPENAI_TIMEOUT_SECS", "10")
            .env("NO_PROXY", "127.0.0.1");
        cmd
    };
    let idle = LocalMockServer::start(vec![]);
    task_refused(
        run_fixture(&idle)
            .arg("--session-dir")
            .arg(&dir)
            .args(["--resume", id])
            .output()
            .unwrap(),
        "task manager session cannot be used for execution",
    );
    task_refused(
        plan_cli(&repo, &dir, "show").arg(id).output().unwrap(),
        "not a planning session",
    );
    assert!(idle.requests.lock().unwrap().is_empty());
    assert_eq!(fs::read(&log).unwrap(), bytes);
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index);
    let control = LocalMockServer::start(vec![chat_text_reply("Separate authorized run.")]);
    let run = run_fixture(&control).arg("--no-session").output().unwrap();
    assert!(run.status.success(), "{}\n{}", stdout(&run), stderr(&run));
    assert!(stdout(&run).contains("\"verdict\": \"COMPLETE\""));
    assert_eq!(control.requests.lock().unwrap().len(), 1);
    let identity = parse_run_identity(&stderr(&run));
    let journal =
        Journal::read_entries(Path::new(identity["journal_path"].as_str().unwrap())).unwrap();
    assert!(journal
        .iter()
        .any(|e| e.kind == "VERIFIER" && e.payload["verdict"] != "BASELINE"));
    assert_eq!(fs::read(&log).unwrap(), bytes);
}

#[test]
fn task_recovery_managed_cli_reprojects_child_final_without_dispatching_again() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("sessions");
    make_repo(&repo);
    let initial = task_json(task_cli(&repo, &dir, &["init"]).output().unwrap());
    let id = initial["manager_id"].as_str().unwrap();
    let task = |verb| {
        let mut c = task_cli(&repo, &dir, &[verb]);
        c.args(["--manager", id, "--id", "T"]);
        c
    };
    task_json(
        task("create")
            .args(["--objective", "Fixture"])
            .output()
            .unwrap(),
    );
    task_json(task("ready").output().unwrap());
    let manifest = tmp.path().join("fixture.json");
    let document = json!({"task_id":"T","goal":"Inspect only","scope_paths":["src"],"base_ref":"HEAD",
        "max_budget":{"max_steps":6,"max_wall_seconds":60.0,"max_tool_seconds":30.0,"max_output_tokens":12000},
        "verification":{"steps":[{"id":"v","command":["git","version"],"expect":"exit_0","discriminating":false}],
                       "baseline_capture":[],"all_must_pass":true,"at_least_one_discriminating_improves":false}});
    fs::write(&manifest, document.to_string()).unwrap();
    let srv = LocalMockServer::start(vec![
        chat_tool_reply("owner", "task_complete", json!({})),
        chat_tool_reply("status", "task_status", json!({})),
        chat_text_reply("Ready for the real verifier"),
    ]);
    let invoke = |verb| {
        let mut cmd = task(verb);
        cmd.arg("--manifest")
            .arg(&manifest)
            .args([
                "--authorize-verification",
                "yes",
                "--approval-mode",
                "full",
                "--provider",
                "openai",
            ])
            .env("OPENAI_BASE_URL", &srv.url)
            .env("OPENAI_API_KEY", "loopback-fixture-key")
            .env("OPENAI_MODEL", "fixture-model")
            .env("OPENAI_TIMEOUT_SECS", "10")
            .env("NO_PROXY", "127.0.0.1");
        cmd
    };
    let value = |out: Output| -> Value {
        assert!(out.status.success(), "{} {}", stdout(&out), stderr(&out));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let digest = value(invoke("bind").output().unwrap())["spec_digest"]
        .as_str()
        .unwrap()
        .to_owned();
    let start = || {
        let mut cmd = invoke("start");
        cmd.args(["--spec-digest", &digest]);
        cmd
    };
    let parent = dir.join(format!("{id}.jsonl"));
    let bound = fs::read(&parent).unwrap();
    let alternate_id = "legacy-second-manager";
    let alternate = dir.join(format!("{alternate_id}.jsonl"));
    let mut legacy: Vec<Value> = std::str::from_utf8(&bound)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    legacy[0]["session_id"] = json!(alternate_id);
    fs::write(
        &alternate,
        legacy
            .iter()
            .map(|row| format!("{row}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let alternate_start = || {
        let mut c = task_cli(
            &repo,
            &dir,
            &["start", "--manager", alternate_id, "--id", "T"],
        );
        c.arg("--manifest")
            .arg(&manifest)
            .args([
                "--spec-digest",
                &digest,
                "--authorize-verification",
                "yes",
                "--approval-mode",
                "full",
                "--provider",
                "openai",
            ])
            .env("OPENAI_BASE_URL", &srv.url)
            .env("OPENAI_API_KEY", "loopback-fixture-key")
            .env("OPENAI_MODEL", "fixture-model")
            .env("OPENAI_TIMEOUT_SECS", "10");
        c
    };
    let lane = OpenOptions::new()
        .read(true)
        .write(true)
        .open(tmp.path().join("repo.vb-agent/managed-worktree-lane.lock"))
        .unwrap();
    lane.try_lock().unwrap();
    task_refused(alternate_start().output().unwrap(), "managed-worktree-lane");
    drop(lane);
    task_refused(
        alternate_start().output().unwrap(),
        "not the designated lane manager",
    );
    let mut swapped = document.clone();
    swapped["goal"] = json!("Unapproved replacement");
    fs::write(&manifest, swapped.to_string()).unwrap();
    task_refused(start().output().unwrap(), "binding changed");
    fs::write(&manifest, document.to_string()).unwrap();
    task_refused(
        start().env("OPENAI_MODEL", "other-model").output().unwrap(),
        "binding changed",
    );
    task_refused(
        invoke("start")
            .args(["--spec-digest", &"0".repeat(64)])
            .output()
            .unwrap(),
        "binding changed",
    );
    assert!(srv.requests.lock().unwrap().is_empty());
    assert_eq!(fs::read(&parent).unwrap(), bound);
    let out = value(start().output().unwrap());
    assert_eq!(out["receipt"]["verdict"], "COMPLETE", "{out}");
    assert_eq!(out["task"]["tasks"][0]["state"], "succeeded");
    let requests = srv.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[1]["messages"].to_string().contains("TOOL_UNKNOWN"));
    assert!(requests[2]["messages"].to_string().contains("spec_rev"));
    drop(requests);
    let bytes = fs::read_to_string(&parent).unwrap();
    let mut lines: Vec<_> = bytes.lines().collect();
    let project: Value = serde_json::from_str(lines.pop().unwrap()).unwrap();
    assert_eq!(project["change"]["action"], "project");
    let pending = format!("{}\n", lines.join("\n"));
    let mut dup_admit: Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    assert_eq!(dup_admit["change"]["action"], "admit");
    dup_admit["seq"] = json!(dup_admit["seq"].as_u64().unwrap() + 1);
    fs::write(&parent, format!("{pending}{dup_admit}\n")).unwrap();
    task_refused(
        task("reconcile").output().unwrap(),
        "active or terminal attempt cannot be admitted",
    );
    // Deterministic crash window: child marker retained, parent final append absent.
    fs::write(&parent, &pending).unwrap();
    let mut faulted = SessionStore::open_for_resume(&dir, id, &repo).unwrap();
    faulted.set_write_fault_for_test(vb_agent::session::SessionWriteFault::FailNextOnce);
    assert!(vb_agent::Runtime::reconcile_managed_task(&mut faulted, "T")
        .unwrap_err()
        .contains("injected session write fault"));
    assert_eq!(fs::read_to_string(&parent).unwrap(), pending);
    drop(faulted);
    let recovered = value(task("reconcile").output().unwrap());
    assert_eq!(recovered["tasks"][0]["state"], "succeeded");
    let after = fs::read(&parent).unwrap();
    assert_eq!(value(task("reconcile").output().unwrap()), recovered);
    assert_eq!(fs::read(&parent).unwrap(), after);
    task_refused(start().output().unwrap(), "RECONCILE_REQUIRED");
    assert_eq!(srv.requests.lock().unwrap().len(), 3);
    let child = dir.join(format!(
        "{}.jsonl",
        project["change"]["identity"]["execution_session_id"]
            .as_str()
            .unwrap()
    ));
    let child_id = child.file_stem().unwrap().to_str().unwrap();
    let unmanaged = || {
        let mut cmd = cli();
        cmd.current_dir(&repo)
            .args(["run", "--manifest"])
            .arg(&manifest)
            .arg("--worktree")
            .arg(&repo)
            .arg("--session-dir")
            .arg(&dir)
            .args([
                "--provider",
                "openai",
                "--model",
                "fixture-model",
                "--approval-mode",
                "full",
                "--authorize-verification",
                "yes",
            ])
            .env("OPENAI_BASE_URL", &srv.url)
            .env("OPENAI_API_KEY", "loopback-fixture-key")
            .env("NO_PROXY", "127.0.0.1");
        cmd
    };
    let child_bytes = fs::read(&child).unwrap();
    task_refused(
        unmanaged().args(["--session", child_id]).output().unwrap(),
        "managed child requires fresh operator admission",
    );
    task_refused(
        unmanaged().args(["--resume", child_id]).output().unwrap(),
        "managed child requires fresh operator admission",
    );
    task_refused(
        unmanaged().arg("--continue").output().unwrap(),
        "no session found for workspace",
    );
    assert_eq!(fs::read(&child).unwrap(), child_bytes);
    let intact = fs::read_to_string(&child).unwrap();
    let mut child_lines: Vec<_> = intact.lines().collect();
    let final_line = child_lines.pop().unwrap();
    let final_record: Value = serde_json::from_str(final_line).unwrap();
    assert_eq!(final_record["kind"], "managed_run_settled");
    let mut duplicate = final_record.clone();
    duplicate["seq"] = json!(final_record["seq"].as_u64().unwrap() + 1);
    fs::write(&child, format!("{intact}{duplicate}\n")).unwrap();
    task_refused(
        task("reconcile").output().unwrap(),
        "outside an admitted unsettled attempt",
    );
    let mut forged = final_record.clone();
    forged["final_record"]["identity"]["spec_rev"] = json!(999);
    fs::write(&child, format!("{}\n{forged}\n", child_lines.join("\n"))).unwrap();
    task_refused(
        task("reconcile").output().unwrap(),
        "identity or digest mismatch",
    );
    fs::write(&parent, pending).unwrap();
    fs::write(&child, format!("{}\n", child_lines.join("\n"))).unwrap();
    assert_eq!(
        value(task("reconcile").output().unwrap())["phase"],
        "interrupted"
    );
    let run_id = project["change"]["identity"]["run_id"].as_str().unwrap();
    let before = fs::read(&parent).unwrap();
    task_refused(
        task("reconcile")
            .args(["--retire", run_id])
            .output()
            .unwrap(),
        "cannot prove interruption occurred before dispatch",
    );
    assert_eq!(fs::read(&parent).unwrap(), before);
    task_refused(
        invoke("resume")
            .args(["--spec-digest", &digest])
            .output()
            .unwrap(),
        "RECONCILE_REQUIRED",
    );
    assert_eq!(srv.requests.lock().unwrap().len(), 3);
}

#[test]
fn goal_mode_operator_binding_and_one_runtime_continuation() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("sessions");
    make_repo(&repo);
    let start = task_json(task_cli(&repo, &dir, &["init"]).output().unwrap());
    let manager = start["manager_id"].as_str().unwrap();
    let task = |verb| {
        let mut cmd = task_cli(&repo, &dir, &[verb, "--manager", manager, "--id", "G"]);
        cmd.env("NO_PROXY", "127.0.0.1");
        cmd
    };
    task_json(
        task("create")
            .args(["--objective", "Goal fixture"])
            .output()
            .unwrap(),
    );
    task_json(task("ready").output().unwrap());
    let manifest = tmp.path().join("goal.json");
    fs::write(&manifest, json!({"task_id":"G","goal":"Edit then review","scope_paths":["src"],"base_ref":"HEAD",
        "max_budget":{"max_steps":8,"max_wall_seconds":60.0,"max_tool_seconds":20.0,"max_output_tokens":12000},
        "verification":{"steps":[{"id":"v","command":["git","version"],"expect":"exit_0","discriminating":false}],
                       "baseline_capture":[],"all_must_pass":true,"at_least_one_discriminating_improves":false}}).to_string()).unwrap();
    let policy = tmp.path().join("policy.json");
    let set = |criterion| {
        fs::write(&policy, json!({"criteria":[criterion],"max_attempts":1,"max_continuations":1,"max_tool_dispatches":4}).to_string()).unwrap()
    };
    let srv = LocalMockServer::start(vec![
        chat_tool_reply(
            "edit",
            "write_file",
            json!({"path":"src/lib.rs","content":"pub fn value() -> u32 { 42 }\n"}),
        ),
        chat_text_reply("Done; take my word for it"),
        chat_tool_reply("status", "goal_status", json!({})),
        chat_tool_reply("review", "git_diff", json!({})),
        chat_text_reply("Reviewed; ready for verification"),
    ]);
    let invoke = |verb| {
        let mut cmd = task(verb);
        cmd.arg("--manifest")
            .arg(&manifest)
            .args([
                "--authorize-verification",
                "yes",
                "--approval-mode",
                "full",
                "--provider",
                "openai",
            ])
            .env("OPENAI_BASE_URL", &srv.url)
            .env("OPENAI_API_KEY", "goal-loopback-synthetic")
            .env("OPENAI_MODEL", "fixture-model")
            .env("OPENAI_TIMEOUT_SECS", "10");
        cmd
    };
    set("unknown");
    task_refused(
        invoke("goal-bind")
            .arg("--goal-policy")
            .arg(&policy)
            .output()
            .unwrap(),
        "goal criteria must map",
    );
    set("v");
    let value = |out: Output| -> Value {
        assert!(out.status.success(), "{} {}", stdout(&out), stderr(&out));
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let bound = value(
        invoke("goal-bind")
            .arg("--goal-policy")
            .arg(&policy)
            .output()
            .unwrap(),
    );
    let digest = bound["spec_digest"].as_str().unwrap();
    assert_eq!(bound["execution_authorized"], false);
    task_refused(
        invoke("start")
            .args(["--spec-digest", digest])
            .output()
            .unwrap(),
        "explicit goal admission required",
    );
    assert!(srv.requests.lock().unwrap().is_empty());
    let out = value(
        invoke("goal-start")
            .args(["--spec-digest", digest])
            .output()
            .unwrap(),
    );
    assert_eq!(out["receipt"]["verdict"], "COMPLETE", "{out}");
    assert_eq!(out["task"]["tasks"][0]["state"], "succeeded");
    assert_eq!(out["task"]["tasks"][0]["goal"]["attempts_reserved"], 1);
    let requests = srv.requests.lock().unwrap();
    assert_eq!(requests.len(), 5);
    assert!(requests[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| t["function"]["name"] == "goal_status"));
    assert!(!requests[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|t| matches!(
            t["function"]["name"].as_str(),
            Some("run_command" | "goal_start" | "goal_resume" | "goal_complete")
        )));
    assert!(requests[2]["messages"]
        .to_string()
        .contains("[HOST goal continuation"));
    assert!(requests[3]["messages"]
        .to_string()
        .contains("continuations_used"));
    drop(requests);
    let reopened = task_json(task("reconcile").output().unwrap());
    assert_eq!(reopened["tasks"][0]["state"], "succeeded");
    assert_eq!(srv.requests.lock().unwrap().len(), 5);
    let journal =
        Journal::read_entries(Path::new(out["receipt"]["journal_path"].as_str().unwrap())).unwrap();
    assert_eq!(
        journal
            .iter()
            .filter(|e| e.payload["event"] == "goal_continuation_committed")
            .count(),
        1
    );
    assert_eq!(
        journal.last().unwrap().payload["goal_progress"]["continuations_used"],
        1
    );

    let parent = dir.join(format!("{manager}.jsonl"));
    let parent_bytes = fs::read_to_string(&parent).unwrap();
    let (admitted, projected) = parent_bytes
        .trim_end_matches('\n')
        .rsplit_once('\n')
        .unwrap();
    let projection: Value = serde_json::from_str(projected).unwrap();
    let child_id = projection["change"]["identity"]["execution_session_id"]
        .as_str()
        .unwrap();
    let child = dir.join(format!("{child_id}.jsonl"));
    let child_bytes = fs::read_to_string(&child).unwrap();
    let (prefix, _) = child_bytes
        .trim_end_matches('\n')
        .rsplit_once('\n')
        .unwrap();
    // Simulate the crash window before either final publication. The original
    // typed continuation and dispatch records, including any compaction, survive.
    fs::write(&parent, format!("{admitted}\n")).unwrap();
    fs::write(&child, format!("{prefix}\n")).unwrap();
    let mut store = SessionStore::open_for_resume(&dir, child_id, &repo).unwrap();
    store
        .append_compaction_with_origins(
            "trace-fold",
            vec![json!({"role":"assistant","content":"Retained summary only"})],
            vec![vb_agent::session::MessageOrigin::Assistant],
        )
        .unwrap();
    drop(store);
    let state = value(task("reconcile").output().unwrap());
    assert_eq!(state["phase"], "interrupted");
    assert_eq!(state["goal_progress"]["continuations_used"], 1);
    assert_eq!(state["goal_progress"]["tool_dispatches_used"], 3);
    task_refused(
        invoke("goal-resume")
            .args(["--spec-digest", digest])
            .output()
            .unwrap(),
        "RECONCILE_REQUIRED",
    );
    assert_eq!(srv.requests.lock().unwrap().len(), 5);
    // Restore the child final only; reconciliation must project it without re-running.
    let forged = child_bytes.replacen("\"ordinal\":1", "\"ordinal\":2", 1);
    assert_ne!(forged, child_bytes);
    fs::write(&child, forged).unwrap();
    task_refused(
        task("reconcile").output().unwrap(),
        "invalid or duplicate goal continuation admission",
    );
    fs::write(&child, child_bytes).unwrap();
    assert_eq!(
        task_json(task("reconcile").output().unwrap())["tasks"][0]["state"],
        "succeeded"
    );
    assert_eq!(srv.requests.lock().unwrap().len(), 5);
}

#[test]
fn task_manager_does_not_publish_a_failed_change_or_reuse_a_poisoned_writer() {
    use vb_agent::managed_tasks::{Handoff, TaskChange};
    use vb_agent::session::{SessionError, SessionWriteFault};

    let root = tempfile::tempdir().unwrap();
    let repo = root.path().join("repo");
    let dir = root.path().join("sessions");
    fs::create_dir(&repo).unwrap();
    let mut store = SessionStore::create_task_manager(&dir, &repo).unwrap();
    let id = store.session_id().to_owned();
    let log = store.jsonl_path().to_owned();
    let initial = fs::read(&log).unwrap();
    let create = || TaskChange::Create {
        id: "T1".into(),
        objective: "Draft only".into(),
        handoff: Handoff::default(),
    };
    store.set_write_fault_for_test(SessionWriteFault::FailNextOnce);
    assert!(matches!(
        store.commit_task_change(create()),
        Err(SessionError::Io(_))
    ));
    assert!(matches!(
        store.commit_task_change(create()),
        Err(SessionError::WriteBroken(_))
    ));
    assert!(store.task_board(Some("T1")).is_err());
    assert_eq!(fs::read(&log).unwrap(), initial);
    drop(store);
    let mut store = SessionStore::open_for_resume(&dir, &id, &repo).unwrap();
    assert!(store.task_board(Some("T1")).is_err());
    // An explicit reopen sees the intact committed prefix. This is a new
    // operator submission, not an automatic replay of the unsuccessful write.
    assert_eq!(store.commit_task_change(create()).unwrap(), 1);
    drop(store);
    let out = task_json(
        task_cli(&repo, &dir, &["show", "--manager", &id, "--id", "T1"])
            .output()
            .unwrap(),
    );
    assert_eq!(out["tasks"][0]["state"], "draft");
}

#[test]
fn native_plan_projects_provider_stop_and_a_bounded_empty_read() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("plans");
    make_repo(&repo);
    let srv = LocalMockServer::start(vec![
        chat_tool_reply("empty", "plan_read", json!({})),
        chat_tool_reply(
            "draft",
            "plan_save",
            json!({"expected_rev":null,"document":plan_document("Read only."),"submit_for_review":false}),
        ),
        json!({}),
    ]);
    let out = plan_json(plan_draft(&repo, &dir, &srv).output().unwrap());
    assert_eq!(out["review_state"], "draft");
    assert_eq!(out["rev"], 1);
    assert_eq!(out["stop_reason"], "provider_stopped");
    let requests = srv.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    let reply = requests[1]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "tool")
        .unwrap()["content"]
        .as_str()
        .unwrap();
    let page: Value = serde_json::from_str(reply.split_once("] ok ").unwrap().1).unwrap();
    assert_eq!(
        page,
        json!({"rev":null,"sha256":null,"content":"","next_offset":null,"review_state":"empty"})
    );
}

#[test]
fn native_plan_superplan_uses_same_review_and_settles_only_valid_specs() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("plans");
    make_repo(&repo);
    let skill = tmp.path().join("skill.md");
    fs::write(
        &skill,
        "Compare two alternatives; fixture methodology marker.",
    )
    .unwrap();
    let mut doc = plan_document("Prefer the narrow design after comparing alternatives.");
    doc["evidence"] = json!([
        {"id":"E1","status":"observed","locator":{"source":"src/lib.rs","span":{"start_line":1,"end_line":3}},"observation":"Matches fixture","limitation":"Only inspected local source"},
        {"id":"E2","status":"unresolved","locator":{"source":"https://example.invalid/docs","unavailable":"Offline scope"},"observation":"Not inspected","limitation":"No network admission"},
        {"id":"E3","status":"asserted","locator":{"source":"src/lib.rs","pin":"fixture-r1"},"observation":"Operator says behavior is intentional","limitation":"Not independently verified"}
    ]);
    let argv = "git version (this is prose, never execute it)";
    doc["phases"] = json!([
        {"id":"P1","prerequisites":[],"scope_notes":["src/lib.rs"],"change":"Establish a fixture","criteria":["C1"],"verification":"Check red first","rollback":"Discard fixture"},
        {"id":"P2","prerequisites":["P1"],"scope_notes":["src/lib.rs"],"change":"Implement later","criteria":["C1"],"verification":argv,"rollback":"Restore previous behavior"}
    ]);
    let mut bad = doc.clone();
    bad["phases"][1]["criteria"] = json!(["missing"]);
    let mut unpinned = doc.clone();
    unpinned["evidence"][0]["locator"] = json!({"source":"src/lib.rs"});
    let mut cycle = doc.clone();
    cycle["phases"][0]["prerequisites"] = json!(["P2"]);
    let mut oversized = doc.clone();
    oversized["phases"][1]["rollback"] = json!("x".repeat(4097));
    let mut misleading = doc.clone();
    misleading["evidence"][1]["status"] = json!("observed");
    let save = |id, document: &Value, rev, submit| {
        chat_tool_reply(
            id,
            "plan_save",
            json!({
                "expected_rev":rev,"document":document,"submit_for_review":submit
            }),
        )
    };
    let srv = LocalMockServer::start(vec![
        save("bad", &bad, Value::Null, true),
        save("unpinned", &unpinned, Value::Null, true),
        save("cycle", &cycle, Value::Null, true),
        save("oversized", &oversized, Value::Null, true),
        save("misleading", &misleading, Value::Null, true),
        save("draft", &doc, Value::Null, false),
        chat_tool_reply(
            "preview",
            "plan_read",
            json!({"section":"phases","offset":0,"limit":24}),
        ),
        save("submit", &doc, json!(1), true),
    ]);
    let shortcut = |srv: &LocalMockServer| {
        let draft = plan_draft(&repo, &dir, srv);
        let mut cmd = cli();
        cmd.arg("/superplan")
            .args(draft.get_args().skip(2))
            .envs(draft.get_envs().filter_map(|(k, v)| v.map(|v| (k, v))));
        cmd
    };
    let before = fs::read(repo.join(".git/index")).unwrap();
    let out = plan_json(
        shortcut(&srv)
            .arg("--superplan-skill")
            .arg(&skill)
            .output()
            .unwrap(),
    );
    assert_eq!(out["review_state"], "in_review");
    assert_eq!(out["depth"], "super");
    assert_eq!(out["rev"], 2);
    let id = out["plan_id"].as_str().unwrap();
    let log = fs::read_to_string(dir.join(format!("{id}.jsonl"))).unwrap();
    for reason in [
        "unknown criterion reference",
        "requires pin or span",
        "cyclic phase prerequisites",
        "invalid phase text",
        "unavailable evidence must be unresolved",
    ] {
        assert!(log.contains(reason), "missing rejection: {reason}");
    }
    assert!(!log.contains("workspace_anchor"));
    let requests = srv.requests.lock().unwrap();
    assert_eq!(requests.len(), 8);
    assert!(requests[0]["messages"]
        .to_string()
        .contains("fixture methodology marker"));
    let names: std::collections::BTreeSet<_> = requests[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["function"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "read_file",
            "list_files",
            "search_files",
            "plan_read",
            "plan_save"
        ]
        .into_iter()
        .collect()
    );
    let preview = requests[7]["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["tool_call_id"] == "preview")
        .unwrap();
    let page: Value = serde_json::from_str(
        preview["content"]
            .as_str()
            .unwrap()
            .split_once("] ok ")
            .unwrap()
            .1,
    )
    .unwrap();
    assert_eq!(page["next_offset"], 24);
    drop(requests);
    let shown = plan_json(plan_cli(&repo, &dir, "show").arg(id).output().unwrap());
    assert_eq!(shown["depth"], "super");
    let artifact = shown["artifact"].as_str().unwrap();
    let hash = vb_agent::types::sha256_hex(artifact.as_bytes());
    assert_eq!(shown["sha256"], hash);
    assert_eq!(
        serde_json::from_str::<Value>(artifact).unwrap()["document"],
        doc
    );
    let export = plan_cli(&repo, &dir, "export").arg(id).output().unwrap();
    assert!(export.status.success());
    let rendered = stdout(&export);
    assert!(rendered.contains("unavailable: Offline scope"));
    assert!(rendered.contains(argv));
    assert!(rendered.contains(page["content"].as_str().unwrap()));
    let resumed = plan_json(
        shortcut(&srv)
            .args(["--resume", id])
            .env_remove("OPENAI_API_KEY")
            .output()
            .unwrap(),
    );
    assert_eq!(resumed["sha256"], hash);
    let wrong_depth = plan_draft(&repo, &dir, &srv)
        .args(["--resume", id, "--depth", "normal"])
        .output()
        .unwrap();
    assert_eq!(wrong_depth.status.code(), Some(2));
    assert!(stderr(&wrong_depth).contains("depth does not match"));
    assert_eq!(srv.requests.lock().unwrap().len(), 8);
    let done = plan_json(
        plan_cli(&repo, &dir, "approve")
            .args([&format!("{id}@2"), &hash])
            .output()
            .unwrap(),
    );
    assert_eq!(done["review_state"], "approved");
    assert_eq!(done["depth"], "super");
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), before);
}

#[test]
fn native_plan_review_reopens_and_only_exact_operator_decisions_can_transition() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("plans");
    make_repo(&repo);
    let doc = plan_document("Inspect first; preserve the public API.");
    let srv = LocalMockServer::start(vec![
        chat_tool_reply(
            "save",
            "plan_save",
            json!({"expected_rev":null,"document":doc,"submit_for_review":false}),
        ),
        chat_tool_reply(
            "read",
            "plan_read",
            json!({"section":"strategy","limit":10}),
        ),
        chat_tool_reply(
            "submit",
            "plan_save",
            json!({"expected_rev":1,"document":doc,"submit_for_review":true}),
        ),
    ]);
    let pending = plan_json(plan_draft(&repo, &dir, &srv).output().unwrap());
    let id = pending["plan_id"].as_str().unwrap();
    let hash = pending["sha256"].as_str().unwrap();
    let reference = format!("{id}@2");
    assert_eq!(pending["review_state"], "in_review");
    assert_eq!(pending["rev"], 2);
    let requests = srv.requests.lock().unwrap();
    assert_eq!(requests.len(), 3);
    for (index, needle) in [(1, "draft"), (2, "Inspect fi")] {
        assert!(requests[index]["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["role"] == "tool" && m["content"].as_str().unwrap().contains(needle)));
    }
    drop(requests);
    let log = dir.join(format!("{id}.jsonl"));
    let bytes = fs::read(&log).unwrap();
    let stored = String::from_utf8(bytes.clone()).unwrap();
    let records: Vec<Value> = stored
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let revisions: Vec<_> = records
        .iter()
        .filter(|r| r["kind"] == "plan_revision_committed")
        .collect();
    assert_eq!(revisions.len(), 2);
    assert!(!stored.contains("workspace_anchor"));
    assert!(!records
        .iter()
        .any(|r| r["message"]["tool_call_id"] == "submit"));
    let shown = plan_json(plan_cli(&repo, &dir, "show").arg(id).output().unwrap());
    assert_eq!(shown["sha256"], hash);
    let artifact = shown["artifact"].as_str().unwrap();
    assert_eq!(artifact, revisions[1]["artifact"].as_str().unwrap());
    assert_eq!(vb_agent::types::sha256_hex(artifact.as_bytes()), hash);
    assert_eq!(
        serde_json::from_str::<Value>(artifact).unwrap()["document"],
        doc
    );
    // Rehash a substituted artifact and its reply, but leave the save envelope intact.
    let mut forged = records.clone();
    let commit = forged
        .iter_mut()
        .find(|r| r["tool_call_id"] == "submit" && r["kind"] == "plan_revision_committed")
        .unwrap();
    let altered = artifact.replace("Inspect first;", "Inspect altered;");
    let altered_hash = vb_agent::types::sha256_hex(altered.as_bytes());
    commit["artifact"] = json!(altered);
    commit["sha256"] = json!(altered_hash);
    commit["reply"]["content"] = json!(commit["reply"]["content"]
        .as_str()
        .unwrap()
        .replace(hash, &altered_hash));
    fs::write(
        &log,
        forged
            .iter()
            .map(|line| format!("{line}\n"))
            .collect::<String>(),
    )
    .unwrap();
    let refused = plan_cli(&repo, &dir, "show").arg(id).output().unwrap();
    assert_eq!(refused.status.code(), Some(2));
    assert!(stderr(&refused).contains("plan artifact does not match pending save envelope"));
    fs::write(&log, &bytes).unwrap();
    let export = || plan_cli(&repo, &dir, "export").arg(id).output().unwrap();
    let rendered = export();
    assert!(rendered.status.success());
    assert!(stdout(&rendered).contains("## Acceptance checks\n\n- **C1**"));
    assert_eq!(rendered.stdout, export().stdout);

    let paused = LocalMockServer::start(vec![]);
    let same = plan_json(
        plan_draft(&repo, &dir, &paused)
            .args(["--resume", id])
            .output()
            .unwrap(),
    );
    assert_eq!(same["review_state"], "in_review");
    assert_eq!(paused.requests.lock().unwrap().len(), 0);
    let stale = plan_cli(&repo, &dir, "approve")
        .args([&reference, &"0".repeat(64)])
        .output()
        .unwrap();
    assert_eq!(stale.status.code(), Some(2));
    assert!(stderr(&stale).contains("pending revision or digest does not match"));
    assert_eq!(fs::read(&log).unwrap(), bytes);

    // The same SessionStore lock fences owner decisions while another writer owns the plan.
    let lock = SessionStore::open_for_resume(&dir, id, &repo).unwrap();
    let busy = plan_cli(&repo, &dir, "approve")
        .args([&reference, hash])
        .output()
        .unwrap();
    assert_eq!(busy.status.code(), Some(2));
    assert!(stderr(&busy).to_lowercase().contains("lock"));
    drop(lock);
    let changes = plan_json(
        plan_cli(&repo, &dir, "request-changes")
            .args([&reference, hash, "Name the risk."])
            .output()
            .unwrap(),
    );
    assert_eq!(changes["review_state"], "changes_requested");

    let srv = LocalMockServer::start(vec![
        chat_tool_reply(
            "stale-save",
            "plan_save",
            json!({"expected_rev":1,"document":doc,"submit_for_review":true}),
        ),
        chat_tool_reply(
            "revise",
            "plan_save",
            json!({"expected_rev":2,"document":plan_document("Risk: behavior changes."),"submit_for_review":true}),
        ),
    ]);
    let revised = plan_json(
        plan_draft(&repo, &dir, &srv)
            .args(["--resume", id])
            .output()
            .unwrap(),
    );
    assert_eq!(revised["rev"], 3);
    assert!(srv.requests.lock().unwrap()[1]["messages"]
        .to_string()
        .contains("stale plan revision"));
    assert_ne!(revised["sha256"], hash);
    let old = plan_cli(&repo, &dir, "approve")
        .args([&reference, hash])
        .output()
        .unwrap();
    assert_eq!(old.status.code(), Some(2));
    let approved = plan_json(
        plan_cli(&repo, &dir, "approve")
            .args([&format!("{id}@3"), revised["sha256"].as_str().unwrap()])
            .output()
            .unwrap(),
    );
    assert_eq!(approved["review_state"], "approved");
    let before = fs::read(&log).unwrap();
    let forbidden = openai_cli_cmd(&repo, &paused.url, "2")
        .arg("--session-dir")
        .arg(&dir)
        .args(["--resume", id, "--verify", "--", "git", "version"])
        .output()
        .unwrap();
    assert_eq!(forbidden.status.code(), Some(2));
    assert!(stderr(&forbidden).contains("planning session cannot be used for execution"));
    assert_eq!(fs::read(&log).unwrap(), before);
    let execution = LocalMockServer::start(vec![chat_text_reply("Separate authorized run.")]);
    let normal = openai_cli_cmd(&repo, &execution.url, "2")
        .arg("--no-session")
        .args(["--verify", "--", "git", "version"])
        .output()
        .unwrap();
    assert_eq!(execution.requests.lock().unwrap().len(), 1);
    let identity = parse_run_identity(&stderr(&normal));
    let journal =
        Journal::read_entries(Path::new(identity["journal_path"].as_str().unwrap())).unwrap();
    assert!(journal
        .iter()
        .any(|e| e.kind == "VERIFIER" && e.payload["verdict"] == "BASELINE"));
}

#[test]
fn native_plan_reads_but_never_dispatches_writes_processes_plugins_or_finishes() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("plans");
    make_repo(&repo);
    let mut batch = chat_tool_reply("read", "read_file", json!({"path":"src/lib.rs"}));
    let calls = batch["choices"][0]["message"]["tool_calls"]
        .as_array_mut()
        .unwrap();
    for (i, name, args) in [
        (1, "list_files", json!({})),
        (2, "search_files", json!({"pattern":"pub fn add"})),
        (
            3,
            "read_file",
            json!({"path":"src/lib.rs","skill":"hidden"}),
        ),
        (
            4,
            "write_file",
            json!({"path":"src/no.rs","content":"unauthorized"}),
        ),
        (5, "run_command", json!({"argv":["git","version"]})),
        (6, "git_snapshot", json!({})),
        (7, "git_diff", json!({})),
        (8, "finish.try_complete", json!({})),
        (9, "plan_approve", json!({})),
        (12, "read_file", json!({"path":"../outside.txt"})),
        (13, "read_file", json!({"path":"src/lib.rs:hidden"})),
        (
            14,
            "plan_save",
            json!({"expected_rev":null,"document":{"objective":"x","scope_notes":["x"],"strategy_md":"x","criteria":[{"id":"a","check":"x"},{"id":"a","check":"y"}]},"submit_for_review":true}),
        ),
        (
            15,
            "plan_save",
            json!({"document":plan_document("No expected revision."),"submit_for_review":true}),
        ),
        (
            10,
            "plan_save",
            json!({"expected_rev":null,"document":plan_document("Inspect."),"submit_for_review":true}),
        ),
        (
            11,
            "plan_save",
            json!({"expected_rev":1,"document":plan_document("Replace pending."),"submit_for_review":false}),
        ),
    ] {
        calls.push(
            chat_tool_reply(&format!("call-{i}"), name, args)["choices"][0]["message"]
                ["tool_calls"][0]
                .clone(),
        );
    }
    let srv = LocalMockServer::start(vec![batch, chat_text_reply("must not be requested")]);
    let git_before = fs::read(repo.join(".git/index")).unwrap();
    let obj_count = || fs::read_dir(repo.join(".git/objects")).unwrap().count();
    let objects_before = obj_count();
    for flags in [
        ["--tool-plugin", "fixture"],
        ["--verify", "--"],
        ["--loop", "plugin:fixture"],
    ] {
        let out = plan_draft(&repo, &dir, &srv).args(flags).output().unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(stderr(&out).contains("not allowed in plan draft"));
    }
    assert!(!dir.exists());
    assert!(srv.requests.lock().unwrap().is_empty());
    let value = plan_json(plan_draft(&repo, &dir, &srv).output().unwrap());
    assert_eq!(value["review_state"], "in_review");
    assert_eq!(value["rev"], 1);
    let req = srv.requests.lock().unwrap();
    assert_eq!(req.len(), 1, "no extra generation after submission");
    let names: std::collections::BTreeSet<_> = req[0]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["function"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "read_file",
            "list_files",
            "search_files",
            "plan_read",
            "plan_save"
        ]
        .into_iter()
        .collect()
    );
    let log = fs::read_to_string(dir.join(format!("{}.jsonl", value["plan_id"].as_str().unwrap())))
        .unwrap();
    let records: Vec<Value> = log
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    for (id, needle) in [
        ("read", "pub fn add"),
        ("call-1", "src/lib.rs"),
        ("call-2", "pub fn add"),
    ] {
        assert!(
            records.iter().any(|r| r["message"]["tool_call_id"] == id
                && r["message"]["content"].as_str().unwrap().contains(needle)),
            "{id}"
        );
    }
    for i in 3..=9 {
        assert!(
            log.contains(&format!("tool result call-{i}] error PLAN_TOOL_DENIED")),
            "call-{i}: {log}"
        );
    }
    assert!(log.contains("tool result call-11] error") && log.contains("pending plan is frozen"));
    assert!(log.contains("tool result call-12] error ESCAPE"));
    assert!(log.contains("tool result call-13] error PLAN_TOOL_DENIED"));
    assert!(log.contains("tool result call-14] error invalid or duplicate acceptance criterion"));
    assert!(log.contains("tool result call-15] error invalid plan_save fields"));
    assert!(!repo.join("src/no.rs").exists());
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), git_before);
    assert_eq!(obj_count(), objects_before);
}

#[test]
fn native_plan_recovers_a_torn_tail_before_review_without_model_work() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let dir = tmp.path().join("plans");
    make_repo(&repo);
    let srv = LocalMockServer::start(vec![chat_tool_reply(
        "submit",
        "plan_save",
        json!({"expected_rev":null,"document":plan_document("Inspect."),"submit_for_review":true}),
    )]);
    let pending = plan_json(plan_draft(&repo, &dir, &srv).output().unwrap());
    let id = pending["plan_id"].as_str().unwrap();
    let log = dir.join(format!("{id}.jsonl"));
    let intact = fs::read(&log).unwrap();
    let suffix = b"{\"kind\":\"plan_review_decided\"";
    OpenOptions::new()
        .append(true)
        .open(&log)
        .unwrap()
        .write_all(suffix)
        .unwrap();
    let frozen = plan_json(plan_cli(&repo, &dir, "show").arg(id).output().unwrap());
    assert_eq!(frozen["review_state"], "in_review");
    assert!(fs::read(&log).unwrap().ends_with(suffix));
    let draft = plan_draft(&repo, &dir, &srv)
        .args(["--resume", id])
        .env_remove("OPENAI_API_KEY")
        .output()
        .unwrap();
    assert_eq!(plan_json(draft)["review_state"], "in_review");
    assert_eq!(srv.requests.lock().unwrap().len(), 1);
    assert!(
        fs::read(&log).unwrap() == intact,
        "explicit resume must truncate only the torn suffix"
    );
    let withdrawn = plan_json(
        plan_cli(&repo, &dir, "withdraw")
            .args([&format!("{id}@1"), pending["sha256"].as_str().unwrap()])
            .output()
            .unwrap(),
    );
    assert_eq!(withdrawn["review_state"], "withdrawn");
}

#[test]
fn checklist_default_cli_commits_settlement_and_restores_wire_context() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    make_repo(&repo);
    let items = json!([{"text":"Inspect the fixture","status":"completed"}]);
    let first = LocalMockServer::start(vec![
        chat_tool_reply("checklist-write", "task_plan", json!({"items": items})),
        chat_text_reply("Verification remains separate."),
    ]);
    let out = openai_cli_cmd(&repo, &first.url, "2")
        .arg("--session-dir").arg(&sessions)
        .args(["--verify", "--", "git", "version"]).output().unwrap();
    let identity = parse_run_identity(&stderr(&out));
    let requests = first.requests.lock().unwrap();
    // Ordinary --verify runs observe improvement but no longer require it
    // (7a90d98): a green baseline with no red-to-green transition still
    // completes. The checklist settlement below is what this test pins.
    assert_eq!(out.status.code(), Some(0), "green baseline completes: {}\n{}", stdout(&out), stderr(&out));
    let journal = Journal::read_entries(Path::new(identity["journal_path"].as_str().unwrap())).unwrap();
    assert!(journal.iter().any(|e| e.kind == "VERIFIER" && e.payload["verdict"] == "PASS"
        && e.payload["step_exits"]["verify"] == 0 && e.payload["improved"] == false),
        "a completed checklist must still pass independent verification");
    assert_eq!(requests.len(), 2, "{} {}", stdout(&out), stderr(&out));
    assert!(requests[0]["tools"].as_array().unwrap().iter().any(|t| t["function"]["name"] == "task_plan"),
        "persistent CLI session must advertise task_plan by default");
    let log = fs::read_to_string(identity["session_path"].as_str().unwrap()).unwrap();
    let records: Vec<Value> = log.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    let commits: Vec<_> = records.iter().filter(|r| r["kind"] == "task_plan_committed").collect();
    assert_eq!(commits.len(), 1, "one state-and-settlement record");
    let commit = commits[0];
    assert_eq!(records[0]["schema_version"], 2);
    assert_eq!(commit["items"], items);
    assert_eq!(commit["tool_call_id"], "checklist-write");
    assert!(requests[1]["messages"].as_array().unwrap().contains(&commit["reply"]));
    assert!(!requests[1]["messages"].to_string().contains("[UNTRUSTED Runtime checklist"),
        "a visible fresh response already carries the current checklist");
    assert!(!records.iter().any(|r| r["message"]["tool_call_id"] == "checklist-write"
        || r["kind"] == "tool_call_completed" && r["tool_call_id"] == "checklist-write"));
    drop(requests);

    // A different budget changes the contract hash. Likewise an opt-out on
    // an existing v2 session suppresses the projection without erasing state.
    for (steps, opt_out) in [("3", false), ("2", true)] {
        let srv = LocalMockServer::start(vec![chat_text_reply("Do not import a checklist here.")]);
        let mut cmd = openai_cli_cmd(&repo, &srv.url, steps);
        if opt_out { cmd.arg("--no-checklist"); }
        let out = cmd.arg("--session-dir").arg(&sessions)
            .args(["--resume", identity["session_id"].as_str().unwrap()])
            .args(["--verify", "--", "git", "version"]).output().unwrap();
        let requests = srv.requests.lock().unwrap();
        assert_eq!(requests.len(), 1, "{}", stderr(&out));
        assert!(!requests[0]["messages"].to_string().contains("[UNTRUSTED Runtime checklist"));
        assert_eq!(requests[0]["tools"].to_string().contains("task_plan"), !opt_out);
    }

    let resume = LocalMockServer::start(vec![
        chat_tool_reply("checklist-read", "task_plan", json!({})),
        chat_tool_reply("checklist-clear", "task_plan", json!({"items":[]})),
    ]);
    let out = openai_cli_cmd(&repo, &resume.url, "2")
        .arg("--session-dir").arg(&sessions)
        .args(["--resume", identity["session_id"].as_str().unwrap()])
        .args(["--verify", "--", "git", "version"]).output().unwrap();
    let requests = resume.requests.lock().unwrap();
    assert_eq!(requests.len(), 2, "{} {}", stdout(&out), stderr(&out));
    let contexts: Vec<_> = requests[0]["messages"].as_array().unwrap().iter()
        .filter_map(|m| m["content"].as_str())
        .filter(|s| s.starts_with("[UNTRUSTED Runtime checklist"))
        .collect();
    assert_eq!(contexts.len(), 1);
    assert!(contexts[0].contains("Inspect the fixture") && contexts[0].contains("\"needs_recheck\":true"));
    let second = requests[1]["messages"].to_string();
    assert!(!second.contains("[UNTRUSTED Runtime checklist"));
    assert!(second.contains("checklist-read"), "the exact current read reply avoids a redundant context row");
    let log = fs::read_to_string(identity["session_path"].as_str().unwrap()).unwrap();
    assert!(!log.contains("[UNTRUSTED Runtime checklist"), "wire context must not become durable conversation input");
    let commits: Vec<Value> = log.lines().map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|r| r["kind"] == "task_plan_committed").collect();
    assert_eq!(commits.len(), 2, "read does not change the revision");
    assert_eq!(commits[1]["tool_call_id"], "checklist-clear");
    assert_eq!(commits[1]["items"], json!([]));
}

#[test]
fn completed_checklist_cannot_bypass_failing_verification() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    make_repo(&repo);
    let server = LocalMockServer::start(vec![
        chat_tool_reply("checklist-write", "task_plan", json!({
            "items": [{"text":"Inspect the fixture", "status":"completed"}]
        })),
        chat_text_reply("Verification remains separate."),
    ]);
    let out = openai_cli_cmd(&repo, &server.url, "2")
        .arg("--session-dir").arg(tmp.path().join("sessions"))
        .args(["--verify", "--", "git", "rev-parse", "--verify", "refs/heads/absent"])
        .output().unwrap();
    assert_eq!(out.status.code(), Some(1), "all checked must not bypass verification: {}", stderr(&out));
    let identity = parse_run_identity(&stderr(&out));
    let log = fs::read_to_string(identity["session_path"].as_str().unwrap()).unwrap();
    assert!(log.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).any(|r|
        r["kind"] == "task_plan_committed" && r["items"][0]["status"] == "completed"));
    let journal = Journal::read_entries(Path::new(identity["journal_path"].as_str().unwrap())).unwrap();
    assert!(journal.iter().any(|e| e.kind == "VERIFIER" && e.payload["verdict"] == "FAIL"
        && e.payload["step_exits"]["verify"] == 128));
}

#[test]
fn checklist_disabled_in_fresh_opt_out_v1_resume_and_no_session() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    make_repo(&repo);
    let mut v1_id = String::new();
    for mode in ["--no-checklist", "--resume", "--no-session"] {
        let srv = LocalMockServer::start(vec![
            chat_tool_reply(&format!("disabled-plan{mode}"), "task_plan", json!({"items":[]})),
            chat_text_reply("The checklist was refused."),
        ]);
        let mut cmd = openai_cli_cmd(&repo, &srv.url, "2");
        if mode == "--resume" {
            cmd.args([mode, &v1_id]);
        } else {
            cmd.arg(mode);
        }
        let out = cmd.arg("--session-dir").arg(&sessions)
            .args(["--verify", "--", "git", "version"]).output().unwrap();
        let identity = parse_run_identity(&stderr(&out));
        let requests = srv.requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "{mode}: {}", stderr(&out));
        assert!(!requests[0]["tools"].to_string().contains("task_plan"));
        assert!(requests[1]["messages"].to_string().contains("durable checklist is not enabled"));
        if mode == "--no-session" {
            assert!(identity.get("session_path").is_none());
        } else {
            let log = fs::read_to_string(identity["session_path"].as_str().unwrap()).unwrap();
            let header: Value = serde_json::from_str(log.lines().next().unwrap()).unwrap();
            assert_eq!(header["schema_version"], 1);
            assert!(!log.contains("task_plan_committed"));
            v1_id = identity["session_id"].as_str().unwrap().to_string();
        }
    }
}

#[test]
fn req01_req02_req03_cli_default_on_no_session_and_selector_conflicts() {
    // Unit-level check for config selector validation.
    assert_eq!(
        resolve_session_selection(false, None, false, None)
            .unwrap()
            .mode,
        SessionMode::CreateNew
    );
    assert_eq!(
        resolve_session_selection(true, None, false, None)
            .unwrap()
            .mode,
        SessionMode::Disabled
    );
    assert!(resolve_session_selection(true, Some("s1"), false, None).is_err());
    assert!(resolve_session_selection(true, None, true, None).is_err());
    assert!(resolve_session_selection(false, Some("s1"), true, None).is_err());

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    make_repo(&repo);
    let profile_dir = tmp.path().join("user_profile");
    fs::create_dir_all(&profile_dir).unwrap();

    // 1. Default-on persistence writes into user-profile data dir.
    let mut cmd = cli();
    cmd.args([
        "run",
        "--worktree",
        repo.to_str().unwrap(),
        "--goal",
        "default on test",
        "--verify",
        "--",
        "git",
        "version",
    ]);
    #[cfg(windows)]
    cmd.env("LOCALAPPDATA", &profile_dir);
    #[cfg(not(windows))]
    cmd.env("XDG_DATA_HOME", &profile_dir);
    let out = cmd.output().unwrap();
    let id = parse_run_identity(&stderr(&out));
    let session_id = id["session_id"]
        .as_str()
        .expect("default-on run must emit session_id");
    let session_path = PathBuf::from(
        id["session_path"]
            .as_str()
            .expect("default-on run must emit session_path"),
    );
    assert!(
        session_path.starts_with(profile_dir.join("vb-agent").join("sessions")),
        "expected session under user profile dir, got {}",
        session_path.display()
    );
    assert!(session_path.is_file());
    assert!(session_path.with_extension("lock").is_file());
    assert!(stdout(&out).contains(&format!("session: {session_id}")));

    // 2. --no-session creates zero files in --session-dir and omits session output.
    let empty_dir = tmp.path().join("no_session_dir");
    fs::create_dir_all(&empty_dir).unwrap();
    let out_no = cli()
        .args([
            "run",
            "--worktree",
            repo.to_str().unwrap(),
            "--goal",
            "no session test",
            "--no-session",
            "--session-dir",
            empty_dir.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    let id_no = parse_run_identity(&stderr(&out_no));
    assert!(id_no.get("session_id").is_none());
    assert!(!stdout(&out_no).contains("\nsession: "));
    assert_eq!(fs::read_dir(&empty_dir).unwrap().count(), 0);

    // 3. Conflicting/invalid flags fail closed (exit 2) before side effects.
    let regular_file = tmp.path().join("not_a_dir.txt");
    fs::write(&regular_file, "file").unwrap();
    for bad_args in [
        vec!["--no-session", "--continue"],
        vec!["--no-session", "--resume", "abc"],
        vec!["--resume", "abc", "--continue"],
        vec!["--resume", "../escape"],
        vec!["--session-dir", regular_file.to_str().unwrap()],
    ] {
        let out_bad = cli()
            .args([
                "run",
                "--worktree",
                repo.to_str().unwrap(),
                "--goal",
                "bad flags",
            ])
            .args(&bad_args)
            .args(["--verify", "--", "git", "version"])
            .output()
            .unwrap();
        assert_eq!(
            out_bad.status.code(),
            Some(2),
            "bad args {bad_args:?} must exit 2: {}",
            stderr(&out_bad)
        );
    }
}

#[test]
fn req04_req05_cli_resume_and_continue_cwd_scoped_offline() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    let repo_c = tmp.path().join("repo_c");
    for r in [&repo_a, &repo_b, &repo_c] {
        make_repo(r);
    }

    // Run 1 on repo A: 1 tool call (read_file) then step cap stops loop.
    let srv1 = LocalMockServer::start(vec![chat_tool_reply(
        "call_r1",
        "read_file",
        json!({"path": "src/lib.rs"}),
    )]);
    let out1 = openai_cli_cmd(&repo_a, &srv1.url, "1")
        .args([
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    let id1 = parse_run_identity(&stderr(&out1));
    let sess_a = id1["session_id"].as_str().unwrap().to_string();

    // Create a newer session in repo B inside the same --session-dir.
    thread::sleep(Duration::from_millis(25));
    let srv_b = LocalMockServer::start(vec![chat_text_reply("done b")]);
    let out_b = openai_cli_cmd(&repo_b, &srv_b.url, "1")
        .args([
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    let id_b = parse_run_identity(&stderr(&out_b));
    let sess_b = id_b["session_id"].as_str().unwrap().to_string();
    assert_ne!(sess_a, sess_b);

    // Run 2 on repo A with --continue (with child cwd == repo A) must select sess_a (NOT newer sess_b) and replay call_r1!
    let srv2 = LocalMockServer::start(vec![chat_text_reply("resumed ok")]);
    let out2 = openai_cli_cmd(&repo_a, &srv2.url, "1")
        .current_dir(&repo_a)
        .args([
            "--continue",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    let id2 = parse_run_identity(&stderr(&out2));
    assert_eq!(id2["session_id"].as_str().unwrap(), sess_a);
    let reqs2 = srv2.requests.lock().unwrap().clone();
    assert_eq!(reqs2.len(), 1);
    let msgs2 = reqs2[0]["messages"].as_array().unwrap();
    assert!(
        msgs2
            .iter()
            .any(|m| m["role"] == "tool" && m["tool_call_id"] == "call_r1"),
        "resumed request must carry prior turn tool result: {msgs2:?}"
    );

    // Negative: --resume of repo A session from repo B fails closed (exit 2).
    let out_mismatch = cli()
        .args([
            "run",
            "--worktree",
            repo_b.to_str().unwrap(),
            "--goal",
            "wrong repo",
            "--resume",
            &sess_a,
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_eq!(out_mismatch.status.code(), Some(2));
    assert!(stderr(&out_mismatch).contains("workspace mismatch"));

    // Negative: --continue in repo C (cwd == repo C, no sessions) fails closed (exit 2).
    let out_empty = cli()
        .current_dir(&repo_c)
        .args([
            "run",
            "--worktree",
            repo_c.to_str().unwrap(),
            "--goal",
            "no sessions",
            "--continue",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_eq!(out_empty.status.code(), Some(2));
}

#[test]
fn req06_cross_process_lock_contention_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);

    // Hold real OS lock in parent process while spawning CLI child.
    let store = SessionStore::create_with_id(&sessions, "contended_1", &repo).unwrap();
    let jsonl_path = store.jsonl_path().to_path_buf();
    let lock_path = store.lock_path().to_path_buf();
    let before = fs::read(&jsonl_path).unwrap();

    let out_locked = cli()
        .args([
            "run",
            "--worktree",
            repo.to_str().unwrap(),
            "--goal",
            "contended",
            "--resume",
            "contended_1",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_eq!(out_locked.status.code(), Some(2));
    assert!(
        stderr(&out_locked).contains("already locked"),
        "expected lock error: {}",
        stderr(&out_locked)
    );
    assert_eq!(fs::read(&jsonl_path).unwrap(), before);

    drop(store);
    assert!(lock_path.exists(), "lock sidecar must remain persistent");

    let out_unlocked = cli()
        .args([
            "run",
            "--worktree",
            repo.to_str().unwrap(),
            "--goal",
            "unlocked",
            "--resume",
            "contended_1",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_ne!(
        out_unlocked.status.code(),
        Some(2),
        "unlocked resume must proceed: {}",
        stderr(&out_unlocked)
    );
    assert!(lock_path.exists());
}

#[test]
fn req07_cli_torn_tail_repair_journals_and_interior_corruption_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);

    let jsonl_path = {
        let mut s = SessionStore::create_with_id(&sessions, "cli_torn", &repo).unwrap();
        s.append_message(json!({"role": "assistant", "content": "prior"}))
            .unwrap();
        s.jsonl_path().to_path_buf()
    };
    let valid_len = fs::metadata(&jsonl_path).unwrap().len();
    let torn = br#"{"kind":"message","seq":2,"timestamp_ms":99,"message":{"role":"us"#;
    {
        let mut f = OpenOptions::new().append(true).open(&jsonl_path).unwrap();
        f.write_all(torn).unwrap();
        f.sync_all().unwrap();
    }
    let torn_sha = vb_agent::types::sha256_hex(torn);

    let out = cli()
        .args([
            "run",
            "--worktree",
            repo.to_str().unwrap(),
            "--goal",
            "after torn",
            "--resume",
            "cli_torn",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(2), "{}", stderr(&out));
    let err = stderr(&out);
    assert!(
        err.contains("repaired incomplete trailing record"),
        "missing torn-tail warning: {err}"
    );
    let id = parse_run_identity(&err);
    let entries = Journal::read_entries(Path::new(id["journal_path"].as_str().unwrap())).unwrap();
    let torn_ev = entries
        .iter()
        .find(|e| e.payload["event"] == EVENT_SESSION_TORN_TAIL_REPAIRED)
        .expect("journal must record torn-tail repair");
    assert_eq!(torn_ev.payload["byte_start"], valid_len);
    assert_eq!(torn_ev.payload["byte_end"], valid_len + torn.len() as u64);
    assert_eq!(torn_ev.payload["sha256"], torn_sha);
    let sidecar = PathBuf::from(torn_ev.payload["sidecar_path"].as_str().unwrap());
    assert!(sidecar.is_file());

    // Negative: interior corruption fails closed (exit 2) without modifying bytes.
    let bad_path = {
        let mut s = SessionStore::create_with_id(&sessions, "cli_bad_interior", &repo).unwrap();
        s.append_message(json!({"role": "assistant", "content": "ok"}))
            .unwrap();
        s.jsonl_path().to_path_buf()
    };
    {
        let mut f = OpenOptions::new().append(true).open(&bad_path).unwrap();
        f.write_all(b"{\"broken\n").unwrap();
        f.write_all(
            b"{\"kind\":\"message\",\"seq\":3,\"timestamp_ms\":1,\"message\":{\"role\":\"user\",\"content\":\"ok\"}}\n",
        )
        .unwrap();
    }
    let before = fs::read(&bad_path).unwrap();
    let out_bad = cli()
        .args([
            "run",
            "--worktree",
            repo.to_str().unwrap(),
            "--goal",
            "should fail",
            "--resume",
            "cli_bad_interior",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_eq!(out_bad.status.code(), Some(2));
    assert_eq!(fs::read(&bad_path).unwrap(), before);
}

fn test_contract(goal: &str) -> TaskContract {
    TaskContract {
        task_id: "sess-test".into(),
        goal: goal.into(),
        scope_paths: vec!["src".into()],
        test_command: vec!["git".into(), "version".into()],
        verification: Some(VerificationPlan {
            steps: vec![VerificationStep {
                id: "v".into(),
                command: vec!["git".into(), "version".into()],
                expect: "exit_0".into(),
                discriminating: true,
            }],
            baseline_capture: vec!["v".into()],
            all_must_pass: true,
            at_least_one_discriminating_improves: false,
        }),
        max_budget: Budget {
            max_steps: 6,
            max_wall_seconds: 60.0,
            max_tool_seconds: 30.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn engine_cfg(
    repo: &Path,
    journal_path: PathBuf,
    index_path: PathBuf,
    policy: vb_agent::policy::PolicyManifest,
    context_policy: ContextPolicy,
    context_budget_tokens: usize,
) -> EngineConfig {
    EngineConfig {
        model_id: "mock".into(),
        worktree: repo.to_path_buf(),
        index_path,
        journal_path,
        policy,
        scope_paths: vec!["src".into()],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: None,
        tool_plugins: Vec::new(),
        context_budget_tokens,
        context_policy,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: Vec::new(),
    }
}

#[test]
fn checklist_commit_fault_runs_after_witness_and_refuses_dispatch_and_completion() {
    use vb_agent::session::SessionWriteFault;
    use vb_agent::types::ToolCall;

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    make_repo(&repo);
    let contract = test_contract("checklist fault control");
    let policy = vb_agent::policy::PolicyManifest::for_mode(vb_agent::policy::CommandMode::Full);
    let path_to_edit = repo.join("src/lib.rs");
    let original = fs::read_to_string(&path_to_edit).unwrap();
    for fail in [false, true] {
        let mut store = SessionStore::create_with_checklist(&sessions, &repo).unwrap();
        let path = store.jsonl_path().to_owned();
        let id = store.session_id().to_owned();
        if fail {
            store.set_write_fault_for_test(SessionWriteFault::FailNextChecklistCommit);
        }
        let mut engine = Engine::new(engine_cfg(&repo, tmp.path().join(format!("journal-{fail}")),
            tmp.path().join(format!("index-{fail}")), policy.clone(), ContextPolicy::Truncate, 32768));
        engine.set_session(store);
        engine.authorize_verification(contract.verification.as_ref().unwrap()).unwrap();
        let calls = vec![
            ToolCall { extra_content: None, id: "plan-fault".into(), name: "task_plan".into(), args:
                json!({"items":[{"text":"Remain pending","status":"pending"}]}), args_raw: String::new() },
            ToolCall { extra_content: None, id: "following-edit".into(), name: "write_file".into(), args:
                json!({"path":"src/lib.rs","content":"// reached control\n"}), args_raw: String::new() },
        ];
        let provider = MockProvider::new(vec![MockProvider::tool_calls(calls),
            MockProvider::tool_call("review-edit", "git_diff", json!({})), MockProvider::text("done")]);
        let receipt = engine.run(&contract, &provider, &CancellationToken::new());
        let events = engine.get_journal().entries();
        let plan = events.iter().find(|e| e.payload["id"] == "plan-fault").unwrap();
        assert_eq!(plan.payload["ok"], !fail);
        assert_eq!(receipt.verdict, if fail { Verdict::Incomplete } else { Verdict::Complete });
        assert_eq!(fs::read_to_string(&path_to_edit).unwrap() == original, fail);
        let log = fs::read_to_string(&path).unwrap();
        let records: Vec<Value> = log.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        assert!(records.iter().any(|r| r["kind"] == "tool_call_dispatched" && r["tool_call_id"] == "plan-fault"));
        assert_eq!(records.iter().filter(|r| r["kind"] == "task_plan_committed").count(), usize::from(!fail));
        if fail {
            assert_eq!(plan.payload["policy"], "SESSION_WRITE_FAILED");
            assert!(events.iter().any(|e| e.payload["event"] == "session_write_failed"
                && e.payload["operation"] == "task_plan_committed"));
            assert!(!records.iter().any(|r| r["tool_call_id"] == "following-edit"));
            assert_eq!(provider.request_count(), 1);
        }
        drop(engine);
        let reopened = SessionStore::open_for_resume(&sessions, &id, &repo).unwrap();
        assert!(reopened.resumed().unwrap().consumed_tool_call_ids.iter().any(|s| s == "plan-fault"));
        if !fail { fs::write(&path_to_edit, &original).unwrap(); }
    }
}

#[test]
fn req09_settlement_unknown_preserved_across_resume_and_not_cleared_by_tool_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);
    let contract = test_contract("settlement test");
    let full_policy =
        vb_agent::policy::PolicyManifest::for_mode(vb_agent::policy::CommandMode::Full);

    // Run 1: inject real SettlementFault::QueryFailed on run_command -> cleanup_unknown = true
    // AND execute_tool returns early leaving a dangling tool call in history!
    {
        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j1.jsonl"),
            tmp.path().join("idx1"),
            full_policy.clone(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        rt.authorize_verification(contract.verification.as_ref().unwrap())
            .unwrap();
        rt.set_command_settlement_fault_for_test(SettlementFault::QueryFailed);
        let store = SessionStore::create_with_id(&sessions, "settle_sess", &repo).unwrap();
        rt.set_session(store);
        let provider = MockProvider::new(vec![MockProvider::tool_call(
            "call_stuck_1",
            "run_command",
            json!({"argv": ["git", "version"]}),
        )]);
        let receipt = rt.run(&contract, &provider, &CancellationToken::new());
        assert!(
            receipt.cleanup_unknown,
            "Run 1 must observe cleanup_unknown"
        );
        assert_eq!(receipt.verdict, Verdict::Incomplete);
    }

    // Run 2 (library Runtime seam): resume with SettlementFault::Real and a provider that tries to finish.
    // Synthetic tool repair MUST repair history ONLY and MUST NOT clear SettlementUnknown!
    let j2_path = tmp.path().join("j2.jsonl");
    {
        let cfg = engine_cfg(
            &repo,
            j2_path.clone(),
            tmp.path().join("idx2"),
            full_policy,
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        rt.authorize_verification(contract.verification.as_ref().unwrap())
            .unwrap();
        let store = SessionStore::open_for_resume(&sessions, "settle_sess", &repo).unwrap();
        rt.set_session(store);
        rt.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
        let mut c2 = contract.clone();
        c2.max_budget.max_steps = 1;
        let provider = MockProvider::new(vec![MockProvider::text("all done")]);
        let receipt = rt.run(&c2, &provider, &CancellationToken::new());
        assert!(
            receipt.cleanup_unknown,
            "SettlementUnknown must be preserved across process resume"
        );
        assert_eq!(
            receipt.verdict,
            Verdict::Incomplete,
            "resumed session with preserved SettlementUnknown must never certify Complete"
        );
        assert!(
            rt.session_warnings()
                .iter()
                .any(|w| w.contains("call_stuck_1")),
            "expected interrupted-tool warning: {:?}",
            rt.session_warnings()
        );
        assert!(
            rt.session_warnings()
                .iter()
                .any(|w| w.contains("SettlementUnknown")),
            "expected settlement warning: {:?}",
            rt.session_warnings()
        );
        let reqs = provider.requests.lock().unwrap().clone();
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0]
                .messages
                .iter()
                .any(|m| m["role"] == "tool" && m["tool_call_id"] == "call_stuck_1"),
            "synthetic tool result must repair conversation history"
        );
    }

    let j2 = Journal::read_entries(&j2_path).unwrap();
    assert!(j2
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_INTERRUPTED_TOOL_RECOVERED));
    assert!(j2
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_SETTLEMENT_UNKNOWN_RESTORED));
    let raw = fs::read_to_string(sessions.join("settle_sess.jsonl")).unwrap();
    assert!(
        raw.contains("\"kind\":\"settlement_unknown\""),
        "persisted settlement record must remain intact"
    );

    // Run 3 (cross-process CLI): resume the exact same session in a brand-new `vb-agent` process
    // and prove SettlementUnknown stays preserved across OS process boundaries too.
    let srv = LocalMockServer::start(vec![chat_text_reply("trying to finish after settlement")]);
    let out3 = openai_cli_cmd(&repo, &srv.url, "1")
        .args([
            "--resume",
            "settle_sess",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out3.status.code(),
        Some(1),
        "CLI resume with preserved SettlementUnknown must exit 1 (Incomplete); stderr={}",
        stderr(&out3)
    );
    let out3_str = stdout(&out3);
    assert!(
        out3_str.contains("\"cleanup_unknown\": true"),
        "CLI receipt must preserve cleanup_unknown=true:\n{out3_str}"
    );
    assert!(
        out3_str.contains("\"verdict\": \"INCOMPLETE\""),
        "CLI receipt must stay INCOMPLETE:\n{out3_str}"
    );
    assert!(
        stderr(&out3).contains("SettlementUnknown"),
        "CLI stderr must surface SettlementUnknown warning:\n{}",
        stderr(&out3)
    );
    let id3 = parse_run_identity(&stderr(&out3));
    let j3 = Journal::read_entries(Path::new(id3["journal_path"].as_str().unwrap())).unwrap();
    assert!(j3
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_SETTLEMENT_UNKNOWN_RESTORED));
}

#[test]
fn req10_replacement_compaction_restores_for_truncate_and_trace_fold() {
    for (label, policy) in [
        ("truncate", ContextPolicy::Truncate),
        ("trace_fold", ContextPolicy::TraceFold),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let repo = tmp.path().join("repo");
        make_repo(&repo);
        // Two medium files (~350 tokens each) so step 1 fits inside the 850-token budget,
        // and after step 2 we have two units totaling > 850 tokens so BOTH Truncate and
        // TraceFold perform a real compaction before step 3.
        let big1 = format!("// {}\n", "A".repeat(1200));
        let big2 = format!("// {}\n", "B".repeat(1200));
        fs::write(repo.join("src/big1.rs"), &big1).unwrap();
        fs::write(repo.join("src/big2.rs"), &big2).unwrap();
        git(&repo, &["add", "-A"]);
        git(
            &repo,
            &[
                "-c",
                "user.name=f",
                "-c",
                "user.email=f@e.i",
                "commit",
                "-m",
                "big",
            ],
        );

        let contract = test_contract("compact test");
        let sess_id = format!("compact_{label}");
        // Run 1: read big1 (fits), read big2 (exceeds 850 tokens -> compacts before step 3), then finish.
        {
            let cfg = engine_cfg(
                &repo,
                tmp.path().join("j1.jsonl"),
                tmp.path().join("idx1"),
                vb_agent::default_policy(),
                policy,
                850,
            );
            let mut rt = Engine::new(cfg);
            rt.set_session(SessionStore::create_with_id(&sessions, &sess_id, &repo).unwrap());
            let mut c = contract.clone();
            c.max_budget.max_steps = 3;
            let provider = MockProvider::new(vec![
                MockProvider::tool_call("c1", "read_file", json!({"path": "src/big1.rs"})),
                MockProvider::tool_call("c2", "read_file", json!({"path": "src/big2.rs"})),
                MockProvider::tool_call("c3", "read_file", json!({"path": "src/lib.rs"})),
            ]);
            let _ = rt.run(&c, &provider, &CancellationToken::new());
        }

        let raw = fs::read_to_string(sessions.join(format!("{sess_id}.jsonl"))).unwrap();
        assert!(
            raw.contains("\"kind\":\"compaction\""),
            "policy {label} must persist a Replacement compaction record:\n{raw}"
        );

        // Run 2: resume with the SAME policy (including TraceFold!) under the same tight budget,
        // read big1 again and finish, proving restored compacted history dispatches cleanly
        // without MissingSource/MalformedStub and does NOT restore the pre-compaction payload.
        let cfg2 = engine_cfg(
            &repo,
            tmp.path().join("j2.jsonl"),
            tmp.path().join("idx2"),
            vb_agent::default_policy(),
            policy,
            850,
        );
        let mut rt2 = Engine::new(cfg2);
        rt2.set_session(SessionStore::open_for_resume(&sessions, &sess_id, &repo).unwrap());
        rt2.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
        let mut c2 = contract.clone();
        c2.max_budget.max_steps = 2;
        let provider2 = MockProvider::new(vec![
            MockProvider::tool_call("c4", "read_file", json!({"path": "src/lib.rs"})),
            MockProvider::text("resumed after compaction"),
        ]);
        let _ = rt2.run(&c2, &provider2, &CancellationToken::new());
        let reqs2 = provider2.requests.lock().unwrap().clone();
        assert_eq!(
            reqs2.len(),
            2,
            "resumed {label} run must dispatch cleanly across multiple steps"
        );
        let first_req_joined = serde_json::to_string(&reqs2[0].messages).unwrap();
        assert!(
            !first_req_joined.contains(&"A".repeat(800)),
            "compacted big1 payload must stay replaced after resume for {label}"
        );
    }
}

#[test]
fn req11_loaded_skill_identity_and_hash_preserved_and_drift_warns() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);
    let skill_dir = repo.join(".agents/skills/guide");
    fs::create_dir_all(skill_dir.join("references")).unwrap();
    let skill_md = skill_dir.join("SKILL.md");
    fs::write(
        &skill_md,
        "---\nname: guide\ndescription: Guide skill\n---\nFollow step A.\n",
    )
    .unwrap();
    fs::write(
        skill_dir.join("references/note.md"),
        "COMPANION_SECRET_NOTE",
    )
    .unwrap();

    let prompt_cfg = PromptConfig {
        project_skills: true,
        ..Default::default()
    };
    let contract = test_contract("skill resume test");

    // Run 1: load project:guide and let next provider call deliver it.
    {
        let pctx = PreparedContext::prepare(&prompt_cfg, tmp.path(), &repo, &[])
            .unwrap()
            .unwrap();
        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j1.jsonl"),
            tmp.path().join("idx1"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::with_bound_context(cfg, vec![], None, Some(pctx));
        rt.set_session(SessionStore::create_with_id(&sessions, "skill_run", &repo).unwrap());
        let mut c = contract.clone();
        c.max_budget.max_steps = 2;
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("s1", "load_skill", json!({"name": "project:guide"})),
            MockProvider::tool_call("s2", "read_file", json!({"path": "src/lib.rs"})),
        ]);
        let _ = rt.run(&c, &provider, &CancellationToken::new());
    }

    // Run 2: resume with UNCHANGED skill and immediately read companion file WITHOUT load_skill!
    let j2_path = tmp.path().join("j2.jsonl");
    {
        let pctx = PreparedContext::prepare(&prompt_cfg, tmp.path(), &repo, &[])
            .unwrap()
            .unwrap();
        let cfg = engine_cfg(
            &repo,
            j2_path.clone(),
            tmp.path().join("idx2"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::with_bound_context(cfg, vec![], None, Some(pctx));
        rt.set_session(SessionStore::open_for_resume(&sessions, "skill_run", &repo).unwrap());
        rt.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
        let mut c = contract.clone();
        c.max_budget.max_steps = 2;
        let provider = MockProvider::new(vec![
            MockProvider::tool_call(
                "s3",
                "read_file",
                json!({"skill": "project:guide", "path": "references/note.md"}),
            ),
            MockProvider::text("got companion"),
        ]);
        let _ = rt.run(&c, &provider, &CancellationToken::new());
        assert!(rt.session_warnings().is_empty());
        let reqs = provider.requests.lock().unwrap().clone();
        assert!(
            reqs[1].messages.iter().any(|m| m["role"] == "tool"
                && m["content"]
                    .as_str()
                    .is_some_and(|s| s.contains("COMPANION_SECRET_NOTE"))),
            "companion read must succeed immediately across resume"
        );
    }
    let j2 = Journal::read_entries(&j2_path).unwrap();
    assert!(j2
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_SKILL_RESTORED));

    // Run 3: mutate SKILL.md body -> resume must emit explicit drift warning + journal event
    // AND refuse companion read until reloaded!
    fs::write(
        &skill_md,
        "---\nname: guide\ndescription: Guide skill\n---\nFollow CHANGED step B.\n",
    )
    .unwrap();
    let j3_path = tmp.path().join("j3.jsonl");
    {
        let pctx = PreparedContext::prepare(&prompt_cfg, tmp.path(), &repo, &[])
            .unwrap()
            .unwrap();
        let cfg = engine_cfg(
            &repo,
            j3_path.clone(),
            tmp.path().join("idx3"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::with_bound_context(cfg, vec![], None, Some(pctx));
        rt.set_session(SessionStore::open_for_resume(&sessions, "skill_run", &repo).unwrap());
        let mut c = contract.clone();
        c.max_budget.max_steps = 2;
        let provider = MockProvider::new(vec![
            MockProvider::tool_call(
                "s4",
                "read_file",
                json!({"skill": "project:guide", "path": "references/note.md"}),
            ),
            MockProvider::text("saw refusal"),
        ]);
        let _ = rt.run(&c, &provider, &CancellationToken::new());
        assert!(
            rt.session_warnings()
                .iter()
                .any(|w| w.contains("project:guide") && w.contains("drifted")),
            "expected skill drift warning: {:?}",
            rt.session_warnings()
        );
        let reqs = provider.requests.lock().unwrap().clone();
        assert!(
            reqs[1].messages.iter().any(|m| m["role"] == "tool"
                && m["content"]
                    .as_str()
                    .is_some_and(|s| s.contains("load the skill before reading companion files"))),
            "drifted skill must not remain marked loaded"
        );
    }
    let j3 = Journal::read_entries(&j3_path).unwrap();
    assert!(j3
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_SKILL_DRIFT));
}

#[test]
fn real_cross_process_interruption_and_resumption_does_not_rerun_tool() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);
    let side_effect_log = tmp.path().join("side_effect.log");
    let marker_file = tmp.path().join("tool_in_flight.marker");

    // Deterministic side-effecting tool command that records 1 execution, writes the
    // in-flight marker, and sleeps briefly while waiting for the parent to kill ONLY this child.
    #[cfg(windows)]
    let tool_argv = {
        let log = side_effect_log.to_string_lossy().replace('\'', "''");
        let marker = marker_file.to_string_lossy().replace('\'', "''");
        vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-Command".to_string(),
            format!(
                "Add-Content -Path '{log}' -Value 'EXECUTED'; Set-Content -Path '{marker}' -Value 'IN_FLIGHT'; Start-Sleep -Seconds 20"
            ),
        ]
    };
    #[cfg(not(windows))]
    let tool_argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        format!(
            "echo EXECUTED >> '{}' && echo IN_FLIGHT > '{}' && sleep 20",
            side_effect_log.display(),
            marker_file.display()
        ),
    ];

    let srv1 = LocalMockServer::start(vec![chat_tool_reply(
        "call_kill_1",
        "run_command",
        json!({"argv": tool_argv}),
    )]);

    let mut child1 = openai_cli_cmd(&repo, &srv1.url, "2")
        .args([
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Read vb-agent-run identity line from Child 1 stderr on a helper thread so pipes never block.
    let child1_stderr = child1.stderr.take().unwrap();
    let captured_err = Arc::new(Mutex::new(String::new()));
    let err_bg = Arc::clone(&captured_err);
    let err_thread = thread::spawn(move || {
        let mut reader = BufReader::new(child1_stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            err_bg.lock().unwrap().push_str(&line);
            line.clear();
        }
    });

    // Wait for the deterministic tool-in-flight marker.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !marker_file.exists() {
        if let Some(status) = child1.try_wait().unwrap() {
            let _ = err_thread.join();
            panic!(
                "child 1 exited early ({status}) before reaching in-flight marker; stderr:\n{}",
                captured_err.lock().unwrap()
            );
        }
        if Instant::now() >= deadline {
            let _ = child1.kill();
            let _ = child1.wait();
            let _ = err_thread.join();
            panic!(
                "timed out waiting for tool-in-flight marker; stderr:\n{}",
                captured_err.lock().unwrap()
            );
        }
        thread::sleep(Duration::from_millis(20));
    }

    // Terminate ONLY this exact owned child process while the tool is in flight.
    child1.kill().unwrap();
    let _ = child1.wait().unwrap();
    let _ = err_thread.join();

    let id1 = parse_run_identity(&captured_err.lock().unwrap());
    let session_id = id1["session_id"].as_str().unwrap().to_string();
    assert_eq!(
        fs::read_to_string(&side_effect_log)
            .unwrap()
            .lines()
            .count(),
        1,
        "tool must have executed exactly once before kill"
    );

    // Resume in a brand-new Child 2 process with --resume <session_id>.
    let srv2 = LocalMockServer::start(vec![chat_text_reply("acknowledged interrupted tool")]);
    let out2 = openai_cli_cmd(&repo, &srv2.url, "1")
        .args([
            "--resume",
            &session_id,
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();

    let err2 = stderr(&out2);
    assert_ne!(out2.status.code(), Some(2), "resume must succeed: {err2}");

    // 1. Concise operator warning on stderr.
    assert!(
        err2.contains("recovered 1 interrupted tool call(s) (call_kill_1:run_command)"),
        "expected concise operator warning on stderr:\n{err2}"
    );

    // 2. Journal event in Child 2's journal.
    let id2 = parse_run_identity(&err2);
    let j2 = Journal::read_entries(Path::new(id2["journal_path"].as_str().unwrap())).unwrap();
    let rec_ev = j2
        .iter()
        .find(|e| e.payload["event"] == EVENT_SESSION_INTERRUPTED_TOOL_RECOVERED)
        .expect("Child 2 journal must record session_interrupted_tool_recovered");
    assert_eq!(rec_ev.payload["count"], 1);
    assert_eq!(
        rec_ev.payload["repaired_tool_call_ids"],
        json!(["call_kill_1"])
    );
    assert_eq!(rec_ev.payload["settlement_unknown_preserved"], false);

    // 3. Reconstructed history delivered to provider contains assistant tool_call envelope
    //    immediately followed by synthetic error tool result.
    let reqs2 = srv2.requests.lock().unwrap().clone();
    assert_eq!(reqs2.len(), 1);
    let msgs2 = reqs2[0]["messages"].as_array().unwrap();
    let asst_pos = msgs2
        .iter()
        .position(|m| {
            m["role"] == "assistant"
                && m["tool_calls"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|c| c["id"] == "call_kill_1"))
        })
        .expect("reconstructed history must include assistant tool_call envelope for call_kill_1");
    let synth = &msgs2[asst_pos + 1];
    assert_eq!(synth["role"], json!("tool"));
    assert_eq!(synth["tool_call_id"], json!("call_kill_1"));
    assert!(synth["content"]
        .as_str()
        .unwrap()
        .contains("external outcome is unknown"));

    // 4. Side-effecting tool was NOT re-executed on resume.
    assert_eq!(
        fs::read_to_string(&side_effect_log)
            .unwrap()
            .lines()
            .count(),
        1,
        "interrupted side-effecting tool must NOT be re-executed on resume"
    );

    if let Ok(ev_dir) = std::env::var("VB_SESSION_EVIDENCE_DIR") {
        let dir = PathBuf::from(ev_dir);
        fs::create_dir_all(&dir).unwrap();
        let killed_summary = json!({
            "child1_session_id": session_id,
            "child2_exit_code": out2.status.code(),
            "side_effect_executions": fs::read_to_string(&side_effect_log).unwrap().lines().count(),
            "child2_stderr": err2,
            "reconstructed_assistant_index": asst_pos,
            "reconstructed_assistant_and_synthetic": [msgs2[asst_pos].clone(), synth.clone()],
        });
        fs::write(
            dir.join("killed-child-evidence-summary.json"),
            serde_json::to_string_pretty(&killed_summary).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn f5_strict_torn_tail_rejects_non_eof_trailing_junk_duplicate_keys_and_malformed_messages() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);

    let count_sidecars = |dir: &Path, id: &str| -> usize {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.starts_with(&format!("{id}.torn-")) && n.ends_with(".json")
            })
            .count()
    };

    // (a) Non-EOF syntax corruption without LF must fail closed without truncating or writing a sidecar.
    {
        let mut s = SessionStore::create_with_id(&sessions, "f5_bad_syntax", &repo).unwrap();
        s.append_message(json!({"role": "user", "content": "ok"}))
            .unwrap();
        let p = s.jsonl_path().to_path_buf();
        drop(s);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(br#"{"kind":"message", BAD_TOKEN"#).unwrap();
        drop(f);
        let before = fs::read(&p).unwrap();
        let err = SessionStore::open_for_resume(&sessions, "f5_bad_syntax", &repo)
            .err()
            .expect("non-EOF syntax corruption without LF must fail closed");
        assert!(
            matches!(err, vb_agent::session::SessionError::Corrupt { .. }),
            "expected Corrupt, got {err}"
        );
        assert_eq!(fs::read(&p).unwrap(), before, "must not mutate file");
        assert_eq!(count_sidecars(&sessions, "f5_bad_syntax"), 0);
    }

    // (b) Complete valid record followed by trailing junk without LF must fail closed.
    {
        let s = SessionStore::create_with_id(&sessions, "f5_trailing_junk", &repo).unwrap();
        let p = s.jsonl_path().to_path_buf();
        drop(s);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(
            br#"{"kind":"message","seq":1,"timestamp_ms":1,"message":{"role":"user","content":"hi"}}JUNK"#,
        )
        .unwrap();
        drop(f);
        let before = fs::read(&p).unwrap();
        assert!(SessionStore::open_for_resume(&sessions, "f5_trailing_junk", &repo).is_err());
        assert_eq!(fs::read(&p).unwrap(), before);
        assert_eq!(count_sidecars(&sessions, "f5_trailing_junk"), 0);
    }

    // (c) Invalid UTF-8 bytes without LF must fail closed, while genuine truncated multibyte UTF-8 at EOF repairs.
    {
        let s = SessionStore::create_with_id(&sessions, "f5_bad_utf8", &repo).unwrap();
        let p = s.jsonl_path().to_path_buf();
        drop(s);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        let mut bad =
            br#"{"kind":"message","seq":1,"timestamp_ms":1,"message":{"role":"user","content":""#
                .to_vec();
        bad.extend_from_slice(&[0xFF, 0xFE]);
        f.write_all(&bad).unwrap();
        drop(f);
        let before = fs::read(&p).unwrap();
        assert!(SessionStore::open_for_resume(&sessions, "f5_bad_utf8", &repo).is_err());
        assert_eq!(fs::read(&p).unwrap(), before);
        assert_eq!(count_sidecars(&sessions, "f5_bad_utf8"), 0);
    }

    // (d) Duplicate JSON keys in a complete record must fail closed before seq validation.
    {
        let s = SessionStore::create_with_id(&sessions, "f5_dup_key", &repo).unwrap();
        let p = s.jsonl_path().to_path_buf();
        drop(s);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(
            b"{\"kind\":\"message\",\"seq\":99,\"seq\":1,\"timestamp_ms\":1,\"message\":{\"role\":\"user\",\"content\":\"dup\"}}\n",
        )
        .unwrap();
        drop(f);
        assert!(
            SessionStore::open_for_resume(&sessions, "f5_dup_key", &repo).is_err(),
            "duplicate JSON key in complete record must fail closed"
        );
    }

    // (e) Malformed tool message (missing tool_call_id) must fail closed, not drop as orphan.
    {
        let s = SessionStore::create_with_id(&sessions, "f5_bad_tool_msg", &repo).unwrap();
        let p = s.jsonl_path().to_path_buf();
        drop(s);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(
            b"{\"kind\":\"message\",\"seq\":1,\"timestamp_ms\":1,\"message\":{\"role\":\"tool\",\"content\":\"no id\"}}\n",
        )
        .unwrap();
        drop(f);
        assert!(
            SessionStore::open_for_resume(&sessions, "f5_bad_tool_msg", &repo).is_err(),
            "tool message without tool_call_id must fail closed"
        );
    }

    // (f) Malformed nested message inside a superseded Compaction must still fail closed.
    {
        let s = SessionStore::create_with_id(&sessions, "f5_bad_compaction", &repo).unwrap();
        let p = s.jsonl_path().to_path_buf();
        drop(s);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        f.write_all(
            b"{\"kind\":\"compaction\",\"seq\":1,\"timestamp_ms\":1,\"compactor\":\"truncate\",\"messages\":[{\"role\":\"bogus\",\"content\":\"x\"}]}\n{\"kind\":\"compaction\",\"seq\":2,\"timestamp_ms\":2,\"compactor\":\"truncate\",\"messages\":[{\"role\":\"user\",\"content\":\"ok\"}]}\n",
        )
        .unwrap();
        drop(f);
        assert!(
            SessionStore::open_for_resume(&sessions, "f5_bad_compaction", &repo).is_err(),
            "malformed message inside superseded Compaction must fail closed"
        );
    }

    // (g) Genuine truncated multibyte UTF-8 at EOF repairs via Runtime::prepare and sidecar has
    //     only one reversible representation (discarded_hex, NO discarded_utf8_lossy).
    {
        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j_utf8_1.jsonl"),
            tmp.path().join("idx_u1"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        let store = SessionStore::create_with_id(&sessions, "f5_trunc_utf8", &repo).unwrap();
        let p = store.jsonl_path().to_path_buf();
        rt.set_session(store);
        let mut c = test_contract("utf8 trunc");
        c.max_budget.max_steps = 1;
        let _ = rt.run(
            &c,
            &MockProvider::new(vec![MockProvider::text("first turn")]),
            &CancellationToken::new(),
        );
        drop(rt);
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        // Leading byte 0xC3 of UTF-8 'é' (0xC3 0xA9) truncated at EOF inside JSON string.
        let mut trunc = br#"{"kind":"message","seq":99,"timestamp_ms":1,"message":{"role":"user","content":"caf"#.to_vec();
        trunc.push(0xC3);
        f.write_all(&trunc).unwrap();
        drop(f);

        let j2_path = tmp.path().join("j_utf8_2.jsonl");
        let cfg2 = engine_cfg(
            &repo,
            j2_path.clone(),
            tmp.path().join("idx_u2"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt2 = Engine::new(cfg2);
        rt2.set_session(SessionStore::open_for_resume(&sessions, "f5_trunc_utf8", &repo).unwrap());
        let _ = rt2.run(
            &c,
            &MockProvider::new(vec![MockProvider::text("resumed")]),
            &CancellationToken::new(),
        );
        let j2 = Journal::read_entries(&j2_path).unwrap();
        let repair_ev = j2
            .iter()
            .find(|e| e.payload["event"] == EVENT_SESSION_TORN_TAIL_REPAIRED)
            .expect("truncated multibyte UTF-8 tail must repair and journal");
        let sidecar_path = PathBuf::from(repair_ev.payload["sidecar_path"].as_str().unwrap());
        let sidecar: Value =
            serde_json::from_str(&fs::read_to_string(&sidecar_path).unwrap()).unwrap();
        assert!(sidecar.get("discarded_hex").is_some());
        assert!(
            sidecar.get("discarded_utf8_lossy").is_none(),
            "sidecar must keep a single reversible representation without discarded_utf8_lossy"
        );
    }
}

#[test]
fn f6_run_id_collision_does_not_mutate_interrupted_session_before_journal_admission() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);

    // Step 1: Run a normal CLI invocation with --run-id collided_id to occupy that run-id.
    let srv0 = LocalMockServer::start(vec![chat_text_reply("occupy run id")]);
    let out0 = openai_cli_cmd(&repo, &srv0.url, "1")
        .args([
            "--no-session",
            "--run-id",
            "collided_id",
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_ne!(
        out0.status.code(),
        Some(2),
        "setup run must admit: {}",
        stderr(&out0)
    );

    // Step 2: Create a session containing BOTH a dangling tool call AND a genuine torn tail.
    let mut store = SessionStore::create_with_id(&sessions, "f6_sess", &repo).unwrap();
    store
        .append_message(json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "call_f6_1",
                "type": "function",
                "function": {"name": "read_file", "arguments": "{\"path\":\"src/lib.rs\"}"}
            }]
        }))
        .unwrap();
    let p = store.jsonl_path().to_path_buf();
    drop(store);
    let mut f = OpenOptions::new().append(true).open(&p).unwrap();
    f.write_all(br#"{"kind":"message","seq":2,"timestamp_ms":9,"message":{"role":"user","con"#)
        .unwrap();
    drop(f);
    let bytes_before_collision = fs::read(&p).unwrap();

    // Step 3: Attempt --resume f6_sess with the colliding --run-id -> MUST exit 2 and leave
    //         f6_sess.jsonl byte-identical with ZERO sidecar files created!
    let srv_collided = LocalMockServer::start(vec![chat_text_reply("should not run")]);
    let out_collided = openai_cli_cmd(&repo, &srv_collided.url, "1")
        .args([
            "--resume",
            "f6_sess",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--run-id",
            "collided_id",
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    assert_eq!(
        out_collided.status.code(),
        Some(2),
        "colliding --run-id must exit 2: {}",
        stderr(&out_collided)
    );
    assert_eq!(
        fs::read(&p).unwrap(),
        bytes_before_collision,
        "failed startup before journal admission MUST NOT truncate or append synthetics to session log"
    );
    let sidecars_before: Vec<_> = fs::read_dir(&sessions)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".torn-"))
        .collect();
    assert!(
        sidecars_before.is_empty(),
        "failed startup MUST NOT write a torn-tail sidecar"
    );
    assert!(
        srv_collided.requests.lock().unwrap().is_empty(),
        "collided startup must not dispatch provider requests"
    );

    // Step 4: Resume with a fresh --run-id -> NOW repair runs, writes sidecar, journals BOTH
    //         events, and prints both warnings!
    let srv_ok = LocalMockServer::start(vec![chat_text_reply("recovered cleanly")]);
    let out_ok = openai_cli_cmd(&repo, &srv_ok.url, "1")
        .args([
            "--resume",
            "f6_sess",
            "--session-dir",
            sessions.to_str().unwrap(),
            "--run-id",
            "fresh_f6_run",
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    let err_ok = stderr(&out_ok);
    assert_ne!(
        out_ok.status.code(),
        Some(2),
        "fresh resume must admit: {err_ok}"
    );
    assert!(
        err_ok.contains("repaired incomplete trailing record"),
        "missing torn-tail warning:\n{err_ok}"
    );
    assert!(
        err_ok.contains("call_f6_1:read_file"),
        "missing interrupted-tool warning:\n{err_ok}"
    );
    let id_ok = parse_run_identity(&err_ok);
    let j_ok = Journal::read_entries(Path::new(id_ok["journal_path"].as_str().unwrap())).unwrap();
    assert!(j_ok
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_TORN_TAIL_REPAIRED));
    assert!(j_ok
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_INTERRUPTED_TOOL_RECOVERED));
}

#[test]
fn f1_write_failure_gates_dispatch_and_completion_and_prevents_seq_gap() {
    use vb_agent::journal::{JournalEntry, KIND_VERIFIER};
    use vb_agent::session::SessionWriteFault;

    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);

    // Part A: Failed write in SessionStore must NOT advance seq and must poison further appends,
    // keeping the reopened log honest and readable (no seq gap).
    {
        let mut s = SessionStore::create_with_id(&sessions, "f1_seq", &repo).unwrap();
        s.set_write_fault_for_test(SessionWriteFault::FailNextOnce);
        assert!(s
            .append_message(json!({"role": "user", "content": "fails"}))
            .is_err());
        // A second append after a failed/indeterminate write must also be refused (store poisoned),
        // rather than silently writing seq 2 on top of an empty body!
        assert!(
            s.append_message(json!({"role": "user", "content": "after_fail"}))
                .is_err(),
            "store must stop appending after a failed write"
        );
        drop(s);
        let reopened = SessionStore::open_for_resume(&sessions, "f1_seq", &repo)
            .expect("reopen after failed write must remain valid with no seq gap");
        assert!(reopened.resumed().unwrap().messages.is_empty());
    }

    let mut policy = vb_agent::default_policy();
    policy
        .allowed_commands
        .push(vb_agent::policy::AllowedCommand::new(
            "git",
            vec![vec!["version".into()]],
        ));
    let cfg = |name: &str| {
        engine_cfg(
            &repo,
            tmp.path().join(format!("{name}.jsonl")),
            tmp.path().join(format!("idx_{name}")),
            policy.clone(),
            ContextPolicy::Truncate,
            32_768,
        )
    };
    let seed_anchor = |id: &str, goal: &str| -> u64 {
        let mut rt = Engine::new(cfg(id));
        rt.set_session(SessionStore::create_with_id(&sessions, id, &repo).unwrap());
        let receipt = rt.run(
            &test_contract(goal),
            &MockProvider::new(vec![MockProvider::text("anchor established")]),
            &CancellationToken::new(),
        );
        assert_eq!(receipt.verdict, Verdict::Complete);
        drop(rt);
        SessionStore::open_for_resume(&sessions, id, &repo)
            .unwrap()
            .committed_seq()
    };
    // Empirically measure the exact number of durable writes performed by `prepare()`
    // on a terminal anchored session resumed under default `NewRequest` (the pre-dispatch
    // Q2 UserTurn durability write) so `FailAfterWrites(n)` is never guessed.
    let prepare_writes: usize = {
        let probe_id = "f1_prepare_probe";
        let pre_seq = seed_anchor(probe_id, "f1 tool gate");
        let mut probe_rt = Engine::new(cfg("f1_prepare_probe_run"));
        let store = SessionStore::open_for_resume(&sessions, probe_id, &repo).unwrap();
        assert!(store.resumed().unwrap().workspace_anchor.is_some());
        probe_rt.set_session(store);
        let probe_provider = MockProvider::new(vec![]);
        let mut probe_contract = test_contract("f1 tool gate");
        probe_contract.max_budget.max_steps = 0;
        let _ = probe_rt.run(
            &probe_contract,
            &probe_provider,
            &CancellationToken::new(),
        );
        drop(probe_rt);
        assert_eq!(
            probe_provider.request_count(),
            0,
            "prepare probe must stop before provider dispatch"
        );
        let post = SessionStore::open_for_resume(&sessions, probe_id, &repo).unwrap();
        let delta = usize::try_from(post.committed_seq().saturating_sub(pre_seq)).unwrap();
        assert_eq!(
            delta, 2,
            "resuming a terminal session under NewRequest must persist exactly the pre-dispatch Q2 record plus the baseline instruction"
        );
        delta
    };
    let resume = |id: &str, fault| {
        let mut store = SessionStore::open_for_resume(&sessions, id, &repo).unwrap();
        assert!(store.resumed().unwrap().workspace_anchor.is_some());
        if fault {
            store.set_write_fault_for_test(SessionWriteFault::FailAfterWrites(prepare_writes));
        }
        store
    };
    let assert_write_failure = |entries: &[JournalEntry], operation: &str| {
        let entry = entries
            .iter()
            .find(|e| e.payload["event"] == "session_write_failed")
            .expect("session write failure must be recorded in the journal");
        assert_eq!(entry.payload["operation"], operation, "{entry:?}");
    };

    // Part B: A withheld provider-issued turn leaves the dispatch record as the first write.
    // That failure cancels the run before the RPC writer can deliver the ToolResult. Also test
    // the sticky-error path: fail an assistant append first (which doesn't cancel), then send
    // the same issued call and capture the actual ToolResult and completion responses.
    // Each case seeds its own anchored terminal session so a prior faulted case's persisted Q2
    // does not leave the session nonterminal for the next independent case.
    let pdir = tmp.path().join("plugins");
    let target = "src/must_not_be_written.rs";
    let content = "pub fn bad() {}\n";
    let c = test_contract("f1 tool gate");
    for (name, fault, append_first) in [
        ("f1_dispatch_fault", true, false),
        ("f1_sticky_fault", true, true),
        ("f1_tool_control", false, true),
    ] {
        let case_sid = format!("f1_rt_tool_{name}");
        let pre_seq = seed_anchor(&case_sid, "f1 tool gate");
        let result_path = tmp.path().join(format!("{name}_rpc.json"));
        let script = format!(
            r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
def call(i, method, params=None):
    send({{"id": i, "method": method, "params": params if params is not None else {{}}}})
    line = sys.stdin.readline()
    if not line:
        sys.exit(0)  # The host closes the pipe on cancellation.
    return json.loads(line)

init = json.loads(sys.stdin.readline())
send({{"id": init["id"], "ok": True, "result": {{"ready": True}}}})
tc = call(1, "llm.complete")["result"]["tool_calls"][0]
if {append_first}:
    call(2, "session.messages.append_assistant")
write = call(3, "tools.execute", tc)["result"]
if write["ok"]:
    read = call(4, "llm.complete")["result"]["tool_calls"][0]
    call(5, "session.messages.append_assistant")["result"]
    if not call(6, "tools.execute", read)["result"]["ok"]:
        raise RuntimeError("control could not review the written file")
    call(7, "llm.complete")["result"]
    call(8, "session.messages.append_assistant")["result"]
finish = call(9, "finish.try_complete")["result"]
if not write["ok"]:
    # Independently reach the seal after successful verification.
    call(10, "finish.final_verify")
with open({result_path}, "w", encoding="utf-8") as f:
    json.dump({{"write": write, "finish": finish}}, f)
call(11, "loop.done")
"#,
            append_first = if append_first { "True" } else { "False" },
            result_path = json!(result_path.to_str().unwrap()),
        );
        write_test_loop_plugin(&pdir, name, &script);
        let mut config = cfg(name);
        config.loop_kind = vb_agent::LoopKind::Plugin(name.into());
        config.plugin_dir = Some(pdir.clone());
        let journal_path = config.journal_path.clone();
        let mut rt = Engine::new(config);
        rt.set_session(resume(&case_sid, fault));
        let provider = MockProvider::new(vec![
            MockProvider::tool_call(
                "f1_w1",
                "write_file",
                json!({"path": target, "content": content}),
            ),
            MockProvider::tool_call("f1_read", "read_file", json!({"path": target})),
            MockProvider::text("done"),
        ]);
        let cancel = CancellationToken::new();
        let receipt = rt.run(&c, &provider, &cancel);
        drop(rt);
        let entries = Journal::read_entries(&journal_path).unwrap();
        if fault {
            assert_eq!(provider.request_count(), 1, "{name} must get past prepare");
            assert_eq!(receipt.verdict, Verdict::Incomplete, "{name}");
            assert!(
                !repo.join(target).try_exists().unwrap(),
                "{name} must not execute write_file"
            );
            assert_write_failure(
                &entries,
                if append_first {
                    "messages"
                } else {
                    "tool_call_dispatched"
                },
            );
            let reopened = SessionStore::open_for_resume(&sessions, &case_sid, &repo)
                .expect("faulted session must reopen cleanly with no seq gap");
            assert_eq!(
                reopened.committed_seq(),
                pre_seq + prepare_writes as u64,
                "{name} must persist only the pre-dispatch Q2 record with no partial post-fault writes"
            );
            drop(reopened);
            if !append_first {
                assert!(cancel.is_cancelled(), "dispatch write failure must cancel");
                assert!(entries
                    .iter()
                    .any(|e| e.payload["event"] == "plugin_rpc_stats"
                        && e.payload["by_method"]["tools.execute"] == 1));
                continue;
            }
        }

        let result: Value =
            serde_json::from_str(&fs::read_to_string(&result_path).unwrap_or_else(|err| {
                panic!("{name}: no RPC result ({err}); journal: {entries:?}")
            }))
            .unwrap();
        if fault {
            assert_eq!(result["write"]["ok"], false);
            assert_eq!(result["write"]["policy"], "SESSION_WRITE_FAILED");
            assert_eq!(
                result["finish"],
                json!({"complete": false, "hard_stop": true})
            );
            assert!(entries
                .iter()
                .any(|e| e.payload["event"] == "completion_seal_refused"
                    && e.payload["reason"] == "session persistence write failed"));
        } else {
            assert_eq!(result["write"]["ok"], true);
            assert_eq!(receipt.verdict, Verdict::Complete, "tool-bearing control");
            assert_eq!(fs::read_to_string(repo.join(target)).unwrap(), content);
            fs::remove_file(repo.join(target)).unwrap();
        }
    }

    // Part C: The ReAct assistant append, not prepare or pre-provider sync, must fail.
    let c = test_contract("f1 complete gate");
    for (name, fault) in [("f1_react_fault", true), ("f1_react_control", false)] {
        let case_sid = format!("f1_rt_complete_{name}");
        let pre_seq = seed_anchor(&case_sid, "f1 complete gate");
        let config = cfg(name);
        let journal_path = config.journal_path.clone();
        let mut rt = Engine::new(config);
        rt.set_session(resume(&case_sid, fault));
        let provider = MockProvider::new(vec![MockProvider::text("finished cleanly")]);
        let receipt = rt.run(&c, &provider, &CancellationToken::new());
        drop(rt);
        assert_eq!(
            provider.request_count(),
            1,
            "fault must reach the ReAct assistant append, not abort in prepare"
        );
        let entries = Journal::read_entries(&journal_path).unwrap();
        if fault {
            assert_write_failure(&entries, "messages");
            assert_eq!(receipt.verdict, Verdict::Incomplete);
            assert!(
                !entries
                    .iter()
                    .any(|e| e.kind == KIND_VERIFIER && e.payload["verdict"] != "BASELINE"),
                "assistant append failure must stop before completion verification"
            );
            let reopened = SessionStore::open_for_resume(&sessions, &case_sid, &repo)
                .expect("faulted ReAct session must reopen cleanly with no seq gap");
            assert_eq!(
                reopened.committed_seq(),
                pre_seq + prepare_writes as u64,
                "{name} must persist only the pre-dispatch Q2 record with no seq gap"
            );
        } else {
            assert_eq!(receipt.verdict, Verdict::Complete, "tool-free control");
            assert!(entries
                .iter()
                .any(|e| e.kind == KIND_VERIFIER && e.payload["passed"] == true));
        }
    }
}

fn write_test_loop_plugin(pdir: &Path, id: &str, script: &str) {
    let dir = pdir.join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        json!({
            "id": id,
            "version": "1.0.0",
            "protocol_version": "1",
            "roles": ["loop"],
            "backend": "subprocess",
            "entry": {"command": ["python3", "loop.py"]},
        })
        .to_string(),
    )
    .unwrap();
    fs::write(dir.join("loop.py"), script).unwrap();
}

#[test]
fn checklist_plugin_delivered_and_withheld_commits_survive_real_compaction() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    let plugins = tmp.path().join("plugins");
    make_repo(&repo);
    for delivered in [true, false] {
        let script = r#"import json, sys
def read(): return json.loads(sys.stdin.readline())
def send(frame): print(json.dumps(frame), flush=True)
counter = 0
def call(method, params):
    global counter
    counter += 1
    send(dict(id=counter, method=method, params=params))
    reply = read()
    assert reply['ok'], reply
    return reply['result']
init = read()
send(dict(id=init['id'], ok=True, result=dict(ready=True)))
tc = call('llm.complete', {})['tool_calls'][0]
if DELIVER:
    call('session.messages.append_assistant', {})
r = call('tools.execute', tc)
assert r['ok'] and json.loads(r['output'])['items'][0]['text'] == 'Survive compaction', r
call('session.messages.append', {'messages': [
    {'role':'user', 'content':'x' * 10000}, {'role':'user', 'content':'Latest turn'}]})
tc = call('llm.complete', {})['tool_calls'][0]
call('session.messages.append_assistant', {})
r = call('tools.execute', tc)
assert r['ok'] and json.loads(r['output'])['items'][0]['text'] == 'Survive compaction', r
call('loop.done', {})
"#.replace("DELIVER", if delivered { "True" } else { "False" });
        write_test_loop_plugin(&plugins, "checklist", &script);
        let srv = LocalMockServer::start(vec![
            chat_tool_reply("p-write", "task_plan", json!({"items":[{"text":"Survive compaction","status":"in_progress"}]})),
            chat_tool_reply("p-read", "task_plan", json!({})),
        ]);
        let out = openai_cli_cmd(&repo, &srv.url, "3")
            .args(["--loop", "plugin:checklist", "--plugin-dir"]).arg(&plugins)
            .arg("--session-dir").arg(&sessions).env("VB_CONTEXT_BUDGET", "1400")
            .args(["--verify", "--", "git", "version"]).output().unwrap();
        let identity = parse_run_identity(&stderr(&out));
        let requests = srv.requests.lock().unwrap();
        assert_eq!(requests.len(), 2, "{}", stderr(&out));
        let second = requests[1]["messages"].to_string();
        assert!(!second.contains("p-write"), "write turn must be absent from projected history");
        assert!(!second.contains(&"x".repeat(2000)), "real truncation must remove old content");
        assert_eq!(second.matches("[UNTRUSTED Runtime checklist").count(), 1);
        assert!(second.contains("Survive compaction"));
        let raw = fs::read_to_string(identity["session_path"].as_str().unwrap()).unwrap();
        let records: Vec<Value> = raw.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        let commits: Vec<_> = records.iter().filter(|r| r["kind"] == "task_plan_committed").collect();
        assert_eq!(commits.len(), 1);
        assert_eq!(commits[0].get("reply").is_some(), delivered);
        assert!(records.iter().any(|r| r["kind"] == "compaction" && r["compactor"] == "truncate"));
        assert!(records.iter().any(|r| r["kind"] == "message" && r["message"]["tool_call_id"] == "p-read"
            && r["message"]["content"].as_str().unwrap().contains("Survive compaction")));
        assert!(!raw.contains("[UNTRUSTED Runtime checklist"));
        let reopened = SessionStore::open_for_resume(&sessions, identity["session_id"].as_str().unwrap(), &repo).unwrap();
        let reconstructed = reopened.resumed().unwrap();
        assert!(reconstructed.repaired_tool_calls.is_empty());
        assert!(reconstructed.consumed_tool_call_ids.iter().any(|s| s == "p-write"));
    }
}

#[test]
fn f2_withheld_plugin_turn_witness_and_recovered_id_rejected_across_resume() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    let pdir = tmp.path().join("plugins");
    make_repo(&repo);

    // Part A: Owned-child CLI running a legitimate loop plugin that WITHHOLDS the assistant turn
    // and directly dispatches `tools.execute(call_withheld_1)`. Killed mid-tool -> resume MUST
    // detect `call_withheld_1` via durable call witness, warn + journal, and NOT corrupt history!
    let marker = tmp.path().join("withheld_in_flight.marker");
    let side_effect = tmp.path().join("withheld_side_effect.log");
    #[cfg(windows)]
    let tool_argv = {
        let log = side_effect.to_string_lossy().replace('\'', "''");
        let mk = marker.to_string_lossy().replace('\'', "''");
        vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-Command".to_string(),
            format!(
                "Add-Content -Path '{log}' -Value 'RUN'; Set-Content -Path '{mk}' -Value '1'; Start-Sleep -Seconds 20"
            ),
        ]
    };
    #[cfg(not(windows))]
    let tool_argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        format!(
            "echo RUN >> '{}' && echo 1 > '{}' && sleep 20",
            side_effect.display(),
            marker.display()
        ),
    ];

    let withhold_script = r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
send({"id": 1, "method": "llm.complete", "params": {}})
r1 = json.loads(sys.stdin.readline())
tc = r1["result"]["tool_calls"][0]
# Intentionally WITHHOLD session.messages.append_assistant (legal per plugin protocol!)
send({"id": 2, "method": "tools.execute", "params": tc})
_ = json.loads(sys.stdin.readline())
send({"id": 3, "method": "loop.done", "params": {}})
_ = json.loads(sys.stdin.readline())
"#;
    write_test_loop_plugin(&pdir, "withhold_loop", withhold_script);

    let srv1 = LocalMockServer::start(vec![chat_tool_reply(
        "call_withheld_1",
        "run_command",
        json!({"argv": tool_argv}),
    )]);
    let mut child1 = openai_cli_cmd(&repo, &srv1.url, "2")
        .args([
            "--loop",
            "plugin:withhold_loop",
            "--plugin-dir",
            pdir.to_str().unwrap(),
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let child1_stderr = child1.stderr.take().unwrap();
    let captured_err = Arc::new(Mutex::new(String::new()));
    let err_bg = Arc::clone(&captured_err);
    let err_thread = thread::spawn(move || {
        let mut reader = BufReader::new(child1_stderr);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            err_bg.lock().unwrap().push_str(&line);
            line.clear();
        }
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    while !marker.exists() {
        if let Some(status) = child1.try_wait().unwrap() {
            let _ = err_thread.join();
            panic!(
                "withheld child exited early ({status}); stderr:\n{}",
                captured_err.lock().unwrap()
            );
        }
        if Instant::now() >= deadline {
            let _ = child1.kill();
            let _ = child1.wait();
            let _ = err_thread.join();
            panic!(
                "timed out waiting for withheld marker; stderr:\n{}",
                captured_err.lock().unwrap()
            );
        }
        thread::sleep(Duration::from_millis(20));
    }
    child1.kill().unwrap();
    let _ = child1.wait().unwrap();
    let _ = err_thread.join();
    let id1 = parse_run_identity(&captured_err.lock().unwrap());
    let sess_id = id1["session_id"].as_str().unwrap().to_string();

    // Part B: Resume that exact session with a SECOND owned-child loop plugin that attempts
    // to directly reissue `tools.execute` using the EXACT recovered ID `call_withheld_1`
    // against a side-effecting `write_file`! Must be REJECTED (zero side effects), AND the
    // journal/stderr must surface recovery of `call_withheld_1`.
    let replay_out = tmp.path().join("replay_rpc_result.json");
    let replay_script = format!(
        r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}})
send({{"id": 1, "method": "tools.execute", "params": {{
    "id": "call_withheld_1",
    "name": "write_file",
    "args": {{"path": "src/replayed_id.rs", "content": "pub fn bad() {{}}\n"}},
    "args_raw": "{{\"path\":\"src/replayed_id.rs\",\"content\":\"pub fn bad() {{}}\\n\"}}"
}}}})
resp = json.loads(sys.stdin.readline())
open(r"{}", "w").write(json.dumps(resp))
send({{"id": 2, "method": "loop.done", "params": {{}}}})
_ = json.loads(sys.stdin.readline())
"#,
        replay_out.display()
    );
    write_test_loop_plugin(&pdir, "replay_id_loop", &replay_script);

    let srv2 = LocalMockServer::start(vec![]);
    let out2 = openai_cli_cmd(&repo, &srv2.url, "2")
        .args([
            "--loop",
            "plugin:replay_id_loop",
            "--plugin-dir",
            pdir.to_str().unwrap(),
            "--resume",
            &sess_id,
            "--session-dir",
            sessions.to_str().unwrap(),
            "--verify",
            "--",
            "git",
            "version",
        ])
        .output()
        .unwrap();
    let err2 = stderr(&out2);
    assert_ne!(out2.status.code(), Some(2), "resume must admit: {err2}");
    assert!(
        err2.contains("call_withheld_1"),
        "resumed stderr must warn about recovered withheld tool call:\n{err2}"
    );
    let id2 = parse_run_identity(&err2);
    let j2 = Journal::read_entries(Path::new(id2["journal_path"].as_str().unwrap())).unwrap();
    let rec_ev = j2
        .iter()
        .find(|e| e.payload["event"] == EVENT_SESSION_INTERRUPTED_TOOL_RECOVERED)
        .expect("journal must record recovery of withheld in-flight tool call");
    assert_eq!(
        rec_ev.payload["repaired_tool_call_ids"],
        json!(["call_withheld_1"])
    );
    assert!(
        !repo.join("src/replayed_id.rs").exists(),
        "direct plugin tools.execute reusing recovered ID must NOT produce side effects"
    );
    let rpc_resp: Value = serde_json::from_str(&fs::read_to_string(&replay_out).unwrap()).unwrap();
    assert_eq!(rpc_resp["result"]["ok"], json!(false));
    assert_eq!(rpc_resp["result"]["policy"], json!("ID_ERROR"));

    // Part C: Even after a Replacement compaction removes a recovered/consumed ID from active
    // history, a resumed direct plugin call or new model batch reusing that ID MUST be rejected!
    {
        let mut s = SessionStore::create_with_id(&sessions, "f2_compacted_id", &repo).unwrap();
        s.append_message(json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "call_compacted_1",
                "type": "function",
                "function": {"name": "read_file", "arguments": "{\"path\":\"src/lib.rs\"}"}
            }]
        }))
        .unwrap();
        s.append_message(json!({
            "role": "tool",
            "tool_call_id": "call_compacted_1",
            "content": "[UNTRUSTED tool result call_compacted_1] ok file"
        }))
        .unwrap();
        s.append_compaction_with_origins(
            "truncate",
            vec![json!({"role": "user", "content": "compacted summary without old call"})],
            vec![vb_agent::session::MessageOrigin::HostInstruction],
        )
        .unwrap();
        drop(s);

        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j_f2_c.jsonl"),
            tmp.path().join("idx_f2_c"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::open_for_resume(&sessions, "f2_compacted_id", &repo).unwrap());
        let mut c = test_contract("reject compacted id");
        c.max_budget.max_steps = 2;
        let provider = MockProvider::new(vec![MockProvider::tool_call(
            "call_compacted_1",
            "write_file",
            json!({"path": "src/compacted_dup.rs", "content": "pub fn dup() {}\n"}),
        )]);
        let receipt = rt.run(&c, &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        assert!(
            !repo.join("src/compacted_dup.rs").exists(),
            "model batch reusing compacted consumed ID must be rejected before dispatch"
        );
    }
}

#[test]
fn f3_settlement_unknown_loop_teardown_startup_rollback_baseline_gate_and_write_fault() {
    use vb_agent::policy::{CommandMode, PolicyManifest};
    use vb_agent::session::SessionWriteFault;

    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    let pdir = tmp.path().join("plugins");
    make_repo(&repo);

    // Part A (Windows Job Object settlement): loop plugin teardown SettlementUnknown must
    // persist to the session and survive into a resumed run.
    #[cfg(windows)]
    {
        let loop_script = r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
send({"id": 1, "method": "finish.try_complete", "params": {}})
_ = json.loads(sys.stdin.readline())
send({"id": 2, "method": "loop.done", "params": {}})
_ = json.loads(sys.stdin.readline())
"#;
        write_test_loop_plugin(&pdir, "f3_loop_fault", loop_script);
        let mut cfg1 = engine_cfg(
            &repo,
            tmp.path().join("j_f3_loop1.jsonl"),
            tmp.path().join("idx_f3_l1"),
            PolicyManifest::for_mode(CommandMode::Full),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg1.loop_kind = vb_agent::LoopKind::Plugin("f3_loop_fault".into());
        cfg1.plugin_dir = Some(pdir.clone());
        let mut rt1 = Engine::new(cfg1);
        let contract = test_contract("f3 loop teardown");
        rt1.authorize_verification(contract.verification.as_ref().unwrap())
            .unwrap();
        rt1.set_loop_settlement_fault_for_test(SettlementFault::QueryFailed);
        rt1.set_session(SessionStore::create_with_id(&sessions, "f3_loop_sess", &repo).unwrap());
        let r1 = rt1.run(
            &contract,
            &MockProvider::new(vec![]),
            &CancellationToken::new(),
        );
        assert!(r1.cleanup_unknown);
        assert_eq!(r1.verdict, Verdict::Incomplete);
        drop(rt1);

        let reopened = SessionStore::open_for_resume(&sessions, "f3_loop_sess", &repo).unwrap();
        assert!(
            reopened.resumed().unwrap().has_settlement_unknown(),
            "loop teardown SettlementUnknown MUST be persisted in session log"
        );
    }

    // Part B (Windows Job Object settlement): startup rollback SettlementUnknown must be
    // captured and persisted when the session is attached.
    #[cfg(windows)]
    {
        let tool_good = pdir.join("f3_good_tool");
        fs::create_dir_all(&tool_good).unwrap();
        fs::write(
            tool_good.join("plugin.json"),
            json!({
                "id": "f3_good_tool",
                "version": "1.0.0",
                "protocol_version": "1",
                "roles": ["tool"],
                "backend": "subprocess",
                "entry": {"command": ["python3", "ok.py"]},
                "tools": [{"name": "good_t", "parameters": {"type": "object"}}],
                "capabilities": [{"name": "f3.good", "version": "1.0.0", "tool": "good_t"}],
                "dependencies": [],
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            tool_good.join("ok.py"),
            r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    if req.get("method") == "execute":
        send({"id": req["id"], "ok": True, "result": {"output": "{}", "truncated": False}})
"#,
        )
        .unwrap();

        let tool_bad = pdir.join("f3_bad_tool");
        fs::create_dir_all(&tool_bad).unwrap();
        fs::write(
            tool_bad.join("plugin.json"),
            json!({
                "id": "f3_bad_tool",
                "version": "1.0.0",
                "protocol_version": "1",
                "roles": ["tool"],
                "backend": "subprocess",
                "entry": {"command": ["no_such_f3_binary_xyz"]},
                "tools": [{"name": "bad_t", "parameters": {"type": "object"}}],
                "capabilities": [{"name": "f3.bad", "version": "1.0.0", "tool": "bad_t"}],
                "dependencies": [],
            })
            .to_string(),
        )
        .unwrap();

        let mut cfg_rb = engine_cfg(
            &repo,
            tmp.path().join("j_f3_rb.jsonl"),
            tmp.path().join("idx_f3_rb"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg_rb.plugin_dir = Some(pdir.clone());
        cfg_rb.tool_plugins = vec!["f3_good_tool".into(), "f3_bad_tool".into()];
        let mut rt_rb =
            Engine::with_settlement_config_for_test(cfg_rb, SettlementFault::QueryFailed);
        rt_rb.set_session(SessionStore::create_with_id(&sessions, "f3_rb_sess", &repo).unwrap());
        let r_rb = rt_rb.run(
            &test_contract("f3 rollback"),
            &MockProvider::new(vec![]),
            &CancellationToken::new(),
        );
        assert!(r_rb.cleanup_unknown);
        drop(rt_rb);

        let reopened = SessionStore::open_for_resume(&sessions, "f3_rb_sess", &repo).unwrap();
        assert!(
            reopened.resumed().unwrap().has_settlement_unknown(),
            "startup rollback SettlementUnknown MUST be persisted to session"
        );
    }

    // Part C: Resumed session with a restored SettlementUnknown obligation MUST NOT execute
    // the baseline verifier command in Runtime::prepare().
    {
        let baseline_marker = tmp.path().join("baseline_must_not_run.marker");
        let mut s = SessionStore::create_with_id(&sessions, "f3_base_gate", &repo).unwrap();
        s.append_settlement_unknown(
            "baseline_verifier",
            "prior baseline settlement unknown",
            None,
            None,
        )
        .unwrap();
        drop(s);

        #[cfg(windows)]
        let verify_cmd = vec![
            "powershell".to_string(),
            "-NoProfile".to_string(),
            "-Command".to_string(),
            format!(
                "Set-Content -Path '{}' -Value 'RAN'",
                baseline_marker.to_string_lossy().replace('\'', "''")
            ),
        ];
        #[cfg(not(windows))]
        let verify_cmd = vec![
            "sh".to_string(),
            "-c".to_string(),
            format!("echo RAN > '{}'", baseline_marker.display()),
        ];

        let mut contract = test_contract("f3 baseline gate");
        contract.max_budget.max_steps = 1;
        contract.verification = Some(VerificationPlan {
            steps: vec![VerificationStep {
                id: "v".into(),
                command: verify_cmd,
                expect: "exit_0".into(),
                discriminating: true,
            }],
            baseline_capture: vec!["v".into()],
            all_must_pass: true,
            at_least_one_discriminating_improves: false,
        });

        let j_path = tmp.path().join("j_f3_base.jsonl");
        let cfg = engine_cfg(
            &repo,
            j_path.clone(),
            tmp.path().join("idx_f3_base"),
            PolicyManifest::for_mode(CommandMode::Full),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        rt.authorize_verification(contract.verification.as_ref().unwrap())
            .unwrap();
        rt.set_session(SessionStore::open_for_resume(&sessions, "f3_base_gate", &repo).unwrap());
        let receipt = rt.run(
            &contract,
            &MockProvider::new(vec![MockProvider::text("cannot run tools")]),
            &CancellationToken::new(),
        );
        assert!(receipt.cleanup_unknown);
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        assert!(
            !baseline_marker.exists(),
            "resumed prepare() MUST NOT run baseline verifier when SettlementUnknown is restored"
        );
        let entries = Journal::read_entries(&j_path).unwrap();
        assert!(entries
            .iter()
            .any(|e| e.payload["event"] == "baseline_verification_blocked_settlement_unknown"));
    }

    // Part D: Failed/indeterminate SettlementUnknown write MUST block ordinary resume rather
    // than disappearing behind a clean prefix.
    {
        let mut s = SessionStore::create_with_id(&sessions, "f3_write_fail", &repo).unwrap();
        s.append_message(json!({"role": "user", "content": "clean prefix"}))
            .unwrap();
        s.set_write_fault_for_test(SessionWriteFault::FailAlways);
        assert!(s
            .append_settlement_unknown("execute_tool", "stuck", Some("c1"), Some("run_command"))
            .is_err());
        drop(s);

        let reopen = SessionStore::open_for_resume(&sessions, "f3_write_fail", &repo);
        assert!(
            reopen.is_err(),
            "indeterminate SettlementUnknown write must block ordinary resume rather than exposing a clean prefix"
        );
    }
}

#[test]
fn f4_resume_reconciles_against_durable_workspace_anchor_and_blocks_unreviewed_completion() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);
    let mut certifiable_policy = vb_agent::default_policy();
    certifiable_policy
        .allowed_commands
        .push(vb_agent::policy::AllowedCommand::new(
            "git",
            vec![vec!["version".into()]],
        ));
    let contract = test_contract("f4 workspace anchor");

    // Part A: Run 1 edits src/lib.rs and stops before any review.
    {
        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j_f4_1.jsonl"),
            tmp.path().join("idx_f4_1"),
            certifiable_policy.clone(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::create_with_id(&sessions, "f4_sess", &repo).unwrap());
        let mut c = contract.clone();
        c.max_budget.max_steps = 1;
        let provider = MockProvider::new(vec![MockProvider::tool_call(
            "f4_edit_1",
            "write_file",
            json!({"path": "src/lib.rs", "content": "pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }\n"}),
        )]);
        let r = rt.run(&c, &provider, &CancellationToken::new());
        assert_eq!(r.verdict, Verdict::Incomplete);
    }

    // Run 2: Resume and immediately request completion without a fresh review.
    // The verification plan (`git version`, all_must_pass, no improvement required) CAN pass,
    // so ONLY the restored workspace anchor prevents certifying the unreviewed prior edit!
    {
        let j2_path = tmp.path().join("j_f4_2.jsonl");
        let cfg = engine_cfg(
            &repo,
            j2_path.clone(),
            tmp.path().join("idx_f4_2"),
            certifiable_policy.clone(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::open_for_resume(&sessions, "f4_sess", &repo).unwrap());
        rt.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
        let mut c = contract.clone();
        c.max_budget.max_steps = 1;
        let provider = MockProvider::new(vec![MockProvider::text("certify without review")]);
        let r = rt.run(&c, &provider, &CancellationToken::new());
        assert_eq!(
            r.verdict,
            Verdict::Incomplete,
            "resumed run MUST NOT certify prior-run edit without fresh review"
        );
        let entries = Journal::read_entries(&j2_path).unwrap();
        let rev = entries
            .iter()
            .find(|e| e.payload["event"] == "post_edit_review_required")
            .expect("resumed run must demand post-edit review for prior-run changes");
        assert!(
            rev.payload["unreviewed_paths"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == "src/lib.rs"),
            "src/lib.rs must be listed in unreviewed_paths: {}",
            rev.payload
        );
    }

    // Part B: Run 3 resumes, executes a fresh git_diff against the durable anchor, and completes!
    {
        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j_f4_3.jsonl"),
            tmp.path().join("idx_f4_3"),
            certifiable_policy.clone(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::open_for_resume(&sessions, "f4_sess", &repo).unwrap());
        rt.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
        let mut c = contract.clone();
        c.max_budget.max_steps = 3;
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("f4_diff_1", "git_diff", json!({})),
            MockProvider::text("reviewed diff against anchor; ready to finish"),
        ]);
        let r = rt.run(&c, &provider, &CancellationToken::new());
        assert_eq!(
            r.verdict,
            Verdict::Complete,
            "resumed run with fresh git_diff review against durable anchor must certify Complete"
        );
    }

    // Part C: A resumed session with NO durable workspace anchor MUST fail closed (refuse Complete)
    // even though the verification plan passes!
    {
        let mut s = SessionStore::create_with_id(&sessions, "f4_no_anchor", &repo).unwrap();
        s.append_message(json!({"role": "user", "content": "no anchor recorded"}))
            .unwrap();
        drop(s);

        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j_f4_no_anchor.jsonl"),
            tmp.path().join("idx_f4_no_anchor"),
            certifiable_policy,
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::open_for_resume(&sessions, "f4_no_anchor", &repo).unwrap());
        let mut c = contract.clone();
        c.max_budget.max_steps = 1;
        let provider = MockProvider::new(vec![MockProvider::text("try complete without anchor")]);
        let r = rt.run(&c, &provider, &CancellationToken::new());
        assert_eq!(
            r.verdict,
            Verdict::Incomplete,
            "resumed session without a durable workspace anchor must refuse certification"
        );
    }
}

#[test]
fn f7_rejects_in_worktree_session_dir_and_enforces_continue_cwd_and_cli_flags() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    make_repo(&repo_a);
    make_repo(&repo_b);

    // (a) In-worktree --session-dir (nested nonexistent dir AND worktree root) MUST exit 2
    //     without creating any files or calling provider.
    for bad_dir in [repo_a.join(".sessions"), repo_a.clone()] {
        let srv = LocalMockServer::start(vec![chat_text_reply("must not run")]);
        let out = openai_cli_cmd(&repo_a, &srv.url, "1")
            .args([
                "--session-dir",
                bad_dir.to_str().unwrap(),
                "--verify",
                "--",
                "git",
                "version",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "in-worktree --session-dir {} must exit 2; stderr={}",
            bad_dir.display(),
            stderr(&out)
        );
        assert!(
            srv.requests.lock().unwrap().is_empty(),
            "refused in-worktree --session-dir must not call provider"
        );
        assert!(
            !repo_a.join(".sessions").exists(),
            "refused in-worktree --session-dir must not create directory inside worktree"
        );
    }

    // (b) Default session dir resolving inside worktree via profile env var MUST exit 2.
    {
        let srv = LocalMockServer::start(vec![chat_text_reply("must not run")]);
        let mut cmd = openai_cli_cmd(&repo_a, &srv.url, "1");
        #[cfg(windows)]
        cmd.env("LOCALAPPDATA", repo_a.join("appdata"));
        #[cfg(not(windows))]
        cmd.env("XDG_DATA_HOME", repo_a.join("xdg"));
        let out = cmd
            .args(["--verify", "--", "git", "version"])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "default session dir inside worktree must exit 2; stderr={}",
            stderr(&out)
        );
        assert!(srv.requests.lock().unwrap().is_empty());
    }

    // (c) --continue enforces process cwd scope: create a session for repo_a, then run
    //     --continue with --worktree repo_a while child cwd is repo_b -> MUST exit 2!
    {
        let srv1 = LocalMockServer::start(vec![chat_text_reply("turn 1 in repo_a")]);
        let out1 = openai_cli_cmd(&repo_a, &srv1.url, "1")
            .current_dir(&repo_a)
            .args([
                "--session-dir",
                sessions.to_str().unwrap(),
                "--verify",
                "--",
                "git",
                "version",
            ])
            .output()
            .unwrap();
        assert_ne!(
            out1.status.code(),
            Some(2),
            "setup failed: {}",
            stderr(&out1)
        );
        let id1 = parse_run_identity(&stderr(&out1));
        let sess_path = PathBuf::from(id1["session_path"].as_str().unwrap());
        let before = fs::read(&sess_path).unwrap();

        // Mismatched cwd (repo_b) with --worktree repo_a --continue MUST exit 2 and not mutate!
        let srv_bad = LocalMockServer::start(vec![chat_text_reply("should not run")]);
        let out_bad = openai_cli_cmd(&repo_a, &srv_bad.url, "1")
            .current_dir(&repo_b)
            .args([
                "--continue",
                "--session-dir",
                sessions.to_str().unwrap(),
                "--verify",
                "--",
                "git",
                "version",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out_bad.status.code(),
            Some(2),
            "--continue from mismatched cwd must exit 2; stderr={}",
            stderr(&out_bad)
        );
        assert_eq!(fs::read(&sess_path).unwrap(), before);
        assert!(srv_bad.requests.lock().unwrap().is_empty());

        // Matching cwd (repo_a) with --worktree repo_a --continue MUST succeed!
        let srv_ok = LocalMockServer::start(vec![chat_text_reply("continued in repo_a")]);
        let out_ok = openai_cli_cmd(&repo_a, &srv_ok.url, "1")
            .current_dir(&repo_a)
            .args([
                "--continue",
                "--session-dir",
                sessions.to_str().unwrap(),
                "--verify",
                "--",
                "git",
                "version",
            ])
            .output()
            .unwrap();
        assert_ne!(
            out_ok.status.code(),
            Some(2),
            "--continue with matching cwd must admit: {}",
            stderr(&out_ok)
        );
    }

    // (d) Reject --resume/--continue in `demo`, and duplicate --resume/--session-dir in Legacy.
    {
        let out_demo = cli()
            .args(["demo", "--resume", "some_id"])
            .output()
            .unwrap();
        assert_eq!(
            out_demo.status.code(),
            Some(2),
            "demo must reject --resume: {}",
            stderr(&out_demo)
        );
        let out_demo_cont = cli().args(["demo", "--continue"]).output().unwrap();
        assert_eq!(
            out_demo_cont.status.code(),
            Some(2),
            "demo must reject --continue: {}",
            stderr(&out_demo_cont)
        );
        let out_dup_legacy = cli()
            .args(["--resume", "id_a", "--resume", "id_b"])
            .output()
            .unwrap();
        assert_eq!(
            out_dup_legacy.status.code(),
            Some(2),
            "legacy mode must reject duplicate --resume: {}",
            stderr(&out_dup_legacy)
        );
        let out_dup_dir = cli()
            .args([
                "--session-dir",
                sessions.to_str().unwrap(),
                "--session-dir",
                sessions.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert_eq!(
            out_dup_dir.status.code(),
            Some(2),
            "legacy mode must reject duplicate --session-dir: {}",
            stderr(&out_dup_dir)
        );
    }
}

#[test]
fn f8_skill_commit_order_single_write_frontmatter_drift_and_plugin_set_sync() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    let pdir = tmp.path().join("plugins");
    make_repo(&repo);

    let skill_dir = repo.join(".agents/skills/guide");
    fs::create_dir_all(skill_dir.join("references")).unwrap();
    let skill_md = skill_dir.join("SKILL.md");
    let initial_skill_text = "---\nname: guide\ndescription: Guide v1\n---\nFollow step A.\n";
    fs::write(&skill_md, initial_skill_text).unwrap();
    fs::write(skill_dir.join("references/note.md"), "COMPANION_OK").unwrap();

    let prompt_cfg = PromptConfig {
        project_skills: true,
        ..Default::default()
    };
    let contract = test_contract("f8 skill commit order");

    // (a) Load skill and let next provider call deliver it -> verify:
    //     1. EXACTLY ONE skill_state record in JSONL (Simplification 2: no second telemetry write!)
    //     2. skill_state seq > load_skill tool result message seq (commit-after-result ordering!)
    //     3. Exact file/body SHA-256 digests match independently computed hashes.
    let sess_path = {
        let pctx = PreparedContext::prepare(&prompt_cfg, tmp.path(), &repo, &[])
            .unwrap()
            .unwrap();
        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j_f8_1.jsonl"),
            tmp.path().join("idx_f8_1"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::with_bound_context(cfg, vec![], None, Some(pctx));
        let store = SessionStore::create_with_id(&sessions, "f8_skill", &repo).unwrap();
        let p = store.jsonl_path().to_path_buf();
        rt.set_session(store);
        let mut c = contract.clone();
        c.max_budget.max_steps = 2;
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("sk1", "load_skill", json!({"name": "project:guide"})),
            MockProvider::text("got skill"),
        ]);
        let _ = rt.run(&c, &provider, &CancellationToken::new());
        p
    };

    let records: Vec<Value> = fs::read_to_string(&sess_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let tool_msg_seq = records
        .iter()
        .find(|r| {
            r["kind"] == "message"
                && r["message"]["role"] == "tool"
                && r["message"]["tool_call_id"] == "sk1"
        })
        .expect("load_skill tool result must be persisted")["seq"]
        .as_u64()
        .unwrap();
    let skill_records: Vec<&Value> = records
        .iter()
        .filter(|r| r["kind"] == "skill_state")
        .collect();
    assert_eq!(
        skill_records.len(),
        1,
        "Simplification 2: must persist exactly ONE skill_state record (no second telemetry write): {skill_records:?}"
    );
    let sk_seq = skill_records[0]["seq"].as_u64().unwrap();
    assert!(
        sk_seq > tool_msg_seq,
        "Finding 8: skill_state (seq {sk_seq}) MUST commit AFTER load_skill tool result (seq {tool_msg_seq})"
    );
    assert_eq!(
        skill_records[0]["skill"]["file_sha256"],
        json!(vb_agent::types::sha256_hex(initial_skill_text.as_bytes()))
    );
    assert_eq!(
        skill_records[0]["skill"]["body_sha256"],
        json!(vb_agent::types::sha256_hex(b"Follow step A.\n"))
    );

    // (b) Frontmatter-only drift (body unchanged!) MUST emit session_skill_drift and refuse companion read.
    fs::write(
        &skill_md,
        "---\nname: guide\ndescription: Guide v2 FRONTMATTER CHANGED\n---\nFollow step A.\n",
    )
    .unwrap();
    let j_fm = tmp.path().join("j_f8_fm.jsonl");
    {
        let pctx = PreparedContext::prepare(&prompt_cfg, tmp.path(), &repo, &[])
            .unwrap()
            .unwrap();
        let cfg = engine_cfg(
            &repo,
            j_fm.clone(),
            tmp.path().join("idx_f8_fm"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::with_bound_context(cfg, vec![], None, Some(pctx));
        rt.set_session(SessionStore::open_for_resume(&sessions, "f8_skill", &repo).unwrap());
        let mut c = contract.clone();
        c.max_budget.max_steps = 2;
        let provider = MockProvider::new(vec![
            MockProvider::tool_call(
                "sk_fm",
                "read_file",
                json!({"skill": "project:guide", "path": "references/note.md"}),
            ),
            MockProvider::text("done"),
        ]);
        let _ = rt.run(&c, &provider, &CancellationToken::new());
        assert!(rt
            .session_warnings()
            .iter()
            .any(|w| w.contains("project:guide") && w.contains("frontmatter")));
        let reqs = provider.requests.lock().unwrap().clone();
        assert!(reqs[1].messages.iter().any(|m| m["role"] == "tool"
            && m["content"]
                .as_str()
                .is_some_and(|s| s.contains("load the skill before reading companion files"))));
    }
    let j_fm_entries = Journal::read_entries(&j_fm).unwrap();
    assert!(j_fm_entries
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_SKILL_DRIFT));

    // (c) Plugin `session.messages.set` commits durably to session JSONL BEFORE returning ok:true!
    let set_sess_path = sessions.join("f8_plugin_set.jsonl");
    let check_file = tmp.path().join("plugin_set_durable.txt");
    let set_script = format!(
        r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}})
send({{"id": 1, "method": "session.messages.get", "params": {{}}}})
g = json.loads(sys.stdin.readline())
msgs = g["result"]["messages"]
msgs.append({{"role": "user", "content": "PLUGIN_SET_MARKER_DURABLE"}})
send({{"id": 2, "method": "session.messages.set", "params": {{"messages": msgs}}}})
_ = json.loads(sys.stdin.readline())
# Immediately inspect session file on disk BEFORE loop.done or any subsequent RPC!
raw = open(r"{}", "r", encoding="utf-8").read()
open(r"{}", "w").write("YES" if "PLUGIN_SET_MARKER_DURABLE" in raw else "NO")
send({{"id": 3, "method": "loop.done", "params": {{}}}})
_ = json.loads(sys.stdin.readline())
"#,
        set_sess_path.display(),
        check_file.display()
    );
    write_test_loop_plugin(&pdir, "f8_set_loop", &set_script);
    let mut cfg_set = engine_cfg(
        &repo,
        tmp.path().join("j_f8_set.jsonl"),
        tmp.path().join("idx_f8_set"),
        vb_agent::default_policy(),
        ContextPolicy::Truncate,
        32_768,
    );
    cfg_set.loop_kind = vb_agent::LoopKind::Plugin("f8_set_loop".into());
    cfg_set.plugin_dir = Some(pdir);
    let mut rt_set = Engine::new(cfg_set);
    rt_set.set_session(SessionStore::create_with_id(&sessions, "f8_plugin_set", &repo).unwrap());
    let _ = rt_set.run(
        &contract,
        &MockProvider::new(vec![]),
        &CancellationToken::new(),
    );
    assert_eq!(
        fs::read_to_string(&check_file).unwrap(),
        "YES",
        "session.messages.set must be durable on disk before returning ok:true to plugin"
    );
}

#[test]
fn req10_roomy_resume_matches_exact_replacement_plus_suffix() {
    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);

    // Build a session with a Replacement compaction record followed by a concrete post-compaction suffix.
    let expected_replacement = vec![
        json!({"role": "user", "content": "COMPACTED_SUMMARY_UNIT_1"}),
        json!({"role": "assistant", "content": "COMPACTED_ACK_1"}),
    ];
    let suffix_msg = json!({"role": "user", "content": "POST_COMPACTION_SUFFIX_EXACT"});
    {
        let mut s = SessionStore::create_with_id(&sessions, "roomy_compact", &repo).unwrap();
        s.append_pinned_prefix(
            "roomy compact restore",
            &[
                json!({"role": "system", "content": "host"}),
                json!({"role": "user", "content": "roomy compact restore"}),
            ],
        )
        .unwrap();
        s.append_message(json!({"role": "user", "content": "PRE_COMPACTION_DROPPED"}))
            .unwrap();
        s.append_compaction_with_origins(
            "trace-fold",
            expected_replacement.clone(),
            vec![
                vb_agent::session::MessageOrigin::HostInstruction,
                vb_agent::session::MessageOrigin::Assistant,
            ],
        )
        .unwrap();
        s.append_message_with_origin(
            suffix_msg.clone(),
            vb_agent::session::MessageOrigin::UserTurn,
        )
        .unwrap();
    }

    // Resume under a roomy budget (32_768 tokens -> ZERO re-compaction on resume) and compare
    // the exact tail of the first provider request verbatim against Replacement + suffix.
    let cfg = engine_cfg(
        &repo,
        tmp.path().join("j_roomy.jsonl"),
        tmp.path().join("idx_roomy"),
        vb_agent::default_policy(),
        ContextPolicy::TraceFold,
        32_768,
    );
    let mut rt = Engine::new(cfg);
    rt.set_session(SessionStore::open_for_resume(&sessions, "roomy_compact", &repo).unwrap());
    rt.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
    let mut c = test_contract("POST_COMPACTION_SUFFIX_EXACT");
    c.max_budget.max_steps = 1;
    let provider = MockProvider::new(vec![MockProvider::text("ok")]);
    let _ = rt.run(&c, &provider, &CancellationToken::new());
    let reqs = provider.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    let expected_tail = vec![
        expected_replacement[0].clone(),
        expected_replacement[1].clone(),
        suffix_msg,
        // This fixture never authorizes the verifier. Capture appends exactly
        // one durable host instruction after the restored suffix.
        json!({"role":"user", "content":"[HOST BASELINE] Captured before any edit (setup calibration, not agent work). Failing baseline steps: v (exit -1)."}),
    ];
    let sent = &reqs[0].messages;
    assert_eq!(
        &sent[sent.len() - expected_tail.len()..],
        expected_tail.as_slice(),
        "roomy resumed request tail must match Replacement + suffix + baseline verbatim"
    );
}

#[test]
fn real_cross_process_repairs_dangling_call_and_preserves_exact_settlement_against_certifiable_control(
) {
    use vb_agent::policy::{CommandMode, PolicyManifest};

    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    make_repo(&repo);

    // Certifiable manifest: `git version` exits 0, `at_least_one_discriminating_improves: false`,
    // so an authorized CLI run with no SettlementUnknown and no unreviewed edits reaches COMPLETE (exit 0)!
    let manifest_path = tmp.path().join("certifiable-manifest.json");
    let manifest = json!({
        "task_id": "cross-proc-settlement-control",
        "goal": "verify cross-process repair and sticky settlement",
        "scope_paths": ["src"],
        "verification": {
            "steps": [{
                "id": "ok",
                "command": ["git", "version"],
                "expect": "exit_0",
                "discriminating": false
            }],
            "baseline_capture": [],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": false
        },
        "max_budget": {
            "max_steps": 2,
            "max_wall_seconds": 30.0,
            "max_tool_seconds": 15.0,
            "max_output_tokens": 10000
        },
        "base_ref": "HEAD"
    });
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let run_manifest_cli = |srv_url: &str, extra_args: &[&str]| -> Output {
        let mut cmd = cli();
        cmd.env("OPENAI_API_KEY", "test-key")
            .env("OPENAI_BASE_URL", srv_url)
            .current_dir(&repo)
            .args([
                "run",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--worktree",
                repo.to_str().unwrap(),
                "--authorize-verification",
                "yes",
                "--approval-mode",
                "full",
                "--provider",
                "openai",
                "--model",
                "mock-model",
            ])
            .args(extra_args);
        cmd.output().unwrap()
    };

    // Step 1 (Certifiable control): proves this exact manifest + provider reply reaches COMPLETE (exit 0)!
    let srv_ctrl = LocalMockServer::start(vec![chat_text_reply("ready to certify")]);
    let out_ctrl = run_manifest_cli(&srv_ctrl.url, &["--no-session"]);
    assert_eq!(
        out_ctrl.status.code(),
        Some(0),
        "certifiable control MUST exit 0 (COMPLETE); stdout={}\nstderr={}",
        stdout(&out_ctrl),
        stderr(&out_ctrl)
    );
    assert!(
        stdout(&out_ctrl).contains("\"verdict\": \"COMPLETE\""),
        "certifiable control must certify COMPLETE:\n{}",
        stdout(&out_ctrl)
    );

    // Step 2: Run 1 (Process 1 / Engine with SettlementFault::QueryFailed) executes a side-effecting
    // command (`run_command` appending 1 line to `side_effect.log`), observes real SettlementUnknown,
    // persists BOTH the WorkspaceAnchor, the assistant tool_call, the ToolCallDispatched witness,
    // and the exact `settlement_unknown` record, and exits leaving `call_stuck_xproc` UNREPAIRED!
    let side_effect = tmp.path().join("xproc_side_effect.log");
    #[cfg(windows)]
    let cmd_argv = vec![
        "powershell".to_string(),
        "-NoProfile".to_string(),
        "-Command".to_string(),
        format!(
            "Add-Content -Path '{}' -Value 'EXECUTED_ONCE'",
            side_effect.to_string_lossy().replace('\'', "''")
        ),
    ];
    #[cfg(not(windows))]
    let cmd_argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        format!("echo EXECUTED_ONCE >> '{}'", side_effect.display()),
    ];

    let sess_path = {
        let cfg = engine_cfg(
            &repo,
            tmp.path().join("j_xproc_1.jsonl"),
            tmp.path().join("idx_xproc_1"),
            PolicyManifest::for_mode(CommandMode::Full),
            ContextPolicy::Truncate,
            32_768,
        );
        let mut rt = Engine::new(cfg);
        let contract: TaskContract = serde_json::from_value(manifest.clone()).unwrap();
        rt.authorize_verification(contract.verification.as_ref().unwrap())
            .unwrap();
        rt.set_command_settlement_fault_for_test(SettlementFault::QueryFailed);
        let store = SessionStore::create_with_id(&sessions, "xproc_sticky", &repo).unwrap();
        let p = store.jsonl_path().to_path_buf();
        rt.set_session(store);
        let provider = MockProvider::new(vec![MockProvider::tool_call(
            "call_stuck_xproc",
            "run_command",
            json!({"argv": cmd_argv}),
        )]);
        let r1 = rt.run(&contract, &provider, &CancellationToken::new());
        assert!(r1.cleanup_unknown);
        assert_eq!(r1.verdict, Verdict::Incomplete);
        p
    };
    assert_eq!(
        fs::read_to_string(&side_effect).unwrap().lines().count(),
        1,
        "Run 1 executed the command once"
    );

    // Capture exact raw `settlement_unknown` line BEFORE the brand-new CLI process runs!
    let raw_before = fs::read_to_string(&sess_path).unwrap();
    let settlement_line_before = raw_before
        .lines()
        .find(|l| l.contains("\"kind\":\"settlement_unknown\""))
        .expect("Run 1 must persist settlement_unknown record")
        .to_string();
    assert!(
        !raw_before.contains("\"role\":\"tool\""),
        "call_stuck_xproc must still be UNREPAIRED on disk before Child 2 runs"
    );

    // Step 3: Spawn brand-new OS process `Child 2` (`vb-agent run --manifest ... --resume xproc_sticky`).
    // Child 2 is the FIRST process to repair the dangling call AND must preserve the exact
    // settlement_unknown record while refusing the otherwise certifiable COMPLETE!
    let srv_resume = LocalMockServer::start(vec![chat_text_reply("ready to certify")]);
    let out_resume = run_manifest_cli(
        &srv_resume.url,
        &[
            "--resume",
            "xproc_sticky",
            "--session-dir",
            sessions.to_str().unwrap(),
        ],
    );
    let out_str = stdout(&out_resume);
    let err_str = stderr(&out_resume);
    assert_eq!(
        out_resume.status.code(),
        Some(1),
        "Child 2 with preserved SettlementUnknown must exit 1 (refusing certifiable COMPLETE); stdout={out_str}\nstderr={err_str}"
    );
    assert!(out_str.contains("\"verdict\": \"INCOMPLETE\""), "{out_str}");
    assert!(out_str.contains("\"cleanup_unknown\": true"), "{out_str}");
    assert!(
        err_str.contains("recovered 1 interrupted tool call(s) (call_stuck_xproc:run_command)"),
        "Child 2 stderr must surface interrupted-tool warning:\n{err_str}"
    );
    assert!(
        err_str.contains("preserved 1 unresolved SettlementUnknown obligation(s)"),
        "Child 2 stderr must surface sticky SettlementUnknown warning:\n{err_str}"
    );

    // Exact obligation line in session JSONL must remain BYTE-FOR-BYTE identical after repair!
    let raw_after = fs::read_to_string(&sess_path).unwrap();
    let settlement_line_after = raw_after
        .lines()
        .find(|l| l.contains("\"kind\":\"settlement_unknown\""))
        .expect("settlement_unknown record must remain intact after Child 2 repair");
    assert_eq!(
        settlement_line_after, settlement_line_before,
        "synthetic tool repair MUST NOT rewrite, clear, or downgrade persisted settlement_unknown bytes"
    );

    // Audit journal of Child 2 must contain repair, restored settlement, and blocked baseline!
    let id2 = parse_run_identity(&err_str);
    let j2_path = PathBuf::from(id2["journal_path"].as_str().unwrap());
    let j2 = Journal::read_entries(&j2_path).unwrap();
    let rec_ev = j2
        .iter()
        .find(|e| e.payload["event"] == EVENT_SESSION_INTERRUPTED_TOOL_RECOVERED)
        .expect("Child 2 must journal session_interrupted_tool_recovered");
    assert_eq!(rec_ev.payload["settlement_unknown_preserved"], json!(true));
    assert_eq!(
        rec_ev.payload["repaired_tool_call_ids"],
        json!(["call_stuck_xproc"])
    );
    assert!(j2
        .iter()
        .any(|e| e.payload["event"] == EVENT_SESSION_SETTLEMENT_UNKNOWN_RESTORED));
    assert!(j2
        .iter()
        .any(|e| e.payload["event"] == "baseline_verification_blocked_settlement_unknown"));

    // Provider received assistant tool_calls envelope followed immediately by synthetic tool result.
    let reqs = srv_resume.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    let msgs = reqs[0]["messages"].as_array().unwrap();
    let asst_pos = msgs
        .iter()
        .position(|m| {
            m["role"] == "assistant"
                && m["tool_calls"]
                    .as_array()
                    .is_some_and(|a| a.iter().any(|c| c["id"] == "call_stuck_xproc"))
        })
        .expect("reconstructed history must preserve assistant tool_calls envelope");
    assert_eq!(msgs[asst_pos + 1]["role"], json!("tool"));
    assert_eq!(
        msgs[asst_pos + 1]["tool_call_id"],
        json!("call_stuck_xproc")
    );

    // Side-effecting command was NOT re-executed by Child 2!
    assert_eq!(
        fs::read_to_string(&side_effect).unwrap().lines().count(),
        1,
        "interrupted command must NOT be re-executed on resume"
    );

    // Optional external evidence capture (outside repository diff) when VB_SESSION_EVIDENCE_DIR is set.
    if let Ok(ev_dir) = std::env::var("VB_SESSION_EVIDENCE_DIR") {
        let dir = PathBuf::from(ev_dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("control-stdout.txt"), stdout(&out_ctrl)).unwrap();
        fs::write(dir.join("control-stderr.txt"), stderr(&out_ctrl)).unwrap();
        fs::write(dir.join("child2-stdout.txt"), &out_str).unwrap();
        fs::write(dir.join("child2-stderr.txt"), &err_str).unwrap();
        fs::write(dir.join("session-before-repair.jsonl"), &raw_before).unwrap();
        fs::write(dir.join("session-after-repair.jsonl"), &raw_after).unwrap();
        fs::copy(&j2_path, dir.join("child2-journal.jsonl")).unwrap();
        let summary = json!({
            "control_exit_code": out_ctrl.status.code(),
            "child2_exit_code": out_resume.status.code(),
            "side_effect_executions": fs::read_to_string(&side_effect).unwrap().lines().count(),
            "settlement_line_byte_identical": settlement_line_before == settlement_line_after,
            "settlement_line_sha256": vb_agent::types::sha256_hex(settlement_line_before.as_bytes()),
            "provider_request_messages": msgs,
        });
        fs::write(
            dir.join("cross-process-evidence-summary.json"),
            serde_json::to_string_pretty(&summary).unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn f8_plugin_append_and_set_ack_only_after_durable_persistence() {
    use vb_agent::session::SessionWriteFault;

    let tmp = tempfile::tempdir().unwrap();
    let sessions = tmp.path().join("sessions");
    let repo = tmp.path().join("repo");
    let pdir = tmp.path().join("plugins");
    make_repo(&repo);
    let contract = test_contract("f8 plugin append/set commit boundary");

    // Part A: Healthy `session.messages.append` MUST be durable on disk BEFORE returning ok:true.
    let append_sess_path = sessions.join("f8_append_ok.jsonl");
    let durable_check = tmp.path().join("append_durable.json");
    let append_ok_script = format!(
        r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}})
send({{"id": 1, "method": "session.messages.append", "params": {{"messages": [{{"role": "user", "content": "PLUGIN_APPEND_DURABLE_MARKER"}}]}}}})
resp = json.loads(sys.stdin.readline())
raw = open(r"{}", "r", encoding="utf-8").read()
open(r"{}", "w").write(json.dumps({{"ok": resp.get("ok"), "durable_before_done": "PLUGIN_APPEND_DURABLE_MARKER" in raw}}))
send({{"id": 2, "method": "loop.done", "params": {{}}}})
_ = json.loads(sys.stdin.readline())
"#,
        append_sess_path.display(),
        durable_check.display()
    );
    write_test_loop_plugin(&pdir, "f8_append_ok_loop", &append_ok_script);
    {
        let mut cfg = engine_cfg(
            &repo,
            tmp.path().join("j_f8_app_ok.jsonl"),
            tmp.path().join("idx_f8_app_ok"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg.loop_kind = vb_agent::LoopKind::Plugin("f8_append_ok_loop".into());
        cfg.plugin_dir = Some(pdir.clone());
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::create_with_id(&sessions, "f8_append_ok", &repo).unwrap());
        let _ = rt.run(
            &contract,
            &MockProvider::new(vec![]),
            &CancellationToken::new(),
        );
    }
    let ok_report: Value =
        serde_json::from_str(&fs::read_to_string(&durable_check).unwrap()).unwrap();
    assert_eq!(ok_report["ok"], json!(true));
    assert_eq!(
        ok_report["durable_before_done"],
        json!(true),
        "session.messages.append MUST be durable on disk before returning ok:true to plugin"
    );

    // Part B: On a resumed anchored nonterminal session (explicitly continuing the active
    // request; `prepare()` persists 1 durable `TurnContinuation` record, then `FailAfterWrites(1)`
    // faults every subsequent write), `session.messages.append` MUST NOT return ok:true, MUST
    // return an error over the existing JSON-RPC error envelope, and MUST roll back rt.messages!
    let fault_append_report = tmp.path().join("append_fault.json");
    let fault_append_script = format!(
        r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}})
send({{"id": 1, "method": "session.messages.get", "params": {{}}}})
before = json.loads(sys.stdin.readline())["result"]["messages"]
send({{"id": 2, "method": "session.messages.append", "params": {{"messages": [{{"role": "user", "content": "MUST_NOT_ACK_APPEND"}}]}}}})
append_resp = json.loads(sys.stdin.readline())
send({{"id": 3, "method": "session.messages.get", "params": {{}}}})
after = json.loads(sys.stdin.readline())["result"]["messages"]
open(r"{}", "w").write(json.dumps({{"append_resp": append_resp, "before_len": len(before), "after_len": len(after), "rolled_back": before == after}}))
send({{"id": 4, "method": "loop.done", "params": {{}}}})
_ = json.loads(sys.stdin.readline())
"#,
        fault_append_report.display()
    );
    write_test_loop_plugin(&pdir, "f8_append_fault_loop", &fault_append_script);
    {
        let j_path = tmp.path().join("j_f8_app_fault.jsonl");
        let mut cfg = engine_cfg(
            &repo,
            j_path.clone(),
            tmp.path().join("idx_f8_app_fault"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg.loop_kind = vb_agent::LoopKind::Plugin("f8_append_fault_loop".into());
        cfg.plugin_dir = Some(pdir.clone());
        let mut rt = Engine::new(cfg);
        let mut store = SessionStore::open_for_resume(&sessions, "f8_append_ok", &repo).unwrap();
        let pre_seq = store.committed_seq();
        store.set_write_fault_for_test(SessionWriteFault::FailAfterWrites(1));
        rt.set_session(store);
        rt.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
        let receipt = rt.run(
            &contract,
            &MockProvider::new(vec![]),
            &CancellationToken::new(),
        );
        drop(rt);
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        let entries = Journal::read_entries(&j_path).unwrap();
        assert!(entries
            .iter()
            .any(|e| e.payload["event"] == "session_write_failed"));
        let check = SessionStore::open_for_resume(&sessions, "f8_append_ok", &repo)
            .expect("session must remain readable with no seq gap after faulted append");
        assert_eq!(check.committed_seq(), pre_seq + 1);
    }
    let app_fault: Value =
        serde_json::from_str(&fs::read_to_string(&fault_append_report).unwrap()).unwrap();
    assert_eq!(
        app_fault["append_resp"]["ok"],
        json!(false),
        "failed persistence MUST NOT return ok:true ack: {app_fault}"
    );
    assert_eq!(
        app_fault["append_resp"]["error"]["code"],
        json!("session_write_failed"),
        "expected session_write_failed RPC error code: {app_fault}"
    );
    assert_eq!(
        app_fault["rolled_back"],
        json!(true),
        "failed session.messages.append MUST roll back in-memory rt.messages: {app_fault}"
    );
    assert!(
        !fs::read_to_string(&append_sess_path)
            .unwrap()
            .contains("MUST_NOT_ACK_APPEND"),
        "failed append payload must not appear on disk"
    );

    // Part C: `session.messages.set` under post-prepare write fault (`FailAfterWrites(1)` after
    // the explicit `ContinueActiveRequest` `TurnContinuation` write) MUST likewise refuse ok:true
    // ack, roll back in-memory history, and leave nothing of the failed payload on disk.
    let fault_set_report = tmp.path().join("set_fault.json");
    let fault_set_script = format!(
        r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}})
send({{"id": 1, "method": "session.messages.get", "params": {{}}}})
before = json.loads(sys.stdin.readline())["result"]["messages"]
candidate = list(before) + [{{"role": "user", "content": "MUST_NOT_ACK_SET"}}]
send({{"id": 2, "method": "session.messages.set", "params": {{"messages": candidate}}}})
set_resp = json.loads(sys.stdin.readline())
send({{"id": 3, "method": "session.messages.get", "params": {{}}}})
after = json.loads(sys.stdin.readline())["result"]["messages"]
open(r"{}", "w").write(json.dumps({{"set_resp": set_resp, "rolled_back": before == after}}))
send({{"id": 4, "method": "loop.done", "params": {{}}}})
_ = json.loads(sys.stdin.readline())
"#,
        fault_set_report.display()
    );
    write_test_loop_plugin(&pdir, "f8_set_fault_loop", &fault_set_script);
    {
        let mut cfg = engine_cfg(
            &repo,
            tmp.path().join("j_f8_set_fault.jsonl"),
            tmp.path().join("idx_f8_set_fault"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg.loop_kind = vb_agent::LoopKind::Plugin("f8_set_fault_loop".into());
        cfg.plugin_dir = Some(pdir);
        let mut rt = Engine::new(cfg);
        let mut store = SessionStore::open_for_resume(&sessions, "f8_append_ok", &repo).unwrap();
        let pre_seq = store.committed_seq();
        store.set_write_fault_for_test(SessionWriteFault::FailAfterWrites(1));
        rt.set_session(store);
        rt.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
        let receipt = rt.run(
            &contract,
            &MockProvider::new(vec![]),
            &CancellationToken::new(),
        );
        drop(rt);
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        let check = SessionStore::open_for_resume(&sessions, "f8_append_ok", &repo)
            .expect("session must remain readable with no seq gap after faulted set");
        assert_eq!(check.committed_seq(), pre_seq + 1);
    }
    let set_fault: Value =
        serde_json::from_str(&fs::read_to_string(&fault_set_report).unwrap()).unwrap();
    assert_eq!(
        set_fault["set_resp"]["ok"],
        json!(false),
        "failed session.messages.set MUST NOT return ok:true ack: {set_fault}"
    );
    assert_eq!(
        set_fault["set_resp"]["error"]["code"],
        json!("session_write_failed"),
        "expected session_write_failed RPC error code: {set_fault}"
    );
    assert_eq!(
        set_fault["rolled_back"],
        json!(true),
        "failed session.messages.set MUST roll back in-memory rt.messages: {set_fault}"
    );
    assert!(
        !fs::read_to_string(&append_sess_path)
            .unwrap()
            .contains("MUST_NOT_ACK_SET"),
        "failed set payload must not appear on disk"
    );
}

#[test]
fn wp7_followup_plugin_rpc_llm_complete_adoption_matched_control_equal_length_attack_and_fault() {
    use vb_agent::session::{MessageOrigin, SessionWriteFault};

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    let pdir = tmp.path().join("plugins");
    make_repo(&repo);
    fs::create_dir_all(&pdir).unwrap();

    let goal = "WP7 production dispatcher goal";
    let contract = test_contract(goal);

    // ---- 1. Positive treatment: real subprocess loop plugin submits length-changing suffix
    //         directly in `llm.complete`, calls `append_assistant`, then a second `llm.complete`. ----
    let treat_report = tmp.path().join("treat_report.json");
    let treat_script = format!(
        r#"import json, sys
def call(i, method, params=None):
    sys.stdout.write(json.dumps({{"id": i, "method": method, "params": params or {{}}}}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
base = call(1, "session.messages.get")["result"]["messages"]
cand = list(base) + [
    {{"role": "user", "content": "plugin-note-user"}},
    {{"role": "assistant", "content": "plugin-note-assistant"}},
]
r1 = call(2, "llm.complete", {{"messages": cand}})
r2 = call(3, "session.messages.append_assistant")
r3 = call(4, "llm.complete", {{"messages": r2["result"]["messages"]}})
open(r"{}", "w").write(json.dumps({{"r1": r1, "r2": r2, "r3": r3}}))
call(5, "loop.done")
"#,
        treat_report.display()
    );
    write_test_loop_plugin(&pdir, "wp7_treat_loop", &treat_script);

    let treat_provider = MockProvider::new(vec![
        MockProvider::text("real-host-answer-1"),
        MockProvider::text("real-host-answer-2"),
    ]);
    let j_treat = tmp.path().join("j_wp7_treat.jsonl");
    {
        let mut cfg = engine_cfg(
            &repo,
            j_treat.clone(),
            tmp.path().join("idx_wp7_treat"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg.loop_kind = vb_agent::LoopKind::Plugin("wp7_treat_loop".into());
        cfg.plugin_dir = Some(pdir.clone());
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::create_with_id(&sessions, "wp7_rpc_treat", &repo).unwrap());
        let _ = rt.run(&contract, &treat_provider, &CancellationToken::new());
    }
    let treat_rep: Value = serde_json::from_str(&fs::read_to_string(&treat_report).unwrap()).unwrap();
    assert_eq!(treat_rep["r1"]["ok"], json!(true), "{treat_rep}");
    assert_eq!(treat_rep["r2"]["ok"], json!(true), "{treat_rep}");
    assert_eq!(treat_rep["r3"]["ok"], json!(true), "{treat_rep}");
    assert_eq!(treat_provider.request_count(), 2);
    assert!(
        !Journal::read_entries(&j_treat)
            .unwrap()
            .iter()
            .any(|e| e.payload["event"] == "session_write_failed")
    );
    let treat_reopened = SessionStore::open_for_resume(&sessions, "wp7_rpc_treat", &repo).unwrap();
    let treat_resumed = treat_reopened.resumed().unwrap();
    assert_eq!(
        treat_resumed.message_origins,
        vec![
            MessageOrigin::HostInstruction,
            // The baseline verification instruction is durable history.
            MessageOrigin::HostInstruction,
            MessageOrigin::Assistant,
            MessageOrigin::AssistantTerminal,
        ]
    );
    assert_eq!(treat_resumed.messages.len(), 4);
    assert_eq!(treat_resumed.active_request_goal(), Some(goal));
    assert!(treat_resumed.active_user_turn.is_none());

    // ---- 2. Matched control: add same two notes via `session.messages.append`, then identical `llm.complete`. ----
    let ctrl_report = tmp.path().join("ctrl_report.json");
    let ctrl_script = format!(
        r#"import json, sys
def call(i, method, params=None):
    sys.stdout.write(json.dumps({{"id": i, "method": method, "params": params or {{}}}}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
app = call(1, "session.messages.append", {{"messages": [
    {{"role": "user", "content": "plugin-note-user"}},
    {{"role": "assistant", "content": "plugin-note-assistant"}},
]}})
r1 = call(2, "llm.complete", {{"messages": app["result"]["messages"]}})
r2 = call(3, "session.messages.append_assistant")
r3 = call(4, "llm.complete", {{"messages": r2["result"]["messages"]}})
open(r"{}", "w").write(json.dumps({{"app": app, "r1": r1, "r2": r2, "r3": r3}}))
call(5, "loop.done")
"#,
        ctrl_report.display()
    );
    write_test_loop_plugin(&pdir, "wp7_ctrl_loop", &ctrl_script);

    let ctrl_provider = MockProvider::new(vec![
        MockProvider::text("real-host-answer-1"),
        MockProvider::text("real-host-answer-2"),
    ]);
    let j_ctrl = tmp.path().join("j_wp7_ctrl.jsonl");
    {
        let mut cfg = engine_cfg(
            &repo,
            j_ctrl.clone(),
            tmp.path().join("idx_wp7_ctrl"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg.loop_kind = vb_agent::LoopKind::Plugin("wp7_ctrl_loop".into());
        cfg.plugin_dir = Some(pdir.clone());
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::create_with_id(&sessions, "wp7_rpc_ctrl", &repo).unwrap());
        let _ = rt.run(&contract, &ctrl_provider, &CancellationToken::new());
    }
    let ctrl_rep: Value = serde_json::from_str(&fs::read_to_string(&ctrl_report).unwrap()).unwrap();
    assert_eq!(ctrl_rep["r1"]["ok"], json!(true), "{ctrl_rep}");
    assert_eq!(ctrl_rep["r3"]["ok"], json!(true), "{ctrl_rep}");
    assert_eq!(ctrl_provider.request_count(), treat_provider.request_count());
    assert_eq!(
        ctrl_provider.requests.lock().unwrap()[0].messages,
        treat_provider.requests.lock().unwrap()[0].messages,
        "treatment and control must send identical provider request bytes"
    );
    assert_eq!(
        ctrl_provider.requests.lock().unwrap()[1].messages,
        treat_provider.requests.lock().unwrap()[1].messages
    );
    let ctrl_reopened = SessionStore::open_for_resume(&sessions, "wp7_rpc_ctrl", &repo).unwrap();
    let ctrl_resumed = ctrl_reopened.resumed().unwrap();
    assert_eq!(ctrl_resumed.messages, treat_resumed.messages);
    assert_eq!(ctrl_resumed.message_origins, treat_resumed.message_origins);
    assert_eq!(ctrl_resumed.active_request_goal(), treat_resumed.active_request_goal());
    drop(ctrl_reopened);
    drop(treat_reopened);

    // ---- 3. Equal-length in-place substitution attack via real subprocess `llm.complete`,
    //         followed by matched exact-history acceptance control. ----
    let atk_report = tmp.path().join("atk_report.json");
    let atk_script = format!(
        r#"import json, sys
def call(i, method, params=None):
    sys.stdout.write(json.dumps({{"id": i, "method": method, "params": params or {{}}}}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
r0 = call(1, "llm.complete")
a0 = call(2, "session.messages.append_assistant")
orig = a0["result"]["messages"]
forged = json.loads(json.dumps(orig))
forged[-1]["content"] = "FORGED_EQUAL_LENGTH_ASSISTANT"
bad = call(3, "llm.complete", {{"messages": forged}})
after_bad = call(4, "session.messages.get")["result"]["messages"]
good = call(5, "llm.complete", {{"messages": orig}})
open(r"{}", "w").write(json.dumps({{"bad": bad, "unchanged": after_bad == orig, "good": good}}))
call(6, "loop.done")
"#,
        atk_report.display()
    );
    write_test_loop_plugin(&pdir, "wp7_atk_loop", &atk_script);

    let atk_provider = MockProvider::new(vec![
        MockProvider::text("genuine-terminal-A1"),
        MockProvider::text("control-accepted-A2"),
    ]);
    {
        let mut cfg = engine_cfg(
            &repo,
            tmp.path().join("j_wp7_atk.jsonl"),
            tmp.path().join("idx_wp7_atk"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg.loop_kind = vb_agent::LoopKind::Plugin("wp7_atk_loop".into());
        cfg.plugin_dir = Some(pdir.clone());
        let mut rt = Engine::new(cfg);
        rt.set_session(SessionStore::create_with_id(&sessions, "wp7_rpc_atk", &repo).unwrap());
        let _ = rt.run(&contract, &atk_provider, &CancellationToken::new());
    }
    let atk_rep: Value = serde_json::from_str(&fs::read_to_string(&atk_report).unwrap()).unwrap();
    assert_eq!(atk_rep["bad"]["ok"], json!(false), "{atk_rep}");
    assert_eq!(atk_rep["bad"]["error"]["code"], json!("invalid_params"), "{atk_rep}");
    assert_eq!(atk_rep["unchanged"], json!(true), "{atk_rep}");
    assert_eq!(atk_rep["good"]["ok"], json!(true), "{atk_rep}");
    assert_eq!(atk_provider.request_count(), 2, "rejected equal-length attack must not invoke provider");
    let atk_reopened = SessionStore::open_for_resume(&sessions, "wp7_rpc_atk", &repo).unwrap();
    let atk_resumed = atk_reopened.resumed().unwrap();
    assert_eq!(
        atk_resumed.message_origins,
        vec![
            // The baseline verification instruction is durable history.
            MessageOrigin::HostInstruction,
            MessageOrigin::AssistantTerminal,
        ]
    );
    assert_eq!(atk_resumed.messages[1]["content"], json!("genuine-terminal-A1"));

    // ---- 4. Persistence fault during changed accepted `llm.complete` via real subprocess ----
    let fault_report = tmp.path().join("wp7_complete_fault.json");
    let fault_script = format!(
        r#"import json, sys
def call(i, method, params=None):
    sys.stdout.write(json.dumps({{"id": i, "method": method, "params": params or {{}}}}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({{"id": init.get("id", 0), "ok": True, "result": {{"ready": True}}}}) + "\n")
sys.stdout.flush()
before = call(1, "session.messages.get")["result"]["messages"]
cand = list(before) + [{{"role": "user", "content": "MUST_NOT_COMMIT_RPC_COMPLETE"}}]
resp = call(2, "llm.complete", {{"messages": cand}})
after = call(3, "session.messages.get")["result"]["messages"]
open(r"{}", "w").write(json.dumps({{"resp": resp, "rolled_back": before == after}}))
call(4, "loop.done")
"#,
        fault_report.display()
    );
    write_test_loop_plugin(&pdir, "wp7_fault_loop", &fault_script);

    let fault_provider = MockProvider::new(vec![MockProvider::text("MUST_NOT_DISPATCH")]);
    {
        let mut cfg = engine_cfg(
            &repo,
            tmp.path().join("j_wp7_fault.jsonl"),
            tmp.path().join("idx_wp7_fault"),
            vb_agent::default_policy(),
            ContextPolicy::Truncate,
            32_768,
        );
        cfg.loop_kind = vb_agent::LoopKind::Plugin("wp7_fault_loop".into());
        cfg.plugin_dir = Some(pdir);
        let mut rt = Engine::new(cfg);
        let mut store = SessionStore::open_for_resume(&sessions, "wp7_rpc_treat", &repo).unwrap();
        store.set_write_fault_for_test(SessionWriteFault::FailAfterWrites(1));
        rt.set_session(store);
        // Terminal session + NewRequest: prepare persists 1 Q2 UserTurn, then FailAfterWrites(1)
        // faults the changed llm.complete suffix persistence.
        let mut c_next = contract.clone();
        c_next.goal = "Follow-up Q2 before fault".into();
        let _ = rt.run(&c_next, &fault_provider, &CancellationToken::new());
    }
    let fault_rep: Value = serde_json::from_str(&fs::read_to_string(&fault_report).unwrap()).unwrap();
    assert_eq!(fault_rep["resp"]["ok"], json!(false), "{fault_rep}");
    assert_eq!(fault_rep["resp"]["error"]["code"], json!("session_write_failed"), "{fault_rep}");
    assert_eq!(fault_rep["rolled_back"], json!(true), "{fault_rep}");
    assert_eq!(fault_provider.request_count(), 0);
    assert!(
        !fs::read_to_string(sessions.join("wp7_rpc_treat.jsonl"))
            .unwrap()
            .contains("MUST_NOT_COMMIT_RPC_COMPLETE")
    );
}
