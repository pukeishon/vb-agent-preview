//! Deterministic integration tests: golden traces, regression, budgets,
//! policy denial, epoch binding, snapshot/restore, and process-tree kill.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;
use tempfile::TempDir;

use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::git;
use vb_agent::policy::default_policy;
use vb_agent::process::{is_alive, run_argv};
use vb_agent::provider::{MockProvider, ModelProvider};
use vb_agent::tools::ToolExecutor;
use vb_agent::types::{
    Budget, CancellationToken, CompletionRequest, CompletionResponse, ProviderError, Receipt,
    TaskContract, ToolCall, Verdict, VerificationPlan, VerificationStep,
};
use vb_agent::verifier::Verifier;

static NEXT: AtomicUsize = AtomicUsize::new(0);

const BROKEN_ADD: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n";
const FIXED_ADD: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n";
const CORRECT_ADD: &str = FIXED_ADD;
const BROKEN_ADD_MUL: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\npub fn mul(a: i32, b: i32) -> i32 {\n    a * b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n\n    #[test]\n    fn mul_works() {\n        assert_eq!(crate::mul(2, 3), 6);\n    }\n}\n";
const REGRESS_ADD_MUL: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\npub fn mul(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n\n    #[test]\n    fn mul_works() {\n        assert_eq!(crate::mul(2, 3), 6);\n    }\n}\n";

fn write(p: &Path, content: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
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

fn make_repo(lib_src: &str) -> TempDir {
    let d = tempfile::tempdir().expect("tempdir");
    let root = d.path();
    // Unique crate name per temporary fixture repo so concurrent test threads
    // sharing a lifecycle-injected CARGO_TARGET_DIR never collide on the same
    // `<target>/debug/deps/fixture_task-<hash>.exe` binary or mtime fingerprint.
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let pkg_name = format!("fixture_it_{}_{}", std::process::id(), n);
    write(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", pkg_name),
    );
    write(&root.join("src/lib.rs"), lib_src);
    write(&root.join(".gitignore"), "/target\n");
    git(root, &["init"]);
    // Deterministic line endings: git's autocrlf conversion would make
    // snapshot/restore byte-unstable on Windows.
    git(root, &["config", "core.autocrlf", "false"]);
    git(root, &["config", "user.email", "t@t.t"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", "init"]);
    d
}

fn temp_index(tag: &str, _subdir: PathBuf) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    std::env::temp_dir().join(format!(
        "vbag-index-{}-{}-{}-{}.tmp",
        tag,
        std::process::id(),
        n,
        now
    ))
}

fn test_step(id: &str, filter: Option<&str>, discriminating: bool) -> VerificationStep {
    let mut command = vec!["cargo".to_string(), "test".to_string()];
    if let Some(f) = filter {
        command.push(f.to_string());
    }
    VerificationStep {
        id: id.to_string(),
        command,
        expect: "exit_0".into(),
        discriminating,
    }
}

fn contract(
    steps: Vec<VerificationStep>,
    scope: Vec<String>,
    max_steps: usize,
) -> TaskContract {
    TaskContract {
        task_id: "t1".into(),
        goal: "fix add(a, b) so add(1,2) == 3".into(),
        scope_paths: scope,
        test_command: vec!["cargo".into(), "test".into()],
        verification: Some(VerificationPlan {
            baseline_capture: steps.iter().map(|s| s.id.clone()).collect(),
            steps,
            all_must_pass: true,
            at_least_one_discriminating_improves: true,
        }),
        max_budget: Budget {
            max_steps,
            max_wall_seconds: 300.0,
            max_tool_seconds: 120.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn run_engine(
    repo: &TempDir,
    c: &TaskContract,
    provider: &MockProvider,
) -> (Receipt, PathBuf) {
    let journal = repo.path().join("journal.jsonl");
    let index = temp_index("eng", repo.path().to_path_buf());
    let loop_kind = vb_agent::LoopKind::React;
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: index,
        journal_path: journal.clone(),
        policy: default_policy(),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: loop_kind,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(c, provider, &CancellationToken::new());
    (receipt, journal)
}

struct TimeoutOnceProvider {
    inner: MockProvider,
    fail_first: std::sync::atomic::AtomicBool,
}

impl ModelProvider for TimeoutOnceProvider {
    fn complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        if self.fail_first.swap(false, Ordering::SeqCst) {
            return Err(ProviderError::Timeout);
        }
        self.inner.complete(req, cancel)
    }
}

fn run_engine_dyn(
    repo: &TempDir,
    c: &TaskContract,
    provider: &dyn ModelProvider,
) -> (Receipt, PathBuf) {
    let journal = repo.path().join("journal.jsonl");
    let index = temp_index("eng-dyn", repo.path().to_path_buf());
    let loop_kind = vb_agent::LoopKind::React;
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: index,
        journal_path: journal.clone(),
        policy: default_policy(),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: loop_kind,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    let mut engine = Engine::new(cfg);
    let receipt = engine.run(c, provider, &CancellationToken::new());
    (receipt, journal)
}

fn minimal_env() -> Vec<(String, String)> {
    // Windows env names are case-insensitive; keep-list matching must be too,
    // or e.g. PATH (stored as "Path") and PROGRAMFILES(X86) get stripped.
    let keep = [
        "PATH",
        "PATHEXT",
        "SYSTEMROOT",
        "WINDIR",
        "TEMP",
        "TMP",
        "HOME",
        "USERPROFILE",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "COMSPEC",
    ];
    std::env::vars()
        .filter(|(k, _)| keep.iter().any(|want| want.eq_ignore_ascii_case(k)))
        .collect()
}

#[cfg(unix)]
fn wait_fixture_pid(path: &Path, bound: Duration) -> Result<u32, String> {
    let start = Instant::now();
    loop {
        match fs::read_to_string(path) {
            Ok(s) => {
                let pid = s.trim();
                return pid
                    .parse::<u32>()
                    .ok()
                    .filter(|&n| n != 0 && pid.bytes().all(|b| b.is_ascii_digit()))
                    .ok_or_else(|| format!("invalid fixture PID in {}: {s:?}", path.display()));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && start.elapsed() < bound => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(format!("fixture readiness {}: {e}", path.display())),
        }
    }
}

#[test]
fn golden_trace_mock_fix_completes() {
    let repo = make_repo(BROKEN_ADD);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        8,
    );
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "1",
            "write_file",
            json!({"path": "src/lib.rs", "content": FIXED_ADD}),
        ),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("fixed"),
    ]);
    let (receipt, journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Complete, "receipt: {:?}", receipt);
    assert_eq!(
        fs::read_to_string(repo.path().join("src/lib.rs")).unwrap(),
        FIXED_ADD
    );
    assert_eq!(receipt.schema_version, "1");
    assert!(!receipt.diff_sha.is_empty());
    // MockProvider has no pricing: cost is unknown (None), never fake $0.
    assert_eq!(receipt.cost_ledger_total_usd, None);
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert!(journal.contains("\"kind\":\"MODEL\""), "journal: {}", journal);
    assert!(journal.contains("\"kind\":\"TOOL\""));
    assert!(journal.contains("BASELINE"));
    assert!(journal.contains("\"verdict\":\"PASS\""));
}

#[test]
fn provider_timeout_is_retried_once() {
    let repo = make_repo(BROKEN_ADD);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        8,
    );
    let provider = TimeoutOnceProvider {
        inner: MockProvider::new(vec![
            MockProvider::tool_call(
                "1",
                "write_file",
                json!({"path": "src/lib.rs", "content": FIXED_ADD}),
            ),
            MockProvider::tool_call("2", "git_diff", json!({})),
            MockProvider::text("fixed"),
        ]),
        fail_first: std::sync::atomic::AtomicBool::new(true),
    };
    let (receipt, journal_path) = run_engine_dyn(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Complete, "receipt: {:?}", receipt);
    assert_eq!(
        fs::read_to_string(repo.path().join("src/lib.rs")).unwrap(),
        FIXED_ADD
    );
    assert!(provider.inner.request_count() >= 2);
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert!(
        journal.contains("provider_error") && journal.contains("timeout"),
        "journal: {}",
        journal
    );
}

#[test]
fn regression_is_rejected() {
    let repo = make_repo(BROKEN_ADD_MUL);
    let c = contract(
        vec![
            test_step("add", Some("add_works"), true),
            test_step("mul", Some("mul_works"), false),
        ],
        vec!["src".into()],
        8,
    );
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "1",
            "write_file",
            json!({"path": "src/lib.rs", "content": REGRESS_ADD_MUL}),
        ),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]);
    let (receipt, journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert!(
        journal.contains("REGRESSION"),
        "journal must record REGRESSION, got: {}",
        journal
    );
}

#[test]
fn no_discriminating_evidence_when_already_green() {
    let repo = make_repo(CORRECT_ADD);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        3,
    );
    // Model does nothing; baseline already passes, so nothing "improved".
    let provider = MockProvider::new(vec![MockProvider::text("already fine")]);
    let (receipt, journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert!(receipt.used_budget.setup_seconds > 0.0, "baseline must be reported as setup time");
    assert!(receipt.used_budget.verification_seconds > 0.0, "completion verification must be reported");
    assert!(
        receipt.used_budget.tool_seconds >= receipt.used_budget.verification_seconds,
        "post-baseline verification remains in agent tool accounting: {:?}",
        receipt.used_budget
    );
    assert!(
        receipt.used_budget.tool_seconds < receipt.used_budget.setup_seconds + receipt.used_budget.verification_seconds,
        "baseline setup time must not be charged to agent tool time: {:?}",
        receipt.used_budget
    );
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert!(
        journal.contains("NO_DISCRIMINATING_EVIDENCE"),
        "journal: {}",
        journal
    );
}

#[test]
fn green_test_tool_triggers_verifier_completion_without_final_model_call() {
    let repo = make_repo(BROKEN_ADD);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        8,
    );
    // Model fixes, reviews the diff, runs cargo test (green), then would
    // say "done". The engine must verify-and-finish after the green test
    // tool instead of spending another provider call on the final answer
    // (the benchmark timeout loop).
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "1",
            "write_file",
            json!({"path": "src/lib.rs", "content": FIXED_ADD}),
        ),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::tool_call(
            "3",
            "run_command",
            json!({"argv": ["cargo", "test"]}),
        ),
        MockProvider::text("fixed"),
    ]);
    let (receipt, _journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Complete, "receipt: {:?}", receipt);
    assert_eq!(
        provider.request_count(),
        3,
        "after the required diff review, the engine must not spend a final provider call after green tests"
    );
}

#[test]
fn green_test_tool_does_not_complete_without_verifier_pass() {
    let repo = make_repo(CORRECT_ADD);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        2,
    );
    // Baseline already passes, so a green cargo test tool run must NOT
    // complete: the verifier still requires a discriminating improvement.
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "1",
            "run_command",
            json!({"argv": ["cargo", "test"]}),
        ),
        MockProvider::text("done"),
    ]);
    let (receipt, _journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Incomplete, "receipt: {:?}", receipt);
    assert_eq!(
        provider.request_count(),
        2,
        "engine must fall back to the model when the verifier rejects"
    );
}

#[test]
fn budget_exhaustion_aborts_incomplete() {
    let repo = make_repo(BROKEN_ADD);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        1, // one tool step only; no remaining budget for verify-and-accept
    );
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "1",
            "write_file",
            json!({"path": "src/lib.rs", "content": FIXED_ADD}),
        ),
        MockProvider::text("fixed"),
    ]);
    let (receipt, _) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert_eq!(receipt.used_budget.steps_used, 1);
}

#[test]
fn policy_denies_disallowed_commands() {
    let repo = make_repo(BROKEN_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("deny", repo.path().to_path_buf()),
    );
    let call = ToolCall { extra_content: None,
        id: "1".into(),
        name: "run_command".into(),
        args: json!({"argv": ["whoami"]}), args_raw: String::new(),
    };
    let tr = exec.execute(&call, &CancellationToken::new());
    assert!(!tr.ok, "whoami must be denied: {:?}", tr.output);
    assert!(tr.output.contains("POLICY_DENIED"), "{}", tr.output);

    let call2 = ToolCall { extra_content: None,
        id: "2".into(),
        name: "run_command".into(),
        args: json!({"argv": ["cargo", "clean"]}), args_raw: String::new(),
    };
    let tr2 = exec.execute(&call2, &CancellationToken::new());
    assert!(!tr2.ok, "cargo clean must be denied by arg prefix: {}", tr2.output);
    assert!(tr2.output.contains("POLICY_DENIED"), "{}", tr2.output);
}

#[test]
fn epoch_bumps_on_write_and_scope_is_enforced() {
    let repo = make_repo(BROKEN_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("epoch", repo.path().to_path_buf()),
    );
    assert_eq!(exec.epoch(), 0);
    let w1 = ToolCall { extra_content: None,
        id: "1".into(),
        name: "write_file".into(),
        args: json!({"path": "src/lib.rs", "content": FIXED_ADD}), args_raw: String::new(),
    };
    let r1 = exec.execute(&w1, &CancellationToken::new());
    assert!(r1.ok, "{}", r1.output);
    assert_eq!(exec.epoch(), 1);

    let w2 = ToolCall { extra_content: None,
        id: "2".into(),
        name: "write_file".into(),
        args: json!({"path": "src/lib.rs", "content": BROKEN_ADD}), args_raw: String::new(),
    };
    let r2 = exec.execute(&w2, &CancellationToken::new());
    assert!(r2.ok, "{}", r2.output);
    assert_eq!(exec.epoch(), 2);

    let w3 = ToolCall { extra_content: None,
        id: "3".into(),
        name: "write_file".into(),
        args: json!({"path": "Cargo.toml", "content": "# nope"}), args_raw: String::new(),
    };
    let r3 = exec.execute(&w3, &CancellationToken::new());
    assert!(!r3.ok, "out-of-scope write must fail: {}", r3.output);
    assert!(r3.output.contains("OUT_OF_SCOPE"));
    assert_eq!(exec.epoch(), 2, "denied write must not bump epoch");
}

#[test]
fn apply_patch_fixes_file_and_verifier_passes() {
    let repo = make_repo(BROKEN_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("patch", repo.path().to_path_buf()),
    );
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        8,
    );
    let plan = c.verification.clone().unwrap();
    let mut verifier = Verifier::new();
    let cancel = CancellationToken::new();
    // Baseline on the broken tree must fail (cargo test exits 101 on failure).
    let base = verifier.capture_baseline(&plan, &exec, &cancel);
    assert_ne!(
        base.step_exits.get("tests").copied().unwrap_or(0),
        0,
        "baseline: {:?}",
        base
    );

    let patch = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn add(a: i32, b: i32) -> i32 {\n-    0\n+    a + b\n }\n";
    let call = ToolCall { extra_content: None,
        id: "1".into(),
        name: "apply_patch".into(),
        args: json!({"path": "src/lib.rs", "patch": patch}), args_raw: String::new(),
    };
    let tr = exec.execute(&call, &cancel);
    assert!(tr.ok, "{}", tr.output);
    assert_eq!(exec.epoch(), 1);
    assert_eq!(
        fs::read_to_string(repo.path().join("src/lib.rs")).unwrap(),
        FIXED_ADD
    );

    let vr = verifier.run_all(&plan, &exec, &cancel);
    assert!(vr.passed, "verifier must pass after patch: {:?}", vr);
    assert!(vr.improved, "discriminating step must improve: {:?}", vr);
}

#[test]
fn snapshot_and_restore_roll_back_worktree() {
    let repo = make_repo(BROKEN_ADD);
    let idx = temp_index("snap", repo.path().to_path_buf());
    let orig = fs::read_to_string(repo.path().join("src/lib.rs")).unwrap();
    let sha = git::snapshot(repo.path(), &idx).unwrap();
    fs::write(repo.path().join("src/lib.rs"), "total garbage\n").unwrap();
    assert!(!git::status(repo.path()).unwrap().is_empty());
    git::restore(repo.path(), &idx, &sha).unwrap();
    assert_eq!(
        fs::read_to_string(repo.path().join("src/lib.rs")).unwrap(),
        orig
    );
    // The user's real index was never touched: status is clean again.
    assert!(git::status(repo.path()).unwrap().is_empty());
}

#[test]
fn path_escape_is_rejected() {
    let repo = make_repo(BROKEN_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("path", repo.path().to_path_buf()),
    );
    assert!(exec.resolve("../outside").is_err());
    assert!(exec.resolve("/etc/passwd").is_err());
    assert!(exec.resolve("src/../../x").is_err());
    assert!(exec.resolve("src/lib.rs").is_ok());
}

#[cfg(unix)]
#[test]
fn cancellation_kills_process_tree_unix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pid_file = dir.path().join("grandchild.pid");
    let argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        format!("sleep 30 & echo $! > '{}'; sleep 30", pid_file.display()),
    ];
    let token = CancellationToken::new();
    let t2 = token.clone();
    let start = Instant::now();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(700));
        t2.cancel();
    });
    let out = run_argv(
        &argv,
        dir.path(),
        &minimal_env(),
        Duration::from_secs(30),
        &token,
        1024,
    );
    assert!(out.cancelled, "cancelled flag expected: {:?}", out);
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "run must return promptly, took {:?}",
        start.elapsed()
    );
    let pid = wait_fixture_pid(&pid_file, Duration::from_secs(10)).expect("fixture PID");
    let mut alive = is_alive(pid);
    for _ in 0..50 {
        if !alive {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        alive = is_alive(pid);
    }
    assert!(!alive, "grandchild pid {} survived the tree kill", pid);
}

#[cfg(windows)]
#[test]
fn cancellation_kills_process_tree_windows() {
    use std::io::{ErrorKind, Read};
    use std::net::{Ipv4Addr, TcpListener};

    let dir = tempfile::tempdir().expect("tempdir");
    // Resolve the real interpreter, as in process::tests::run_argv_job_contains_grandchild.
    let probe = Command::new("python3")
        .args(["-I", "-S", "-c", "import os, sys; sys.stdout.buffer.write(os.fsencode(sys.executable))"])
        .output()
        .expect("resolve Windows fixture interpreter");
    assert!(probe.status.success(), "fixture interpreter: {probe:?}");
    let python = String::from_utf8(probe.stdout).expect("interpreter path");
    assert!(Path::new(&python).is_absolute(), "not an interpreter path: {python:?}");
    // Establish the listener before spawning. A private ephemeral loopback
    // endpoint avoids shell startup and PID-file visibility/encoding races.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("fixture listener");
    let port = listener.local_addr().expect("fixture address").port();
    listener.set_nonblocking(true).expect("nonblocking accept");
    let argv = vec![
        python,
        "-I".into(),
        "-S".into(),
        "-c".into(),
        r#"import socket, subprocess, sys
child = subprocess.Popen([sys.executable, '-I', '-S', '-c', 'import time; time.sleep(30)'],
                         creationflags=subprocess.CREATE_NO_WINDOW)
with socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=3) as ready:
    ready.sendall(child.pid.to_bytes(4, 'little'))
child.wait()
raise RuntimeError('fixture child exited before cancellation')
"#.into(),
        port.to_string(),
    ];
    let token = CancellationToken::new();
    let t2 = token.clone();
    let start = Instant::now();
    let watcher = std::thread::spawn(move || {
        let observed = (|| {
            let (mut peer, _) = loop {
                match listener.accept() {
                    Ok(peer) => break peer,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        if start.elapsed() >= Duration::from_secs(10) {
                            return Err("no descendant readiness connection within 10s".into());
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(e) => return Err(format!("accept fixture readiness: {e}")),
                }
            };
            peer.set_nonblocking(false).map_err(|e| e.to_string())?;
            peer.set_read_timeout(Some(Duration::from_secs(1)))
                .map_err(|e| e.to_string())?;
            let mut bytes = [0; 4];
            peer.read_exact(&mut bytes)
                .map_err(|e| format!("read fixture PID: {e}"))?;
            let pid = u32::from_le_bytes(bytes);
            if pid != 0 && is_alive(pid) {
                Ok(pid)
            } else {
                Err(format!("grandchild pid {pid} was not alive before cancellation"))
            }
        })();
        // Also end the run on readiness failure; it still fails below.
        t2.cancel();
        observed
    });
    let out = run_argv(
        &argv,
        dir.path(),
        &minimal_env(),
        Duration::from_secs(30),
        &token,
        1024,
    );
    let pid = watcher
        .join()
        .expect("cancellation watcher thread")
        .unwrap_or_else(|e| panic!("{e}; fixture runner: {out:?}"));
    assert!(out.cancelled, "cancelled flag expected: {:?}", out);
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "run must return promptly, took {:?}",
        start.elapsed()
    );
    let mut alive = is_alive(pid);
    for _ in 0..50 {
        if !alive {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        alive = is_alive(pid);
    }
    assert!(!alive, "grandchild pid {} survived the tree kill", pid);
}

const APPLY_PATCH_ADD: &str = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn add(a: i32, b: i32) -> i32 {\n-    0\n+    a + b\n }\n";

const GRAPH_BROKEN: &str = r#"use std::collections::{BTreeMap,BTreeSet};
#[derive(Debug,Clone,Eq,PartialEq)]
pub enum GraphError { Cycle(Vec<String>) }
impl std::fmt::Display for GraphError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::Cycle(nodes) => write!(f, "cycle: {}", nodes.join(", ")) }
    }
}
pub fn topo_sort(nodes: &[String], deps: &[(String,String)]) -> Result<Vec<String>,GraphError> {
    let node_set: BTreeSet<String> = nodes.iter().cloned().collect();
    let mut outgoing: BTreeMap<String,BTreeSet<String>> = BTreeMap::new();
    let mut indegree: BTreeMap<String,usize> = BTreeMap::new();
    for n in &node_set { outgoing.insert(n.clone(),BTreeSet::new()); indegree.insert(n.clone(),0); }
    for (node,depends_on) in deps {
        if outgoing.contains_key(node) && outgoing.contains_key(depends_on) {
            if outgoing.get_mut(node).unwrap().insert(depends_on.clone()) {
                *indegree.get_mut(depends_on).unwrap() += 1;
            }
        }
    }
    let mut ready: BTreeSet<String> = indegree.iter().filter(|(_,d)| **d==0).map(|(n,_)| n.clone()).collect();
    let mut out=Vec::new();
    while let Some(n)=ready.iter().next().cloned() { ready.remove(&n); out.push(n.clone()); for next in outgoing.get(&n).cloned().unwrap_or_default() { let d=indegree.get_mut(&next).unwrap(); *d-=1; if *d==0 { ready.insert(next); } } }
    if out.len()!=node_set.len() { let done: BTreeSet<String>=out.into_iter().collect(); let rest: Vec<String> = node_set.difference(&done).cloned().collect(); return Err(GraphError::Cycle(rest)); }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn s(xs:&[&str])->Vec<String>{xs.iter().map(|x|x.to_string()).collect()}
    #[test]
    fn respects_dependencies() {
        let nodes=s(&["build","fmt","test"]);
        let deps=vec![("build".into(),"fmt".into()),("test".into(),"build".into())];
        assert_eq!(topo_sort(&nodes,&deps).unwrap(),s(&["fmt","build","test"]));
    }
    #[test]
    fn cycle_remainder_includes_blocked_downstream() {
        let nodes=s(&["a","m","o","z"]);
        let deps=vec![("z".into(),"m".into()),("m".into(),"a".into()),("a".into(),"z".into()),("o".into(),"z".into())];
        assert_eq!(topo_sort(&nodes,&deps),Err(GraphError::Cycle(s(&["a","m","o","z"]))));
    }
}
"#;

const GRAPH_FIXED_EDGE_ONLY: &str = r#"use std::collections::{BTreeMap,BTreeSet};
#[derive(Debug,Clone,Eq,PartialEq)]
pub enum GraphError { Cycle(Vec<String>) }
impl std::fmt::Display for GraphError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::Cycle(nodes) => write!(f, "cycle: {}", nodes.join(", ")) }
    }
}
pub fn topo_sort(nodes: &[String], deps: &[(String,String)]) -> Result<Vec<String>,GraphError> {
    let node_set: BTreeSet<String> = nodes.iter().cloned().collect();
    let mut outgoing: BTreeMap<String,BTreeSet<String>> = BTreeMap::new();
    let mut indegree: BTreeMap<String,usize> = BTreeMap::new();
    for n in &node_set { outgoing.insert(n.clone(),BTreeSet::new()); indegree.insert(n.clone(),0); }
    for (node,depends_on) in deps {
        if outgoing.contains_key(node) && outgoing.contains_key(depends_on) {
            if outgoing.get_mut(depends_on).unwrap().insert(node.clone()) {
                *indegree.get_mut(node).unwrap() += 1;
            }
        }
    }
    let mut ready: BTreeSet<String> = indegree.iter().filter(|(_,d)| **d==0).map(|(n,_)| n.clone()).collect();
    let mut out=Vec::new();
    while let Some(n)=ready.iter().next().cloned() { ready.remove(&n); out.push(n.clone()); for next in outgoing.get(&n).cloned().unwrap_or_default() { let d=indegree.get_mut(&next).unwrap(); *d-=1; if *d==0 { ready.insert(next); } } }
    if out.len()!=node_set.len() { let done: BTreeSet<String>=out.into_iter().collect(); let rest: Vec<String> = node_set.difference(&done).cloned().collect(); return Err(GraphError::Cycle(rest)); }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn s(xs:&[&str])->Vec<String>{xs.iter().map(|x|x.to_string()).collect()}
    #[test]
    fn respects_dependencies() {
        let nodes=s(&["build","fmt","test"]);
        let deps=vec![("build".into(),"fmt".into()),("test".into(),"build".into())];
        assert_eq!(topo_sort(&nodes,&deps).unwrap(),s(&["fmt","build","test"]));
    }
    #[test]
    fn cycle_remainder_includes_blocked_downstream() {
        let nodes=s(&["a","m","o","z"]);
        let deps=vec![("z".into(),"m".into()),("m".into(),"a".into()),("a".into(),"z".into()),("o".into(),"z".into())];
        assert_eq!(topo_sort(&nodes,&deps),Err(GraphError::Cycle(s(&["a","m","o","z"]))));
    }
}
"#;

#[test]
fn final_answer_after_edit_requires_git_diff_review_before_completion() {
    let repo = make_repo(BROKEN_ADD);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        8,
    );
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "1",
            "apply_patch",
            json!({"path": "src/lib.rs", "patch": APPLY_PATCH_ADD}),
        ),
        MockProvider::text("fixed"),
        MockProvider::tool_call("3", "git_diff", json!({})),
        MockProvider::tool_call(
            "4",
            "run_command",
            json!({"argv": ["cargo", "test"]}),
        ),
    ]);
    let (receipt, journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Complete, "receipt: {:?}", receipt);
    assert_eq!(
        provider.request_count(),
        4,
        "a final answer with unreviewed edits must require git_diff before completion"
    );
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert!(
        journal.contains("post_edit_review_required") || journal.contains("unreviewed"),
        "journal should record the review gate: {}",
        journal
    );
}

#[test]
fn green_test_without_post_edit_review_does_not_complete_until_diff_is_reviewed() {
    let repo = make_repo(BROKEN_ADD);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        8,
    );
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "1",
            "apply_patch",
            json!({"path": "src/lib.rs", "patch": APPLY_PATCH_ADD}),
        ),
        MockProvider::tool_call(
            "2",
            "run_command",
            json!({"argv": ["cargo", "test"]}),
        ),
        MockProvider::tool_call("3", "git_diff", json!({})),
        MockProvider::tool_call(
            "4",
            "run_command",
            json!({"argv": ["cargo", "test"]}),
        ),
    ]);
    let (receipt, journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Complete, "receipt: {:?}", receipt);
    assert_eq!(
        provider.request_count(),
        4,
        "green tests are necessary but not sufficient after an unreviewed edit"
    );
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert!(
        journal.contains("post_edit_review_required") || journal.contains("unreviewed"),
        "journal should record the review gate: {}",
        journal
    );
}

#[test]
fn blocked_downstream_cycle_remainder_survives_edge_fix_and_review_gate() {
    let repo = make_repo(GRAPH_BROKEN);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into()],
        8,
    );
    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "1",
            "write_file",
            json!({"path": "src/lib.rs", "content": GRAPH_FIXED_EDGE_ONLY}),
        ),
        MockProvider::tool_call(
            "2",
            "run_command",
            json!({"argv": ["cargo", "test"]}),
        ),
        MockProvider::tool_call("3", "git_diff", json!({})),
        MockProvider::tool_call(
            "4",
            "run_command",
            json!({"argv": ["cargo", "test"]}),
        ),
    ]);
    let (receipt, _journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Complete, "receipt: {:?}", receipt);
    assert_eq!(
        provider.request_count(),
        4,
        "the graph repair also requires a post-edit review before completion"
    );
    let final_src = fs::read_to_string(repo.path().join("src/lib.rs")).unwrap();
    assert!(
        final_src.contains("let rest: Vec<String> = node_set.difference(&done).cloned().collect();"),
        "the repair must preserve the all-unemitted cycle remainder, including blocked downstream nodes"
    );
    assert!(
        !final_src.contains("cycle_involved"),
        "the repair must not narrow cycle reporting to cycle members only"
    );
}

#[test]
fn inconclusive_evidence_preserves_candidate_patch() {
    // Baseline already green; candidate keeps tests green but cannot
    // discriminate with available tests. Inconclusive must NOT restart/wipe.
    const CANDIDATE: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    // candidate: still correct, tests remain green\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n";
    let repo = make_repo(CORRECT_ADD);
    let c = contract(vec![test_step("tests", None, true)], vec!["src".into()], 8);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file", json!({"path": "src/lib.rs", "content": CANDIDATE})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::tool_call("3", "run_command", json!({"argv": ["cargo", "test"]})),
        MockProvider::tool_call("4", "run_command", json!({"argv": ["cargo", "test"]})),
        MockProvider::text("done"),
    ]);
    let (receipt, journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Incomplete, "inconclusive must never be verified success: {:?}", receipt);
    let final_src = fs::read_to_string(repo.path().join("src/lib.rs")).unwrap();
    assert!(final_src.contains("candidate: still correct"), "candidate patch must be preserved: {}", final_src);
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert!(journal.contains("NO_DISCRIMINATING_EVIDENCE"), "journal: {}", journal);
    assert!(journal.contains("inconclusive_verification"), "journal: {}", journal);
    assert!(!journal.contains("\"label\": \"restart\""), "inconclusive must not restart: {}", journal);
}

#[test]
fn baseline_green_task_seals_with_candidate_test_witness() {
    // The baseline suite is green (the fixture has no tests at all), so the
    // plan can never show a "discriminating improvement". The candidate fixes
    // add() and adds tests/witness.rs, which fails on the baseline tree and
    // passes on the candidate: that witness is the only available evidence and
    // must let the run seal COMPLETE instead of terminating as unproven.
    const BASE: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n";
    const FIXED: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n";
    let repo = make_repo(BASE);
    // Scope resolution canonicalizes the target path, so tests/ must exist
    // before the candidate writes into it (empty dirs are not snapshotted).
    fs::create_dir_all(repo.path().join("tests")).unwrap();
    let pkg = fs::read_to_string(repo.path().join("Cargo.toml"))
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix("name = \""))
        .map(|s| s.trim_end_matches('"').to_string())
        .expect("package name");
    let witness = format!("#[test]\nfn witness_add() {{\n    assert_eq!({}::add(1, 2), 3);\n}}\n", pkg);
    let c = contract(
        vec![test_step("tests", None, true)],
        vec!["src".into(), "tests".into()],
        10,
    );
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file", json!({"path": "src/lib.rs", "content": FIXED})),
        MockProvider::tool_call("2", "write_file", json!({"path": "tests/witness.rs", "content": witness})),
        // Untracked files are not covered by git_diff: read the new test back.
        MockProvider::tool_call("3", "read_file", json!({"path": "tests/witness.rs"})),
        MockProvider::tool_call("4", "git_diff", json!({})),
        MockProvider::tool_call("5", "run_command", json!({"argv": ["cargo", "test"]})),
    ]);
    let (receipt, journal_path) = run_engine(&repo, &c, &provider);
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert_eq!(receipt.verdict, Verdict::Complete, "receipt: {:?}\njournal: {}", receipt, journal);
    assert!(journal.contains("\"event\":\"baseline_test_witness\""), "journal: {}", journal);
    assert!(journal.contains("PASS_TEST_WITNESS"), "journal: {}", journal);
}

#[test]
fn genuine_fail_still_blocks_not_inconclusive() {
    // Baseline green, candidate breaks tests -> FAIL (not inconclusive) must block.
    const BROKEN_CANDIDATE: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n";
    let repo = make_repo(CORRECT_ADD);
    let c = contract(vec![test_step("tests", None, true)], vec!["src".into()], 3);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file", json!({"path": "src/lib.rs", "content": BROKEN_CANDIDATE})),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::tool_call("3", "run_command", json!({"argv": ["cargo", "test"]})),
        MockProvider::text("done"),
    ]);
    let (receipt, journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    let journal = fs::read_to_string(&journal_path).unwrap();
    assert!(journal.contains("FAIL") || journal.contains("REGRESSION"), "journal: {}", journal);
    assert!(!journal.contains("inconclusive_verification") || !journal.contains("NO_DISCRIMINATING_EVIDENCE") || journal.contains("FAIL"), "journal: {}", journal);
}

#[test]
fn policy_denied_verification_step_is_failure_not_inconclusive() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    let repo = make_repo(CORRECT_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("policyv", repo.path().to_path_buf()),
    );
    let plan = VerificationPlan {
        steps: vec![VerificationStep { id: "denied".into(), command: vec!["whoami".into()], expect: "exit_0".into(), discriminating: true }],
        baseline_capture: vec!["denied".into()],
        all_must_pass: true,
        at_least_one_discriminating_improves: true,
    };
    let mut v = Verifier::new();
    let base = v.capture_baseline(&plan, &exec, &CancellationToken::new());
    assert_eq!(base.verdict, "BASELINE");
    let res = v.run_all(&plan, &exec, &CancellationToken::new());
    assert!(!res.passed);
    assert!(!res.inconclusive, "policy denial must be genuine failure, not inconclusive: {:?}", res);
    assert!(res.verdict == "FAIL" || res.verdict == "REGRESSION", "verdict={}", res.verdict);
}

#[test]
fn policy_denied_exit_nonzero_is_failure_not_pass() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    let repo = make_repo(CORRECT_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("policynz", repo.path().to_path_buf()),
    );
    let plan = VerificationPlan {
        steps: vec![VerificationStep { id: "denied".into(), command: vec!["whoami".into()], expect: "exit_nonzero".into(), discriminating: false }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    };
    let mut v = Verifier::new();
    let res = v.run_all(&plan, &exec, &CancellationToken::new());
    assert!(!res.passed, "denied exit_nonzero must not pass: {:?}", res);
    assert!(!res.inconclusive);
    assert_eq!(res.verdict, "FAIL");
    assert!(res.failing_steps.contains(&"denied".to_string()));
}

#[test]
fn missing_baseline_is_inconclusive_not_pass() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    let repo = make_repo(CORRECT_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("nobase", repo.path().to_path_buf()),
    );
    let plan = VerificationPlan {
        steps: vec![VerificationStep { id: "tests".into(), command: vec!["cargo".into(), "test".into()], expect: "exit_0".into(), discriminating: true }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: true,
    };
    let mut v = Verifier::new();
    let res = v.run_all(&plan, &exec, &CancellationToken::new());
    assert!(!res.passed, "no baseline: {:?}", res);
    assert!(res.inconclusive, "no baseline must be inconclusive: {:?}", res);
    assert_eq!(res.verdict, "NO_DISCRIMINATING_EVIDENCE");
    assert!(!res.improved);
}

#[test]
fn cancelled_token_never_satisfies_verification() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    let repo = make_repo(CORRECT_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("cancel", repo.path().to_path_buf()),
    );
    let plan = VerificationPlan {
        steps: vec![VerificationStep { id: "tests".into(), command: vec!["cargo".into(), "test".into()], expect: "exit_nonzero".into(), discriminating: false }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    };
    let token = CancellationToken::new();
    token.cancel();
    let mut v = Verifier::new();
    let res = v.run_all(&plan, &exec, &token);
    assert!(!res.passed, "cancelled: {:?}", res);
    assert!(!res.inconclusive);
    assert_eq!(res.verdict, "FAIL");
}

#[test]
fn timed_out_exit_nonzero_is_failure_not_pass() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    use vb_agent::policy::{AllowedCommand, PolicyManifest, default_env_allowlist};
    let repo = make_repo(CORRECT_ADD);
    let mut policy = default_policy();
    policy.allowed_commands[0].timeout_ms = 1;
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        policy,
        temp_index("timeout", repo.path().to_path_buf()),
    );
    let plan = VerificationPlan {
        steps: vec![VerificationStep { id: "tests".into(), command: vec!["cargo".into(), "test".into()], expect: "exit_nonzero".into(), discriminating: false }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    };
    let mut v = Verifier::new();
    let res = v.run_all(&plan, &exec, &CancellationToken::new());
    assert!(!res.passed, "timed out: {:?}", res);
    assert!(!res.inconclusive);
    assert_eq!(res.verdict, "FAIL");
    assert!(res.diagnostics.contains("TIMED_OUT"), "diag: {}", res.diagnostics);
}

#[test]
fn spawn_failure_exit_nonzero_is_failure_not_pass() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    use vb_agent::policy::{AllowedCommand, PolicyManifest, default_env_allowlist};
    let repo = make_repo(CORRECT_ADD);
    let policy = PolicyManifest {
        allowed_commands: vec![AllowedCommand::new("nonexistent-binary-xyz", vec![])],
        env_allowlist: default_env_allowlist(),
        env_overrides: vec![],
        ..PolicyManifest::default()
    };
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        policy,
        temp_index("spawn", repo.path().to_path_buf()),
    );
    let plan = VerificationPlan {
        steps: vec![VerificationStep { id: "nope".into(), command: vec!["nonexistent-binary-xyz".into()], expect: "exit_nonzero".into(), discriminating: false }],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    };
    let mut v = Verifier::new();
    let res = v.run_all(&plan, &exec, &CancellationToken::new());
    assert!(!res.passed, "spawn failed: {:?}", res);
    assert!(!res.inconclusive);
    assert_eq!(res.verdict, "FAIL");
    assert!(res.diagnostics.contains("SPAWN_FAILED"), "diag: {}", res.diagnostics);
}

#[test]
fn item3_resource_timeout_after_green_baseline_is_not_regression() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    // Baseline green (normal, exit 0). Candidate times out (abnormal):
    // fail-closed FAIL, never REGRESSION (audited 2653 seq37 defect).
    let repo = make_repo(CORRECT_ADD);
    let exec0 = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("resbase", repo.path().to_path_buf()),
    );
    let plan = VerificationPlan {
        steps: vec![VerificationStep { id: "tests".into(), command: vec!["cargo".into(), "test".into()], expect: "exit_0".into(), discriminating: true }],
        baseline_capture: vec!["tests".into()],
        all_must_pass: true,
        at_least_one_discriminating_improves: true,
    };
    let mut v = Verifier::new();
    let base = v.capture_baseline(&plan, &exec0, &CancellationToken::new());
    assert_eq!(base.verdict, "BASELINE");
    let mut exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("rescand", repo.path().to_path_buf()),
    );
    exec.policy.allowed_commands[0].timeout_ms = 1;
    let res = v.run_all(&plan, &exec, &CancellationToken::new());
    assert!(!res.passed, "timeout: {:?}", res);
    assert!(res.diagnostics.contains("TIMED_OUT"), "diag: {}", res.diagnostics);
    assert_ne!(res.verdict, "REGRESSION", "resource failure must not be labeled a code regression: {:?}", res);
    assert_eq!(res.verdict, "FAIL");
}

#[test]
fn legitimate_negative_test_transition_is_improvement_not_regression() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    let repo_pass = make_repo(CORRECT_ADD);
    let repo_fail = make_repo(BROKEN_ADD);
    // Both fixtures have the same package name and source layout. A shared
    // outer Cargo target can reuse one fixture's binary for the other.
    let mut policy = default_policy();
    policy.env_allowlist.retain(|name| name != "CARGO_TARGET_DIR");
    let exec_pass = ToolExecutor::new(
        repo_pass.path().to_path_buf(),
        vec!["src".into()],
        policy.clone(),
        temp_index("negbase", repo_pass.path().to_path_buf()),
    );
    let exec_fail = ToolExecutor::new(
        repo_fail.path().to_path_buf(),
        vec!["src".into()],
        policy,
        temp_index("negcand", repo_fail.path().to_path_buf()),
    );
    let plan = VerificationPlan {
        steps: vec![VerificationStep { id: "tests".into(), command: vec!["cargo".into(), "test".into()], expect: "exit_nonzero".into(), discriminating: true }],
        baseline_capture: vec!["tests".into()],
        all_must_pass: true,
        at_least_one_discriminating_improves: true,
    };
    let mut v = Verifier::new();
    let _base = v.capture_baseline(&plan, &exec_pass, &CancellationToken::new());
    let res = v.run_all(&plan, &exec_fail, &CancellationToken::new());
    assert!(res.passed, "negative transition must pass: {:?}", res);
    assert!(!res.inconclusive);
    assert_eq!(res.verdict, "PASS");
    assert!(res.improved, "0 -> expected nonzero must be improved: {:?}", res);
}

#[test]
fn cumulative_deadline_expires_across_verifier_steps() {
    use vb_agent::verifier::Verifier;
    use vb_agent::types::{VerificationPlan, VerificationStep};
    let repo = make_repo(CORRECT_ADD);
    let exec = ToolExecutor::new(
        repo.path().to_path_buf(),
        vec!["src".into()],
        default_policy(),
        temp_index("cumdl", repo.path().to_path_buf()),
    );
    // Two cargo steps share one 50ms budget: first times out, second is
    // past the cumulative deadline and must be DEADLINE_EXCEEDED (non-Normal).
    let plan = VerificationPlan {
        steps: vec![
            VerificationStep { id: "a".into(), command: vec!["cargo".into(), "test".into()], expect: "exit_0".into(), discriminating: false },
            VerificationStep { id: "b".into(), command: vec!["cargo".into(), "test".into()], expect: "exit_0".into(), discriminating: false },
        ],
        baseline_capture: vec![],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    };
    let mut v = Verifier::new();
    let res = v.run_all_with_remaining(&plan, &exec, &CancellationToken::new(), Some(0.05));
    assert!(!res.passed, "deadline exceeded: {:?}", res);
    assert_eq!(res.verdict, "FAIL");
    assert!(res.diagnostics.contains("TIMED_OUT") || res.diagnostics.contains("DEADLINE_EXCEEDED"), "diag: {}", res.diagnostics);
}

#[test]
fn provider_not_called_when_wall_budget_already_exhausted() {
    let repo = make_repo(CORRECT_ADD);
    let mut c = contract(vec![test_step("tests", None, true)], vec!["src".into()], 8);
    c.max_budget.max_wall_seconds = 0.001;
    let provider = MockProvider::new(vec![MockProvider::text("done")]);
    let (receipt, _journal_path) = run_engine(&repo, &c, &provider);
    assert_eq!(receipt.verdict, Verdict::Incomplete);
    assert_eq!(provider.request_count(), 0, "no provider call after wall budget");
}

