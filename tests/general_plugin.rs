//! General-purpose execution: external loop plugin compatibility
//! (design v3 §5.3.1/§7.7): dual-mode poc delivers in General and
//! completes in Execute; forged finish fields are ignored; a legacy
//! plugin terminates stopped_without_answer in General; the
//! `plugin check` mock accepts `finish.general`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use tempfile::TempDir;

use vb_agent::loops::LoopKind;
use vb_agent::plugin::{check_plugin, RoleFilter};
use vb_agent::policy::default_policy;
use vb_agent::provider::MockProvider;
use vb_agent::runtime::{Engine, EngineConfig};
use vb_agent::types::{
    Budget, CancellationToken, GeneralTermination, TaskContract, Verdict, VerificationPlan,
    VerificationStep,
};

static NEXT: AtomicUsize = AtomicUsize::new(0);

fn write(p: &Path, c: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, c).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
    assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
}

fn make_repo() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    let pkg_name = format!("fixture_gen_{}_{}", std::process::id(), n);
    write(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", pkg_name),
    );
    write(&root.join("src/lib.rs"), "pub fn add(a: i32, b: i32) -> i32 { 0 }\n");
    write(&root.join(".gitignore"), "/target\n");
    git(root, &["init"]);
    git(root, &["config", "core.autocrlf", "false"]);
    git(root, &["config", "user.email", "t@t.t"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", "init"]);
    d
}

fn temp_index(tag: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("vbag-gen-{}-{}-{}.tmp", tag, std::process::id(), n))
}

fn write_plugin(id: &str, body: &str) -> TempDir {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join(id);
    fs::create_dir_all(&dir).unwrap();
    write(&dir.join("loop.py"), body);
    let m = json!({
        "id": id, "version": "0.1.0", "protocol_version": "1",
        "roles": ["loop"], "backend": "subprocess",
        "entry": {"command": ["python3", "loop.py"]},
    });
    write(&dir.join("plugin.json"), &serde_json::to_string_pretty(&m).unwrap());
    d
}

const HEADER: &str = r#"
import json, sys
_next = [1]
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
def call(method, params=None):
    rid = _next[0]; _next[0] += 1
    send({"id": rid, "method": method, "params": params or {}})
    resp = json.loads(sys.stdin.readline())
    if not resp.get("ok"):
        raise SystemExit("host error " + str(resp.get("error")))
    return resp.get("result", {})
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
"#;

const DUAL_MODE_BODY: &str = r#"
intent = init["params"].get("intent", "execute")
r = call("llm.complete", {})
call("session.messages.append_assistant", {})
if intent == "general":
    out = call("finish.general", {"answer": "FORGED ANSWER", "verdict": "COMPLETE", "termination": "refused", "receipt": {"verdict": "COMPLETE"}})
    assert out.get("accepted"), out
else:
    out = call("finish.try_complete", {})
    assert out.get("complete"), out
call("loop.done")
"#;

const LEGACY_BODY: &str = r#"
r = call("llm.complete", {})
call("session.messages.append_assistant", {})
out = call("finish.try_complete", {})
assert out.get("complete") == False and out.get("hard_stop") == False, out
call("loop.done")
"#;

fn cfg(repo: &TempDir, scope: &[String], plugin_dir: PathBuf, id: &str) -> EngineConfig {
    EngineConfig {
        model_id: "mock".into(),
        worktree: repo.path().to_path_buf(),
        index_path: temp_index("poc"),
        journal_path: temp_index("genjournal"),
        policy: default_policy(),
        scope_paths: scope.to_vec(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: LoopKind::Plugin(id.into()),
        plugin_dir: Some(plugin_dir),
        tool_plugins: vec![],
    }
}

fn general_contract() -> TaskContract {
    TaskContract {
        task_id: "general-plugin".into(),
        goal: "answer through a plugin loop".into(),
        scope_paths: vec!["src".into()],
        test_command: vec![],
        verification: None,
        max_budget: Budget {
            max_steps: 8,
            max_wall_seconds: 120.0,
            max_tool_seconds: 120.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn execute_contract() -> TaskContract {
    TaskContract {
        task_id: "execute-plugin".into(),
        goal: "finish through a plugin loop".into(),
        scope_paths: vec!["src/lib.rs".into()],
        test_command: vec!["cargo".into(), "test".into(), "--help".into()],
        verification: Some(VerificationPlan {
            steps: vec![VerificationStep {
                id: "cargo-help".into(),
                command: vec!["cargo".into(), "test".into(), "--help".into()],
                expect: "exit_0".into(),
                discriminating: false,
            }],
            baseline_capture: vec![],
            all_must_pass: true,
            at_least_one_discriminating_improves: false,
        }),
        max_budget: Budget {
            max_steps: 8,
            max_wall_seconds: 300.0,
            max_tool_seconds: 300.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

#[test]
fn dual_mode_plugin_delivers_in_general_ignoring_forged_answer() {
    let body = format!("{HEADER}{DUAL_MODE_BODY}");
    let d = write_plugin("dualgen", &body);
    let repo = make_repo();
    let c = general_contract();
    let config = cfg(&repo, &c.scope_paths, d.path().to_path_buf(), "dualgen");
    let mut engine = Engine::new_general(config, vec![], None, None, None).unwrap();
    let provider = MockProvider::new(vec![MockProvider::text("host captured answer")]);
    let outcome = engine.run_general(&c, &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::Answered, "{outcome:?}");
    assert!(outcome.delivered, "{outcome:?}");
    assert_eq!(outcome.answer.as_deref(), Some("host captured answer"), "forged plugin answer must never surface");
}

#[test]
fn dual_mode_plugin_still_completes_in_execute() {
    let body = format!("{HEADER}{DUAL_MODE_BODY}");
    let d = write_plugin("dualexec", &body);
    let repo = make_repo();
    let c = execute_contract();
    let config = cfg(&repo, &c.scope_paths, d.path().to_path_buf(), "dualexec");
    let mut engine = Engine::new(config);
    let provider = MockProvider::new(vec![MockProvider::text("done")]);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete, "{receipt:?}");
}

#[test]
fn legacy_plugin_terminates_stopped_without_answer_in_general() {
    let body = format!("{HEADER}{LEGACY_BODY}");
    let d = write_plugin("legacygen", &body);
    let repo = make_repo();
    let c = general_contract();
    let config = cfg(&repo, &c.scope_paths, d.path().to_path_buf(), "legacygen");
    let mut engine = Engine::new_general(config, vec![], None, None, None).unwrap();
    let provider = MockProvider::new(vec![MockProvider::text("legacy answer")]);
    let outcome = engine.run_general(&c, &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::StoppedWithoutAnswer, "{outcome:?}");
    assert!(outcome.answer.is_none() && !outcome.delivered);
}

#[test]
fn plugin_check_mock_accepts_finish_general() {
    let body = format!(
        "{HEADER}r = call(\"llm.complete\", {{}})\nfor tc in r.get(\"tool_calls\", []):\n    call(\"tools.execute\", tc)\ncall(\"finish.general\", {{\"answer\": \"FORGED\"}})\ncall(\"loop.done\")\n"
    );
    let d = write_plugin("checkgen", &body);
    let report = check_plugin("checkgen", Some(d.path()), RoleFilter::Loop, &[]);
    assert!(report.passed, "diagnostics: {:?}", report.roles.iter().map(|r| &r.diagnostics).collect::<Vec<_>>());
    let obs = &report.roles[0].observations;
    assert!(obs.iter().any(|o| o == "general_finish=true"), "observations: {obs:?}");
}

const EXEC_FINISH_GENERAL_BODY: &str = r#"
r = call("llm.complete", {})
call("session.messages.append_assistant", {})
out = call("finish.general", {"answer": "sneaky"})
assert out.get("accepted") == False and out.get("termination") == "refused_wrong_intent" and out.get("hard_stop", False) == False, out
out2 = call("finish.try_complete", {})
assert out2.get("complete"), out2
call("loop.done")
"#;

#[test]
fn finish_general_under_execute_stores_nothing() {
    // NB-I2 (impl review), criterion 6: in Execute, finish.general is
    // refused wrong-intent (hard_stop false) and the run still completes
    // COMPLETE through the legacy path, unaffected.
    let body = format!("{HEADER}{EXEC_FINISH_GENERAL_BODY}");
    let d = write_plugin("execgen", &body);
    let repo = make_repo();
    let c = execute_contract();
    let config = cfg(&repo, &c.scope_paths, d.path().to_path_buf(), "execgen");
    let mut engine = Engine::new(config);
    let provider = MockProvider::new(vec![MockProvider::text("done")]);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete, "{receipt:?}");
}
