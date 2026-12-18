//! No-PTY contract tests for the presentation seam. Real Runtime + SessionStore,
//! deterministic providers; no network, paid inference or alternate agent loop.
use std::path::Path;
use std::process::Command;
use std::sync::mpsc;

use vb_agent::interaction::RuntimeEvent;
use vb_agent::provider::{MockProvider, ModelProvider};
use vb_agent::runtime::{default_generated_roots, ContextPolicy, EngineConfig, ResumeMode};
use vb_agent::session::SessionStore;
use vb_agent::{
    Budget, CancellationToken, CompletionRequest, CompletionResponse, Engine, GeneralTermination,
    LoopKind, ProviderError, TaskContract,
};

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
fn fixture() -> tempfile::TempDir {
    let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir(&repo).unwrap();
    git(&repo, &["init", "-q"]);
    git(&repo, &["config", "core.autocrlf", "false"]);
    std::fs::write(repo.join("file.txt"), "hello fixture\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(
        &repo,
        &[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "commit",
            "-qm",
            "init",
        ],
    );
    tmp
}
fn contract(goal: &str) -> TaskContract {
    TaskContract {
        task_id: "chat-test".into(),
        goal: goal.into(),
        scope_paths: vec![".".into()],
        test_command: vec![],
        verification: None,
        max_budget: Budget {
            max_steps: 8,
            max_wall_seconds: 120.0,
            max_tool_seconds: 30.0,
            max_output_tokens: 16384,
        },
        base_ref: "HEAD".into(),
    }
}
fn engine(tmp: &Path, journal: &str, store: SessionStore) -> Engine {
    engine_with_secrets(tmp, journal, store, vec![])
}
fn engine_with_secrets(
    tmp: &Path,
    journal: &str,
    store: SessionStore,
    secret_envs: Vec<String>,
) -> Engine {
    Engine::new_general(
        EngineConfig {
            model_id: "offline".into(),
            worktree: tmp.join("repo"),
            index_path: tmp.join(format!("{journal}-index")),
            journal_path: tmp.join(format!("{journal}.jsonl")),
            policy: vb_agent::policy::PolicyManifest::for_mode(vb_agent::policy::CommandMode::Full),
            scope_paths: vec![".".into()],
            context_budget_tokens: 100_000,
            context_policy: ContextPolicy::Truncate,
            generated_roots: default_generated_roots(),
            candidate_overrides: vec![],
            loop_kind: LoopKind::React,
            plugin_dir: None,
            tool_plugins: vec![],
        },
        secret_envs,
        None,
        None,
        Some(store),
    )
    .unwrap()
}
struct Streaming {
    inner: MockProvider,
    cancel_after_delta: bool,
}
impl ModelProvider for Streaming {
    fn complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.inner.complete(req, cancel)
    }
    fn stream_complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        sink("hello ");
        sink("α");
        if self.cancel_after_delta {
            cancel.cancel();
            return Err(ProviderError::Cancelled);
        }
        self.inner.complete(req, cancel)
    }
}
#[test]
fn real_runtime_publishes_ordered_stream_context_usage_and_tool_disposition() {
    let tmp = fixture();
    let sessions = tmp.path().join("sessions");
    let store = SessionStore::create(&sessions, &tmp.path().join("repo")).unwrap();
    let mut rt = engine(tmp.path(), "stream", store);
    let (tx, rx) = mpsc::channel();
    rt.set_presentation(tx);
    let provider = Streaming {
        inner: MockProvider::new(vec![MockProvider::text("hello α")]),
        cancel_after_delta: false,
    };
    let outcome = rt.run_general(&contract("hello"), &provider, &CancellationToken::new());
    assert!(outcome.delivered, "{outcome:?}");
    let events: Vec<_> = rx.try_iter().collect();
    let start = events
        .iter()
        .position(|e| {
            matches!(
                e,
                RuntimeEvent::Context {
                    budget_tokens: 100_000,
                    ..
                }
            )
        })
        .unwrap();
    let delta = events
        .iter()
        .position(|e| matches!(e, RuntimeEvent::TextDelta(_)))
        .unwrap();
    let finish = events
        .iter()
        .position(|e| matches!(e, RuntimeEvent::Completion { .. }))
        .unwrap();
    assert!(start < delta && delta < finish);
    let deltas: String = events
        .iter()
        .filter_map(|e| {
            if let RuntimeEvent::TextDelta(s) = e {
                Some(s.as_str())
            } else {
                None
            }
        })
        .collect();
    assert_eq!(deltas, "hello α");
    drop(rt);

    let store =
        SessionStore::open_latest_for_workspace(&sessions, &tmp.path().join("repo")).unwrap();
    let mut rt = engine(tmp.path(), "tool", store);
    let (tx, rx) = mpsc::channel();
    rt.set_presentation(tx);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("read", "read_file", serde_json::json!({"path":"file.txt"})),
        MockProvider::text("read it"),
    ]);
    assert!(
        rt.run_general(
            &contract("read the file"),
            &provider,
            &CancellationToken::new()
        )
        .delivered
    );
    let events: Vec<_> = rx.try_iter().collect();
    assert!(events.iter().any(|e| matches!(e, RuntimeEvent::ToolStarted { name, arguments } if name == "read_file" && arguments == "path=file.txt")));
    assert!(events.iter().any(
        |e| matches!(e, RuntimeEvent::ToolFinished { name, ok: true, .. } if name == "read_file")
    ));
}
#[test]
fn cancellation_keeps_session_and_explicit_continuation_completes_original_request() {
    let tmp = fixture();
    let repo = tmp.path().join("repo");
    let sessions = tmp.path().join("sessions");
    let store = SessionStore::create(&sessions, &repo).unwrap();
    let id = store.session_id().to_string();
    let mut rt = engine(tmp.path(), "cancel", store);
    let (tx, rx) = mpsc::channel();
    rt.set_presentation(tx);
    let cancel = CancellationToken::new();
    let provider = Streaming {
        inner: MockProvider::new(vec![]),
        cancel_after_delta: true,
    };
    let outcome = rt.run_general(&contract("original request"), &provider, &cancel);
    assert_eq!(outcome.termination, GeneralTermination::Cancelled);
    assert!(!outcome.delivered);
    assert!(outcome.cancelled);
    assert!(rx
        .try_iter()
        .any(|e| matches!(e, RuntimeEvent::TextDelta(_))));
    drop(rt);
    let store = SessionStore::open_for_resume(&sessions, &id, &repo).unwrap();
    let mut rt = engine(tmp.path(), "retry", store);
    rt.set_resume_mode(ResumeMode::ContinueActiveRequest);
    let provider = MockProvider::new(vec![MockProvider::text("finished original")]);
    assert!(
        rt.run_general(
            &contract("original request"),
            &provider,
            &CancellationToken::new()
        )
        .delivered
    );
    drop(rt);
    let store = SessionStore::open_for_resume(&sessions, &id, &repo).unwrap();
    assert!(store.resumed().unwrap().ends_at_terminal_boundary());
    let mut rt = engine(tmp.path(), "followup", store);
    assert!(
        rt.run_general(
            &contract("different followup"),
            &MockProvider::new(vec![MockProvider::text("followup answer")]),
            &CancellationToken::new()
        )
        .delivered
    );
}
#[test]
fn disconnected_presentation_cannot_cancel_or_change_the_outcome() {
    let tmp = fixture();
    let repo = tmp.path().join("repo");
    let store = SessionStore::create(&tmp.path().join("sessions"), &repo).unwrap();
    let mut rt = engine(tmp.path(), "disconnected", store);
    let (tx, rx) = mpsc::channel();
    drop(rx);
    rt.set_presentation(tx);
    let outcome = rt.run_general(
        &contract("answer"),
        &MockProvider::new(vec![MockProvider::text("still delivered")]),
        &CancellationToken::new(),
    );
    assert!(outcome.delivered);
    assert_eq!(outcome.answer.as_deref(), Some("still delivered"));
}

struct StreamingSecret {
    first: String,
    second: String,
    inner: MockProvider,
}
impl ModelProvider for StreamingSecret {
    fn complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        self.inner.complete(req, cancel)
    }
    fn stream_complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
        sink: &mut (dyn FnMut(&str) + Send),
    ) -> Result<CompletionResponse, ProviderError> {
        // The credential is split across two deltas on purpose: withholding
        // must span chunk boundaries, not only whole-chunk matches.
        sink(&self.first);
        sink(&self.second);
        self.inner.complete(req, cancel)
    }
}

/// End-to-end witness that the runtime routes streamed deltas through the
/// secret redactor. Without this, replacing `redactor.push(delta)` with the raw
/// delta keeps every other test green.
#[test]
fn configured_secret_is_withheld_from_streamed_deltas_end_to_end() {
    let tmp = fixture();
    let sessions = tmp.path().join("sessions");
    let store = SessionStore::create(&sessions, &tmp.path().join("repo")).unwrap();
    let secret_name = format!("VB_TEST_SECRET_{}", std::process::id());
    let secret = "sk-dogfood-0123456789abcdef";
    std::env::set_var(&secret_name, secret);
    let mut rt = engine_with_secrets(tmp.path(), "secret", store, vec![secret_name.clone()]);
    let (tx, rx) = mpsc::channel();
    rt.set_presentation(tx);
    let (first, second) = secret.split_at(secret.len() / 2);
    let provider = StreamingSecret {
        first: format!("prefix {first}"),
        second: format!("{second} suffix"),
        // The authoritative response is deliberately clean: the whole-response
        // credential gate is tested elsewhere, and it refuses a completion that
        // echoes a configured secret. This test witnesses the *presentation*
        // path - what a user sees while the stream arrives.
        inner: MockProvider::new(vec![MockProvider::text("ok")]),
    };
    let outcome = rt.run_general(&contract("secret"), &provider, &CancellationToken::new());
    std::env::remove_var(&secret_name);
    assert!(outcome.delivered, "{outcome:?}");
    let deltas: String = rx
        .try_iter()
        .filter_map(|e| {
            if let RuntimeEvent::TextDelta(s) = e {
                Some(s)
            } else {
                None
            }
        })
        .collect();
    assert!(!deltas.contains(secret), "credential leaked in deltas: {deltas}");
    assert!(
        deltas.contains("[credential withheld]"),
        "expected the withheld marker: {deltas}"
    );
}
