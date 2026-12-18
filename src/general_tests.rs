//! General-purpose execution (design v3) acceptance tests: criteria 2-6,
//! 9-11 at library level. RED-first against the new General API.
use crate::loops::LoopKind;
use crate::policy::{AllowedCommand, PolicyManifest};
use crate::provider::{MockProvider, ModelProvider};
use crate::runtime::{default_generated_roots, ContextPolicy, EngineConfig, Runtime};
use crate::session::SessionStore;
use crate::types::{
    Budget, CancellationToken, CompletionRequest, CompletionResponse, GeneralOutcome,
    GeneralTermination, ProviderError, TaskContract, VerificationPlan, VerificationStep,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn git(root: &Path, args: &[&str]) -> String {
    let o = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap().trim().into()
}

struct Fixture {
    repo: tempfile::TempDir,
    meta: tempfile::TempDir,
    meta2: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let f = Self {
            repo: tempfile::tempdir().unwrap(),
            meta: tempfile::tempdir().unwrap(),
            meta2: tempfile::tempdir().unwrap(),
        };
        git(f.root(), &["init", "-q"]);
        git(f.root(), &["config", "user.name", "general fixture"]);
        git(f.root(), &["config", "user.email", "fixture@localhost"]);
        git(f.root(), &["config", "core.autocrlf", "false"]);
        fs::create_dir_all(f.root().join("src")).unwrap();
        fs::write(f.root().join("src/lib.rs"), "pub fn add(a: i64, b: i64) -> i64 { a + b }\n").unwrap();
        git(f.root(), &["add", "-A"]);
        git(f.root(), &["commit", "-qm", "fixture"]);
        f
    }
    fn root(&self) -> &Path {
        self.repo.path()
    }
    fn cfg(&self, scope: Vec<String>) -> EngineConfig {
        EngineConfig {
            model_id: "mock-offline".into(),
            worktree: self.root().into(),
            index_path: self.meta.path().join("index"),
            journal_path: self.meta.path().join("journal.jsonl"),
            policy: PolicyManifest {
                allowed_commands: vec![AllowedCommand::new("git", vec![]), AllowedCommand::new("sh", vec![])],
                env_allowlist: vec![],
                env_overrides: vec![],
                ..PolicyManifest::default()
            },
            scope_paths: scope,
            loop_kind: LoopKind::React,
            plugin_dir: None,
            tool_plugins: vec![],
            context_budget_tokens: 1_000_000,
            context_policy: ContextPolicy::Truncate,
            generated_roots: default_generated_roots(),
            candidate_overrides: vec![],
        }
    }
    fn general_rt(&self, scope: Vec<String>) -> Runtime {
        let sessions = self.meta.path().join("sessions");
        let store = SessionStore::create(&sessions, self.root()).unwrap();
        Runtime::new_general(self.cfg(scope), vec![], None, None, Some(store)).unwrap()
    }
    fn execute_rt(&self, scope: Vec<String>) -> Runtime {
        let sessions = self.meta2.path().join("sessions-exec");
        let store = SessionStore::create(&sessions, self.root()).unwrap();
        let mut cfg = self.cfg(scope);
        cfg.index_path = self.meta2.path().join("index");
        cfg.journal_path = self.meta2.path().join("journal.jsonl");
        Runtime::with_bound_context_and_session(cfg, vec![], None, None, Some(store))
    }
}

fn contract(scope: Vec<String>, verification: Option<VerificationPlan>) -> TaskContract {
    TaskContract {
        task_id: "general-test".into(),
        goal: "answer the user".into(),
        scope_paths: scope,
        test_command: vec![],
        verification,
        max_budget: Budget {
            max_steps: 8,
            max_wall_seconds: 120.0,
            max_tool_seconds: 30.0,
            max_output_tokens: 16_384,
        },
        base_ref: "HEAD".into(),
    }
}

fn some_plan() -> VerificationPlan {
    VerificationPlan {
        steps: vec![VerificationStep {
            id: "check".into(),
            command: vec!["git".into(), "version".into()],
            expect: "exit_0".into(),
            discriminating: false,
        }],
        baseline_capture: vec!["check".into()],
        all_must_pass: true,
        at_least_one_discriminating_improves: false,
    }
}

struct ErrProvider;
impl ModelProvider for ErrProvider {
    fn complete(&self, _req: &CompletionRequest, _cancel: &CancellationToken) -> Result<CompletionResponse, ProviderError> {
        Err(ProviderError::Transport("mock transport failure".into()))
    }
}

#[test]
fn yield_guidance_on_both_prefixes_and_low_yield_streak_without_skipping_calls() {
    for prepared in [false, true] {
        let f = Fixture::new();
        let ctx = prepared.then(|| crate::prompt_context::PreparedContext::empty_for_worktree(f.root()).unwrap());
        let mut rt = Runtime::new_general(f.cfg(vec![]), vec![], None, ctx, None).unwrap();
        rt.cfg.loop_kind = LoopKind::Focus;
        let mut script: Vec<_> = ["miss1", "miss2", "miss3", "miss4"].into_iter().map(|id| {
            MockProvider::tool_call(id, "search_files", serde_json::json!({"path":"src", "pattern":id}))
        }).collect();
        script.push(MockProvider::text("no hits"));
        let provider = MockProvider::new(script);
        let outcome = rt.run_general(&contract(vec![], None), &provider, &CancellationToken::new());
        assert!(outcome.delivered, "{outcome:?}");
        let requests = provider.requests.lock().unwrap();
        let system = requests[0].messages[0]["content"].as_str().unwrap();
        assert!(system.contains("read_files") && system.contains("Batch independent") && system.contains("synthesis"), "{system}");
        let entries = rt.get_journal().entries();
        assert_eq!(entries.iter().filter(|e| e.kind == "TOOL").count(), 4);
        assert_eq!(entries.iter().filter(|e| e.payload["reason"] == "low_new_evidence").count(), 1);
        assert!(requests[3].messages.last().unwrap()["content"].as_str().unwrap().contains("little new evidence"));
    }
}

#[test]
fn yield_ordinary_read_does_not_probe_index_but_seal_still_does() {
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    let c = contract(vec![], None);
    let cancel = CancellationToken::new();
    rt.prepare(&c, &cancel).unwrap();
    let p = MockProvider::new(vec![MockProvider::tool_call("r", "read_file", serde_json::json!({"path":"src/lib.rs"}))]);
    let resp = rt.complete(&c, &p, &cancel).unwrap();
    rt.append_last_assistant().unwrap();
    fs::write(f.root().join(".git/index"), "corrupt").unwrap();
    let read = rt.execute_tool(&resp.tool_calls[0], &cancel);
    assert!(read.ok && read.output.contains("pub fn add"));
    assert!(!rt.classification_unresolved && rt.pending_reads.is_empty());
    assert!(rt.track_worktree_mutations() && rt.classification_unresolved);
    let failure = rt.get_journal().entries().iter().find(|e| e.payload["event"] == "plugin_mutation_snapshot_failed").unwrap();
    assert!(failure.payload["reason"].as_str().unwrap().contains("stage=ls-files"));
}

#[test]
fn yield_expired_entry_does_not_start_git_or_create_an_index() {
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    let mut c = contract(vec![], None);
    c.max_budget.max_wall_seconds = 0.01;
    rt.set_task_entry(std::time::Instant::now() - std::time::Duration::from_millis(100));
    let p = MockProvider::new(vec![]);
    let outcome = rt.run_general(&c, &p, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::BudgetExhausted);
    assert!(!f.meta.path().join("index").exists());
    assert_eq!(p.request_count(), 0);
    assert!(!rt.get_journal().entries().iter().any(|e| e.kind == "CHECKPOINT"));
}

#[test]
fn pace_entry_clock_caps_long_runs_and_respects_shorter_limits() {
    for (limit, elapsed) in [(7200., 1801.), (20., 21.)] {
        let f = Fixture::new();
        let mut rt = f.general_rt(vec![]);
        rt.elapsed_override = Some(elapsed);
        let mut c = contract(vec![], None);
        c.max_budget.max_wall_seconds = limit;
        let p = MockProvider::new(vec![MockProvider::text("too late")]);
        let outcome = rt.run_general(&c, &p, &CancellationToken::new());
        assert_eq!(p.request_count(), 0);
        assert_eq!(outcome.termination, GeneralTermination::BudgetExhausted);
        assert!(!outcome.delivered);
    }
}

#[test]
fn pace_prepared_context_is_part_of_the_entry_budget() {
    let f = Fixture::new();
    let mut ctx = crate::prompt_context::PreparedContext::empty_for_worktree(f.root()).unwrap();
    ctx.setup_seconds = 125.;
    let mut rt = Runtime::new_general(f.cfg(vec![]), vec![], None, Some(ctx), None).unwrap();
    let p = MockProvider::new(vec![MockProvider::text("too late")]);
    let outcome = rt.run_general(&contract(vec![], None), &p, &CancellationToken::new());
    assert_eq!(p.request_count(), 0);
    assert!(!outcome.delivered);
    assert!(outcome.used_budget.wall_seconds >= 125.);
}

#[test]
fn pace_default_execute_also_gets_time_guidance() {
    let f = Fixture::new();
    let mut rt = f.execute_rt(vec![]);
    rt.elapsed_override = Some(920.);
    let mut c = contract(vec![], Some(some_plan()));
    c.max_budget.max_wall_seconds = 1800.;
    let p = MockProvider::new(vec![MockProvider::text("ready")]);
    let _ = rt.run(&c, &p, &CancellationToken::new());
    let requests = p.requests.lock().unwrap();
    assert!(!requests.is_empty());
    assert!(serde_json::to_string(&requests[0].messages).unwrap().contains("880s remaining"));
}

#[test]
fn pace_focus_general_checkpoint_is_sparse_and_reserves_synthesis() {
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    rt.cfg.loop_kind = LoopKind::Focus;
    rt.elapsed_override = Some(920.);
    let mut c = contract(vec![], None);
    c.max_budget.max_wall_seconds = 7200.;
    c.max_budget.max_output_tokens = 100_000;
    let p = MockProvider::new(vec![
        MockProvider::tool_call("r", "read_file", serde_json::json!({"path":"src/lib.rs"})),
        MockProvider::text("reviewed"),
    ]);
    let outcome = rt.run_general(&c, &p, &CancellationToken::new());
    assert!(outcome.delivered, "{outcome:?}");
    let requests = p.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    for req in requests.iter() {
        let text = serde_json::to_string(&req.messages).unwrap();
        assert_eq!(text.matches("880s remaining").count(), 1, "{text}");
        assert!(text.contains("unresolved"));
        // The request deadline is the true remaining model wall (wall_limit 1800
        // minus the verification reserve, minus the 920s elapsed override), not
        // the coarse allowance window.
        let remaining = crate::runtime::model_deadline_seconds(c.max_budget.wall_limit()) - 920.;
        assert!((req.deadline_secs.unwrap() - remaining).abs() < 0.001, "{:?}", req.deadline_secs);
        assert!(req.max_output_tokens < c.max_budget.max_output_tokens);
    }
    assert_eq!(rt.get_journal().entries().iter().filter(|e| e.payload["event"] == "cache_epoch_changed").count(), 1);
}

#[test]
fn pace_request_trace_correlates_retry_stream_and_tool_boundaries() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = std::thread::spawn(move || {
        for turn in 0..2 {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
            let mut reader = BufReader::new(&socket);
            let mut length = 0;
            for line in reader.by_ref().lines() {
                let line = line.unwrap().to_ascii_lowercase();
                if line.is_empty() { break; }
                if let Some(n) = line.strip_prefix("content-length: ") { length = n.parse().unwrap(); }
            }
            reader.read_exact(&mut vec![0; length]).unwrap();
            if turn == 0 {
                socket.write_all(b"HTTP/1.1 503 Busy\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            } else {
                let body = concat!(
                    "data: {\"choices\":[{\"delta\":{\"reasoning\":\"private trace\"}}]}\n\n",
                    "data: {\"choices\":[{\"delta\":{\"content\":\"answer\"},\"finish_reason\":\"stop\"}]}\n\n",
                    "data: [DONE]\n\n"
                );
                write!(socket, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
            }
        }
    });
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    let p = crate::provider::OpenAiCompatProvider::new(&endpoint, "k", "mock-offline")
        .with_stream_chat(true).with_retries(1).with_backoff_base(Duration::from_millis(10));
    let outcome = rt.run_general(&contract(vec![], None), &p, &CancellationToken::new());
    assert!(outcome.delivered, "{outcome:?}");
    server.join().unwrap();
    let entries = rt.get_journal().entries();
    let trace = &entries.iter().find(|e| e.payload["event"] == "request_timing").expect("request trace").payload;
    assert!(!trace.to_string().contains("private trace"));
    let attempts = trace["attempts"].as_array().unwrap();
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0]["status"], 503);
    assert_eq!(attempts[0]["retry_reason"], "http");
    assert_eq!(attempts[0]["backoff_ms"], 10);
    let a = &attempts[1];
    let times = [&trace["admission_us"], &trace["dispatch_us"], &attempts[0]["attempt_us"],
        &attempts[0]["headers_us"], &attempts[0]["retry_us"], &a["attempt_us"], &a["headers_us"],
        &a["first_reasoning_us"], &a["first_content_us"], &a["last_delta_us"], &a["parse_us"], &trace["return_us"]];
    assert!(times.iter().map(|v| v.as_u64().unwrap()).is_sorted());
    assert_eq!(entries.iter().find(|e| e.kind == "MODEL").unwrap().payload["request_id"], trace["request_id"]);
    assert!(trace["request_id"].is_number());
}

#[test]
fn pace_tool_timing_includes_host_work() {
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("r", "read_file", serde_json::json!({"path":"src/lib.rs"})),
        MockProvider::text("ok"),
    ]);
    assert!(rt.run_general(&contract(vec![], None), &provider, &CancellationToken::new()).delivered);
    let events = rt.get_journal().entries();
    let t = &events.iter().find(|e| e.payload["event"] == "tool_timing").expect("tool timing").payload;
    assert_eq!(t["id"], "r");
    assert!(t["exit_us"].as_u64().unwrap() >= t["entry_us"].as_u64().unwrap());
}

#[test]
fn pace_never_executes_an_incomplete_tool_call() {
    let f = Fixture::new();
    let mut rt = f.general_rt(vec!["src".into()]);
    let mut truncated = MockProvider::tool_call("t", "write_file", serde_json::json!({
        "path": "src/unwanted", "content": "partial"
    }));
    truncated.finish_reason = Some("length".into());
    let provider = MockProvider::new(vec![truncated, MockProvider::text("done")]);
    let outcome = rt.run_general(&contract(vec!["src".into()], None), &provider, &CancellationToken::new());
    assert!(!f.root().join("src/unwanted").exists());
    assert!(!outcome.delivered);
    assert_eq!(provider.request_count(), 1);
}

#[test]
fn pace_partial_timeout_cannot_replay() {
    struct Partial(std::cell::Cell<usize>);
    impl ModelProvider for Partial {
        fn complete(&self, _: &CompletionRequest, _: &CancellationToken) -> Result<CompletionResponse, ProviderError> {
            unreachable!()
        }
        fn stream_complete(&self, _: &CompletionRequest, _: &CancellationToken, sink: &mut (dyn FnMut(&str) + Send)) -> Result<CompletionResponse, ProviderError> {
            self.0.set(self.0.get() + 1);
            sink("provisional");
            Err(ProviderError::Timeout)
        }
    }
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    let p = Partial(std::cell::Cell::new(0));
    let outcome = rt.run_general(&contract(vec![], None), &p, &CancellationToken::new());
    assert!(!outcome.delivered);
    assert_eq!(p.0.get(), 1);
}

#[test]
fn pace_pre_header_timeout_retries_once_with_remaining_budget() {
    struct Flaky(std::cell::Cell<usize>);
    impl ModelProvider for Flaky {
        fn complete(&self, _: &CompletionRequest, _: &CancellationToken) -> Result<CompletionResponse, ProviderError> {
            self.0.set(self.0.get() + 1);
            if self.0.get() == 1 {
                // No headers, no streamed deltas: a pre-header timeout.
                Err(ProviderError::Timeout)
            } else {
                Ok(MockProvider::text("recovered after timeout"))
            }
        }
    }
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    let p = Flaky(std::cell::Cell::new(0));
    let outcome = rt.run_general(&contract(vec![], None), &p, &CancellationToken::new());
    assert!(outcome.delivered, "{outcome:?}");
    assert_eq!(p.0.get(), 2, "a pre-header timeout must be retried exactly once");
}

#[test]
fn pace_estimated_usage_does_not_stop_the_loop() {
    let f = Fixture::new();
    let mut rt = f.general_rt(vec!["src".into()]);
    let mut call = MockProvider::tool_call("r", "read_file", serde_json::json!({"path":"src/lib.rs"}));
    call.usage.estimated = true;
    let mut answer = MockProvider::text("done after estimated usage");
    answer.usage.estimated = true;
    let provider = MockProvider::new(vec![call, answer]);
    let outcome = rt.run_general(&contract(vec!["src".into()], None), &provider, &CancellationToken::new());
    assert!(outcome.delivered, "estimated usage must not end the loop: {outcome:?}");
    assert_eq!(provider.request_count(), 2);
    assert!(rt.output_unknown);
}

#[test]
fn pace_effort_transition_on_siwc_route_does_not_poison_next_request() {
    use crate::provider::OpenAiCompatProvider;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    struct ConstTok;
    impl crate::siwc::TokenSource for ConstTok {
        fn access_token(&self) -> Result<String, crate::siwc::SiwcError> {
            Ok("tok".into())
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(String::new()));
    let seen_bg = Arc::clone(&seen);
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        // Read the whole request: headers, then the Content-Length body.
        let mut raw = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = stream.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n]);
            let text = String::from_utf8_lossy(&raw);
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let len = head
                    .lines()
                    .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap()))
                    .unwrap_or(0);
                if body.len() >= len {
                    break;
                }
            }
        }
        *seen_bg.lock().unwrap() = String::from_utf8_lossy(&raw).into_owned();
        let body = r#"{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":5,"completion_tokens":1}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });

    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    let c = contract(vec![], None);
    let cancel = CancellationToken::new();
    rt.prepare(&c, &cancel).unwrap();
    let siwc = OpenAiCompatProvider::from_siwc(
        "https://api.openai.com/v1",
        "gpt-5",
        Arc::new(ConstTok),
    )
    .unwrap();
    // SIWC route has no request_effort: the transition takes the documented
    // epoch-fallback path and records the effort identity.
    let outcome = rt.transition_reasoning_effort("high", &siwc).unwrap();
    assert!(matches!(outcome, crate::runtime::EffortTransitionOutcome::EpochFallback), "{outcome:?}");
    assert_eq!(rt.effective_effort(), Some("high"));

    // The next request on a route without effort support must still dispatch:
    // the override is skipped instead of failing with InvalidResponse.
    let provider = OpenAiCompatProvider::new(&format!("http://{addr}/v1"), "k", "mock-model");
    let resp = rt
        .complete(&c, &provider, &cancel)
        .expect("unsupported-effort route must not fail the request");
    assert_eq!(resp.text.as_deref(), Some("ok"));
    handle.join().unwrap();
    let request = seen.lock().unwrap();
    assert!(!request.contains("reasoning_effort"), "unsupported route body must be unchanged: {request}");
}

#[test]
fn general_conversation_delivers_answer_without_complete() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let provider = MockProvider::new(vec![MockProvider::text("hello general")]);
    let outcome = rt.run_general(&contract(scope, None), &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::Answered);
    assert!(outcome.delivered, "outcome: {outcome:?}");
    assert_eq!(outcome.answer.as_deref(), Some("hello general"));
    assert_eq!(outcome.exit_code(), 0);
    assert_eq!(outcome.intent, "general");
    assert!(outcome.changed_paths.is_empty());
    let json = serde_json::to_string(&outcome).unwrap();
    assert!(!json.contains("COMPLETE"), "no COMPLETE verdict may appear: {json}");
    assert_eq!(provider.request_count(), 1);
}

#[test]
fn general_plan_bearing_refused_zero_provider_calls() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let provider = MockProvider::new(vec![MockProvider::text("must not run")]);
    let outcome = rt.run_general(&contract(scope, Some(some_plan())), &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::Refused);
    assert_eq!(outcome.refusal_reason.as_deref(), Some("general_plan_present"));
    assert!(outcome.answer.is_none() && !outcome.delivered);
    assert_eq!(outcome.exit_code(), 1);
    assert_eq!(provider.request_count(), 0);
}

#[test]
fn general_write_file_mutation_is_honestly_reported() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "write_file", serde_json::json!({"path": "src/new.txt", "content": "general edit\n"})),
        MockProvider::text("edit done"),
    ]);
    let outcome = rt.run_general(&contract(scope, None), &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::Answered, "{outcome:?}");
    assert!(outcome.delivered, "{outcome:?}");
    assert!(outcome.changed_paths.iter().any(|p| p == "src/new.txt"), "changed: {:?}", outcome.changed_paths);
    assert!(!outcome.diff_sha.is_empty());
    assert_eq!(fs::read_to_string(f.root().join("src/new.txt")).unwrap(), "general edit\n");
}

#[test]
fn general_provider_error_maps_distinctly() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let outcome = rt.run_general(&contract(scope, None), &ErrProvider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::ProviderError, "{outcome:?}");
    assert!(outcome.answer.is_none() && !outcome.delivered);
    assert_eq!(outcome.exit_code(), 1);
}

#[test]
fn general_length_finish_is_not_an_answer() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let mut resp = MockProvider::text("truncated tex");
    resp.finish_reason = Some("length".into());
    let provider = MockProvider::new(vec![resp]);
    let outcome = rt.run_general(&contract(scope, None), &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::StoppedWithoutAnswer, "{outcome:?}");
    assert!(outcome.answer.is_none() && !outcome.delivered);
}

#[test]
fn general_budget_exhausted_termination() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let mut c = contract(scope, None);
    c.max_budget.max_steps = 1;
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("1", "read_file", serde_json::json!({"path": "src/lib.rs"})),
        MockProvider::text("unreachable"),
    ]);
    let outcome = rt.run_general(&c, &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::BudgetExhausted, "{outcome:?}");
    assert!(outcome.answer.is_none());
}

#[test]
fn general_cancelled_before_start() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let provider = MockProvider::new(vec![MockProvider::text("must not run")]);
    let cancel = CancellationToken::new();
    cancel.cancel();
    let outcome = rt.run_general(&contract(scope, None), &provider, &cancel);
    assert_eq!(outcome.termination, GeneralTermination::Cancelled, "{outcome:?}");
    assert!(outcome.cancelled && outcome.answer.is_none() && !outcome.delivered);
    assert_eq!(provider.request_count(), 0);
}

#[test]
fn intent_isolation_wrong_entrypoints_refuse() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    // run_general on an Execute runtime refuses, zero calls.
    let mut exec = f.execute_rt(scope.clone());
    let provider = MockProvider::new(vec![MockProvider::text("unused")]);
    let outcome = exec.run_general(&contract(scope.clone(), None), &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::Refused, "{outcome:?}");
    assert_eq!(provider.request_count(), 0);
    // run on a General runtime refuses, zero calls.
    let mut gen = f.general_rt(scope.clone());
    let receipt = gen.run(&contract(scope.clone(), None), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, crate::types::Verdict::Incomplete);
    assert_eq!(provider.request_count(), 0);
    // try_complete under General can never certify.
    let (receipt, hard) = gen.try_complete(&contract(scope, None), &CancellationToken::new());
    assert!(receipt.is_none() && hard);
}

#[test]
fn general_rejects_non_workspace_sessions() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let planning = SessionStore::create_planning(&f.meta.path().join("psess"), f.root()).unwrap();
    assert!(Runtime::new_general(f.cfg(scope.clone()), vec![], None, None, Some(planning)).is_err());
    let tasks = SessionStore::create_task_manager(&f.meta.path().join("tsess"), f.root()).unwrap();
    assert!(Runtime::new_general(f.cfg(scope), vec![], None, None, Some(tasks)).is_err());
}

#[test]
fn general_empty_scope_conversation() {
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![]);
    let provider = MockProvider::new(vec![MockProvider::text("pure chat")]);
    let outcome = rt.run_general(&contract(vec![], None), &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::Answered, "{outcome:?}");
    assert!(outcome.delivered);
    assert_eq!(outcome.answer.as_deref(), Some("pure chat"));
}

#[test]
fn general_exit_code_never_masks_cancellation() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let provider = MockProvider::new(vec![MockProvider::text("ok")]);
    let mut outcome = rt.run_general(&contract(scope, None), &provider, &CancellationToken::new());
    assert_eq!(outcome.exit_code(), 0);
    outcome.cancelled = true; // cancellation first observed at reconciliation
    assert_eq!(outcome.exit_code(), 1);
    outcome.cancelled = false;
    outcome.delivered = false; // downgraded delivery
    assert_eq!(outcome.exit_code(), 1);
    let _ = PathBuf::new();
}

#[test]
fn general_outcome_serde_has_no_verdict_field() {
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope);
    let provider = MockProvider::new(vec![MockProvider::text("x")]);
    let outcome: GeneralOutcome = rt.run_general(
        &contract(vec![".".to_string()], None),
        &provider,
        &CancellationToken::new(),
    );
    let v = serde_json::to_value(&outcome).unwrap();
    assert!(v.get("verdict").is_none(), "GeneralOutcome must not carry a verdict: {v}");
    assert_eq!(v["intent"], "general");
    assert_eq!(v["termination"], "answered");
    assert_eq!(v["schema_version"], "1");
}

#[test]
fn general_finish_refuses_tool_call_turn_answer() {
    // RC-I1 (impl review): an assistant turn carrying tool_calls must never
    // be delivered as the answer, even with an empty pending registry.
    let f = Fixture::new();
    let mut rt = f.general_rt(vec!["src".into()]);
    let contract = contract(vec!["src".into()], None);
    let cancel = CancellationToken::new();
    rt.prepare(&contract, &cancel).unwrap();
    rt.push_message_with_origin(
        serde_json::json!({
            "role": "assistant",
            "content": "calling the tool now",
            "tool_calls": [{"id": "call_rc1", "type": "function",
                            "function": {"name": "read_file", "arguments": "{}"}}]
        }),
        crate::session::MessageOrigin::Assistant,
    );
    assert!(rt.finish_general(&contract, &cancel).is_none());
    assert_eq!(
        rt.last_stop_cause(),
        Some(crate::runtime::StopCause::PendingToolCalls)
    );
}

#[test]
fn general_finish_refuses_empty_answer() {
    let f = Fixture::new();
    let mut rt = f.general_rt(vec!["src".into()]);
    let contract = contract(vec!["src".into()], None);
    let cancel = CancellationToken::new();
    rt.prepare(&contract, &cancel).unwrap();
    assert!(rt.finish_general(&contract, &cancel).is_none());
    assert_eq!(
        rt.last_stop_cause(),
        Some(crate::runtime::StopCause::EmptyAnswer)
    );
}

#[test]
fn general_refusal_outcome_pairs_latest_cause() {
    // NB-I5 delta residual: termination and refusal_reason come from the
    // same latest refusal cause, not first-wins termination + new reason.
    let f = Fixture::new();
    let mut rt = f.general_rt(vec!["src".into()]);
    let contract = contract(vec!["src".into()], None);
    let cancel = CancellationToken::new();
    rt.prepare(&contract, &cancel).unwrap();
    rt.record_stop_cause(crate::runtime::StopCause::ProviderError);
    assert!(rt.finish_general(&contract, &cancel).is_none());
    let o = rt
        .general_outcome_from_last_refusal(&contract, &cancel)
        .expect("latest refusal outcome");
    assert_eq!(o.termination, crate::types::GeneralTermination::StoppedWithoutAnswer);
    assert_eq!(o.refusal_reason.as_deref(), Some("empty_answer"));
    assert!(!o.delivered);
}

#[test]
fn general_reconcile_blocks_delivery_when_classification_unresolved() {
    // NB-I6 delta residual: unresolved classification (e.g. failed
    // post-shutdown re-track) must block delivered even for Answered.
    let f = Fixture::new();
    let mut rt = f.general_rt(vec![".".to_string()]);
    let contract = contract(vec![".".to_string()], None);
    let cancel = CancellationToken::new();
    let provider = MockProvider::new(vec![MockProvider::text("hello general")]);
    let outcome = rt.run_general(&contract, &provider, &cancel);
    assert_eq!(outcome.termination, GeneralTermination::Answered);
    assert!(outcome.delivered, "control delivered: {outcome:?}");
    rt.classification_unresolved = true;
    let reconciled = rt.reconcile_general_outcome(&contract, outcome, &cancel);
    assert_eq!(reconciled.termination, GeneralTermination::Answered);
    assert!(!reconciled.delivered);
}

// ---- NB-I2 closure (impl a01/a02 followups): finish refusal fault
// injection (design criterion 11 + 4 + 5) and criteria 3/8/9 evidence.

fn push_answer(rt: &mut Runtime) {
    rt.push_message_with_origin(
        serde_json::json!({
            "role": "assistant",
            "content": "ready answer"
        }),
        crate::session::MessageOrigin::AssistantTerminal,
    );
}

#[test]
fn general_finish_refuses_journal_not_durable() {
    // Criterion 11/5: journal.open failure latches non-durability; a
    // finish with a valid answer must still refuse (no false delivery).
    let f = Fixture::new();
    let mut rt = f.general_rt(vec!["src".into()]);
    let contract = contract(vec!["src".into()], None);
    let cancel = CancellationToken::new();
    rt.prepare(&contract, &cancel).unwrap();
    // Genuine fault: replace the journal file with a directory so the
    // next append fails and latches non-durability (write_failures > 0).
    let journal_path = f.meta.path().join("journal.jsonl");
    fs::remove_file(&journal_path).unwrap();
    fs::create_dir(&journal_path).unwrap();
    rt.journal("ENGINE", serde_json::json!({ "event": "nb2-durability-probe" }), 0, 0, 0.0);
    assert!(!rt.journal.is_durable(), "sabotage must latch non-durability");
    push_answer(&mut rt);
    assert!(rt.finish_general(&contract, &cancel).is_none());
    assert_eq!(
        rt.last_stop_cause(),
        Some(crate::runtime::StopCause::JournalNotDurable)
    );
    let o = rt
        .general_outcome_from_last_refusal(&contract, &cancel)
        .expect("refusal outcome");
    assert_eq!(o.termination, GeneralTermination::Refused);
    assert_eq!(o.refusal_reason.as_deref(), Some("journal_not_durable"));
    assert!(!o.delivered);
}

#[test]
fn general_finish_refuses_session_write_failed() {
    // Criterion 11: session persistence failure at finish refuses even
    // with a valid answer staged.
    let f = Fixture::new();
    let sessions = f.meta.path().join("sessions");
    let mut store = SessionStore::create(&sessions, f.root()).unwrap();
    store.set_write_fault_for_test(crate::session::SessionWriteFault::FailAlways);
    let mut rt =
        Runtime::new_general(f.cfg(vec!["src".into()]), vec![], None, None, Some(store)).unwrap();
    let contract = contract(vec!["src".into()], None);
    let cancel = CancellationToken::new();
    // Prepare may latch the write error (its result is not the subject
    // here); finish_general must refuse either way once latched/tried.
    let _ = rt.prepare(&contract, &cancel);
    push_answer(&mut rt);
    assert!(rt.finish_general(&contract, &cancel).is_none());
    assert_eq!(
        rt.last_stop_cause(),
        Some(crate::runtime::StopCause::SessionWriteFailed)
    );
    let o = rt
        .general_outcome_from_last_refusal(&contract, &cancel)
        .expect("refusal outcome");
    assert_eq!(o.termination, GeneralTermination::Refused);
    assert_eq!(o.refusal_reason.as_deref(), Some("session_write_failed"));
    assert!(!o.delivered);
}

#[test]
fn general_finish_refuses_classification_unresolved() {
    // Criterion 4/11: evidence collection failure during the finish-time
    // re-track leaves classification unresolved -> refusal, never a
    // false clean delivery.
    let f = Fixture::new();
    let mut rt = f.general_rt(vec!["src".into()]);
    let contract = contract(vec!["src".into()], None);
    let cancel = CancellationToken::new();
    rt.prepare(&contract, &cancel).unwrap();
    push_answer(&mut rt);
    fn clear_readonly_tree(dir: &Path) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_dir() {
                        clear_readonly_tree(&p);
                    } else if meta.permissions().readonly() {
                        let mut perms = meta.permissions();
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(&p, perms);
                    }
                }
            }
        }
    }
    let git_dir = f.root().join(".git");
    clear_readonly_tree(&git_dir);
    fs::remove_dir_all(&git_dir).unwrap();
    assert!(rt.finish_general(&contract, &cancel).is_none());
    assert_eq!(
        rt.last_stop_cause(),
        Some(crate::runtime::StopCause::ClassificationUnresolved)
    );
    let o = rt
        .general_outcome_from_last_refusal(&contract, &cancel)
        .expect("refusal outcome");
    assert_eq!(o.termination, GeneralTermination::Refused);
    assert_eq!(
        o.refusal_reason.as_deref(),
        Some("classification_unresolved")
    );
    assert!(!o.delivered);
}

#[test]
fn general_tools_across_turns_deliver_after_tool_free_turn() {
    // Criterion 3: read_file and web_search execute through issued
    // envelopes across turns; delivery happens only on the final
    // tool-free text turn.
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    let lib_path = f.root().join("src/lib.rs").to_string_lossy().into_owned();
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("nb2-read-1", "read_file", serde_json::json!({ "path": lib_path })),
        MockProvider::tool_call("nb2-web-1", "web_search", serde_json::json!({ "query": "general execution" })),
        MockProvider::text("final answer"),
    ]);
    let outcome = rt.run_general(&contract(scope, None), &provider, &CancellationToken::new());
    assert_eq!(outcome.termination, GeneralTermination::Answered, "{outcome:?}");
    assert!(outcome.delivered, "{outcome:?}");
    assert_eq!(outcome.answer.as_deref(), Some("final answer"));
    assert_eq!(provider.request_count(), 3);
    assert!(outcome.changed_paths.is_empty(), "{outcome:?}");
    let json = serde_json::to_string(&outcome).unwrap();
    assert!(!json.contains("COMPLETE"), "no COMPLETE verdict: {json}");
}

#[test]
fn general_web_tool_output_alone_never_answers() {
    // Criterion 3 discharge clause: web tool turns alone never become
    // the answer; exhausting the script there is stopped_without_answer.
    let f = Fixture::new();
    let scope = vec![".".to_string()];
    let mut rt = f.general_rt(scope.clone());
    struct WebOnlyProvider {
        calls: std::sync::atomic::AtomicUsize,
    }
    impl ModelProvider for WebOnlyProvider {
        fn complete(
            &self,
            _req: &CompletionRequest,
            _cancel: &CancellationToken,
        ) -> Result<CompletionResponse, ProviderError> {
            let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(MockProvider::tool_call(
                &format!("nb2-web-{n}"),
                "web_search",
                serde_json::json!({ "query": "loop" }),
            ))
        }
    }
    let provider = WebOnlyProvider {
        calls: std::sync::atomic::AtomicUsize::new(0),
    };
    let outcome = rt.run_general(&contract(scope, None), &provider, &CancellationToken::new());
    assert_ne!(outcome.termination, GeneralTermination::Answered, "{outcome:?}");
    assert_eq!(outcome.answer, None, "{outcome:?}");
    assert!(!outcome.delivered, "{outcome:?}");
    assert!(
        provider.calls.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "{outcome:?}"
    );
}

#[test]
fn general_unknown_loop_selector_refuses_without_provider_call() {
    // Criterion 8 negative: an unresolvable loop plugin selector must
    // never reach the provider.
    let f = Fixture::new();
    let mut cfg = f.cfg(vec![".".into()]);
    cfg.loop_kind = LoopKind::Plugin("missing-nb2-plugin".into());
    let sessions = f.meta.path().join("sessions");
    let store = SessionStore::create(&sessions, f.root()).unwrap();
    let provider = MockProvider::new(vec![MockProvider::text("must not be asked")]);
    let built = Runtime::new_general(cfg, vec![], None, None, Some(store));
    match built {
        Err(e) => assert!(e.contains("missing-nb2-plugin"), "unexpected error: {e}"),
        Ok(_) => panic!("unknown loop plugin must refuse construction"),
    }
    assert_eq!(provider.request_count(), 0);
}

#[test]
fn general_snapshot_records_selection_and_intent() {
    // Criterion 8: the effective-config snapshot records the loop
    // selector (and provider/model/wire selection) and carries the
    // General intent evidence the ask path stamps (`main.rs` sets
    // `snapshot.intent = Some("general")` for Mode::General).
    let cli = crate::config::CliInput {
        loop_: Some("plugin:nb2-loop".into()),
        ..Default::default()
    };
    let resolved = crate::config::resolve(&cli, None, |_| None).unwrap();
    let mut snap = crate::config::Snapshot::from_resolved(&resolved, false, "manifest-hash");
    let json = snap.to_json();
    assert!(
        json.contains("\"loop_sel\":\"plugin:nb2-loop\""),
        "snapshot must record loop selector: {json}"
    );
    snap.intent = Some("general".into());
    let json = snap.to_json();
    assert!(
        json.contains("\"intent\":\"general\""),
        "snapshot must record general intent: {json}"
    );
    // Unknown selectors fail resolution before any generation.
    assert!(crate::config::resolve_loop(Some("bogus-selector")).is_err());
}

#[test]
fn general_continued_session_preserves_history() {
    // Criterion 9: two sequential General runs on a continued session
    // both deliver and the persisted session log retains both answers.
    let f = Fixture::new();
    let scope = vec![".".into()];
    let sessions = f.meta.path().join("sessions");
    let store = SessionStore::create(&sessions, f.root()).unwrap();
    let sid = store.session_id().to_string();
    let mut rt1 = Runtime::new_general(f.cfg(scope.clone()), vec![], None, None, Some(store)).unwrap();
    let p1 = MockProvider::new(vec![MockProvider::text("first answer")]);
    let o1 = rt1.run_general(&contract(scope.clone(), None), &p1, &CancellationToken::new());
    assert_eq!(o1.termination, GeneralTermination::Answered, "{o1:?}");
    assert!(o1.delivered, "{o1:?}");
    drop(rt1);
    let store2 = SessionStore::open_for_resume(&sessions, &sid, f.root()).unwrap();
    let mut cfg2 = f.cfg(scope.clone());
    cfg2.journal_path = f.meta.path().join("journal2.jsonl");
    let mut rt2 = Runtime::new_general(cfg2, vec![], None, None, Some(store2)).unwrap();
    let p2 = MockProvider::new(vec![MockProvider::text("second answer")]);
    let o2 = rt2.run_general(&contract(scope, None), &p2, &CancellationToken::new());
    assert_eq!(o2.termination, GeneralTermination::Answered, "{o2:?}");
    assert!(o2.delivered, "{o2:?}");
    assert_eq!(o2.answer.as_deref(), Some("second answer"));
    let session_text = fs::read_to_string(sessions.join(format!("{sid}.jsonl"))).unwrap();
    assert!(session_text.contains("first answer"), "history lost: {session_text}");
    assert!(session_text.contains("second answer"), "second answer missing: {session_text}");
}

#[test]
fn general_managed_child_session_cannot_enter_general() {
    // Criteria 6/9 negative: a managed-child session must never enter
    // General execution (refused at construction or at run startup,
    // zero provider calls either way).
    let f = Fixture::new();
    let parent = SessionStore::create(&f.meta.path().join("msess"), f.root()).unwrap();
    let child = parent.create_managed_child("nb2-child").unwrap();
    match Runtime::new_general(f.cfg(vec![".".into()]), vec![], None, None, Some(child)) {
        Err(_) => {}
        Ok(mut rt) => {
            let provider = MockProvider::new(vec![MockProvider::text("must not be asked")]);
            let outcome = rt.run_general(
                &contract(vec![".".into()], None),
                &provider,
                &CancellationToken::new(),
            );
            assert!(!outcome.delivered, "{outcome:?}");
            assert_eq!(provider.request_count(), 0, "{outcome:?}");
        }
    }
}

#[test]
fn general_try_complete_and_seal_refuse_under_general() {
    // Criterion 6: the Execute certification path stays closed under a
    // General runtime even with a complete-looking answer staged.
    let f = Fixture::new();
    let mut rt = f.general_rt(vec!["src".into()]);
    let contract = contract(vec!["src".into()], None);
    let cancel = CancellationToken::new();
    rt.prepare(&contract, &cancel).unwrap();
    push_answer(&mut rt);
    let (receipt, _) = rt.try_complete(&contract, &cancel);
    assert!(receipt.is_none());
    assert!(rt.seal_verified_complete(&contract, &cancel).is_none());
}
