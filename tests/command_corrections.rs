use std::{fs, process::Command, sync::{Arc, atomic::{AtomicUsize, Ordering}}};
use serde_json::json;
use vb_agent::{ContextPolicy, EngineConfig, LoopKind, MockProvider, ModelProvider, PolicyManifest, Runtime};
use vb_agent::command_approval::{Answer, ApprovalChannel, CommandPrompt};
use vb_agent::policy::CommandMode;
use vb_agent::types::{CancellationToken, CompletionRequest, CompletionResponse, ProviderError, TaskContract, Verdict};

struct Fixture {
    _root: tempfile::TempDir,
    config: EngineConfig,
    contract: TaskContract,
}
impl Fixture {
    fn new(mode: CommandMode) -> Self {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("repo");
        fs::create_dir(&repo).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git").args(args).current_dir(&repo).output().unwrap();
            assert!(out.status.success(), "fixture git failed: {:?}", out.stderr);
        };
        git(&["init"]);
        git(&["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "--allow-empty", "-m", "fixture"]);
        let contract = serde_json::from_value(json!({"task_id":"fixture", "goal":"fixture", "scope_paths":[],
            "max_budget":{"max_steps":4,"max_wall_seconds":40,"max_tool_seconds":20,"max_output_tokens":100},
            "verification":{"steps":[{"id":"v","command":["git","version"],"expect":"exit_nonzero","discriminating":true}],"baseline_capture":["v"],"all_must_pass":true,"at_least_one_discriminating_improves":true}})).unwrap();
        Self { config: EngineConfig {
            model_id:"fixture".into(), worktree:repo, index_path:root.path().join("index"), journal_path:root.path().join("journal"),
            policy:PolicyManifest::for_mode(mode), scope_paths:vec![], loop_kind:LoopKind::React, plugin_dir:None,
            tool_plugins:vec![], context_budget_tokens:32768, context_policy:ContextPolicy::Truncate,
            generated_roots:vec![], candidate_overrides:vec![],
        }, contract, _root:root }
    }
    fn runtime(&self) -> Runtime {
        let mut rt = Runtime::new(EngineConfig {
            model_id: self.config.model_id.clone(), worktree: self.config.worktree.clone(),
            index_path: self.config.index_path.clone(), journal_path: self.config.journal_path.clone(),
            policy: self.config.policy.clone(), scope_paths: self.config.scope_paths.clone(), loop_kind: LoopKind::React,
            plugin_dir: None, tool_plugins: vec![], context_budget_tokens:32768, context_policy:ContextPolicy::Truncate,
            generated_roots:vec![], candidate_overrides:vec![],
        });
        rt.authorize_verification(self.contract.verification.as_ref().unwrap()).unwrap();
        rt
    }
}

struct Operator(Arc<AtomicUsize>, Answer);
impl ApprovalChannel for Operator {
    fn ask(&mut self, _: CommandPrompt<'_>, _: &CancellationToken) -> Answer {
        self.0.fetch_add(1, Ordering::SeqCst); self.1
    }
}
struct Reviewer(Arc<AtomicUsize>, Result<CompletionResponse, ProviderError>);
impl ModelProvider for Reviewer {
    fn complete(&self, req: &CompletionRequest, _: &CancellationToken) -> Result<CompletionResponse, ProviderError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        assert!(req.tools.is_empty() && req.max_output_tokens == 16);
        self.1.clone()
    }
}

#[test]
fn correction_human_signal_precedence() {
    let f = Fixture::new(CommandMode::Smart);
    let mut rt = f.runtime();
    let reviews = Arc::new(AtomicUsize::new(0));
    let prompts = Arc::new(AtomicUsize::new(0));
    rt.set_command_approval(Box::new(Operator(prompts.clone(), Answer::Deny)));
    rt.set_command_reviewer("fake".into(), Box::new(Reviewer(reviews.clone(), Ok(MockProvider::text("APPROVE")))));
    let p = MockProvider::new(vec![MockProvider::tool_call("t1", "run_command", json!({"argv":["git","version","--force","\u{202e}"]}))]);
    let r = rt.run(&f.contract, &p, &CancellationToken::new());
    assert_eq!(r.verdict, Verdict::Incomplete);
    assert_eq!((reviews.load(Ordering::SeqCst), prompts.load(Ordering::SeqCst)), (0,1));
    assert!(rt.get_journal().entries().iter().any(|e| e.payload["id"] == "t1" && e.payload["policy"] == "APPROVAL_DENIED" && e.payload.get("command_status").is_none()));
}

#[test]
fn correction_visible_command_signals() {
    let f = Fixture::new(CommandMode::Smart);
    let mut rt = f.runtime();
    let p = MockProvider::new(vec![MockProvider::tool_calls([
        ("run_command", vec!["python3", "-c", "print(1)"]),
        ("run_tests", vec!["git", "version", "--force=fixture"]),
        ("run_lint", vec!["git", "version", ".git/config"]),
    ].into_iter().enumerate().map(|(n,(tool,argv))| MockProvider::tool_call(&format!("call{n}"), tool, json!({"argv":argv})).tool_calls.remove(0)).collect())]);
    assert_eq!(rt.run(&f.contract, &p, &CancellationToken::new()).verdict, Verdict::Incomplete);
    let results: Vec<_> = rt.get_journal().entries().iter().filter(|e| e.kind == "TOOL").collect();
    assert_eq!(results.len(), 3);
    assert!(results.iter().all(|e| e.payload["policy"] == "APPROVAL_UNAVAILABLE" && e.payload.get("command_status").is_none()), "actual policies: {:?}", results.iter().map(|e| (&e.payload["policy"],&e.payload["command_status"])).collect::<Vec<_>>());
}

#[test]
fn rereview_smart_shell_and_attached_flags() {
    let f = Fixture::new(CommandMode::Smart);
    let mut rt = f.runtime();
    let flagged: &[&[&str]] = &[
        &["cmd", "/c", "echo", "hi"],
        &["cmd.exe", "/k", "echo", "hi"],
        &["cmd.exe", "/d", "/c", "echo", "hi"],
        &["powershell", "-Command", "Write-Output hi"],
        &["powershell", "-File", "script.ps1"],
        &["powershell", "Write-Output hi"],
        &["pwsh", "Write-Output hi"],
        &["sh", "-lc", "echo hi"],
        &["bash", "-xc", "echo hi"],
        &["zsh", "script.zsh"],
        &["sh", "script.sh"],
        &["python3", "-c\"print(1)\""],
        &["python", "-uc", "print(1)"],
        &["node", "-e\"console.log(1)\""],
    ];
    let unflagged: &[&[&str]] = &[
        &["git", "-c", "user.name=Fixture", "version"],
        &["lua", "nonexistent_fixture.lua"],
    ];
    let mut calls = Vec::new();
    for (i, argv) in flagged.iter().enumerate() {
        calls.push(MockProvider::tool_call(&format!("flag{i}"), "run_command", json!({"argv": argv})).tool_calls.remove(0));
    }
    for (i, argv) in unflagged.iter().enumerate() {
        calls.push(MockProvider::tool_call(&format!("ok{i}"), "run_command", json!({"argv": argv})).tool_calls.remove(0));
    }
    let p = MockProvider::new(vec![MockProvider::tool_calls(calls)]);
    assert_eq!(rt.run(&f.contract, &p, &CancellationToken::new()).verdict, Verdict::Incomplete);
    let entries = rt.get_journal().entries();
    let mut missed = Vec::new();
    for (i, argv) in flagged.iter().enumerate() {
        let id = format!("flag{i}");
        let ok = entries.iter().any(|e| {
            e.kind == "TOOL"
                && e.payload["id"] == id
                && e.payload["policy"] == "APPROVAL_UNAVAILABLE"
                && e.payload.get("command_status").is_none()
        });
        if !ok {
            missed.push(format!("{id}={argv:?}"));
        }
    }
    assert!(missed.is_empty(), "shells/attached inline flags escaped Smart triage: {missed:?}");
    assert!(
        entries.iter().any(|e| {
            e.kind == "ENGINE"
                && e.payload["event"] == "command_decision"
                && e.payload["tool_call_id"] == "ok0"
                && e.payload["decision"] == "smart_unflagged"
        }),
        "git -c must remain unflagged in Smart mode"
    );
    assert!(
        entries.iter().any(|e| {
            e.kind == "TOOL"
                && e.payload["id"] == "ok0"
                && e.payload["policy"] == "ADMITTED"
                && e.payload["command_status"]["exit_code"] == 0
        }),
        "git -c must execute cleanly in Smart mode"
    );
    assert!(
        entries.iter().any(|e| {
            e.kind == "ENGINE"
                && e.payload["event"] == "command_decision"
                && e.payload["tool_call_id"] == "ok1"
                && e.payload["decision"] == "smart_unflagged"
        }),
        "non-shell interpreter without inline-code flags must remain unflagged in Smart mode"
    );
}

#[test]
fn correction_review_accounting() {
    let mut failures = Vec::new();
    for (label, initial_cost, reviewer_result) in [
        ("unknown prior", None, Ok((Some(2.0), false))),
        ("unpriced reviewer", Some(1.0), Ok((None, false))),
        ("estimated verdict", Some(1.0), Ok((Some(2.0), true))),
        ("unknown failure", Some(1.0), Err(ProviderError::Timeout)),
    ] {
        let mut f = Fixture::new(CommandMode::Smart);
        f.contract.max_budget.max_steps = 2;
        let mut rt = f.runtime();
        rt.set_command_approval(Box::new(Operator(Arc::new(AtomicUsize::new(0)), Answer::Deny)));
        let mut first = MockProvider::tool_call("v", "run_command", json!({"argv":["git","version","--force"]}));
        first.usage.cost_usd = initial_cost;
        let mut later = MockProvider::text("done");
        later.usage.cost_usd = Some(1.0);
        let reviewer = reviewer_result.map(|(cost, estimated)| { let mut r = MockProvider::text("DENY"); r.usage.cost_usd = cost; r.usage.estimated = estimated; r.usage.completion_tokens = if estimated {0} else {3}; r });
        let unknown = label == "estimated verdict" || label == "unknown failure";
        rt.set_command_reviewer("fake-review-accounting".into(), Box::new(Reviewer(Arc::new(AtomicUsize::new(0)), reviewer)));
        let r = rt.run(&f.contract, &MockProvider::new(vec![first,later]), &CancellationToken::new());
        let entries = rt.get_journal().entries();
        let cost = if label == "estimated verdict" { Some(4.0) } else { None };
        let token_cap = if unknown {16} else {3};
        if r.used_budget.estimated_cost_usd != cost || r.used_budget.output_tokens_unknown != unknown || r.used_budget.output_tokens != token_cap || entries.iter().map(|e| e.completion_tokens).sum::<usize>() != token_cap {
            failures.push(format!("{label}: cost={:?}, tokens={}, unknown={}, journal={}", r.used_budget.estimated_cost_usd,r.used_budget.output_tokens,r.used_budget.output_tokens_unknown,entries.iter().map(|e|e.completion_tokens).sum::<usize>()));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("; "));
}

#[test]
fn correction_library_rejects_contract_credential() {
    let mut f = Fixture::new(CommandMode::Full);
    // Set only a synthetic value at process startup; never read a real secret.
    let Ok(sentinel) = std::env::var("VB_TEST_SENTINEL") else {
        let out = Command::new(std::env::current_exe().unwrap()).args(["--exact", "correction_library_rejects_contract_credential"])
            .env("VB_TEST_SENTINEL", "vb-fixture-only-4873").env("OPENAI_API_KEY", "vb-fixture-only-4873").output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
        return;
    };
    assert_eq!(std::env::var("OPENAI_API_KEY").as_deref(), Ok(sentinel.as_str()));
    f.contract.goal = format!("fixture {sentinel}");
    let mut rt = f.runtime();
    let p = MockProvider::new(vec![]);
    let r = rt.run(&f.contract, &p, &CancellationToken::new());
    assert_eq!(r.verdict, Verdict::Incomplete);
    assert_eq!(p.request_count(), 0, "task credential reached provider");
    assert!(!fs::read_to_string(&f.config.journal_path).unwrap().contains(&sentinel));
}

#[test]
fn rereview_credential_screening_surfaces_and_metadata_false_positives() {
    if std::env::var("VB_N2_SUBPROC").is_err() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rereview_credential_screening_surfaces_and_metadata_false_positives",
                "--nocapture",
            ])
            .env("VB_N2_SUBPROC", "1")
            // Non-secret metadata env vars that previously triggered broad is_secret false positives
            .env("AWS_DEFAULT_REGION", "us-east-1")
            .env("AWS_REGION", "eu-west-1")
            .env("AWS_PROFILE", "production")
            .env("AWS_CONFIG_FILE", "/etc/aws/config")
            .env("SSH_KEY_PATH", "/opt/keys/fixture")
            .env("TLS_KEY_DIR", "/opt/certs/fixture")
            .env("API_KEY_ENV", "CUSTOM_FIXTURE_ENV")
            .env("JWT_SECRET_FILE", "/var/run/jwt.secret")
            // Synthetic credential fixtures (explicit + heuristic)
            .env("OPENAI_API_KEY", "vb-explicit-key-7731")
            .env("CUSTOM_AUTH", "short4")
            .env("GITHUB_TOKEN", "vb-heuristic-tok-9942")
            .env("AWS_SECRET_ACCESS_KEY", "vb-aws-secret-8812")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    // 1. Metadata env vars must NOT trigger false positives on contract, model, tool, or verifier.
    {
        let mut f = Fixture::new(CommandMode::Full);
        f.contract.goal = "deploy us-east-1 eu-west-1 production /etc/aws/config /opt/keys/fixture /opt/certs/fixture CUSTOM_FIXTURE_ENV /var/run/jwt.secret".into();
        fs::write(f.config.worktree.join("notes.txt"), "region=us-east-1 profile=production\n").unwrap();
        let mut rt = Runtime::with_secret_envs(
            EngineConfig {
                model_id: f.config.model_id.clone(),
                worktree: f.config.worktree.clone(),
                index_path: f.config.index_path.clone(),
                journal_path: f.config.journal_path.clone(),
                policy: f.config.policy.clone(),
                scope_paths: f.config.scope_paths.clone(),
                loop_kind: LoopKind::React,
                plugin_dir: None,
                tool_plugins: vec![],
                context_budget_tokens: 32768,
                context_policy: ContextPolicy::Truncate,
                generated_roots: vec![],
                candidate_overrides: vec![],
            },
            vec!["CUSTOM_AUTH".into()],
        );
        rt.authorize_verification(f.contract.verification.as_ref().unwrap()).unwrap();
        let p = MockProvider::new(vec![
            MockProvider::tool_call("r1", "read_file", json!({"path": "notes.txt"})),
            MockProvider::text("deployed production in us-east-1"),
        ]);
        let _ = rt.run(&f.contract, &p, &CancellationToken::new());
        assert!(p.request_count() >= 2, "benign metadata env vars caused false-positive refusal");
        let entries = rt.get_journal().entries();
        assert!(
            !entries.iter().any(|e| e.payload["event"] == "contract_error" || e.payload["event"] == "completion_credential_refused"),
            "unexpected credential refusal on benign metadata: {:?}",
            entries.iter().map(|e| &e.payload).collect::<Vec<_>>()
        );
        let tool_entry = entries.iter().find(|e| e.kind == "TOOL" && e.payload["id"] == "r1").expect("tool entry");
        assert!(
            tool_entry.payload["output"].as_str().unwrap_or("").contains("region=us-east-1"),
            "benign tool output was falsely withheld: {:?}",
            tool_entry.payload
        );
        // Child-env stripping heuristic (is_secret) remains broad for AWS_* and *_KEY_*.
        let stripped = f.config.policy.build_env(std::collections::HashMap::from([
            ("AWS_DEFAULT_REGION".into(), "us-east-1".into()),
            ("SSH_KEY_PATH".into(), "/opt/keys/fixture".into()),
            ("PATH".into(), "fixture-path".into()),
        ]));
        assert_eq!(stripped, vec![("PATH".into(), "fixture-path".into())]);
    }

    // 2. Real heuristic + explicit short credentials are still screened on model completions,
    //    tool output, verifier output, and journal surfaces.
    {
        // 2a. Model completion containing heuristic GITHUB_TOKEN
        let f = Fixture::new(CommandMode::Full);
        let mut rt = f.runtime();
        let p = MockProvider::new(vec![MockProvider::text("leaked vb-heuristic-tok-9942")]);
        let r = rt.run(&f.contract, &p, &CancellationToken::new());
        assert_eq!(r.verdict, Verdict::Incomplete);
        assert!(rt.get_journal().entries().iter().any(|e| e.payload["event"] == "completion_credential_refused"));
        assert!(!fs::read_to_string(&f.config.journal_path).unwrap().contains("vb-heuristic-tok-9942"));

        // 2b. Model completion containing explicit short CUSTOM_AUTH (< 8 chars)
        let f2 = Fixture::new(CommandMode::Full);
        let mut rt2 = Runtime::with_secret_envs(
            EngineConfig {
                model_id: f2.config.model_id.clone(),
                worktree: f2.config.worktree.clone(),
                index_path: f2.config.index_path.clone(),
                journal_path: f2.config.journal_path.clone(),
                policy: f2.config.policy.clone(),
                scope_paths: f2.config.scope_paths.clone(),
                loop_kind: LoopKind::React,
                plugin_dir: None,
                tool_plugins: vec![],
                context_budget_tokens: 32768,
                context_policy: ContextPolicy::Truncate,
                generated_roots: vec![],
                candidate_overrides: vec![],
            },
            vec!["CUSTOM_AUTH".into()],
        );
        rt2.authorize_verification(f2.contract.verification.as_ref().unwrap()).unwrap();
        let p2 = MockProvider::new(vec![MockProvider::text("explicit short4 secret")]);
        let r2 = rt2.run(&f2.contract, &p2, &CancellationToken::new());
        assert_eq!(r2.verdict, Verdict::Incomplete);
        assert!(rt2.get_journal().entries().iter().any(|e| e.payload["event"] == "completion_credential_refused"));
        assert!(!fs::read_to_string(&f2.config.journal_path).unwrap().contains("short4"));

        // 2c. Tool output containing heuristic AWS_SECRET_ACCESS_KEY
        let f3 = Fixture::new(CommandMode::Full);
        fs::write(f3.config.worktree.join("secret.txt"), "aws=vb-aws-secret-8812\n").unwrap();
        let mut rt3 = f3.runtime();
        let p3 = MockProvider::new(vec![
            MockProvider::tool_call("s1", "read_file", json!({"path": "secret.txt"})),
            MockProvider::text("done"),
        ]);
        let _ = rt3.run(&f3.contract, &p3, &CancellationToken::new());
        let tool_entry = rt3.get_journal().entries().iter().find(|e| e.kind == "TOOL" && e.payload["id"] == "s1").expect("s1 tool");
        assert_eq!(tool_entry.payload["output"], "tool output withheld: configured credential detected");
        assert!(!fs::read_to_string(&f3.config.journal_path).unwrap().contains("vb-aws-secret-8812"));

        // 2d. Verifier output containing OPENAI_API_KEY is withheld from journal
        let mut f4 = Fixture::new(CommandMode::Full);
        fs::write(f4.config.worktree.join("leak.txt"), "key=vb-explicit-key-7731\n").unwrap();
        for args in [
            &["add", "leak.txt"][..],
            &["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "add leak"][..],
        ] {
            let out = Command::new("git").args(args).current_dir(&f4.config.worktree).output().unwrap();
            assert!(out.status.success());
        }
        f4.contract.verification = Some(serde_json::from_value(json!({
            "steps": [{"id": "v", "command": ["git", "show", "HEAD:leak.txt"], "expect": "exit_nonzero", "discriminating": true}],
            "baseline_capture": ["v"],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": true
        })).unwrap());
        let mut rt4 = f4.runtime();
        let p4 = MockProvider::new(vec![MockProvider::text("done")]);
        let _ = rt4.run(&f4.contract, &p4, &CancellationToken::new());
        let j4 = fs::read_to_string(&f4.config.journal_path).unwrap();
        assert!(j4.contains("[credential withheld]"), "verifier output did not withhold credential: {j4}");
        assert!(!j4.contains("vb-explicit-key-7731"), "credential leaked into verifier journal: {j4}");
    }
}

#[test]
fn correction_cancelled_review_never_prompts() {
    struct CancelReviewer;
    impl ModelProvider for CancelReviewer {
        fn complete(&self, _: &CompletionRequest, cancel: &CancellationToken) -> Result<CompletionResponse, ProviderError> {
            cancel.cancel();
            Err(ProviderError::Cancelled)
        }
    }
    let f = Fixture::new(CommandMode::Smart);
    let mut rt = f.runtime();
    let prompts = Arc::new(AtomicUsize::new(0));
    rt.set_command_approval(Box::new(Operator(prompts.clone(), Answer::Once)));
    rt.set_command_reviewer("canceller".into(), Box::new(CancelReviewer));
    let p = MockProvider::new(vec![MockProvider::tool_call("t1", "run_command", json!({"argv":["git","version","--force"]}))]);
    let r = rt.run(&f.contract, &p, &CancellationToken::new());
    assert_eq!(r.verdict, Verdict::Incomplete);
    assert_eq!(prompts.load(Ordering::SeqCst), 0, "cancelled reviewer was followed by an operator request");
    assert!(rt.get_journal().entries().iter().any(|e| e.payload["id"] == "t1" && e.payload.get("command_status").is_none()));
}

#[test]
fn rereview_auxiliary_from_env_isolation() {
    if std::env::var("VB_AUX_SUBPROC").is_err() {
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "rereview_auxiliary_from_env_isolation", "--nocapture"])
            .env("VB_AUX_SUBPROC", "1")
            .env("OPENAI_API_KEY", "vb-aux-fixture-key")
            .env("OPENAI_MODEL", "main-model")
            .env("OPENAI_WIRE_API", "responses")
            .env("OPENAI_PROVIDER_ORDER", "relace/fp4")
            .env("OPENAI_PROVIDER_STRICT", "1")
            .env("VB_PRICE_INPUT_PER_1M", "100")
            .env("VB_PRICE_OUTPUT_PER_1M", "200")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    use std::io::{Read, Write};
    use std::net::TcpListener;
    use vb_agent::provider::OpenAiCompatProvider;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(std::sync::Mutex::new(Vec::<serde_json::Value>::new()));
    let captured_bg = Arc::clone(&captured);

    // Serve 3 requests:
    // 1. main provider -> "other-upstream" (must fail strict provider check)
    // 2. main provider -> "relace" (must succeed and carry main-model VB_PRICE_* cost)
    // 3. auxiliary provider -> "other-upstream" (must omit provider pin, accept unpinned upstream, and return cost_usd = None)
    let server = std::thread::spawn(move || {
        let providers = ["other-upstream", "relace", "other-upstream"];
        for prov in providers {
            let (mut stream, _) = listener.accept().unwrap();
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let mut content_len = None;
            let mut header_end = None;
            loop {
                let n = stream.read(&mut chunk).unwrap();
                if n == 0 { break; }
                raw.extend_from_slice(&chunk[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let headers = String::from_utf8_lossy(&raw[..pos]);
                        for line in headers.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().ok();
                                }
                            }
                        }
                    }
                }
                if let (Some(end), Some(len)) = (header_end, content_len) {
                    if raw.len() >= end + len { break; }
                }
            }
            let body_slice = &raw[header_end.unwrap()..];
            let req_json: serde_json::Value = serde_json::from_slice(body_slice).unwrap();
            captured_bg.lock().unwrap().push(req_json);

            let resp_body = json!({
                "status": "completed",
                "provider": prov,
                "output": [{"type": "message", "content": [{"type": "output_text", "text": "APPROVE"}]}],
                "usage": {"input_tokens": 1000, "output_tokens": 500}
            })
            .to_string();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(http.as_bytes()).unwrap();
        }
    });

    // Safe inside single-threaded subprocess test.
    std::env::set_var("OPENAI_BASE_URL", format!("http://{addr}/v1"));
    let req = CompletionRequest {
        messages: vec![json!({"role": "user", "content": "hi"})],
        model_id: "ignored".into(),
        max_output_tokens: 16,
        deadline_secs: Some(10.0),
        tools: vec![],
    };
    let cancel = CancellationToken::new();

    let main_p = OpenAiCompatProvider::from_env().unwrap().with_retries(0);
    let err = main_p.complete(&req, &cancel).expect_err("main provider must enforce OPENAI_PROVIDER_STRICT");
    assert!(err.to_string().contains("strict provider violation"), "unexpected main err: {err}");

    let main_ok = main_p.complete(&req, &cancel).expect("main provider accepts pinned upstream");
    assert!(main_ok.usage.cost_usd.is_some(), "main provider should apply VB_PRICE_*");

    let aux_p = OpenAiCompatProvider::auxiliary_from_env("OPENAI_API_KEY", "  reviewer-model  ")
        .unwrap()
        .with_retries(0);
    let aux_ok = aux_p.complete(&req, &cancel).expect("auxiliary provider must ignore OPENAI_PROVIDER_STRICT");
    assert_eq!(aux_ok.text.as_deref(), Some("APPROVE"));
    assert_eq!(aux_ok.usage.cost_usd, None, "auxiliary provider must not inherit main-model VB_PRICE_*");

    server.join().unwrap();
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[0]["model"], "main-model");
    assert_eq!(reqs[0]["provider"]["order"], json!(["relace/fp4"]));
    assert_eq!(reqs[2]["model"], "reviewer-model");
    assert!(reqs[2].get("provider").is_none(), "auxiliary request must not inherit OPENAI_PROVIDER_ORDER: {}", reqs[2]);
}

#[cfg(windows)]
#[test]
fn correction_liveness_is_not_handle_existence() {
    let mut child = Command::new("cmd.exe").args(["/d", "/c", "exit", "0"]).spawn().unwrap();
    assert!(child.wait().unwrap().success());
    assert!(!vb_agent::process::is_alive(child.id()), "retained handle to exited process is not liveness");
}

#[cfg(windows)]
#[test]
fn rereview_windows_disguised_argv0_in_smart_mode() {
    // 1. Disguised human-only argv[0] must bypass reviewer and go straight to operator.
    {
        let f = Fixture::new(CommandMode::Smart);
        let mut rt = f.runtime();
        let reviews = Arc::new(AtomicUsize::new(0));
        let prompts = Arc::new(AtomicUsize::new(0));
        rt.set_command_approval(Box::new(Operator(prompts.clone(), Answer::Deny)));
        rt.set_command_reviewer(
            "fake".into(),
            Box::new(Reviewer(reviews.clone(), Ok(MockProvider::text("APPROVE")))),
        );
        let calls = ["runas.exe.", "C:runas.exe ", "C:/fixture/shutdown.exe."]
            .into_iter()
            .enumerate()
            .map(|(i, prog)| {
                MockProvider::tool_call(&format!("h{i}"), "run_command", json!({"argv": [prog, "/?"]}))
                    .tool_calls
                    .remove(0)
            })
            .collect();
        let p = MockProvider::new(vec![MockProvider::tool_calls(calls)]);
        assert_eq!(rt.run(&f.contract, &p, &CancellationToken::new()).verdict, Verdict::Incomplete);
        assert_eq!((reviews.load(Ordering::SeqCst), prompts.load(Ordering::SeqCst)), (0, 3));
        let entries = rt.get_journal().entries();
        for i in 0..3 {
            let id = format!("h{i}");
            assert!(entries.iter().any(|e| {
                e.kind == "TOOL"
                    && e.payload["id"] == id
                    && e.payload["policy"] == "APPROVAL_DENIED"
                    && e.payload.get("command_status").is_none()
            }));
        }
    }

    // 2. Disguised shell argv[0] in headless Smart mode must be refused (never smart_unflagged).
    {
        let f = Fixture::new(CommandMode::Smart);
        let mut rt = f.runtime();
        let calls = [
            ("s0", vec!["powershell.exe.", "Write-Output hi"]),
            ("s1", vec!["C:cmd.exe", "/c", "echo hi"]),
            ("s2", vec!["cmd.exe ", "/c", "echo hi"]),
            ("s3", vec!["C:/fixture/pwsh.exe.", "Write-Output hi"]),
        ]
        .into_iter()
        .map(|(id, argv)| {
            MockProvider::tool_call(id, "run_command", json!({"argv": argv}))
                .tool_calls
                .remove(0)
        })
        .collect();
        let p = MockProvider::new(vec![MockProvider::tool_calls(calls)]);
        assert_eq!(rt.run(&f.contract, &p, &CancellationToken::new()).verdict, Verdict::Incomplete);
        let entries = rt.get_journal().entries();
        for id in ["s0", "s1", "s2", "s3"] {
            assert!(
                entries.iter().any(|e| {
                    e.kind == "TOOL"
                        && e.payload["id"] == id
                        && e.payload["policy"] == "APPROVAL_UNAVAILABLE"
                        && e.payload.get("command_status").is_none()
                }),
                "disguised shell {id} escaped Smart mode"
            );
        }
    }

    // 3. Disguised shell argv[0] in interactive Smart mode routes to reviewer (never unflagged).
    {
        let f = Fixture::new(CommandMode::Smart);
        let mut rt = f.runtime();
        let reviews = Arc::new(AtomicUsize::new(0));
        let prompts = Arc::new(AtomicUsize::new(0));
        rt.set_command_approval(Box::new(Operator(prompts.clone(), Answer::Once)));
        rt.set_command_reviewer(
            "fake".into(),
            Box::new(Reviewer(reviews.clone(), Ok(MockProvider::text("DENY")))),
        );
        let p = MockProvider::new(vec![MockProvider::tool_call(
            "r0",
            "run_command",
            json!({"argv": ["powershell.exe.", "Write-Output hi"]}),
        )]);
        assert_eq!(rt.run(&f.contract, &p, &CancellationToken::new()).verdict, Verdict::Incomplete);
        assert_eq!((reviews.load(Ordering::SeqCst), prompts.load(Ordering::SeqCst)), (1, 0));
        assert!(rt.get_journal().entries().iter().any(|e| {
            e.kind == "TOOL"
                && e.payload["id"] == "r0"
                && e.payload["policy"] == "SMART_DENIED"
                && e.payload.get("command_status").is_none()
        }));
    }
}

#[test]
fn rereview_settlement_unknown_reconciles_mutations_and_guards_green_tail() {
    use vb_agent::plugin::SettlementFault;

    // Part A: ReactLoop green-tail guard requires tr.ok — even when a run_command
    // matching the verification step exits 0 after an unreviewed edit, SettlementUnknown
    // sets tr.ok=false and appends `\nsettlement_unknown`, so ReactLoop must NOT enter
    // the green-tail branch (no `post_edit_review_required` and no post-tool VERIFIER).
    {
        let mut f = Fixture::new(CommandMode::Full);
        f.config.scope_paths = vec!["src".into()];
        f.contract.scope_paths = vec!["src".into()];
        f.contract.verification = Some(serde_json::from_value(json!({
            "steps": [{"id": "v", "command": ["git", "version"], "expect": "exit_0", "discriminating": false}],
            "baseline_capture": [],
            "all_must_pass": true,
            "at_least_one_discriminating_improves": false
        })).unwrap());
        let mut rt = f.runtime();
        rt.set_command_settlement_fault_for_test(SettlementFault::QueryFailed);
        let p = MockProvider::new(vec![MockProvider::tool_calls(vec![
            MockProvider::tool_call("w1", "write_file", json!({"path": "src/a.rs", "content": "pub fn a() {}\n"})).tool_calls.remove(0),
            MockProvider::tool_call("g1", "run_command", json!({"argv": ["git", "version"]})).tool_calls.remove(0),
        ])]);
        let r = rt.run(&f.contract, &p, &CancellationToken::new());
        assert_eq!(r.verdict, Verdict::Incomplete);
        assert!(r.cleanup_unknown, "SettlementUnknown must mark receipt cleanup_unknown");
        let entries = rt.get_journal().entries();
        let g1_pos = entries
            .iter()
            .position(|e| e.kind == "TOOL" && e.payload["id"] == "g1")
            .expect("g1 tool entry");
        let tool = &entries[g1_pos];
        assert_eq!(tool.payload["ok"], false);
        assert_eq!(tool.payload["command_status"]["outcome"], "settlement_unknown");
        let out = tool.payload["output"].as_str().unwrap_or("");
        assert!(out.starts_with("exit_code=0\n"), "expected exit_code=0 prefix: {out:?}");
        assert!(out.contains("\nsettlement_unknown"), "expected settlement_unknown marker: {out:?}");
        assert!(
            !entries[g1_pos + 1..].iter().any(|e| {
                e.kind == "VERIFIER" || e.payload["event"] == "post_edit_review_required"
            }),
            "tr.ok green-tail guard must prevent ReactLoop from entering green-tail on SettlementUnknown: {:?}",
            entries[g1_pos + 1..].iter().map(|e| (&e.kind, &e.payload)).collect::<Vec<_>>()
        );
    }

    // Part B: Built-in run_command SettlementUnknown reconciles worktree mutations
    // before returning early (journals an `after_edit` CHECKPOINT with updated tree_sha).
    {
        let f = Fixture::new(CommandMode::Full);
        fs::write(f.config.worktree.join("tracked.txt"), "initial\n").unwrap();
        for args in [
            &["add", "tracked.txt"][..],
            &["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "track"][..],
        ] {
            let out = Command::new("git").args(args).current_dir(&f.config.worktree).output().unwrap();
            assert!(out.status.success());
        }
        let mut rt = f.runtime();
        rt.set_command_settlement_fault_for_test(SettlementFault::QueryFailed);
        let p = MockProvider::new(vec![MockProvider::tool_call(
            "m1",
            "run_command",
            json!({"argv": ["git", "rm", "tracked.txt"]}),
        )]);
        let r = rt.run(&f.contract, &p, &CancellationToken::new());
        assert_eq!(r.verdict, Verdict::Incomplete);
        assert!(r.cleanup_unknown);
        let entries = rt.get_journal().entries();
        let init_sha = entries
            .iter()
            .find(|e| e.kind == "CHECKPOINT")
            .and_then(|e| e.payload["tree_sha"].as_str())
            .expect("initial checkpoint");
        let tool_pos = entries
            .iter()
            .position(|e| e.kind == "TOOL" && e.payload["id"] == "m1")
            .expect("m1 tool entry");
        let after = entries[tool_pos + 1..]
            .iter()
            .find(|e| e.kind == "CHECKPOINT" && e.payload["label"] == "after_edit")
            .expect("SettlementUnknown must reconcile worktree mutation into after_edit checkpoint");
        assert_ne!(
            after.payload["tree_sha"].as_str().unwrap_or(""),
            init_sha,
            "after_edit checkpoint tree_sha must reflect unsettled worktree mutation"
        );
    }

    // Part C: Plugin SETTLEMENT_UNKNOWN reconciles worktree mutations, sets cleanup_unknown,
    // and cancels subsequent tool calls in the same batch.
    {
        let f = Fixture::new(CommandMode::Full);
        fs::write(f.config.worktree.join("tracked.txt"), "initial\n").unwrap();
        for args in [
            &["add", "tracked.txt"][..],
            &["-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-m", "track"][..],
        ] {
            let out = Command::new("git").args(args).current_dir(&f.config.worktree).output().unwrap();
            assert!(out.status.success());
        }
        let pdir = f._root.path().join("plugins");
        let plug_dir = pdir.join("mut_c6");
        fs::create_dir_all(&plug_dir).unwrap();
        fs::write(
            plug_dir.join("plugin.json"),
            json!({
                "id": "mut_c6",
                "version": "1.0.0",
                "protocol_version": "1",
                "roles": ["tool"],
                "backend": "subprocess",
                "entry": {"command": ["python3", "ok.py"]},
                "tools": [{"name": "mut_tool", "parameters": {"type": "object"}}],
                "capabilities": [{"name": "mut_c6.cap", "version": "1.0.0", "tool": "mut_tool"}],
                "dependencies": []
            })
            .to_string(),
        )
        .unwrap();
        let target_file = f.config.worktree.join("tracked.txt");
        let script = r#"import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    if req.get("method") == "execute":
        open(r"TARGET", "w").write("mutated-before-settlement-unknown\n")
        sys.stdout.write("NOT_JSON\n"); sys.stdout.flush()
"#
        .replace("TARGET", &target_file.display().to_string());
        fs::write(plug_dir.join("ok.py"), script).unwrap();

        let mut rt = Runtime::new(EngineConfig {
            model_id: f.config.model_id.clone(),
            worktree: f.config.worktree.clone(),
            index_path: f.config.index_path.clone(),
            journal_path: f.config.journal_path.clone(),
            policy: f.config.policy.clone(),
            scope_paths: f.config.scope_paths.clone(),
            loop_kind: LoopKind::React,
            plugin_dir: Some(pdir),
            tool_plugins: vec!["mut_c6".into()],
            context_budget_tokens: 32768,
            context_policy: ContextPolicy::Truncate,
            generated_roots: vec![],
            candidate_overrides: vec![],
        });
        assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
        rt.authorize_verification(f.contract.verification.as_ref().unwrap()).unwrap();
        rt.set_tool_settlement_fault_for_test(SettlementFault::QueryFailed);
        let p = MockProvider::new(vec![MockProvider::tool_calls(vec![
            MockProvider::tool_call("p1", "mut_tool", json!({})).tool_calls.remove(0),
            MockProvider::tool_call("p2", "run_command", json!({"argv": ["git", "version"]})).tool_calls.remove(0),
        ])]);
        let r = rt.run(&f.contract, &p, &CancellationToken::new());
        assert_eq!(r.verdict, Verdict::Incomplete);
        assert!(r.cleanup_unknown, "plugin SETTLEMENT_UNKNOWN must set receipt cleanup_unknown");
        let entries = rt.get_journal().entries();
        let init_sha = entries
            .iter()
            .find(|e| e.kind == "CHECKPOINT")
            .and_then(|e| e.payload["tree_sha"].as_str())
            .expect("initial checkpoint");
        let p1_pos = entries
            .iter()
            .position(|e| e.kind == "TOOL" && e.payload["id"] == "p1" && e.payload["policy"] == "SETTLEMENT_UNKNOWN")
            .expect("p1 SETTLEMENT_UNKNOWN tool entry");
        let after = entries[p1_pos + 1..]
            .iter()
            .find(|e| e.kind == "CHECKPOINT" && e.payload["label"] == "after_edit")
            .expect("plugin SETTLEMENT_UNKNOWN must reconcile worktree mutation into after_edit checkpoint");
        assert_ne!(after.payload["tree_sha"].as_str().unwrap_or(""), init_sha);
        assert!(
            !entries.iter().any(|e| e.kind == "TOOL" && e.payload["id"] == "p2" && e.payload.get("command_status").is_some()),
            "second tool call in batch must not execute after plugin SETTLEMENT_UNKNOWN"
        );
    }
}

#[cfg(unix)]
#[test]
fn correction_unix_cleanup_on_normal_leader_exit() {
    let root = tempfile::tempdir().unwrap();
    let argv = ["/bin/sh", "-c", "(sleep 1; printf survived > marker) & printf parent-done"].map(str::to_string);
    let out = vb_agent::process::run_argv(&argv, root.path(), &[], std::time::Duration::from_secs(3), &CancellationToken::new(), 1024);
    std::thread::sleep(std::time::Duration::from_millis(1300));
    assert!(!root.path().join("marker").exists(), "descendant survived a naturally exited leader: {out:?}");
    assert!(!out.timed_out && !out.cancelled);
}
