//! Request-history behavioral equivalence: native ReAct vs plugin counterpart.
//!
//! The existing golden test (`external_react_loop_matches_builtin_journal`)
//! compares only filtered journal event kinds. These tests compare the
//! complete provider-bound record: every `CompletionRequest` (messages in
//! order, model, max tokens, tools), tool-result sequence and outputs,
//! ordering, and completion (verdict + budget + diff). No live provider is
//! contacted; both runs use the same scripted `MockProvider`.
//!
//! Normalization: tool outputs are compared after replacing the run's own
//! worktree path with a placeholder. `run_command` cargo output embeds the
//! absolute worktree path; two runs have different tempdirs by
//! construction. Everything else is compared exactly.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::loops::LoopKind;
use vb_agent::policy::default_policy;
use vb_agent::provider::MockProvider;
use vb_agent::runtime::{Engine, EngineConfig};
use vb_agent::types::{
    Budget, CancellationToken, CompletionResponse, TaskContract, ToolCall, Usage, Verdict,
    VerificationPlan, VerificationStep,
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
static NEXT_THREAD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Stable per-thread package name: reused across sequential paired runs on
    /// the same test thread (preserving identical `Cargo.toml` and Git tree
    /// hashes) while keeping concurrently running test threads isolated inside
    /// a helper-injected shared `CARGO_TARGET_DIR`.
    static THREAD_PKG: String = {
        let tid = NEXT_THREAD.fetch_add(1, Ordering::SeqCst);
        format!("fixture_re_{}_{}", std::process::id(), tid)
    };
}

const BROKEN: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(crate::add(1, 2), 3); }\n}\n";
const PATCH: &str = "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n pub fn add(a: i32, b: i32) -> i32 {\n-    0\n+    a + b\n }\n";
const FIXED: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(crate::add(1, 2), 3); }\n}\n";

fn write(p: &Path, c: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, c).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
    assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
}

fn make_repo_with_pkg() -> (TempDir, String) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    // Per-thread stable crate name: identical across paired native/plugin runs
    // on the same thread (preserving exact Git tree identity), while distinct
    // across concurrently executing test threads sharing CARGO_TARGET_DIR.
    let pkg = THREAD_PKG.with(|p| p.clone());
    write(
        &root.join("Cargo.toml"),
        &format!("[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n", pkg),
    );
    write(&root.join("src/lib.rs"), BROKEN);
    write(&root.join(".gitignore"), "/target\n");
    git(root, &["init"]);
    git(root, &["config", "core.autocrlf", "false"]);
    git(root, &["config", "user.email", "t@t.t"]);
    git(root, &["config", "user.name", "t"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", "init"]);
    (d, pkg)
}

fn make_repo() -> TempDir {
    make_repo_with_pkg().0
}

fn temp_index(tag: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("vbag-reqeq-{}-{}-{}.tmp", tag, std::process::id(), n))
}

fn contract(max_steps: usize) -> TaskContract {
    let step = VerificationStep {
        id: "tests".into(),
        command: vec!["cargo".into(), "test".into()],
        expect: "exit_0".into(),
        discriminating: true,
    };
    TaskContract {
        task_id: "req-eq".into(),
        goal: "fix add".into(),
        scope_paths: vec!["src/lib.rs".into()],
        test_command: vec!["cargo".into(), "test".into()],
        verification: Some(VerificationPlan {
            baseline_capture: vec!["tests".into()],
            steps: vec![step],
            all_must_pass: true,
            at_least_one_discriminating_improves: true,
        }),
        max_budget: Budget {
            max_steps,
            max_wall_seconds: 120.0,
            max_tool_seconds: 120.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn plugins_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

struct RunOut {
    receipt: vb_agent::types::Receipt,
    requests: Vec<Value>,
    tools: Vec<Value>,
    restarted: bool,
    worktree: PathBuf,
    pkg: String,
}

fn run(kind: LoopKind, script: Vec<CompletionResponse>, max_steps: usize) -> RunOut {
    let (repo, pkg) = make_repo_with_pkg();
    let worktree = repo.path().to_path_buf();
    let c = contract(max_steps);
    let journal = worktree.join("journal.jsonl");
    let plugin_dir = match &kind {
        LoopKind::Plugin(_) => Some(plugins_root()),
        _ => None,
    };
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: worktree.clone(),
        index_path: temp_index("eq"),
        journal_path: journal,
        policy: default_policy(),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: kind,
        plugin_dir,
        tool_plugins: vec![],
    };
    let mut engine = Engine::new(cfg);
    let provider = MockProvider::new(script);
    let receipt = engine.run(&c, &provider, &CancellationToken::new());
    let requests = provider
        .requests
        .lock()
        .unwrap()
        .iter()
        .map(|r| serde_json::to_value(r).unwrap())
        .collect();
    let jtext = fs::read_to_string(worktree.join("journal.jsonl")).unwrap_or_default();
    let mut restarted = false;
    let tools = jtext
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .inspect(|e| restarted |= e["kind"] == "CHECKPOINT" && e["payload"]["label"] == "restart")
        .filter(|v| v.get("kind").and_then(|k| k.as_str()) == Some("TOOL"))
        .map(|v| v.get("payload").cloned().unwrap_or(Value::Null))
        .collect();
    std::mem::forget(repo);
    RunOut { receipt, requests, tools, restarted, worktree, pkg }
}

fn norm(s: &str, wt: &Path, pkg: &str) -> String {
    let s = s.replace(&wt.to_string_lossy().to_string(), "<WT>")
        .replace(&wt.to_string_lossy().replace('\\', "/"), "<WT>")
        .replace(pkg, "<PKG>");
    // Cargo embeds a per-package metadata hash in `<PKG>-<hex>.exe`.
    let mut s_pkg = String::with_capacity(s.len());
    let mut rest_pkg = s.as_str();
    while let Some(p) = rest_pkg.find("<PKG>-") {
        s_pkg.push_str(&rest_pkg[..p + 6]);
        let after = &rest_pkg[p + 6..];
        let hex_len: usize = after.chars().take_while(|c| c.is_ascii_hexdigit()).count();
        if hex_len >= 8 {
            s_pkg.push_str("<HASH>");
            rest_pkg = &after[hex_len..];
        } else {
            rest_pkg = after;
        }
    }
    let s = if s_pkg.is_empty() {
        s
    } else {
        s_pkg.push_str(rest_pkg);
        s_pkg
    };
    // cargo duration_ms and transient build-dir file-lock notices are parallel
    // scheduling/wall-time nondeterminism, not behavior.
    let mut out = String::with_capacity(s.len());
    for line in s.split_inclusive('\n') {
        if line.trim_start().starts_with("Blocking waiting for file lock on ") {
            continue;
        }
        if let Some(pos) = line.find("duration_ms=") {
            out.push_str(&line[..pos + 12]);
            let rest = &line[pos + 12..];
            let digits: usize = rest.chars().take_while(|c| c.is_ascii_digit()).count();
            out.push_str("<D>");
            out.push_str(&rest[digits..]);
        } else {
            out.push_str(line);
        }
    }
    // Per-stream byte counters (PA-2 Phase 2) count raw drained bytes;
    // stderr embeds route-specific worktree paths (normalized to <WT>
    // above), so the counts legitimately differ between routes while
    // the counter lines themselves must be present on both.
    let mut out3 = String::new();
    let mut rest3 = out.as_str();
    loop {
        let next = ["stdout_bytes_seen=", "stderr_bytes_seen="]
            .iter()
            .filter_map(|k| rest3.find(k).map(|p| (p, *k)))
            .min_by_key(|(p, _)| *p);
        let Some((p, key)) = next else { break };
        out3.push_str(&rest3[..p + key.len()]);
        let after = &rest3[p + key.len()..];
        let digits: usize = after.chars().take_while(|c| c.is_ascii_digit()).count();
        out3.push_str("<N>");
        rest3 = &after[digits..];
        if digits == 0 { break; }
    }
    if !out3.is_empty() {
        out3.push_str(rest3);
        out = out3;
    }
    // cargo compile wall-time float in "target(s) in 0.27s" is nondeterministic.
    let mut out2 = String::new();
    let mut rest2 = out.as_str();
    while let Some(p) = rest2.find("target(s) in ") {
        out2.push_str(&rest2[..p]);
        let after = &rest2[p + "target(s) in ".len()..];
        let end = after.find('s').unwrap_or(0);
        out2.push_str("target(s) in <T>s");
        rest2 = &after[end + 1..];
    }
    if !out2.is_empty() {
        out2.push_str(rest2);
        out = out2;
    }
    // libtest per-binary wall time in "test result: ... finished in 0.02s" is
    // scheduling noise: the two paired runs execute the same fixture twice, so
    // the float can never be expected to match. Only a numeric timing token is
    // replaced; surrounding text is kept.
    let mut out4 = String::new();
    let mut rest4 = out.as_str();
    while let Some(p) = rest4.find("finished in ") {
        out4.push_str(&rest4[..p + "finished in ".len()]);
        let after = &rest4[p + "finished in ".len()..];
        let num: usize = after
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .count();
        if num > 0 && after[num..].starts_with('s') {
            out4.push_str("<T>s");
            rest4 = &after[num + 1..];
        } else {
            rest4 = after;
        }
    }
    out4.push_str(rest4);
    out = out4;
    // panic thread ids are per-run nondeterministic.
    let mut res = String::new();
    let mut rest = out.as_str();
    while let Some(p) = rest.find("thread 'tests::add_works' (") {
        res.push_str(&rest[..p]);
        let after = &rest[p + "thread 'tests::add_works' (".len()..];
        let digits: usize = after.chars().take_while(|c| c.is_ascii_digit()).count();
        res.push_str("thread 'tests::add_works' (<T>)");
        res.push_str(&after[digits..]);
        rest = &after[digits..];
        if digits == 0 { break; }
    }
    if res.is_empty() { out } else { res }
}

/// Assert complete provider-bound equivalence between native and plugin runs.
fn assert_equivalent(a: &RunOut, b: &RunOut, label: &str) -> Vec<Value> {
    assert_eq!(a.requests.len(), b.requests.len(), "{label}: provider request count native vs plugin");
    for (i, (ra, rb)) in a.requests.iter().zip(b.requests.iter()).enumerate() {
        assert_eq!(ra.get("messages"), rb.get("messages"), "{label} req {i}: messages must be identical");
        assert_eq!(ra.get("model_id"), rb.get("model_id"), "{label} req {i}: model");
        assert_eq!(ra.get("max_output_tokens"), rb.get("max_output_tokens"), "{label} req {i}: max_output_tokens");
        assert_eq!(ra.get("tools"), rb.get("tools"), "{label} req {i}: tools");
    }
    assert_eq!(a.tools.len(), b.tools.len(), "{label}: tool-result count");
    let mut outs_a = Vec::new();
    let mut outs_b = Vec::new();
    for (i, (ta, tb)) in a.tools.iter().zip(b.tools.iter()).enumerate() {
        for key in ["id", "name", "ok", "truncated", "coverage_complete", "policy"] {
            assert_eq!(ta.get(key), tb.get(key), "{label} tool {i}: {key}");
        }
        let oa = norm(ta.get("output").and_then(|v| v.as_str()).unwrap_or(""), &a.worktree, &a.pkg);
        let ob = norm(tb.get("output").and_then(|v| v.as_str()).unwrap_or(""), &b.worktree, &b.pkg);
        outs_a.push(oa);
        outs_b.push(ob);
    }
    assert_eq!(outs_a, outs_b, "{label}: normalized tool outputs");
    assert_eq!(a.receipt.verdict, b.receipt.verdict, "{label}: verdict");
    assert_eq!(a.receipt.used_budget.steps_used, b.receipt.used_budget.steps_used, "{label}: steps_used");
    assert_eq!(a.receipt.used_budget.output_tokens, b.receipt.used_budget.output_tokens, "{label}: output_tokens");
    assert_eq!(a.receipt.diff_sha, b.receipt.diff_sha, "{label}: diff_sha");
    a.requests.clone()
}

fn reasoning_script() -> Vec<CompletionResponse> {
    let first = CompletionResponse {
        text: None,
        tool_calls: vec![ToolCall { extra_content: None,
            id: "1".into(),
            name: "read_file".into(),
            args: json!({"path": "src/lib.rs"}),
            args_raw: "{\"path\":\"src/lib.rs\"}".into(),
        }],
        usage: Usage { prompt_tokens: 10, completion_tokens: 5, reasoning_tokens: Some(77), cached_tokens: None, cache_read_tokens: None, cache_write_tokens: None, estimated: false, cost_usd: None, cost_origin: Some("unknown".into()) },
        reasoning: Some(json!("the phantom match blocks the default")),
        reasoning_key: Some("reasoning_content".into()),
        reasoning_content: None,
        reasoning_details: Some(json!([{"type": "reasoning.text", "id": "rs_9"}])),
        codex_reasoning_items: None,
        responses_output: None,
        finish_reason: Some("tool_calls".into()),
        returned_model: Some("deepseek/deepseek-v4-flash".into()),
        provider_raw: Some(json!({"name": "GMICloud"})),
    };
    vec![
        first,
        MockProvider::tool_call("2", "apply_patch", json!({"path": "src/lib.rs", "patch": PATCH})),
        MockProvider::tool_call("3", "git_diff", json!({})),
        MockProvider::text("done"),
    ]
}

#[test]
fn reasoning_read_patch_diff_finish_histories_identical() {
    // Reasoning replay (native key + details + verbatim args_raw),
    // ordered tool execution, delivered-diff acknowledgement (Q1),
    // and tool-free completion — complete provider-bound comparison.
    let a = run(LoopKind::React, reasoning_script(), 8);
    let b = run(LoopKind::Plugin("poc-react-loop".into()), reasoning_script(), 8);
    let reqs = assert_equivalent(&a, &b, "reasoning");
    assert_eq!(reqs.len(), 4);
    assert_eq!(a.receipt.verdict, Verdict::Complete);
    assert_eq!(a.receipt.used_budget.steps_used, 4);
    // Second request replays the first assistant turn losslessly on both.
    let msgs = reqs[1].get("messages").and_then(|m| m.as_array()).cloned().unwrap_or_default();
    let asst = msgs.iter().find(|m| m.get("role").and_then(|r| r.as_str()) == Some("assistant")).expect("assistant replay");
    assert_eq!(asst["reasoning_content"], json!("the phantom match blocks the default"));
    assert_eq!(asst["reasoning_details"], json!([{"type": "reasoning.text", "id": "rs_9"}]));
    let tcs = asst["tool_calls"].as_array().expect("tool_calls");
    assert_eq!(tcs[0]["function"]["arguments"], "{\"path\":\"src/lib.rs\"}");
    // Fourth request carries the delivered+acked diff tool message (Q1).
    let last = reqs[3].get("messages").and_then(|m| m.as_array()).cloned().unwrap_or_default();
    assert!(last.iter().any(|m| m.get("role").and_then(|r| r.as_str()) == Some("tool") && m.get("tool_call_id").and_then(|v| v.as_str()) == Some("3")), "acked diff must reach the model before completion");
}

#[test]
fn green_tail_histories_identical_without_final_model_call() {
    // write + diff + green run_command completes host-side on both paths
    // with the same three provider calls and identical sent histories.
    let script = || -> Vec<CompletionResponse> {
        vec![
            MockProvider::tool_call("1", "write_file", json!({"path": "src/lib.rs", "content": FIXED})),
            MockProvider::tool_call("2", "git_diff", json!({})),
            MockProvider::tool_call("3", "run_command", json!({"argv": ["cargo", "test"]})),
            MockProvider::text("fixed"),
        ]
    };
    let a = run(LoopKind::React, script(), 8);
    let b = run(LoopKind::Plugin("poc-react-loop".into()), script(), 8);
    let reqs = assert_equivalent(&a, &b, "green-tail");
    assert_eq!(reqs.len(), 3, "green tail must complete without a fourth provider call");
    assert_eq!(a.receipt.verdict, Verdict::Complete);
}

#[test]
fn multi_tool_batch_ordering_identical() {
    // One turn with two tool calls executes in batch order on both paths;
    // the next provider request carries both tool replies in that order.
    let script = || -> Vec<CompletionResponse> {
        vec![
            MockProvider::tool_calls(vec![
                ToolCall { extra_content: None, id: "1".into(), name: "read_file".into(), args: json!({"path": "src/lib.rs"}), args_raw: String::new() },
                ToolCall { extra_content: None, id: "2".into(), name: "git_status".into(), args: json!({}), args_raw: String::new() },
            ]),
            MockProvider::text("done"),
        ]
    };
    let a = run(LoopKind::React, script(), 2);
    let b = run(LoopKind::Plugin("poc-react-loop".into()), script(), 2);
    let reqs = assert_equivalent(&a, &b, "batch");
    assert_eq!(reqs.len(), 2);
    assert_eq!(a.receipt.verdict, Verdict::Incomplete);
    let second = reqs[1].get("messages").and_then(|m| m.as_array()).cloned().unwrap_or_default();
    let tool_ids: Vec<&str> = second
        .iter()
        .filter(|m| m.get("role").and_then(|r| r.as_str()) == Some("tool"))
        .filter_map(|m| m.get("tool_call_id").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(tool_ids, vec!["1", "2"], "batch replies must follow batch order");
}

#[test]
fn late_verifier_feedback_in_next_request_identical() {
    // The second identical failure restarts the checkpoint, not the step
    // budget. Neither route may dispatch a third request after the restart.
    let script = || -> Vec<CompletionResponse> {
        vec![MockProvider::text("attempt one"), MockProvider::text("attempt two")]
    };
    let a = run(LoopKind::React, script(), 2);
    let b = run(LoopKind::Plugin("poc-react-loop".into()), script(), 2);
    for run in [&a, &b] {
        assert_eq!(run.requests.len(), 2);
        assert_eq!(run.receipt.used_budget.steps_used, 2);
        assert_eq!(run.receipt.verdict, Verdict::Incomplete);
        assert!(run.restarted, "a failed restore or early stop must not satisfy the two-request check");

        let second = run.requests[1]["messages"].as_array().unwrap();
        let feedback = second.last().unwrap();
        assert_eq!(feedback["role"], "user");
        let content = feedback["content"].as_str().unwrap();
        assert!(content.starts_with("[UNTRUSTED verifier output FAIL]"));
        assert!(content.contains("test tests::add_works ... FAILED"));
    }
    for i in 0..2 {
        let ma = a.requests[i].get("messages").cloned().unwrap_or(Value::Null);
        let mb = b.requests[i].get("messages").cloned().unwrap_or(Value::Null);
        assert_eq!(norm(&ma.to_string(), &a.worktree, &a.pkg), norm(&mb.to_string(), &b.worktree, &b.pkg), "req {i} normalized messages");
    }
}

#[test]
fn skills_reach_runtime_requests_without_becoming_review_evidence() {
    use vb_agent::prompt_context::{PreparedContext, PromptConfig};
    use vb_agent::ContextPolicy;

    for (kind, compactor, review_edit) in [
        (LoopKind::React, ContextPolicy::Truncate, true),
        (LoopKind::Plugin("poc-react-loop".into()), ContextPolicy::TraceFold, true),
        (LoopKind::React, ContextPolicy::TraceFold, false),
    ] {
        let repo = make_repo();
        let state = tempfile::tempdir().unwrap();
        let shared = state.path().join("shared");
        let pkg = shared.join("repair-add");
        let skill = "\u{feff}---\r\nname: repair-add\r\ndescription: HOW_TO_REPAIR\r\nallowed-tools: Bash\r\n---\r\nSKILL_PRIVATE_BODY: use references/recipe.md.\r\n";
        write(&pkg.join("SKILL.md"), skill);
        write(&pkg.join("references/recipe.md"), "COMPANION_BODY: replace zero with a + b.\n");
        // Same path spelling as the changed candidate, different authority.
        write(&pkg.join("src/lib.rs"), FIXED);
        write(&shared.join("escape.md"), "OUTSIDE_PACKAGE");
        write(&repo.path().join("AGENTS.md"), "BOUND_PROJECT_CONTEXT");
        let context = PreparedContext::prepare(
            &PromptConfig { skills_dir: Some(shared), project_instructions: true, ..Default::default() },
            state.path(), repo.path(), &[],
        ).unwrap();
        write(&repo.path().join("AGENTS.md"), "REPLACED_AFTER_BIND");
        let c = contract(if review_edit { 6 } else { 5 });
        let journal = state.path().join("journal.jsonl");
        let plugin_dir = matches!(kind, LoopKind::Plugin(_)).then(plugins_root);
        let mut engine = Engine::with_bound_context(EngineConfig {
            model_id: "mock".into(), worktree: repo.path().into(),
            index_path: state.path().join("index"), journal_path: journal.clone(),
            policy: default_policy(), scope_paths: c.scope_paths.clone(),
            context_budget_tokens: 8192, context_policy: compactor,
            generated_roots: vb_agent::runtime::default_generated_roots(), candidate_overrides: vec![],
            loop_kind: kind, plugin_dir, tool_plugins: vec![],
        }, vec![], None, context);

        let provider = MockProvider::new(vec![
            MockProvider::tool_call("s", "load_skill", json!({"name":"operator:repair-add"})),
            MockProvider::tool_call("r", "read_file", json!({"skill":"operator:repair-add", "path":"references/recipe.md"})),
            MockProvider::tool_call("w", "write_file", json!({"path":"src/lib.rs", "content":FIXED})),
            MockProvider::tool_call("x", "read_file", json!({"skill":"operator:repair-add", "path":"../escape.md"})),
            if review_edit { MockProvider::tool_call("d", "git_diff", json!({})) }
            else { MockProvider::tool_call("d", "read_file", json!({"skill":"operator:repair-add", "path":"src/lib.rs"})) },
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&c, &provider, &CancellationToken::new());
        let req = provider.requests.lock().unwrap();
        assert_eq!(req[0].messages.len(), 3);
        assert!(req[0].messages[2]["content"].as_str().unwrap().contains("[HOST BASELINE]"));
        let system = req[0].messages[0]["content"].as_str().unwrap();
        assert!(system.contains("allowlist") && system.contains("not filesystem-confined"), "{system}");
        let initial = req[0].messages[1]["content"].as_str().unwrap();
        assert!(initial.contains("HOW_TO_REPAIR") && initial.contains("BOUND_PROJECT_CONTEXT"));
        assert!(!initial.contains("SKILL_PRIVATE_BODY") && !initial.contains("REPLACED_AFTER_BIND"));
        assert!(req.iter().all(|r| r.messages[..2] == req[0].messages[..2]));
        let body = req[1].messages.iter().find(|m| m["tool_call_id"] == "s").unwrap();
        assert!(body["content"].as_str().unwrap().contains("SKILL_PRIVATE_BODY"));
        assert!(req[2].messages.iter().any(|m| m["tool_call_id"] == "r" && m["content"].as_str().unwrap().contains("COMPANION_BODY")));
        assert!(!req.iter().any(|r| r.messages.iter().any(|m| m.to_string().contains("OUTSIDE_PACKAGE"))));
        let entries: Vec<Value> = fs::read_to_string(&journal).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        let tool = |id: &str| &entries.iter().find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == id).unwrap()["payload"];
        assert_eq!(tool("s")["context_source"]["sha256"], vb_agent::types::sha256_hex(skill.as_bytes()));
        assert_eq!(tool("r")["coverage_complete"], false);
        assert_eq!(tool("x")["policy"], "SKILL_REFUSED");
        let delivery: Vec<_> = entries.iter().filter(|e| e["payload"]["event"] == "skill_delivered").collect();
        assert_eq!(delivery.len(), 1);
        assert_eq!(delivery[0]["payload"]["tool_call_id"], "s");
        assert_eq!(delivery[0]["payload"]["result_sha256"], vb_agent::types::hash_json(&body["content"]));
        if review_edit {
            assert_eq!(receipt.verdict, Verdict::Complete, "{}", fs::read_to_string(&journal).unwrap());
        } else {
            assert_eq!(tool("d")["coverage_complete"], false);
            assert_eq!(receipt.verdict, Verdict::Incomplete);
        }
    }
}

#[test]
fn qualified_skill_dispatch_never_substitutes_a_collision() {
    use vb_agent::prompt_context::{PreparedContext, PromptConfig};
    let repo = make_repo();
    let state = tempfile::tempdir().unwrap();
    let shared = state.path().join("skills");
    let project = repo.path().join(".agents/skills");
    for (root, dir, name, body) in [
        (&shared, "demo", "demo", "OPERATOR_DEMO_BODY"),
        (&project, "demo", "demo", "PROJECT_DEMO_BODY"),
        (&shared, "repair", "wrong-name", "INVALID_OPERATOR_BODY"),
        (&project, "repair", "repair", "PROJECT_REPAIR_BODY"),
    ] {
        write(&root.join(dir).join("SKILL.md"), &format!("---\nname: {name}\ndescription: Example\n---\n{body}\n"));
    }
    let context = PreparedContext::prepare(
        &PromptConfig { skills_dir: Some(shared), project_skills: true, ..Default::default() },
        state.path(), repo.path(), &[],
    ).unwrap();
    let task = contract(6);
    let mut engine = Engine::with_bound_context(EngineConfig {
        model_id: "mock".into(), worktree: repo.path().into(),
        index_path: state.path().join("index"), journal_path: state.path().join("journal.jsonl"),
        policy: default_policy(), scope_paths: task.scope_paths.clone(),
        context_budget_tokens: 8192, context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(), candidate_overrides: vec![],
        loop_kind: LoopKind::React, plugin_dir: None, tool_plugins: vec![],
    }, vec![], None, context);
    let ids = ["operator:demo", "project:demo", "operator:repair", "repair", "project:repair"];
    let mut script: Vec<_> = ids.iter().map(|id| MockProvider::tool_call(id, "load_skill", json!({"name":id}))).collect();
    script.push(MockProvider::text("done"));
    let provider = MockProvider::new(script);
    assert_eq!(engine.run(&task, &provider, &CancellationToken::new()).verdict, Verdict::Incomplete);
    let requests = provider.requests.lock().unwrap();
    for (index, expected) in ["OPERATOR_DEMO_BODY", "PROJECT_DEMO_BODY", "skill unavailable; no fallback",
        "use the exact qualified ID", "PROJECT_REPAIR_BODY"].iter().enumerate() {
        let reply = requests[index + 1].messages.iter().find(|m| m["tool_call_id"] == ids[index]).unwrap();
        let content = reply["content"].as_str().unwrap();
        assert!(content.contains(expected), "{content}");
        if matches!(index, 2 | 3) {
            assert!(!content.contains("_BODY"), "{content}");
        }
    }
}

#[test]
fn unconfigured_skill_routes_preserve_worktree_review_and_completion() {
    let run = run(LoopKind::React, vec![
        MockProvider::tool_call("w", "write_file", json!({"path":"src/lib.rs", "content":FIXED})),
        MockProvider::tool_call("r", "read_file", json!({"path":"src/lib.rs", "skill":"operator:not-configured"})),
        MockProvider::tool_call("s", "load_skill", json!({"name":"operator:not-configured"})),
        MockProvider::text("done"),
    ], 4);
    let read = run.tools.iter().find(|t| t["id"] == "r").unwrap();
    let load = run.tools.iter().find(|t| t["id"] == "s").unwrap();
    assert_eq!(read["coverage_complete"], true, "{read}");
    assert_eq!(load["output"], "TOOL_UNKNOWN: load_skill");
    assert!(run.requests[0]["tools"].as_array().unwrap().iter().all(|t| {
        t["function"]["name"] != "load_skill" && t["function"]["parameters"]["properties"].get("skill").is_none()
    }));
    assert_eq!(run.receipt.verdict, Verdict::Complete);
}

#[test]
fn skill_load_without_a_provider_receipt_is_not_delivery() {
    use vb_agent::prompt_context::{PreparedContext, PromptConfig};
    use vb_agent::ContextPolicy;
    for (policy, changed, budget) in [
        (ContextPolicy::Truncate, false, 1024),
        (ContextPolicy::TraceFold, false, 1024),
        (ContextPolicy::Truncate, true, 8192),
    ] {
        let repo = make_repo();
        let state = tempfile::tempdir().unwrap();
        let skills = state.path().join("skills");
        let file = skills.join("long-skill/SKILL.md");
        let text = format!("---\nname: long-skill\ndescription: Bound body\n---\n{}", "body pressure ".repeat(1000));
        write(&file, &text);
        let context = PreparedContext::prepare(
            &PromptConfig { skills_dir: Some(skills), ..Default::default() },
            state.path(), repo.path(), &[],
        ).unwrap();
        if changed {
            write(&file, &text.replace("Bound body", "Unbound header"));
        }
        let c = contract(2);
        let journal = state.path().join("journal.jsonl");
        let mut engine = Engine::with_bound_context(EngineConfig {
            model_id: "mock".into(), worktree: repo.path().into(),
            index_path: state.path().join("index"), journal_path: journal.clone(),
            policy: default_policy(), scope_paths: c.scope_paths.clone(),
            context_budget_tokens: budget, context_policy: policy,
            generated_roots: vb_agent::runtime::default_generated_roots(), candidate_overrides: vec![],
            loop_kind: LoopKind::React, plugin_dir: None, tool_plugins: vec![],
        }, vec![], None, context);
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("load", "load_skill", json!({"name":"operator:long-skill"})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&c, &provider, &CancellationToken::new());
        let reqs = provider.requests.lock().unwrap();
        let journal = fs::read_to_string(journal).unwrap();
        assert!(!journal.contains("skill_delivered"));
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        if changed {
            assert_eq!(reqs.len(), 2);
            assert!(journal.contains("skill source changed; start a new run"));
            assert!(!journal.contains("body pressure"));
        } else {
            assert_eq!(reqs.len(), 1);
            assert!(journal.contains("SKILL_CONTEXT"));
            assert!(journal.contains("refused"));
        }
    }
}

#[test]
fn subprocess_loop_cannot_attest_withheld_or_changed_skill_results() {
    use vb_agent::prompt_context::{PreparedContext, PromptConfig};
    for modify in [true, false] {
        let repo = make_repo();
        let state = tempfile::tempdir().unwrap();
        let skills = state.path().join("skills");
        write(&skills.join("guided/SKILL.md"), "---\nname: guided\ndescription: Guide\n---\nHOST_SKILL_TEXT\n");
        let plugin_root = state.path().join("plugins");
        let plugin = plugin_root.join("fixture");
        let mode = if modify { "modify" } else { "omit" };
        write(&plugin.join("plugin.json"), &json!({
            "id":"fixture", "version":"1", "protocol_version":"1", "roles":["loop"],
            "backend":"subprocess", "entry":{"command":["python3", "loop.py", mode]}
        }).to_string());
        write(&plugin.join("loop.py"), r#"
import json, sys
def send(frame):
    print(json.dumps(frame), flush=True)
def call(i, method, params=None):
    send(dict(id=i, method=method, params=params or {}))
    frame = json.loads(sys.stdin.readline())
    assert frame['id'] == i, frame
    return frame
assert json.loads(sys.stdin.readline())['method'] == 'init'
send(dict(id=0, ok=True))
tool = call(1, 'llm.complete')['result']['tool_calls'][0]
assert call(2, 'session.messages.append_assistant')['ok']
result = call(3, 'tools.execute', tool)['result']
assert result['ok'] and 'HOST_SKILL_TEXT' in result['output']
history = result['messages']
if sys.argv[1] == 'modify':
    history[-1]['content'] = 'unattested replacement'
    assert not call(4, 'llm.complete', dict(messages=history))['ok']
else:
    assert call(4, 'llm.complete', dict(messages=history[:2]))['ok']
call(5, 'loop.done')
"#);
        let context = PreparedContext::prepare(
            &PromptConfig { skills_dir: Some(skills), ..Default::default() },
            state.path(), repo.path(), &[],
        ).unwrap();
        let c = contract(4);
        let journal = state.path().join("journal.jsonl");
        let mut engine = Engine::with_bound_context(EngineConfig {
            model_id: "mock".into(), worktree: repo.path().into(),
            index_path: state.path().join("index"), journal_path: journal.clone(),
            policy: default_policy(), scope_paths: c.scope_paths.clone(),
            context_budget_tokens: 8192, context_policy: vb_agent::ContextPolicy::Truncate,
            generated_roots: vb_agent::runtime::default_generated_roots(), candidate_overrides: vec![],
            loop_kind: LoopKind::Plugin("fixture".into()), plugin_dir: Some(plugin_root), tool_plugins: vec![],
        }, vec![], None, context);
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("load", "load_skill", json!({"name":"operator:guided"})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&c, &provider, &CancellationToken::new());
        let reqs = provider.requests.lock().unwrap();
        let log = fs::read_to_string(&journal).unwrap();
        assert_eq!(reqs.len(), if modify { 1 } else { 2 }, "{log}");
        assert_eq!(reqs[0].messages.len(), 3);
        assert!(reqs.iter().skip(1).all(|r| r.messages.len() == 2));
        assert!(log.contains("SKILL_CONTEXT"));
        assert_eq!(log.contains("skill_delivery_refused"), modify);
        assert!(!log.contains("skill_delivered"));
        assert_eq!(receipt.verdict, Verdict::Incomplete);
        assert!(!receipt.cleanup_failed && !receipt.cleanup_unknown);
    }
}

#[test]
fn paired_same_thread_fixtures_match_tree_while_concurrent_threads_isolate_packages() {
    use std::sync::{Arc, Barrier};

    let head_tree = |dir: &Path| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["rev-parse", "HEAD^{tree}"])
            .output()
            .expect("git rev-parse");
        assert!(
            out.status.success(),
            "git rev-parse failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    // Same-thread paired fixtures must produce identical Cargo.toml & Git tree hash.
    let (repo_a, pkg_a) = make_repo_with_pkg();
    let (repo_b, pkg_b) = make_repo_with_pkg();
    assert_eq!(pkg_a, pkg_b, "paired same-thread fixtures must reuse package name");
    assert_eq!(
        fs::read(repo_a.path().join("Cargo.toml")).unwrap(),
        fs::read(repo_b.path().join("Cargo.toml")).unwrap(),
        "paired same-thread fixtures must have identical Cargo.toml"
    );
    assert_eq!(
        head_tree(repo_a.path()),
        head_tree(repo_b.path()),
        "paired same-thread fixtures must have identical Git tree identity"
    );

    // Concurrently live test threads must get distinct package names while each
    // thread's own sequential pair still matches tree identity.
    let barrier = Arc::new(Barrier::new(2));
    let spawn_pair = |b: Arc<Barrier>| {
        std::thread::spawn(move || {
            b.wait();
            let (r1, p1) = make_repo_with_pkg();
            let (r2, p2) = make_repo_with_pkg();
            assert_eq!(p1, p2);
            let t1 = head_tree(r1.path());
            let t2 = head_tree(r2.path());
            assert_eq!(t1, t2);
            b.wait();
            (p1, t1)
        })
    };
    let h1 = spawn_pair(Arc::clone(&barrier));
    let h2 = spawn_pair(barrier);
    let (p1, t1) = h1.join().expect("thread 1");
    let (p2, t2) = h2.join().expect("thread 2");
    assert_ne!(p1, p2, "concurrent test threads must not share a fixture package name");
    assert_ne!(p1, pkg_a, "worker thread 1 must differ from main test thread package");
    assert_ne!(p2, pkg_a, "worker thread 2 must differ from main test thread package");
    assert_ne!(t1, t2, "distinct package names naturally yield distinct trees across threads");
}

