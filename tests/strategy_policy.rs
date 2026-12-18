//! PC-6a RED-first discriminating tests for host-owned strict v1 strategy
//! policy infrastructure, single loop binding (C1), host-owned bytes trust
//! boundary (C2), strict schema & fixed reason taxonomy (C3), and
//! discriminating acceptance (C4).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::config::{self, CliInput, ConfigError, ConfigFile, Profile, Snapshot};
use vb_agent::loops::{create_loop_with, LoopKind};
use vb_agent::policy::{default_policy, CommandMode, PolicyManifest};
use vb_agent::provider::{MockProvider, ModelProvider};
use vb_agent::runtime::{Engine, EngineConfig};
use vb_agent::session::SessionStore;
use vb_agent::strategy::{
    HostPolicyPathError, StrategyDecision, StrategyFallbackReason, StrategyPolicySource,
    StrategyRecord, StrategyRegistry, MAX_STRATEGY_POLICY_BYTES, STRATEGY_POLICY_VERSION,
    STRATEGY_SINGLE,
};
use vb_agent::types::{
    sha256_hex, Budget, CancellationToken, CompletionRequest, CompletionResponse,
    GeneralTermination, ProviderError, TaskContract, Verdict, VerificationPlan, VerificationStep,
};

mod common;

static NEXT: AtomicUsize = AtomicUsize::new(0);

const BROKEN: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() { assert_eq!(crate::add(1, 2), 3); }\n}\n";

const PATCH: &str = "--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn add(a: i32, b: i32) -> i32 {
-    0
+    a + b
 }
";

const VALID_V1_POLICY: &str =
    r#"{"version":1,"default":"single","allow":["single"],"fallback":"single"}"#;

fn write_file(p: &Path, c: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, c).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?}: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_repo(src: &str, pkg_name: &str) -> (TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let root = d.path().join("wt");
    fs::create_dir_all(&root).unwrap();
    write_file(
        &root.join("Cargo.toml"),
        &format!(
            "[package]\nname = \"{}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
            pkg_name
        ),
    );
    write_file(&root.join("src/lib.rs"), src);
    write_file(&root.join(".gitignore"), "/target\n");
    git(&root, &["init"]);
    git(&root, &["config", "core.autocrlf", "false"]);
    git(&root, &["config", "user.email", "t@t.t"]);
    git(&root, &["config", "user.name", "t"]);
    git(&root, &["add", "-A"]);
    git(&root, &["commit", "-m", "init"]);
    (d, root)
}

fn unique_pkg(tag: &str) -> String {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    format!("fixture_sp_{}_{}_{}", tag, std::process::id(), n)
}

fn temp_index(tag: &str) -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!("vbag-sp-{}-{}-{}.tmp", tag, std::process::id(), n))
}

fn execute_contract(scope_paths: Vec<String>) -> TaskContract {
    let step = VerificationStep {
        id: "tests".into(),
        command: vec!["cargo".into(), "test".into()],
        expect: "exit_0".into(),
        discriminating: true,
    };
    TaskContract {
        task_id: "pc6a-exec".into(),
        goal: "fix add".into(),
        scope_paths,
        test_command: vec!["cargo".into(), "test".into()],
        verification: Some(VerificationPlan {
            baseline_capture: vec!["tests".into()],
            steps: vec![step],
            all_must_pass: true,
            at_least_one_discriminating_improves: true,
        }),
        max_budget: Budget {
            max_steps: 6,
            max_wall_seconds: 300.0,
            max_tool_seconds: 120.0,
            max_output_tokens: 100_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn general_contract(scope_paths: Vec<String>) -> TaskContract {
    TaskContract {
        task_id: "pc6a-gen".into(),
        goal: "explain add".into(),
        scope_paths,
        test_command: vec![],
        verification: None,
        max_budget: Budget {
            max_steps: 4,
            max_wall_seconds: 60.0,
            max_tool_seconds: 30.0,
            max_output_tokens: 16_384,
        },
        base_ref: "HEAD".into(),
    }
}

fn make_execute_engine(
    dir: &TempDir,
    worktree: &Path,
    c: &TaskContract,
    kind: LoopKind,
    session: Option<SessionStore>,
) -> Engine {
    let journal = dir.path().join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: worktree.to_path_buf(),
        index_path: temp_index("exec"),
        journal_path: journal,
        policy: default_policy(),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: kind,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    Engine::with_bound_context_and_session(cfg, Vec::new(), None, None, session)
}

fn make_general_engine(
    dir: &TempDir,
    worktree: &Path,
    c: &TaskContract,
    kind: LoopKind,
    session: Option<SessionStore>,
) -> Engine {
    let journal = dir.path().join("journal.jsonl");
    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: worktree.to_path_buf(),
        index_path: temp_index("gen"),
        journal_path: journal,
        policy: PolicyManifest::for_mode(CommandMode::Ask),
        scope_paths: c.scope_paths.clone(),
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: kind,
        plugin_dir: None,
        tool_plugins: vec![],
    };
    Engine::new_general(cfg, Vec::new(), None, None, session).expect("general engine")
}

fn fix_script() -> Vec<CompletionResponse> {
    vec![
        MockProvider::tool_call(
            "1",
            "apply_patch",
            json!({"path": "src/lib.rs", "patch": PATCH}),
        ),
        MockProvider::tool_call("2", "git_diff", json!({})),
        MockProvider::text("done"),
    ]
}

fn strategy_events(engine: &Engine) -> Vec<&Value> {
    engine
        .get_journal()
        .entries()
        .iter()
        .filter(|e| {
            e.kind == "ENGINE"
                && matches!(
                    e.payload.get("event").and_then(Value::as_str),
                    Some("strategy_selected" | "strategy_policy_invalid")
                )
        })
        .map(|e| &e.payload)
        .collect()
}

fn read_journal_strategy_events(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|e| {
            e.get("kind").and_then(Value::as_str) == Some("ENGINE")
                && matches!(
                    e.pointer("/payload/event").and_then(Value::as_str),
                    Some("strategy_selected" | "strategy_policy_invalid")
                )
        })
        .map(|e| e["payload"].clone())
        .collect()
}

/// Normalize volatile fields (timestamps, elapsed budgets, temp paths/hashes)
/// from journal entries so baseline vs policy-bound runs can be compared cleanly.
fn normalize_journal_entries(engine: &Engine) -> Vec<(String, Value)> {
    let mut request_ids = std::collections::HashMap::new();
    engine
        .get_journal()
        .entries()
        .iter()
        .filter(|e| {
            !(e.kind == "ENGINE"
                && matches!(
                    e.payload.get("event").and_then(Value::as_str),
                    Some("strategy_selected" | "strategy_policy_invalid")
                ))
        })
        .map(|e| {
            let mut payload = e.payload.clone();
            // The extra strategy event shifts journal-local request IDs. Compare
            // by first occurrence, retaining request/result correlations.
            if let Some(id) = payload["request_id"].as_u64() {
                let next = request_ids.len();
                payload["request_id"] = json!(*request_ids.entry(id).or_insert(next));
            }
            if matches!(
                payload["event"].as_str(),
                Some("tool_timing" | "request_timing")
            ) {
                // Remaining time includes the variable cost of setup.
                if let Some(deadline) = payload.get_mut("deadline_secs") {
                    assert!(deadline.as_f64().is_some_and(|d| d > 0.0));
                    *deadline = Value::String("<norm>".into());
                }
                for field in [
                    "entry_us",
                    "exit_us",
                    "admission_us",
                    "dispatch_us",
                    "return_us",
                ] {
                    if let Some(value) = payload.get_mut(field) {
                        assert!(value.is_u64());
                        *value = Value::String("<norm>".into());
                    }
                }
            }
            strip_volatile_json(&mut payload);
            (e.kind.clone(), payload)
        })
        .collect()
}

fn strip_volatile_json(v: &mut Value) {
    match v {
        Value::Object(map) => {
            for key in [
                "ts_ms",
                "timestamp_ms",
                "elapsed_ms",
                "duration_ms",
                "wall_seconds",
                "tool_seconds",
                "session_id",
                "run_id",
                "journal_path",
                "worktree",
                "base_sha",
                "head_sha",
                "commit_sha",
                "tree_sha",
                "cache_epoch_id",
                "affinity_scope",
                "cache_affinity_scope",
                "setup_seconds",
                "diagnostics",
                "prefix_hash",
                "stdout",
                "stderr",
            ] {
                if map.contains_key(key) {
                    map.insert(key.to_string(), Value::String("<norm>".into()));
                }
            }
            for val in map.values_mut() {
                strip_volatile_json(val);
            }
        }
        Value::Array(arr) => {
            for val in arr.iter_mut() {
                strip_volatile_json(val);
            }
        }
        _ => {}
    }
}

/// Extract stable conversational message records (role + content + tool_calls)
/// from a session JSONL file, ignoring volatile timestamps/ids/paths.
fn stable_session_messages(path: &Path) -> Vec<Value> {
    let text = fs::read_to_string(path).unwrap();
    text.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|rec| rec.get("kind").and_then(Value::as_str) == Some("message"))
        .map(|rec| {
            let msg = &rec["message"];
            json!({
                "role": msg.get("role"),
                "content": msg.get("content"),
                "tool_calls": msg.get("tool_calls"),
                "tool_call_id": msg.get("tool_call_id"),
            })
        })
        .collect()
}

/// Provider wrapper that observes live journal state on the VERY FIRST provider
/// call, proving strategy validation/selection completed with zero provider
/// calls AND that the fixture actually reaches normal provider dispatch.
struct SpyProvider {
    inner: MockProvider,
    journal_path: PathBuf,
    calls: AtomicUsize,
    saw_strategy_before_first_call: AtomicBool,
    saw_fallback_before_first_call: AtomicBool,
}

impl SpyProvider {
    fn new(script: Vec<CompletionResponse>, journal_path: PathBuf) -> Self {
        Self {
            inner: MockProvider::new(script),
            journal_path,
            calls: AtomicUsize::new(0),
            saw_strategy_before_first_call: AtomicBool::new(false),
            saw_fallback_before_first_call: AtomicBool::new(false),
        }
    }

    fn request_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn saw_strategy_before_first_call(&self) -> bool {
        self.saw_strategy_before_first_call.load(Ordering::SeqCst)
    }

    fn saw_fallback_before_first_call(&self) -> bool {
        self.saw_fallback_before_first_call.load(Ordering::SeqCst)
    }
}

impl ModelProvider for SpyProvider {
    fn complete(
        &self,
        req: &CompletionRequest,
        cancel: &CancellationToken,
    ) -> Result<CompletionResponse, ProviderError> {
        let prev = self.calls.fetch_add(1, Ordering::SeqCst);
        if prev == 0 {
            let evs = read_journal_strategy_events(&self.journal_path);
            if evs
                .iter()
                .any(|e| e.get("event").and_then(Value::as_str) == Some("strategy_selected"))
            {
                self.saw_strategy_before_first_call
                    .store(true, Ordering::SeqCst);
            }
            if evs
                .iter()
                .any(|e| e.get("event").and_then(Value::as_str) == Some("strategy_policy_invalid"))
            {
                self.saw_fallback_before_first_call
                    .store(true, Ordering::SeqCst);
            }
        }
        self.inner.complete(req, cancel)
    }
}

/// Create a directory junction on Windows (works without admin/Developer Mode)
/// or a directory symlink on Unix.
fn create_dir_link(link: &Path, target: &Path) -> bool {
    #[cfg(windows)]
    {
        let out = Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output();
        matches!(out, Ok(o) if o.status.success())
    }
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
}

fn find_snapshot_json(worktree: &Path) -> Value {
    let side_dir = PathBuf::from(format!("{}.vb-agent", worktree.display()));
    let snap_file = fs::read_dir(&side_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("effective-config-"))
        })
        .expect("effective-config snapshot");
    serde_json::from_str(&fs::read_to_string(&snap_file).unwrap()).unwrap()
}

fn find_run_journal_path(worktree: &Path) -> PathBuf {
    let runs_dir = PathBuf::from(format!("{}.vb-agent", worktree.display())).join("runs");
    let mut run_dirs: Vec<PathBuf> = fs::read_dir(&runs_dir)
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    run_dirs.sort();
    run_dirs
        .last()
        .expect("run journal dir")
        .join("journal.jsonl")
}

// ---------------------------------------------------------------------------
// 1. Loop identity & single strategy equivalence
// ---------------------------------------------------------------------------

#[test]
fn loop_kind_single_parses_names_and_matches_react_without_policy() {
    assert_eq!(LoopKind::default(), LoopKind::React);
    assert_eq!(LoopKind::React.name(), "react");
    assert_eq!(LoopKind::Single.name(), "single");
    assert_eq!(LoopKind::parse("react"), Some(LoopKind::React));
    assert_eq!(LoopKind::parse("single"), Some(LoopKind::Single));
    assert_eq!(
        LoopKind::parse("plugin:custom"),
        Some(LoopKind::Plugin("custom".into()))
    );
    assert_eq!(LoopKind::parse("cascade"), None);
    assert_eq!(LoopKind::parse("critique"), None);

    let _loop_obj = create_loop_with(LoopKind::Single, None, Vec::new());

    // Direct LoopKind::Single without policy produces identical receipt semantics
    // to LoopKind::React and emits zero strategy events.
    let c = execute_contract(vec!["src/lib.rs".into()]);
    let pkg = unique_pkg("single_eq");
    let (dir_r, wt_r) = make_repo(BROKEN, &pkg);
    let mut rt_r = make_execute_engine(&dir_r, &wt_r, &c, LoopKind::React, None);
    let r_react = rt_r.run(
        &c,
        &MockProvider::new(fix_script()),
        &CancellationToken::new(),
    );

    let (dir_s, wt_s) = make_repo(BROKEN, &pkg);
    let mut rt_s = make_execute_engine(&dir_s, &wt_s, &c, LoopKind::Single, None);
    let r_single = rt_s.run(
        &c,
        &MockProvider::new(fix_script()),
        &CancellationToken::new(),
    );

    assert_eq!(r_single.verdict, Verdict::Complete);
    assert_eq!(r_single.verdict, r_react.verdict);
    assert_eq!(r_single.diff_sha, r_react.diff_sha);
    assert_eq!(
        r_single.used_budget.steps_used,
        r_react.used_budget.steps_used
    );
    assert_eq!(rt_r.last_dispatched_loop_kind(), Some(&LoopKind::React));
    assert_eq!(rt_s.last_dispatched_loop_kind(), Some(&LoopKind::Single));
    assert!(strategy_events(&rt_r).is_empty());
    assert!(strategy_events(&rt_s).is_empty());
}

// ---------------------------------------------------------------------------
// 2. C3: Strict v1 schema & fixed evidence taxonomy
// ---------------------------------------------------------------------------

#[test]
fn strict_v1_schema_validation_and_fixed_reason_taxonomy() {
    let reg = StrategyRegistry::v1_builtin();

    // Fixed taxonomy strings.
    assert_eq!(
        StrategyFallbackReason::PolicyAbsent.as_str(),
        "policy_absent"
    );
    assert_eq!(
        StrategyFallbackReason::PolicyUnreadable.as_str(),
        "policy_unreadable"
    );
    assert_eq!(
        StrategyFallbackReason::PolicyInvalid.as_str(),
        "policy_invalid"
    );
    assert_eq!(
        StrategyFallbackReason::PolicyUnsupportedVersion.as_str(),
        "policy_unsupported_version"
    );
    assert_eq!(
        StrategyFallbackReason::StrategyUnknown.as_str(),
        "strategy_unknown"
    );
    assert_eq!(
        StrategyFallbackReason::StrategyNotAdmitted.as_str(),
        "strategy_not_admitted"
    );

    // Valid strict v1 document.
    let parsed = reg
        .parse_and_validate_policy(VALID_V1_POLICY.as_bytes())
        .expect("strict v1 policy must parse");
    assert_eq!(parsed.version, STRATEGY_POLICY_VERSION);
    assert_eq!(parsed.default, STRATEGY_SINGLE);
    assert_eq!(parsed.allow, vec!["single".to_string()]);
    assert_eq!(parsed.fallback, STRATEGY_SINGLE);

    // Every invalid shape maps strictly to the fixed reason taxonomy.
    let cases: Vec<(&str, &[u8], StrategyFallbackReason)> = vec![
        (
            "invalid utf8",
            &[0xff, 0xfe, 0x00],
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "invalid json",
            b"{ broken json",
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "trailing tokens",
            br#"{"version":1,"default":"single","allow":["single"],"fallback":"single"} {"extra":1}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "duplicate top-level member",
            br#"{"version":1,"version":1,"default":"single","allow":["single"],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "duplicate nested member",
            br#"{"version":2,"extra":{"a":1,"a":2}}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "duplicate allow entry",
            br#"{"version":1,"default":"single","allow":["single","single"],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "rules member rejected in v1",
            br#"{"version":1,"default":"single","allow":["single"],"rules":[],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "schema member rejected in strict v1",
            br#"{"schema":"vbag-strategy-policy/1","version":1,"default":"single","allow":["single"],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "unknown top-level member",
            br#"{"version":1,"default":"single","allow":["single"],"fallback":"single","extra":true}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "missing version",
            br#"{"default":"single","allow":["single"],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "missing fallback",
            br#"{"version":1,"default":"single","allow":["single"]}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "float version",
            br#"{"version":1.0,"default":"single","allow":["single"],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "string version",
            br#"{"version":"1","default":"single","allow":["single"],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "wrong allow type",
            br#"{"version":1,"default":"single","allow":"single","fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "non-string allow element",
            br#"{"version":1,"default":"single","allow":[1],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "default not in allow",
            br#"{"version":1,"default":"single","allow":[],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "non-single fallback",
            br#"{"version":1,"default":"single","allow":["single"],"fallback":"react"}"#,
            StrategyFallbackReason::PolicyInvalid,
        ),
        (
            "version 0 unsupported",
            br#"{"version":0,"default":"single","allow":["single"],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyUnsupportedVersion,
        ),
        (
            "version 2 unsupported (even with future rules)",
            br#"{"version":2,"default":"cascade","allow":["single","cascade"],"rules":[],"fallback":"single"}"#,
            StrategyFallbackReason::PolicyUnsupportedVersion,
        ),
        (
            "unknown strategy in allow",
            br#"{"version":1,"default":"single","allow":["single","cascade"],"fallback":"single"}"#,
            StrategyFallbackReason::StrategyUnknown,
        ),
        (
            "unknown strategy in default",
            br#"{"version":1,"default":"critique","allow":["single"],"fallback":"single"}"#,
            StrategyFallbackReason::StrategyUnknown,
        ),
        (
            "react is not a registered v1 strategy",
            br#"{"version":1,"default":"react","allow":["react"],"fallback":"single"}"#,
            StrategyFallbackReason::StrategyUnknown,
        ),
    ];

    for (label, bytes, expected) in cases {
        let got = reg.parse_and_validate_policy(bytes);
        assert_eq!(got, Err(expected), "case: {label}");
    }

    // Read malformed bytes preserve exact digest and never leak parser errors,
    // policy content, or unvalidated identifiers.
    let sentinel = "SECRET_UNVALIDATED_IDENTIFIER_987654";
    let malformed = format!(
        r#"{{"version":1,"default":"{}","allow":["single"],"fallback":"single"}}"#,
        sentinel
    );
    let expected_sha = sha256_hex(malformed.as_bytes());
    let src = StrategyPolicySource::from_bytes(malformed.into_bytes());
    let d = reg.select_from_source(&src, &BTreeSet::new());
    assert_eq!(d.strategy, "single");
    assert_eq!(d.loop_kind, LoopKind::Single);
    assert_eq!(d.policy_version, Some(1));
    assert_eq!(d.policy_sha256.as_deref(), Some(expected_sha.as_str()));
    assert_eq!(d.rule_id, None);
    assert_eq!(d.reason, Some(StrategyFallbackReason::StrategyUnknown));

    let inv = d.fallback_event_payload().expect("fallback payload");
    let sel = d.selected_event_payload();
    for payload in [&inv, &sel] {
        let s = payload.to_string();
        assert!(!s.contains(sentinel), "must never leak unvalidated id: {s}");
        assert_eq!(payload["version"], 1);
        assert_eq!(payload["policy_sha256"], expected_sha);
        assert_eq!(payload["strategy"], "single");
        assert_eq!(payload["reason"], "strategy_unknown");
        assert_eq!(payload["rule_id"], Value::Null);
    }

    // Oversized policy (> 256 KiB): bytes not read => digest is None, reason policy_unreadable.
    let big = StrategyPolicySource::from_bytes(vec![b' '; MAX_STRATEGY_POLICY_BYTES + 1]);
    let d_big = reg.select_from_source(&big, &BTreeSet::new());
    assert_eq!(d_big.policy_version, None);
    assert_eq!(d_big.policy_sha256, None);
    assert_eq!(d_big.rule_id, None);
    assert_eq!(d_big.reason, Some(StrategyFallbackReason::PolicyUnreadable));
}

// ---------------------------------------------------------------------------
// 3. C1/C2/C3/C4: Precedence, conflict rules, and deterministic secret-free snapshot
// ---------------------------------------------------------------------------

#[test]
fn config_precedence_conflict_rules_and_secret_free_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let p_default = dir.path().join("default-policy.json");
    let p_custom = dir.path().join("custom-policy.json");
    let p_env = dir.path().join("env-policy.json");
    let p_cli = dir.path().join("cli-policy.json");
    for p in [&p_default, &p_custom, &p_env, &p_cli] {
        fs::write(p, VALID_V1_POLICY).unwrap();
    }

    let mut profiles = BTreeMap::new();
    profiles.insert(
        "default".to_string(),
        Profile {
            strategy_policy: Some(p_default.to_string_lossy().into_owned()),
            ..Default::default()
        },
    );
    profiles.insert(
        "custom".to_string(),
        Profile {
            strategy_policy: Some(p_custom.to_string_lossy().into_owned()),
            ..Default::default()
        },
    );
    let cf = ConfigFile {
        version: Some(1),
        profile: Some("custom".into()),
        profiles: Some(profiles),
    };

    // Precedence: CLI > VB_STRATEGY_POLICY > profile > none.
    let r_prof = config::resolve(&CliInput::default(), Some(&cf), |_| None).unwrap();
    assert_eq!(
        r_prof.strategy_policy.as_deref(),
        Some(p_custom.to_string_lossy().as_ref())
    );
    assert!(!r_prof.loop_explicit);

    let r_env = config::resolve(&CliInput::default(), Some(&cf), |k| {
        (k == "VB_STRATEGY_POLICY").then(|| p_env.to_string_lossy().into_owned())
    })
    .unwrap();
    assert_eq!(
        r_env.strategy_policy.as_deref(),
        Some(p_env.to_string_lossy().as_ref())
    );

    let r_cli = config::resolve(
        &CliInput {
            strategy_policy: Some(p_cli.to_string_lossy().into_owned()),
            ..Default::default()
        },
        Some(&cf),
        |k| (k == "VB_STRATEGY_POLICY").then(|| p_env.to_string_lossy().into_owned()),
    )
    .unwrap();
    assert_eq!(
        r_cli.strategy_policy.as_deref(),
        Some(p_cli.to_string_lossy().as_ref())
    );

    // Only the selected path is validated: an empty shadowed profile value must
    // not reject startup when the CLI wins, while an empty selected value does.
    let mut shadowed = BTreeMap::new();
    shadowed.insert(
        "default".to_string(),
        Profile {
            strategy_policy: Some(String::new()),
            ..Default::default()
        },
    );
    let cf_shadowed = ConfigFile {
        version: Some(1),
        profile: Some("default".into()),
        profiles: Some(shadowed),
    };
    let r_shadowed = config::resolve(
        &CliInput {
            strategy_policy: Some(p_cli.to_string_lossy().into_owned()),
            ..Default::default()
        },
        Some(&cf_shadowed),
        |_| None,
    )
    .unwrap();
    assert_eq!(
        r_shadowed.strategy_policy.as_deref(),
        Some(p_cli.to_string_lossy().as_ref())
    );
    assert!(
        config::resolve(
            &CliInput {
                strategy_policy: Some(String::new()),
                ..Default::default()
            },
            None,
            |_| None,
        )
        .is_err(),
        "an empty selected strategy path must still be rejected"
    );

    // Conflict rule (C1): explicit legacy loop selector + any strategy policy => startup error.
    assert_eq!(
        config::resolve(
            &CliInput {
                loop_: Some("react".into()),
                strategy_policy: Some(p_cli.to_string_lossy().into_owned()),
                ..Default::default()
            },
            None,
            |_| None,
        )
        .unwrap_err(),
        ConfigError::StrategyLoopConflict
    );
    assert_eq!(
        config::resolve(
            &CliInput {
                loop_: Some("single".into()),
                ..Default::default()
            },
            None,
            |k| (k == "VB_STRATEGY_POLICY").then(|| p_env.to_string_lossy().into_owned()),
        )
        .unwrap_err(),
        ConfigError::StrategyLoopConflict
    );

    let mut conflict_profiles = BTreeMap::new();
    conflict_profiles.insert(
        "default".to_string(),
        Profile {
            loop_sel: Some("react".into()),
            strategy_policy: Some(p_default.to_string_lossy().into_owned()),
            ..Default::default()
        },
    );
    let cf_conflict = ConfigFile {
        version: Some(1),
        profile: None,
        profiles: Some(conflict_profiles),
    };
    assert_eq!(
        config::resolve(&CliInput::default(), Some(&cf_conflict), |_| None).unwrap_err(),
        ConfigError::StrategyLoopConflict
    );

    let mut loop_only_profiles = BTreeMap::new();
    loop_only_profiles.insert(
        "default".to_string(),
        Profile {
            loop_sel: Some("react".into()),
            ..Default::default()
        },
    );
    let cf_loop_only = ConfigFile {
        version: Some(1),
        profile: None,
        profiles: Some(loop_only_profiles),
    };
    assert_eq!(
        config::resolve(
            &CliInput {
                strategy_policy: Some(p_cli.to_string_lossy().into_owned()),
                ..Default::default()
            },
            Some(&cf_loop_only),
            |_| None,
        )
        .unwrap_err(),
        ConfigError::StrategyLoopConflict
    );
    assert_eq!(
        config::resolve(&CliInput::default(), Some(&cf_loop_only), |k| {
            (k == "VB_STRATEGY_POLICY").then(|| p_env.to_string_lossy().into_owned())
        })
        .unwrap_err(),
        ConfigError::StrategyLoopConflict
    );

    // Neither selector alone changes behavior.
    let r_legacy = config::resolve(
        &CliInput {
            loop_: Some("react".into()),
            ..Default::default()
        },
        None,
        |_| None,
    )
    .unwrap();
    assert_eq!(r_legacy.loop_kind, LoopKind::React);
    assert!(r_legacy.loop_explicit);
    assert_eq!(r_legacy.strategy_policy, None);

    // Invalid legacy loop fails loudly (never falls back).
    assert!(matches!(
        config::resolve(
            &CliInput {
                loop_: Some("bogus".into()),
                ..Default::default()
            },
            None,
            |_| None,
        ),
        Err(ConfigError::UnknownLoop(_))
    ));

    // Relative strategy policy path fails loudly in config::resolve (C2).
    assert!(matches!(
        config::resolve(
            &CliInput {
                strategy_policy: Some("relative/policy.json".into()),
                ..Default::default()
            },
            None,
            |_| None,
        ),
        Err(ConfigError::InvalidValue { name, .. }) if name == "strategy_policy"
    ));

    // Profile key takes path string only (inline YAML rejected) and never mutates config file.
    let bad_cfg = dir.path().join("inline-policy.yaml");
    fs::write(
        &bad_cfg,
        "version: 1\nprofiles:\n  default:\n    strategy_policy:\n      version: 1\n      default: single\n",
    )
    .unwrap();
    assert!(config::load_file(&bad_cfg).is_err());

    let good_cfg = dir.path().join("valid-config.yaml");
    let raw_yaml = format!(
        "version: 1\nprofiles:\n  default:\n    strategy_policy: {}\n",
        serde_json::to_string(&p_cli.to_string_lossy()).unwrap()
    );
    fs::write(&good_cfg, &raw_yaml).unwrap();
    let before_sha = sha256_hex(&fs::read(&good_cfg).unwrap());
    let loaded = config::load_file(&good_cfg).unwrap();
    let resolved_file = config::resolve(&CliInput::default(), Some(&loaded), |_| None).unwrap();
    assert_eq!(
        resolved_file.strategy_policy.as_deref(),
        Some(p_cli.to_string_lossy().as_ref())
    );
    assert_eq!(before_sha, sha256_hex(&fs::read(&good_cfg).unwrap()));

    // Deterministic snapshot without policy: omits strategy fields, keeps loop_sel == "react".
    let r_none = config::resolve(&CliInput::default(), None, |_| None).unwrap();
    let snap_none_1 = Snapshot::from_resolved(&r_none, false, "manifest-sha");
    let snap_none_2 = Snapshot::from_resolved(&r_none, false, "manifest-sha");
    assert_eq!(snap_none_1.to_json(), snap_none_2.to_json());
    assert_eq!(snap_none_1.hash(), snap_none_2.hash());
    let snap_none_val: Value = serde_json::from_str(&snap_none_1.to_json()).unwrap();
    assert_eq!(snap_none_val["loop_sel"], "react");
    assert!(snap_none_val.get("strategy_policy").is_none());
    assert!(snap_none_val.get("strategy_policy_sha256").is_none());

    // Deterministic snapshot with single strategy binding (C1/C2/C3).
    let wt = dir.path().join("wt");
    fs::create_dir_all(&wt).unwrap();
    let reg = StrategyRegistry::v1_builtin();
    let decision = reg
        .bind_host_policy(&p_cli, &wt, &[], &BTreeSet::new())
        .unwrap();
    let snap_with_1 =
        Snapshot::from_resolved(&r_cli, false, "manifest-sha").with_strategy_binding(&decision);
    let snap_with_2 =
        Snapshot::from_resolved(&r_cli, false, "manifest-sha").with_strategy_binding(&decision);
    assert_eq!(snap_with_1.to_json(), snap_with_2.to_json());
    assert_eq!(snap_with_1.hash(), snap_with_2.hash());
    assert_ne!(snap_none_1.hash(), snap_with_1.hash());
    let snap_with_val: Value = serde_json::from_str(&snap_with_1.to_json()).unwrap();
    assert_eq!(snap_with_val["loop_sel"], "single");
    assert_eq!(
        snap_with_val["strategy_policy_sha256"],
        sha256_hex(VALID_V1_POLICY.as_bytes())
    );
}

// ---------------------------------------------------------------------------
// 4. C4: Default unchanged (Execute & General) + anti-spoof binding check
// ---------------------------------------------------------------------------

#[test]
fn default_unchanged_execute_and_general_and_factory_journal_agreement() {
    let policy_dir = tempfile::tempdir().unwrap();
    let valid_path = policy_dir.path().join("v1-policy.json");
    fs::write(&valid_path, VALID_V1_POLICY).unwrap();
    let valid_sha = sha256_hex(VALID_V1_POLICY.as_bytes());
    let reg = StrategyRegistry::v1_builtin();

    // --- Execute dispatch with durable SessionStore ---
    let exec_contract = execute_contract(vec!["src/lib.rs".into()]);
    let pkg = unique_pkg("exec_disc");

    let (dir_eb, wt_eb) = make_repo(BROKEN, &pkg);
    let sess_eb_dir = dir_eb.path().join("sessions");
    let sess_eb = SessionStore::create(&sess_eb_dir, &wt_eb).unwrap();
    let sess_eb_path = sess_eb.jsonl_path().to_path_buf();
    let mut rt_eb = make_execute_engine(
        &dir_eb,
        &wt_eb,
        &exec_contract,
        LoopKind::React,
        Some(sess_eb),
    );
    let receipt_eb = rt_eb.run(
        &exec_contract,
        &MockProvider::new(fix_script()),
        &CancellationToken::new(),
    );
    assert_eq!(receipt_eb.verdict, Verdict::Complete);
    assert_eq!(rt_eb.last_dispatched_loop_kind(), Some(&LoopKind::React));
    assert!(strategy_events(&rt_eb).is_empty());

    let (dir_ep, wt_ep) = make_repo(BROKEN, &pkg);
    let exec_decision = reg
        .bind_host_policy(&valid_path, &wt_ep, &[], &BTreeSet::new())
        .unwrap();
    assert_eq!(exec_decision.loop_kind, LoopKind::Single);
    assert_eq!(exec_decision.strategy, "single");
    assert_eq!(exec_decision.reason, None);
    assert_eq!(exec_decision.rule_id, None);
    let r_ep = config::resolve(
        &CliInput {
            strategy_policy: Some(valid_path.to_string_lossy().into_owned()),
            ..Default::default()
        },
        None,
        |_| None,
    )
    .unwrap();
    let snap_ep = Snapshot::from_resolved(&r_ep, false, "m").with_strategy_binding(&exec_decision);
    assert_eq!(snap_ep.loop_sel, "single");
    assert_eq!(
        snap_ep.strategy_policy_sha256.as_deref(),
        Some(valid_sha.as_str())
    );

    let sess_ep_dir = dir_ep.path().join("sessions");
    let sess_ep = SessionStore::create(&sess_ep_dir, &wt_ep).unwrap();
    let sess_ep_path = sess_ep.jsonl_path().to_path_buf();
    let mut rt_ep = make_execute_engine(
        &dir_ep,
        &wt_ep,
        &exec_contract,
        exec_decision.loop_kind.clone(),
        Some(sess_ep),
    );
    rt_ep.set_strategy_decision(exec_decision.clone()).unwrap();
    let receipt_ep = rt_ep.run(
        &exec_contract,
        &MockProvider::new(fix_script()),
        &CancellationToken::new(),
    );

    assert_eq!(receipt_ep.schema_version, receipt_eb.schema_version);
    assert_eq!(receipt_ep.task_id, receipt_eb.task_id);
    assert_eq!(receipt_ep.verdict, receipt_eb.verdict);
    assert_eq!(receipt_ep.diff_sha, receipt_eb.diff_sha);
    assert_eq!(
        receipt_ep.used_budget.steps_used,
        receipt_eb.used_budget.steps_used
    );
    assert_eq!(receipt_ep.journal_durable, receipt_eb.journal_durable);
    assert_eq!(
        receipt_ep.journal_write_failures,
        receipt_eb.journal_write_failures
    );
    assert_eq!(receipt_ep.cleanup_unknown, receipt_eb.cleanup_unknown);
    assert_eq!(receipt_ep.cleanup_failed, receipt_eb.cleanup_failed);
    assert_eq!(
        normalize_journal_entries(&rt_ep),
        normalize_journal_entries(&rt_eb),
        "normalized Execute journal entries outside strategy_selected must match baseline"
    );
    let exec_msgs_ep = stable_session_messages(&sess_ep_path);
    let exec_msgs_eb = stable_session_messages(&sess_eb_path);
    assert!(
        !exec_msgs_eb.is_empty(),
        "Execute session must record messages"
    );
    assert_eq!(
        exec_msgs_ep, exec_msgs_eb,
        "Execute session messages must match baseline"
    );
    let ep_evs = strategy_events(&rt_ep);
    assert_eq!(ep_evs.len(), 1);
    assert_eq!(ep_evs[0]["event"], "strategy_selected");
    assert_eq!(ep_evs[0]["version"], 1);
    assert_eq!(ep_evs[0]["policy_sha256"], valid_sha);
    assert_eq!(ep_evs[0]["strategy"], "single");
    assert_eq!(ep_evs[0]["reason"], Value::Null);
    assert_eq!(ep_evs[0]["rule_id"], Value::Null);
    // Factory input, snapshot, and journal record all agree.
    assert_eq!(rt_ep.last_dispatched_loop_kind(), Some(&LoopKind::Single));
    assert_eq!(
        rt_ep.last_dispatched_loop_kind().unwrap().name(),
        ep_evs[0]["strategy"].as_str().unwrap()
    );
    assert_eq!(snap_ep.loop_sel, ep_evs[0]["strategy"].as_str().unwrap());

    // --- General dispatch with durable SessionStore (delivery outcome, NOT a receipt) ---
    let gen_contract = general_contract(vec![]);

    let (dir_gb, wt_gb) = make_repo(BROKEN, &unique_pkg("gen_b"));
    let sess_gb_dir = dir_gb.path().join("sessions");
    let sess_gb = SessionStore::create(&sess_gb_dir, &wt_gb).unwrap();
    let sess_gb_path = sess_gb.jsonl_path().to_path_buf();
    let mut rt_gb = make_general_engine(
        &dir_gb,
        &wt_gb,
        &gen_contract,
        LoopKind::React,
        Some(sess_gb),
    );
    let out_gb = rt_gb.run_general(
        &gen_contract,
        &MockProvider::new(vec![MockProvider::text("add returns 0 instead of a + b")]),
        &CancellationToken::new(),
    );
    assert_eq!(out_gb.termination, GeneralTermination::Answered);
    assert!(
        out_gb.delivered,
        "General outcome must be durably delivered"
    );
    assert!(!out_gb.cancelled);
    assert_eq!(out_gb.exit_code(), 0);
    assert_eq!(rt_gb.last_dispatched_loop_kind(), Some(&LoopKind::React));
    assert!(strategy_events(&rt_gb).is_empty());

    let (dir_gp, wt_gp) = make_repo(BROKEN, &unique_pkg("gen_p"));
    let gen_decision = reg
        .bind_host_policy(&valid_path, &wt_gp, &[], &BTreeSet::new())
        .unwrap();
    let sess_gp_dir = dir_gp.path().join("sessions");
    let sess_gp = SessionStore::create(&sess_gp_dir, &wt_gp).unwrap();
    let sess_gp_path = sess_gp.jsonl_path().to_path_buf();
    let mut rt_gp = make_general_engine(
        &dir_gp,
        &wt_gp,
        &gen_contract,
        gen_decision.loop_kind.clone(),
        Some(sess_gp),
    );
    rt_gp.set_strategy_decision(gen_decision.clone()).unwrap();
    let out_gp = rt_gp.run_general(
        &gen_contract,
        &MockProvider::new(vec![MockProvider::text("add returns 0 instead of a + b")]),
        &CancellationToken::new(),
    );
    assert_eq!(out_gp.termination, GeneralTermination::Answered);
    assert_eq!(out_gp.delivered, out_gb.delivered);
    assert_eq!(out_gp.cancelled, out_gb.cancelled);
    assert_eq!(out_gp.exit_code(), out_gb.exit_code());
    assert_eq!(out_gp.answer, out_gb.answer);
    assert_eq!(out_gp.used_budget.steps_used, out_gb.used_budget.steps_used);
    assert_eq!(out_gp.journal_durable, out_gb.journal_durable);
    assert_eq!(
        normalize_journal_entries(&rt_gp),
        normalize_journal_entries(&rt_gb),
        "normalized General journal entries outside strategy_selected must match baseline"
    );
    let gen_msgs_gp = stable_session_messages(&sess_gp_path);
    let gen_msgs_gb = stable_session_messages(&sess_gb_path);
    assert!(
        !gen_msgs_gb.is_empty(),
        "General session must record messages"
    );
    assert_eq!(
        gen_msgs_gp, gen_msgs_gb,
        "General session messages must match baseline"
    );
    let gp_evs = strategy_events(&rt_gp);
    assert_eq!(gp_evs.len(), 1);
    assert_eq!(gp_evs[0]["event"], "strategy_selected");
    assert_eq!(gp_evs[0]["strategy"], "single");
    assert_eq!(gp_evs[0]["version"], 1);
    assert_eq!(gp_evs[0]["policy_sha256"], valid_sha);
    assert_eq!(gp_evs[0]["reason"], Value::Null);
    assert_eq!(gp_evs[0]["rule_id"], Value::Null);
    assert_eq!(rt_gp.last_dispatched_loop_kind(), Some(&LoopKind::Single));
    assert_eq!(
        rt_gp.last_dispatched_loop_kind().unwrap().name(),
        gp_evs[0]["strategy"].as_str().unwrap()
    );

    // --- Anti-spoof: logging `single` while dispatching `react` must be rejected ---
    let (dir_spoof, wt_spoof) = make_repo(BROKEN, &unique_pkg("spoof"));
    let mut rt_spoof =
        make_general_engine(&dir_spoof, &wt_spoof, &gen_contract, LoopKind::React, None);
    let err = rt_spoof
        .set_strategy_decision(gen_decision)
        .expect_err("binding a single decision onto a React runtime must fail");
    assert!(err.contains("does not match bound runtime loop"), "{err}");
}

// ---------------------------------------------------------------------------
// 5. C3/C4: Test-only registered candidate selection & capability fallback
// ---------------------------------------------------------------------------

#[test]
fn test_only_candidate_wins_when_admitted_and_falls_back_when_capability_missing() {
    let mut reg = StrategyRegistry::v1_builtin();
    reg.register(StrategyRecord {
        id: "candidate_alpha".into(),
        loop_kind: LoopKind::Single,
        required_capabilities: BTreeSet::from(["cap_alpha".to_string()]),
    });
    reg.register(StrategyRecord {
        id: "candidate_plugin".into(),
        loop_kind: LoopKind::Plugin("cand_loop".into()),
        required_capabilities: BTreeSet::from(["cap_plugin".to_string()]),
    });

    let policy_dir = tempfile::tempdir().unwrap();
    let alpha_policy_path = policy_dir.path().join("alpha-policy.json");
    let alpha_policy_text = r#"{"version":1,"default":"candidate_alpha","allow":["single","candidate_alpha"],"fallback":"single"}"#;
    fs::write(&alpha_policy_path, alpha_policy_text).unwrap();
    let alpha_sha = sha256_hex(alpha_policy_text.as_bytes());

    // (a) Admitted candidate wins and executes normally in Execute & General.
    let caps_with_alpha = BTreeSet::from(["cap_alpha".to_string()]);
    let (dir_ok, wt_ok) = make_repo(BROKEN, &unique_pkg("cand_ok"));
    let d_ok = reg
        .bind_host_policy(&alpha_policy_path, &wt_ok, &[], &caps_with_alpha)
        .unwrap();
    assert_eq!(d_ok.strategy, "candidate_alpha");
    assert_eq!(d_ok.loop_kind, LoopKind::Single);
    assert_eq!(d_ok.policy_version, Some(1));
    assert_eq!(d_ok.policy_sha256.as_deref(), Some(alpha_sha.as_str()));
    assert_eq!(d_ok.rule_id, None);
    assert_eq!(d_ok.reason, None);

    let gen_c = general_contract(vec![]);
    let mut rt_ok = make_general_engine(&dir_ok, &wt_ok, &gen_c, d_ok.loop_kind.clone(), None);
    rt_ok.set_strategy_decision(d_ok).unwrap();
    let out_ok = rt_ok.run_general(
        &gen_c,
        &MockProvider::new(vec![MockProvider::text("candidate ok")]),
        &CancellationToken::new(),
    );
    assert_eq!(out_ok.termination, GeneralTermination::Answered);
    assert!(out_ok.delivered);
    let evs_ok = strategy_events(&rt_ok);
    assert_eq!(evs_ok.len(), 1);
    assert_eq!(evs_ok[0]["event"], "strategy_selected");
    assert_eq!(evs_ok[0]["strategy"], "candidate_alpha");
    assert_eq!(evs_ok[0]["reason"], Value::Null);
    assert_eq!(evs_ok[0]["rule_id"], Value::Null);
    assert_eq!(evs_ok[0]["policy_sha256"], alpha_sha);

    // (b) Missing capability falls back to `single` with `strategy_not_admitted`,
    // and normal execution continues to completion.
    let (dir_fb, wt_fb) = make_repo(BROKEN, &unique_pkg("cand_fb"));
    let d_fb = reg
        .bind_host_policy(&alpha_policy_path, &wt_fb, &[], &BTreeSet::new())
        .unwrap();
    assert_eq!(d_fb.strategy, "single");
    assert_eq!(d_fb.loop_kind, LoopKind::Single);
    assert_eq!(d_fb.policy_version, Some(1));
    assert_eq!(d_fb.policy_sha256.as_deref(), Some(alpha_sha.as_str()));
    assert_eq!(d_fb.rule_id, None);
    assert_eq!(
        d_fb.reason,
        Some(StrategyFallbackReason::StrategyNotAdmitted)
    );

    let exec_c = execute_contract(vec!["src/lib.rs".into()]);
    let mut rt_fb = make_execute_engine(&dir_fb, &wt_fb, &exec_c, d_fb.loop_kind.clone(), None);
    rt_fb.set_strategy_decision(d_fb).unwrap();
    let receipt_fb = rt_fb.run(
        &exec_c,
        &MockProvider::new(fix_script()),
        &CancellationToken::new(),
    );
    assert_eq!(receipt_fb.verdict, Verdict::Complete);
    assert_eq!(rt_fb.last_dispatched_loop_kind(), Some(&LoopKind::Single));
    let evs_fb = strategy_events(&rt_fb);
    assert_eq!(evs_fb.len(), 2);
    assert_eq!(evs_fb[0]["event"], "strategy_policy_invalid");
    assert_eq!(evs_fb[0]["reason"], "strategy_not_admitted");
    assert_eq!(evs_fb[0]["strategy"], "single");
    assert_eq!(evs_fb[0]["version"], 1);
    assert_eq!(evs_fb[0]["policy_sha256"], alpha_sha);
    assert_eq!(evs_fb[0]["rule_id"], Value::Null);
    assert_eq!(evs_fb[1]["event"], "strategy_selected");
    assert_eq!(evs_fb[1]["reason"], "strategy_not_admitted");
    assert_eq!(evs_fb[1]["strategy"], "single");
    assert_eq!(evs_fb[1]["rule_id"], Value::Null);

    // (c) Distinct LoopKind discrimination: candidate mapped to Plugin("cand_loop")
    // switches LoopKind when admitted vs falling back to LoopKind::Single.
    let plugin_policy_bytes =
        br#"{"version":1,"default":"candidate_plugin","allow":["single","candidate_plugin"],"fallback":"single"}"#;
    let src_plug = StrategyPolicySource::from_bytes(plugin_policy_bytes.to_vec());
    let d_plug_ok = reg.select_from_source(&src_plug, &BTreeSet::from(["cap_plugin".to_string()]));
    assert_eq!(d_plug_ok.strategy, "candidate_plugin");
    assert_eq!(d_plug_ok.loop_kind, LoopKind::Plugin("cand_loop".into()));
    assert_eq!(d_plug_ok.reason, None);

    let d_plug_fb = reg.select_from_source(&src_plug, &BTreeSet::new());
    assert_eq!(d_plug_fb.strategy, "single");
    assert_eq!(d_plug_fb.loop_kind, LoopKind::Single);
    assert_eq!(
        d_plug_fb.reason,
        Some(StrategyFallbackReason::StrategyNotAdmitted)
    );
}

// ---------------------------------------------------------------------------
// 6. C2/C4: Trust boundary ("never opened" vs "opened then rejected") &
//    non-vacuous zero provider calls through validation
// ---------------------------------------------------------------------------

#[test]
fn trust_boundary_distinguishes_never_opened_from_opened_then_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let wt = dir.path().join("wt");
    let wt_sub = wt.join("sub");
    fs::create_dir_all(&wt_sub).unwrap();

    // File inside worktree: rejected BEFORE opening (InsideWorktree), even when
    // exclusively locked on Windows (where an attempted open would yield PolicyUnreadable).
    let wt_policy = wt.join("policy.json");
    fs::write(&wt_policy, VALID_V1_POLICY).unwrap();
    #[cfg(windows)]
    let _wt_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&wt_policy)
            .unwrap()
    };
    assert_eq!(
        StrategyPolicySource::load_host_policy(&wt_policy, &wt, &[]).unwrap_err(),
        HostPolicyPathError::InsideWorktree
    );

    // Relative path: rejected BEFORE opening (NotAbsolute).
    assert_eq!(
        StrategyPolicySource::load_host_policy(Path::new("policy.json"), &wt, &[]).unwrap_err(),
        HostPolicyPathError::NotAbsolute
    );

    // Host-configured path outside worktree that resolves INTO worktree via
    // directory junction / symlink (both existing target and `..` traversal).
    // The qualified fixture must actually create the link; a silent skip would
    // hide the case.
    let link_wt = dir.path().join("outside-link-to-wt");
    assert!(
        create_dir_link(&link_wt, &wt),
        "junction/symlink creation must succeed in the qualified fixture"
    );
    assert_eq!(
        StrategyPolicySource::load_host_policy(&link_wt.join("policy.json"), &wt, &[]).unwrap_err(),
        HostPolicyPathError::InsideWorktree
    );
    let link_sub = dir.path().join("outside-link-to-wt-sub");
    assert!(
        create_dir_link(&link_sub, &wt_sub),
        "junction/symlink creation must succeed in the qualified fixture"
    );
    assert_eq!(
        StrategyPolicySource::load_host_policy(
            &link_sub.join("..").join("missing-inside.json"),
            &wt,
            &[],
        )
        .unwrap_err(),
        HostPolicyPathError::InsideWorktree
    );

    // Contrast 1: outside-worktree non-regular path (directory) => PolicyUnreadable, digest None.
    let outside_dir = dir.path().join("outside-dir");
    fs::create_dir_all(&outside_dir).unwrap();
    let dir_src = StrategyPolicySource::load_host_policy(&outside_dir, &wt, &[]).unwrap();
    assert_eq!(dir_src.sha256(), None);
    let reg = StrategyRegistry::v1_builtin();
    let d_dir = reg.select_from_source(&dir_src, &BTreeSet::new());
    assert_eq!(d_dir.reason, Some(StrategyFallbackReason::PolicyUnreadable));
    assert_eq!(d_dir.policy_sha256, None);

    // Contrast 2 (Windows): outside-worktree exclusively locked file => opened/attempted,
    // fails read => PolicyUnreadable with digest None (distinct from InsideWorktree).
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let locked_outside = dir.path().join("locked-outside.json");
        fs::write(&locked_outside, VALID_V1_POLICY).unwrap();
        let _lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&locked_outside)
            .unwrap();
        let locked_src = StrategyPolicySource::load_host_policy(&locked_outside, &wt, &[]).unwrap();
        assert_eq!(locked_src.sha256(), None);
        let d_locked = reg.select_from_source(&locked_src, &BTreeSet::new());
        assert_eq!(
            d_locked.reason,
            Some(StrategyFallbackReason::PolicyUnreadable)
        );
        assert_eq!(d_locked.policy_sha256, None);
    }

    // Contrast 3: outside-worktree malformed JSON => opened once, read, hashed,
    // then rejected as PolicyInvalid while preserving actual digest.
    let bad_outside = dir.path().join("bad-outside.json");
    let bad_bytes = b"{ not valid json at all";
    fs::write(&bad_outside, bad_bytes).unwrap();
    let bad_sha = sha256_hex(bad_bytes);
    let bad_src = StrategyPolicySource::load_host_policy(&bad_outside, &wt, &[]).unwrap();
    assert_eq!(bad_src.sha256(), Some(bad_sha.as_str()));
    let d_bad = reg.select_from_source(&bad_src, &BTreeSet::new());
    assert_eq!(d_bad.reason, Some(StrategyFallbackReason::PolicyInvalid));
    assert_eq!(d_bad.policy_sha256.as_deref(), Some(bad_sha.as_str()));
    assert_eq!(d_bad.strategy, "single");
    assert_eq!(d_bad.rule_id, None);

    // Credential-bearing path is rejected before opening (ContainsCredential).
    let secret_var = "VB_PC6A_TEST_CREDENTIAL_TOKEN";
    let secret_val = "sk-pc6a-supersecret-value-42";
    std::env::set_var(secret_var, secret_val);
    let cred_path = dir.path().join(format!("pol-{secret_val}.json"));
    let cred_err =
        StrategyPolicySource::load_host_policy(&cred_path, &wt, &[secret_var.to_string()])
            .unwrap_err();
    assert_eq!(cred_err, HostPolicyPathError::ContainsCredential);
    let cfg_err = config::resolve(
        &CliInput {
            strategy_policy: Some(cred_path.to_string_lossy().into_owned()),
            ..Default::default()
        },
        None,
        |_| None,
    )
    .unwrap_err();
    assert!(
        !cfg_err.to_string().contains(secret_val),
        "config error must redact credential literal: {cfg_err}"
    );
    std::env::remove_var(secret_var);
}

#[test]
fn manifest_and_plugin_injection_never_opened_and_validation_uses_zero_provider_calls() {
    let reg = StrategyRegistry::v1_builtin();
    let policy_dir = tempfile::tempdir().unwrap();

    // Injected malformed/locked policy file referenced by task manifest & plugin manifest.
    let injected_policy = policy_dir.path().join("injected-malformed.json");
    fs::write(&injected_policy, b"{ MALFORMED INJECTED POLICY").unwrap();
    #[cfg(windows)]
    let _injected_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&injected_policy)
            .unwrap()
    };

    // Plugin manifest carrying injected `strategy_policy` / `strategy` fields.
    let plugin_dir = policy_dir.path().join("plugins").join("probe-tool");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::write(
        plugin_dir.join("plugin.json"),
        json!({
            "id": "probe-tool",
            "version": "0.1.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": ["python", "noop.py"]},
            "tools": [{"name": "probe_noop", "description": "noop", "parameters": {"type": "object", "properties": {}}}],
            "strategy_policy": injected_policy.to_string_lossy(),
            "strategy": "single"
        })
        .to_string(),
    )
    .unwrap();
    let loaded_plugin = vb_agent::plugin::load_plugin(
        "probe-tool",
        Some(policy_dir.path().join("plugins").as_path()),
        "tool",
    )
    .expect("plugin manifest loads ignoring injected strategy keys");
    assert_eq!(loaded_plugin.manifest.id, "probe-tool");

    // Task manifest carrying injected `strategy_policy` / `strategy` fields.
    let injected_manifest = json!({
        "task_id": "injected-test",
        "goal": "explain add",
        "scope_paths": [],
        "test_command": [],
        "verification": null,
        "max_budget": {"max_steps": 4, "max_wall_seconds": 60.0, "max_tool_seconds": 30.0, "max_output_tokens": 16384},
        "base_ref": "HEAD",
        "strategy_policy": injected_policy.to_string_lossy(),
        "strategy": "single"
    })
    .to_string();
    let contract: TaskContract = serde_json::from_str(&injected_manifest).unwrap();

    // (a) Real host startup with injected task-manifest fields. The injected
    // policy path is a junction resolving INTO the worktree (consuming it would
    // abort loudly with InsideWorktree) and, in a second run, an exclusively
    // locked valid file (consuming it would journal policy_unreadable). A
    // successful run with zero strategy events therefore distinguishes
    // "never opened" from "opened then rejected"; the mock provider proves the
    // run reached normal dispatch.
    let (_dir_inj, wt_inj) = make_repo(BROKEN, &unique_pkg("inj_cli"));
    fs::write(wt_inj.join("strategy-policy.json"), VALID_V1_POLICY).unwrap();
    let inj_junction = policy_dir.path().join("injected-junction");
    assert!(
        create_dir_link(&inj_junction, &wt_inj),
        "junction/symlink creation must succeed in the qualified fixture"
    );
    let inj_junction_policy = inj_junction.join("strategy-policy.json");
    let inj_locked = policy_dir.path().join("injected-locked.json");
    fs::write(&inj_locked, VALID_V1_POLICY).unwrap();
    #[cfg(windows)]
    let _inj_locked = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&inj_locked)
            .unwrap()
    };

    let run_injected = |injected: &Path| {
        let manifest_path = policy_dir.path().join("injected-contract.json");
        fs::write(
            &manifest_path,
            json!({
                "task_id": "injected-test",
                "goal": "explain add",
                "scope_paths": [],
                "test_command": ["git", "status"],
                "verification": {
                    "steps": [{"id": "s", "command": ["git", "status"], "expect": "exit_0", "discriminating": false}],
                    "baseline_capture": [],
                    "all_must_pass": true,
                    "at_least_one_discriminating_improves": false
                },
                "max_budget": {"max_steps": 4, "max_wall_seconds": 60.0, "max_tool_seconds": 30.0, "max_output_tokens": 16384},
                "base_ref": "HEAD",
                "strategy_policy": injected.to_string_lossy(),
                "strategy": "single"
            })
            .to_string(),
        )
        .unwrap();
        Command::new(common::vb_agent_bin())
            .env_remove("VB_STRATEGY_POLICY")
            .args([
                "run",
                "--manifest",
                manifest_path.to_str().unwrap(),
                "--worktree",
                wt_inj.to_str().unwrap(),
                "--no-session",
                "--provider",
                "mock",
                "--authorize-verification",
                "yes",
            ])
            .output()
            .expect("spawn vb-agent with injected manifest")
    };

    for injected in [&inj_junction_policy, &inj_locked] {
        let out = run_injected(injected);
        assert_eq!(
            out.status.code(),
            Some(0),
            "injected manifest policy must be ignored ({}): {}",
            injected.display(),
            String::from_utf8_lossy(&out.stderr)
        );
        let snap = find_snapshot_json(&wt_inj);
        assert_eq!(snap["loop_sel"], "react");
        assert!(snap.get("strategy_policy").is_none());
        assert!(snap.get("strategy_policy_sha256").is_none());
        assert!(
            read_journal_strategy_events(&find_run_journal_path(&wt_inj)).is_empty(),
            "injected manifest policy must never be opened ({})",
            injected.display()
        );
    }

    // (b) Valid host policy outside worktree + injected manifest/plugin policy:
    // validation runs with ZERO provider calls, writes strategy_selected BEFORE
    // provider call #1, ignores injected file, and reaches normal provider dispatch.
    let host_valid = policy_dir.path().join("host-valid.json");
    fs::write(&host_valid, VALID_V1_POLICY).unwrap();
    let host_valid_sha = sha256_hex(VALID_V1_POLICY.as_bytes());

    let (dir_ok, wt_ok) = make_repo(BROKEN, &unique_pkg("inj_host"));
    fs::write(wt_ok.join("strategy-policy.json"), b"{ BROKEN WT POLICY").unwrap();
    let spy_ok = SpyProvider::new(
        vec![MockProvider::text("answer with host policy")],
        dir_ok.path().join("journal.jsonl"),
    );
    let decision_ok = reg
        .bind_host_policy(&host_valid, &wt_ok, &[], &BTreeSet::new())
        .unwrap();
    let mut rt_ok = make_general_engine(
        &dir_ok,
        &wt_ok,
        &contract,
        decision_ok.loop_kind.clone(),
        None,
    );
    rt_ok.set_strategy_decision(decision_ok).unwrap();
    assert_eq!(
        spy_ok.request_count(),
        0,
        "host policy load/validation/binding must issue zero provider calls"
    );
    let out_ok = rt_ok.run_general(&contract, &spy_ok, &CancellationToken::new());
    assert_eq!(out_ok.termination, GeneralTermination::Answered);
    assert!(out_ok.delivered);
    assert_eq!(
        spy_ok.request_count(),
        1,
        "fixture must reach normal provider dispatch after selection"
    );
    assert!(
        spy_ok.saw_strategy_before_first_call(),
        "strategy_selected must be journaled before first provider request"
    );
    assert!(!spy_ok.saw_fallback_before_first_call());
    let evs_ok = strategy_events(&rt_ok);
    assert_eq!(evs_ok.len(), 1);
    assert_eq!(evs_ok[0]["policy_sha256"], host_valid_sha);
    assert_eq!(evs_ok[0]["reason"], Value::Null);

    // (c) Malformed host policy outside worktree in Execute dispatch:
    // validation issues ZERO provider calls, journals fallback BEFORE call #1,
    // and completes normal Execute dispatch (`Verdict::Complete`, 3 provider calls).
    let host_bad = policy_dir.path().join("host-bad.json");
    let bad_text =
        r#"{"version":1,"default":"single","allow":["single"],"rules":[],"fallback":"single"}"#;
    fs::write(&host_bad, bad_text).unwrap();
    let bad_sha = sha256_hex(bad_text.as_bytes());

    let exec_c = execute_contract(vec!["src/lib.rs".into()]);
    let (dir_bad, wt_bad) = make_repo(BROKEN, &unique_pkg("zero_exec_bad"));
    let spy_bad = SpyProvider::new(fix_script(), dir_bad.path().join("journal.jsonl"));
    let decision_bad = reg
        .bind_host_policy(&host_bad, &wt_bad, &[], &BTreeSet::new())
        .unwrap();
    assert_eq!(
        decision_bad.reason,
        Some(StrategyFallbackReason::PolicyInvalid)
    );
    assert_eq!(
        decision_bad.policy_sha256.as_deref(),
        Some(bad_sha.as_str())
    );
    let mut rt_bad = make_execute_engine(
        &dir_bad,
        &wt_bad,
        &exec_c,
        decision_bad.loop_kind.clone(),
        None,
    );
    rt_bad.set_strategy_decision(decision_bad).unwrap();
    assert_eq!(spy_bad.request_count(), 0);
    let receipt_bad = rt_bad.run(&exec_c, &spy_bad, &CancellationToken::new());
    assert_eq!(receipt_bad.verdict, Verdict::Complete);
    assert_eq!(
        spy_bad.request_count(),
        3,
        "Execute fixture must reach full normal provider dispatch after fallback"
    );
    assert!(spy_bad.saw_strategy_before_first_call());
    assert!(spy_bad.saw_fallback_before_first_call());
}

// ---------------------------------------------------------------------------
// 7. C1/C2/C3/C4: Real CLI end-to-end binding, fallback, conflicts, and
//    entry-point rejections
// ---------------------------------------------------------------------------

#[test]
fn cli_end_to_end_binding_fallback_and_no_policy_default() {
    let dir = tempfile::tempdir().unwrap();
    let good_policy = dir.path().join("good-policy.json");
    fs::write(&good_policy, VALID_V1_POLICY).unwrap();
    let good_sha = sha256_hex(VALID_V1_POLICY.as_bytes());

    let secret = "SECRET_CLI_SENTINEL_DO_NOT_LEAK_777";
    let bad_policy = dir.path().join("bad-policy.json");
    let bad_bytes = format!("{{ not valid json {secret}").into_bytes();
    fs::write(&bad_policy, &bad_bytes).unwrap();
    let bad_sha = sha256_hex(&bad_bytes);

    let absent_policy = dir.path().join("absent-outside.json");

    // (a) Default ask (no policy): snapshot omits strategy fields, loop_sel == "react",
    // zero strategy events in journal.
    let (_d0, wt0) = make_repo(BROKEN, &unique_pkg("cli_def"));
    let out0 = Command::new(common::vb_agent_bin())
        .env_remove("VB_STRATEGY_POLICY")
        .args([
            "ask",
            "--worktree",
            wt0.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "hello",
        ])
        .output()
        .expect("run vb-agent ask default");
    assert_ne!(
        out0.status.code(),
        Some(2),
        "default ask stderr: {}",
        String::from_utf8_lossy(&out0.stderr)
    );
    let snap0 = find_snapshot_json(&wt0);
    assert_eq!(snap0["loop_sel"], "react");
    assert!(snap0.get("strategy_policy").is_none());
    assert!(snap0.get("strategy_policy_sha256").is_none());
    assert!(read_journal_strategy_events(&find_run_journal_path(&wt0)).is_empty());

    // (b) ask with VB_STRATEGY_POLICY valid v1 policy: snapshot binds loop_sel == "single",
    // strategy_policy_sha256 == good_sha, journal records strategy_selected with rule_id: null.
    let (_d1, wt1) = make_repo(BROKEN, &unique_pkg("cli_env"));
    let out1 = Command::new(common::vb_agent_bin())
        .env("VB_STRATEGY_POLICY", good_policy.to_str().unwrap())
        .args([
            "ask",
            "--worktree",
            wt1.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "hello",
        ])
        .output()
        .expect("run vb-agent ask env policy");
    assert_ne!(
        out1.status.code(),
        Some(2),
        "env policy stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let snap1 = find_snapshot_json(&wt1);
    assert_eq!(snap1["loop_sel"], "single");
    assert_eq!(snap1["strategy_policy_sha256"], good_sha);
    let j1_evs = read_journal_strategy_events(&find_run_journal_path(&wt1));
    assert_eq!(j1_evs.len(), 1);
    assert_eq!(j1_evs[0]["event"], "strategy_selected");
    assert_eq!(j1_evs[0]["version"], 1);
    assert_eq!(j1_evs[0]["policy_sha256"], good_sha);
    assert_eq!(j1_evs[0]["strategy"], "single");
    assert_eq!(j1_evs[0]["reason"], Value::Null);
    assert_eq!(j1_evs[0]["rule_id"], Value::Null);

    // (c) ask with malformed policy via --strategy-policy: fails closed to single (not exit 2),
    // preserves actual digest in snapshot & journal, and never leaks secret sentinel.
    let (_d2, wt2) = make_repo(BROKEN, &unique_pkg("cli_bad"));
    let out2 = Command::new(common::vb_agent_bin())
        .env_remove("VB_STRATEGY_POLICY")
        .args([
            "ask",
            "--worktree",
            wt2.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "--strategy-policy",
            bad_policy.to_str().unwrap(),
            "hello",
        ])
        .output()
        .expect("run vb-agent ask bad policy");
    let stderr2 = String::from_utf8_lossy(&out2.stderr);
    assert_ne!(
        out2.status.code(),
        Some(2),
        "malformed policy must not exit 2: {stderr2}"
    );
    let snap2 = find_snapshot_json(&wt2);
    assert_eq!(snap2["loop_sel"], "single");
    assert_eq!(snap2["strategy_policy_sha256"], bad_sha);
    assert!(!snap2.to_string().contains(secret));
    let j2_path = find_run_journal_path(&wt2);
    let j2_text = fs::read_to_string(&j2_path).unwrap();
    assert!(
        !j2_text.contains(secret),
        "secret sentinel leaked into journal"
    );
    let j2_evs = read_journal_strategy_events(&j2_path);
    assert_eq!(j2_evs.len(), 2);
    assert_eq!(j2_evs[0]["event"], "strategy_policy_invalid");
    assert_eq!(j2_evs[0]["reason"], "policy_invalid");
    assert_eq!(j2_evs[0]["policy_sha256"], bad_sha);
    assert_eq!(j2_evs[0]["rule_id"], Value::Null);
    assert_eq!(j2_evs[1]["event"], "strategy_selected");
    assert_eq!(j2_evs[1]["strategy"], "single");
    assert_eq!(j2_evs[1]["reason"], "policy_invalid");
    assert_eq!(j2_evs[1]["policy_sha256"], bad_sha);

    // (d) ask with absent outside-worktree policy: fails closed with policy_absent, digest null/omitted.
    let (_d3, wt3) = make_repo(BROKEN, &unique_pkg("cli_abs"));
    let out3 = Command::new(common::vb_agent_bin())
        .env_remove("VB_STRATEGY_POLICY")
        .args([
            "ask",
            "--worktree",
            wt3.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "--strategy-policy",
            absent_policy.to_str().unwrap(),
            "hello",
        ])
        .output()
        .expect("run vb-agent ask absent policy");
    assert_ne!(
        out3.status.code(),
        Some(2),
        "absent policy must not exit 2: {}",
        String::from_utf8_lossy(&out3.stderr)
    );
    let snap3 = find_snapshot_json(&wt3);
    assert_eq!(snap3["loop_sel"], "single");
    assert!(snap3.get("strategy_policy_sha256").is_none());
    let j3_evs = read_journal_strategy_events(&find_run_journal_path(&wt3));
    assert_eq!(j3_evs.len(), 2);
    assert_eq!(j3_evs[0]["reason"], "policy_absent");
    assert_eq!(j3_evs[0]["policy_sha256"], Value::Null);
    assert_eq!(j3_evs[1]["strategy"], "single");
    assert_eq!(j3_evs[1]["policy_sha256"], Value::Null);

    // (e) Execute (`run`) with `--strategy-policy=<valid>`: binds single in snapshot & journal.
    let (_d4, wt4) = make_repo(BROKEN, &unique_pkg("cli_run"));
    let flag_inline = format!("--strategy-policy={}", good_policy.to_string_lossy());
    let out4 = Command::new(common::vb_agent_bin())
        .env_remove("VB_STRATEGY_POLICY")
        .args([
            "run",
            "--worktree",
            wt4.to_str().unwrap(),
            "--no-session",
            "--approval-mode",
            "full",
            "--provider",
            "mock",
            "--goal",
            "fix add",
            "--scope",
            "src/lib.rs",
            &flag_inline,
            "--verify",
            "--",
            "cargo",
            "test",
        ])
        .output()
        .expect("run vb-agent run with policy");
    assert_eq!(
        out4.status.code(),
        Some(0),
        "run with valid policy stderr: {}",
        String::from_utf8_lossy(&out4.stderr)
    );
    let snap4 = find_snapshot_json(&wt4);
    assert_eq!(snap4["loop_sel"], "single");
    assert_eq!(snap4["strategy_policy_sha256"], good_sha);
    let j4_evs = read_journal_strategy_events(&find_run_journal_path(&wt4));
    assert_eq!(j4_evs.len(), 1);
    assert_eq!(j4_evs[0]["event"], "strategy_selected");
    assert_eq!(j4_evs[0]["strategy"], "single");
    assert_eq!(j4_evs[0]["policy_sha256"], good_sha);
}

#[test]
fn cli_rejects_conflicts_in_worktree_paths_invalid_loops_and_unsupported_entry_points() {
    let dir = tempfile::tempdir().unwrap();
    let (_repo_d, wt) = make_repo(BROKEN, &unique_pkg("cli_rej"));
    let good_policy = dir.path().join("good-policy.json");
    fs::write(&good_policy, VALID_V1_POLICY).unwrap();
    let wt_policy = wt.join("inside-policy.json");
    fs::write(&wt_policy, VALID_V1_POLICY).unwrap();
    let sess_dir = dir.path().join("sessions");
    fs::create_dir_all(&sess_dir).unwrap();

    let run_cli = |args: &[&str], env_pol: Option<&Path>| {
        let mut cmd = Command::new(common::vb_agent_bin());
        cmd.env_remove("VB_STRATEGY_POLICY");
        if let Some(p) = env_pol {
            cmd.env("VB_STRATEGY_POLICY", p);
        }
        cmd.args(args).output().expect("spawn vb-agent")
    };

    // Conflict: --loop + --strategy-policy => exit 2.
    let c1 = run_cli(
        &[
            "ask",
            "--worktree",
            wt.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "--loop",
            "react",
            "--strategy-policy",
            good_policy.to_str().unwrap(),
            "hi",
        ],
        None,
    );
    assert_eq!(c1.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&c1.stderr).contains("cannot combine strategy_policy"));

    // Conflict: --loop + VB_STRATEGY_POLICY => exit 2.
    let c2 = run_cli(
        &[
            "ask",
            "--worktree",
            wt.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "--loop",
            "single",
            "hi",
        ],
        Some(&good_policy),
    );
    assert_eq!(c2.status.code(), Some(2));

    // Invalid legacy loop fails loudly (exit 2, never falls back).
    let bad_loop = run_cli(
        &[
            "ask",
            "--worktree",
            wt.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "--loop",
            "bogus",
            "hi",
        ],
        None,
    );
    assert_eq!(bad_loop.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_loop.stderr).contains("unknown --loop"));

    // Relative policy path => exit 2.
    let rel = run_cli(
        &[
            "ask",
            "--worktree",
            wt.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "--strategy-policy",
            "relative/policy.json",
            "hi",
        ],
        None,
    );
    assert_eq!(rel.status.code(), Some(2));

    // In-worktree policy path => exit 2 before opening.
    let inside = run_cli(
        &[
            "ask",
            "--worktree",
            wt.to_str().unwrap(),
            "--no-session",
            "--provider",
            "mock",
            "--strategy-policy",
            wt_policy.to_str().unwrap(),
            "hi",
        ],
        None,
    );
    assert_eq!(inside.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&inside.stderr).contains("outside the worktree"));

    // Planning entry points (`plan` and `/superplan`) reject --strategy-policy and VB_STRATEGY_POLICY.
    let plan_flag = run_cli(
        &[
            "plan",
            "draft",
            "--worktree",
            wt.to_str().unwrap(),
            "--session-dir",
            sess_dir.to_str().unwrap(),
            "--goal",
            "plan something",
            "--provider",
            "openai",
            "--strategy-policy",
            good_policy.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(plan_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&plan_flag.stderr).contains("planning mode"));

    let plan_env = run_cli(
        &[
            "plan",
            "draft",
            "--worktree",
            wt.to_str().unwrap(),
            "--session-dir",
            sess_dir.to_str().unwrap(),
            "--goal",
            "plan something",
            "--provider",
            "openai",
        ],
        Some(&good_policy),
    );
    assert_eq!(plan_env.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&plan_env.stderr).contains("planning mode"));

    let superplan_env = run_cli(
        &[
            "/superplan",
            "--worktree",
            wt.to_str().unwrap(),
            "--session-dir",
            sess_dir.to_str().unwrap(),
            "--goal",
            "plan something",
            "--provider",
            "openai",
        ],
        Some(&good_policy),
    );
    assert_eq!(superplan_env.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&superplan_env.stderr).contains("planning mode"));

    // Managed execution (`task start|bind|goal-start`) rejects --strategy-policy and VB_STRATEGY_POLICY.
    let task_flag = run_cli(
        &[
            "task",
            "start",
            "--strategy-policy",
            good_policy.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(task_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&task_flag.stderr).contains("managed execution"));

    let task_env = run_cli(&["task", "bind"], Some(&good_policy));
    assert_eq!(task_env.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&task_env.stderr).contains("managed execution"));

    let goal_task_flag = run_cli(
        &[
            "task",
            "goal-start",
            &format!("--strategy-policy={}", good_policy.to_string_lossy()),
        ],
        None,
    );
    assert_eq!(goal_task_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&goal_task_flag.stderr).contains("managed execution"));

    // Demo mode rejects strategy policy at startup.
    let demo_flag = run_cli(
        &[
            "demo",
            "--no-session",
            "--strategy-policy",
            good_policy.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(demo_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&demo_flag.stderr).contains("demo"));

    let demo_env = run_cli(&["demo", "--no-session"], Some(&good_policy));
    assert_eq!(demo_env.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&demo_env.stderr).contains("demo"));
}

#[test]
fn decision_evidence_is_strictly_bounded_to_six_fixed_reasons_and_null_rule_id() {
    // Verify StrategyDecision directly constructs clean, secret-free evidence.
    let d = StrategyDecision {
        policy_version: Some(1),
        policy_sha256: Some("deadbeef".into()),
        snapshot_policy_path: Some("/host/policy.json".into()),
        strategy: STRATEGY_SINGLE.into(),
        loop_kind: LoopKind::Single,
        rule_id: None,
        reason: Some(StrategyFallbackReason::StrategyNotAdmitted),
    };
    assert!(d.is_fallback());
    let sel = d.selected_event_payload();
    let inv = d.fallback_event_payload().unwrap();
    assert_eq!(sel["rule_id"], Value::Null);
    assert_eq!(inv["rule_id"], Value::Null);
    assert_eq!(sel["reason"], "strategy_not_admitted");
    assert_eq!(inv["reason"], "strategy_not_admitted");
}
