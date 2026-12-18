//! Phase 1 acceptance tests — composition seam (C1 registration/resolution,
//! C3 config authorization, C7 service-boundary integration) plus NDJSON
//! compatibility. Budget-fence unit tests live in `src/runtime.rs`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::broker::{AuthorizationPolicy, Broker, CapabilityDecl, DependencyDecl};
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::plugin::{LoadedPlugin, PluginEntry, PluginManifest, PluginToolDecl};
use vb_agent::policy::default_policy;
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::CancellationToken;

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

fn manifest(id: &str, caps: &[(&str, &str, &str)], deps: &[(&str, &str)]) -> LoadedPlugin {
    LoadedPlugin {
        manifest: PluginManifest {
            id: id.into(),
            version: "0.1.0".into(),
            protocol_version: "1".into(),
            roles: vec!["tool".into()],
            backend: "subprocess".into(),
            entry: PluginEntry {
                command: vec!["python3".into(), "x.py".into()],
            },
            tools: caps
                .iter()
                .map(|(_, _, t)| PluginToolDecl {
                    name: (*t).into(),
                    description: "test".into(),
                    parameters: json!({}),
                })
                .collect(),
            capabilities: caps
                .iter()
                .map(|(n, v, t)| CapabilityDecl {
                    name: (*n).into(),
                    version: (*v).into(),
                    tool: (*t).into(),
                    description: String::new(),
                })
                .collect(),
            dependencies: deps
                .iter()
                .map(|(c, r)| DependencyDecl {
                    capability: (*c).into(),
                    requirement: (*r).into(),
                })
                .collect(),
            api_key_env: vec![],
            endpoints: vec![],
            browser_capabilities: None,
        },
        dir: PathBuf::from("/nonexistent"),
        manifest_sha256: String::new(),
        code_sha256: vec![],
    }
}

fn cfg(journal: PathBuf, tool_plugins: Vec<String>) -> EngineConfig {
    let root = journal.parent().unwrap().to_path_buf();
    EngineConfig {
        model_id: "mock".into(),
        worktree: root.clone(),
        index_path: root.join("idx"),
        journal_path: journal,
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: Some(plugins_dir()),
        tool_plugins,
    }
}

#[test]
fn c1_two_versions_coexist_under_one_provider_and_resolve_highest() {
    let b = Broker::new(AuthorizationPolicy::default());
    b.register_manifest(&manifest("calc", &[("math.add", "1.2.0", "add")], &[]))
        .unwrap();
    b.register_manifest(&manifest("calc", &[("math.add", "1.3.0", "add")], &[]))
        .unwrap();
    let got = b.resolve("math.add", ">=1.0.0").unwrap();
    assert_eq!(format!("{}@{}", got.plugin_id, got.version), "calc@1.3.0");
    assert_eq!(b.list().len(), 2, "both versions remain registered");
}

#[test]
fn c1_duplicate_complete_tuple_rejected() {
    let b = Broker::new(AuthorizationPolicy::default());
    b.register_manifest(&manifest("calc", &[("math.add", "1.2.0", "add")], &[]))
        .unwrap();
    let dup = b.register_manifest(&manifest("calc", &[("math.add", "1.2.0", "add")], &[]));
    assert!(dup.is_err(), "exact duplicate must be rejected");
    // Same name/version/provider but a different tool is a distinct identity.
    let other_tool = b.register_manifest(&manifest("calc", &[("math.add", "1.2.0", "add2")], &[]));
    assert!(
        other_tool.is_ok(),
        "different tool is a distinct capability"
    );
}

#[test]
fn registration_is_atomic_and_rejects_invalid_bindings() {
    let b = Broker::new(AuthorizationPolicy::default());
    assert!(b
        .register_manifest(&manifest(
            "calc",
            &[("math.add", "1.0.0", "add"), ("math.sub", "invalid", "add")],
            &[]
        ))
        .is_err());
    assert!(b.list().is_empty());
    assert!(b
        .register_manifest(&manifest("calc", &[("", "1.0.0", "add")], &[]))
        .is_err());
    let mut bad = manifest("calc", &[("math.add", "1.0.0", "missing")], &[]);
    bad.manifest.tools.clear();
    assert!(b.register_manifest(&bad).is_err());
    assert!(b.list().is_empty());
}

#[test]
fn unauthorized_lookup_does_not_reveal_registry_and_is_journaled() {
    let b = Broker::new(AuthorizationPolicy::default());
    let e = b
        .call(
            "plugin:x",
            "missing.cap",
            json!({}),
            Instant::now() + Duration::from_secs(1),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(e.code(), "authorization_denied");
    let events = b.drain_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["event"], "capability_authorization_denied");
}

#[test]
fn policy_typo_refused_instead_of_silently_defaulting() {
    assert!(AuthorizationPolicy::from_json(
        r#"{"allows":[{"caller":"plugin:x","capability":"math.add"}]}"#
    )
    .is_err());
}

#[test]
fn c1_single_provider_per_name_enforced_separately() {
    let b = Broker::new(AuthorizationPolicy::default());
    b.register_manifest(&manifest("calc", &[("math.add", "1.2.0", "add")], &[]))
        .unwrap();
    let second = b.register_manifest(&manifest("other", &[("math.add", "1.2.0", "add")], &[]));
    assert!(
        second.is_err(),
        "a second provider for one name must be rejected"
    );
}

#[test]
fn c1_prerelease_excluded_unless_explicitly_requested() {
    let b = Broker::new(AuthorizationPolicy::default());
    b.register_manifest(&manifest(
        "calc",
        &[("math.add", "2.0.0-alpha.1", "add")],
        &[],
    ))
    .unwrap();
    assert!(
        b.resolve("math.add", ">=1.0.0").is_err(),
        "pre-release must not satisfy a stable requirement"
    );
    let got = b.resolve("math.add", ">=2.0.0-alpha.1").unwrap();
    assert_eq!(got.version.to_string(), "2.0.0-alpha.1");
}

#[test]
fn c3_config_policy_deny_is_fail_closed_and_not_dispatched() {
    let d = TempDir::new().unwrap();
    let policy_path = d.path().join("policy.json");
    std::fs::write(
        &policy_path,
        json!({"allow": [{"caller": "plugin:driver", "capability": "other.thing"}]}).to_string(),
    )
    .unwrap();
    let mut b = Broker::new(AuthorizationPolicy::default());
    b.set_policy_from_file(&policy_path).unwrap();
    b.register_manifest(&manifest("calc", &[("math.add", "1.2.0", "add")], &[]))
        .unwrap();
    let err = b
        .call(
            "plugin:driver",
            "math.add",
            json!({"a": 1, "b": 2}),
            Instant::now() + Duration::from_secs(1),
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(err.code(), "authorization_denied");
    assert!(
        !b.drain_events()
            .iter()
            .any(|e| e["event"] == "capability_call"),
        "denied call must not be dispatched"
    );
}

#[test]
fn c3_default_deny_without_policy() {
    let d = TempDir::new().unwrap();
    let mut rt = Engine::new(cfg(d.path().join("journal.jsonl"), vec!["calc".into()]));
    let err = rt
        .capability_call(
            "plugin:driver",
            "math.add",
            json!({"a": 1, "b": 2}),
            1_000,
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert_eq!(
        err.code(),
        "authorization_denied",
        "no policy must default-deny"
    );
}

#[test]
fn runtime_capability_call_nested_and_journaled() {
    let d = TempDir::new().unwrap();
    let journal = d.path().join("journal.jsonl");
    let mut rt = Engine::new(cfg(journal.clone(), vec!["calc".into(), "report".into()]));
    rt.set_capability_policy(vec![
        ("plugin:driver".into(), "report.compose".into()),
        ("plugin:report".into(), "math.add".into()),
    ]);
    let v = rt
        .capability_call(
            "plugin:driver",
            "report.compose",
            json!({"text": "hello"}),
            10_000,
            &CancellationToken::new(),
        )
        .expect("nested call");
    assert_eq!(v["report"], json!("sum=3 text=hello"));
    rt.drain_capability_events();
    let text = std::fs::read_to_string(&journal).unwrap();
    assert!(text.contains("capability_call"));
    assert!(text.contains("capability_result"));
    let entries: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let calls: std::collections::HashSet<u64> = entries
        .iter()
        .filter(|e| e["payload"]["event"] == "capability_call")
        .map(|e| {
            assert_eq!(
                e["payload"]["seq"], e["seq"],
                "payload seq must be actual Runtime journal seq"
            );
            let p = &e["payload"];
            let expected = vb_agent::types::sha256_hex(
                format!(
                    "vbag-cap/1{}{}{}",
                    p["capability"].as_str().unwrap(),
                    p["caller"].as_str().unwrap(),
                    serde_json::to_string(&p["args"]).unwrap()
                )
                .as_bytes(),
            );
            assert_eq!(p["args_hash"], expected);
            e["seq"].as_u64().unwrap()
        })
        .collect();
    assert_eq!(calls.len(), 2, "outer and nested calls");
    for e in entries
        .iter()
        .filter(|e| e["payload"]["event"] == "capability_result")
    {
        assert!(
            calls.contains(&e["payload"]["call_seq"].as_u64().unwrap()),
            "result not paired: {:?}",
            e
        );
        assert!(e["payload"]["result_hash"].is_string());
    }
}

#[test]
fn ndjson_wordcount_still_works() {
    let d = TempDir::new().unwrap();
    let mut rt = Engine::new(cfg(
        d.path().join("journal.jsonl"),
        vec!["poc-tool-wordcount".into()],
    ));
    assert!(rt.startup_error().is_none());
    let (out, trunc) = rt
        .execute_plugin_tool(
            "word_count",
            json!({"text": "a b c"}),
            10_000,
            &CancellationToken::new(),
        )
        .expect("word_count");
    assert!(!trunc);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["words"], 3);
}
