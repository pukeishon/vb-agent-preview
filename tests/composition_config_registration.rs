use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use tempfile::TempDir;
use vb_agent::config::{self, CliInput, ConfigFile, Profile, Snapshot};
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::policy::default_policy;
use vb_agent::runtime::default_generated_roots;

#[test]
fn policy_path_and_validated_bytes_are_part_of_snapshot_identity() {
    let mut profiles = std::collections::BTreeMap::new();
    profiles.insert("default".to_string(), Profile::default());
    let cf = ConfigFile {
        version: Some(1),
        profile: Some("default".into()),
        profiles: Some(profiles),
    };
    let r1 = config::resolve(
        &CliInput {
            capability_policy: Some("policy-a.json".into()),
            ..Default::default()
        },
        Some(&cf),
        |_| None,
    )
    .unwrap();
    let r2 = config::resolve(
        &CliInput {
            capability_policy: Some("policy-b.json".into()),
            ..Default::default()
        },
        Some(&cf),
        |_| None,
    )
    .unwrap();
    let a = Snapshot::from_resolved(&r1, false, "manifest")
        .with_capability_policy_hash(Some("hash-a".into()));
    let b = Snapshot::from_resolved(&r2, false, "manifest")
        .with_capability_policy_hash(Some("hash-b".into()));
    assert_ne!(a.hash(), b.hash());
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&a.to_json()).unwrap()
            ["capability_policy_sha256"],
        "hash-a"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&a.to_json()).unwrap()["capability_policy"],
        "policy-a.json"
    );
}

fn write_plugin(
    root: &Path,
    id: &str,
    tool: &str,
    cap: &str,
    deps: serde_json::Value,
    program: &str,
) {
    let dir = root.join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("plugin.json"), json!({
        "id":id, "version":"0.1.0", "protocol_version":"1", "roles":["tool"],
        "backend":"subprocess", "entry":{"command":["python", program]},
        "tools":[{"name":tool,"description":"test","parameters":{"type":"object","properties":{}}}],
        "capabilities":[{"name":cap,"version":"1.0.0","tool":tool}],
        "dependencies":deps
    }).to_string()).unwrap();
}

fn engine(d: &TempDir, ids: &[&str]) -> Engine {
    let root = d.path();
    Engine::new(EngineConfig {
        model_id: "mock".into(),
        worktree: root.join("wt"),
        index_path: root.join("idx"),
        journal_path: root.join("journal.jsonl"),
        policy: default_policy(),
        scope_paths: vec!["src".into()],
        context_budget_tokens: vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: default_generated_roots(),
        candidate_overrides: vec![],
        loop_kind: vb_agent::LoopKind::React,
        plugin_dir: Some(root.join("plugins")),
        tool_plugins: ids.iter().map(|s| s.to_string()).collect(),
    })
}

#[test]
fn missing_dependency_or_tool_collision_refuses_before_any_spawn_and_clears_registry() {
    for (dep, collision) in [(true, false), (false, true)] {
        let d = TempDir::new().unwrap();
        let plugins = d.path().join("plugins");
        let needs = if dep {
            json!([{"capability":"missing.cap", "requirement":">=1.0.0"}])
        } else {
            json!([])
        };
        write_plugin(&plugins, "first", "same", "first.cap", needs, "one.py");
        if collision {
            write_plugin(
                &plugins,
                "second",
                "same",
                "second.cap",
                json!([]),
                "two.py",
            );
        }
        let ids: Vec<&str> = if collision {
            vec!["first", "second"]
        } else {
            vec!["first"]
        };
        let rt = engine(&d, &ids);
        assert!(rt.startup_error().is_some());
        assert!(rt.list_capabilities().is_empty());
        let journal = fs::read_to_string(d.path().join("journal.jsonl")).unwrap();
        assert!(
            !journal.contains("plugin_spawned"),
            "preflight spawned plugin: {}",
            journal
        );
    }
}

#[test]
fn spawn_failure_clears_registry_and_journals_prior_host_end_once() {
    let d = TempDir::new().unwrap();
    let plugins = d.path().join("plugins");
    write_plugin(
        &plugins,
        "first",
        "first_tool",
        "first.cap",
        json!([]),
        "one.py",
    );
    fs::write(plugins.join("first/one.py"), "import sys,json\nfor line in sys.stdin:\n v=json.loads(line)\n if v.get('method')=='init': print(json.dumps({'id':0,'ok':True}),flush=True)\n").unwrap();
    write_plugin(
        &plugins,
        "second",
        "second_tool",
        "second.cap",
        json!([]),
        "missing.py",
    );
    let rt = engine(&d, &["first", "second"]);
    assert!(rt.startup_error().is_some());
    assert!(rt.list_capabilities().is_empty());
    let text = fs::read_to_string(d.path().join("journal.jsonl")).unwrap();
    assert_eq!(text.matches("\"event\":\"plugin_spawned\"").count(), 1);
    assert_eq!(text.matches("\"event\":\"plugin_end\"").count(), 1);
}

#[test]
fn malformed_response_and_nested_frames_kill_host_without_resynchronization() {
    for mode in [
        "non_json",
        "bad_method",
        "missing_id",
        "missing_ok",
        "wrong_id",
    ] {
        let d = TempDir::new().unwrap();
        let plugins = d.path().join("plugins");
        write_plugin(
            &plugins,
            "malformed",
            "probe",
            "probe.frame",
            json!([]),
            "bad.py",
        );
        fs::write(plugins.join("malformed/bad.py"), r#"import json,sys
for line in sys.stdin:
 v=json.loads(line)
 if v.get('method')=='init':
  print(json.dumps({'id':0,'ok':True}),flush=True)
 elif v.get('method')=='execute':
  mode=v['params']['args'].get('mode')
  if mode=='non_json': print('INVALID JSON',flush=True)
  if mode=='bad_method': print(json.dumps({'id':1,'method':123,'params':{}}),flush=True)
  if mode=='missing_id': print(json.dumps({'method':'host.call','params':{}}),flush=True)
  if mode=='missing_ok': print(json.dumps({'id':v['id'],'result':{'output':'bad'}}),flush=True)
  if mode=='wrong_id': print(json.dumps({'id':v['id']+1,'ok':True,'result':{'output':'bad'}}),flush=True)
"#).unwrap();
        let mut rt = engine(&d, &["malformed"]);
        assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
        rt.set_capability_policy(vec![("plugin:driver".into(), "probe.frame".into())]);
        let error = rt
            .capability_call(
                "plugin:driver",
                "probe.frame",
                json!({"mode":mode}),
                1000,
                &vb_agent::types::CancellationToken::new(),
            )
            .unwrap_err();
        assert!(
            error.message().contains("plugin reply")
                || error.message().contains("nested request")
                || error.message().contains("neither method nor ok")
                || error.message().contains("response id mismatch")
                || error.message().contains("both method and ok"),
            "{}: {:?}",
            mode,
            error
        );
        let second = rt
            .capability_call(
                "plugin:driver",
                "probe.frame",
                json!({}),
                1000,
                &vb_agent::types::CancellationToken::new(),
            )
            .unwrap_err();
        assert!(
            second.message().contains("dead"),
            "{}: host reused after desync: {:?}",
            mode,
            second
        );
    }
}

#[test]
fn malformed_capability_manifest_fails_closed_without_spawn() {
    let d = TempDir::new().unwrap();
    let plugins = d.path().join("plugins");
    write_plugin(&plugins, "first", "doit", "first.cap", json!([]), "one.py");
    let path: PathBuf = plugins.join("first/plugin.json");
    let mut value: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    value["capabilities"][0]["verison"] = json!("2.0.0");
    fs::write(&path, value.to_string()).unwrap();
    let rt = engine(&d, &["first"]);
    assert!(rt.startup_error().is_some());
    assert!(rt.list_capabilities().is_empty());
    assert!(!fs::read_to_string(d.path().join("journal.jsonl"))
        .unwrap()
        .contains("plugin_spawned"));
}
