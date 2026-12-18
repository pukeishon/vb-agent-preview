//! Phase 4 C5 — Read-only capability-result replay & `vbag-cap-json/2` tests.
//!
//! Covers:
//! - Live nested run -> journal -> replay with plugins/providers disabled & zero `execute` calls
//! - Read-only guarantee (no journal mutation, no completion receipt)
//! - `vbag-cap-json/2` byte rules, numeric profile, & duplicate raw key / depth bound rejection
//! - `legacy-serde/1` vs `portable-canonical/2` labeling, F6 owner adjudication, & mismatch rejection
//! - F2 live-to-disk float round-trip (`0x40499fc44f1b2f60`) & independent Python digest vectors
//! - F3 replay integrity (required result metadata, nested `plugin:<parent provider>` enforcement)
//! - F4 robustness (`u64::MAX` / near-bound `parent.depth`, deep JSON nesting bound)
//! - F5 fail-closed recognized event envelope / field / denial validation
//! - Explicit out-of-coverage domain reporting and `Unknown` effect surfacing without re-execution

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::broker::content_hash;
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::journal::{
    Journal, JournalEntry, KIND_CHECKPOINT, KIND_ENGINE, KIND_MODEL, KIND_TOOL, KIND_VERIFIER,
};
use vb_agent::policy::default_policy;
use vb_agent::replay::{
    canonicalize_vbag_cap_json_v2_str, content_hash_legacy, content_hash_portable,
    encode_vbag_cap_json_v2, replay_journal_entries, replay_journal_file, replay_journal_str,
    CanonicalizationMode, ReplayError, HASH_DOMAIN, MAX_JSON_NESTING_DEPTH, MODE_LEGACY_SERDE_V1,
    MODE_PORTABLE_CANONICAL_V2, PORTABLE_CANONICAL_ENCODING,
};
use vb_agent::runtime::{default_generated_roots, Runtime};
use vb_agent::types::CancellationToken;

fn python_cmd() -> &'static str {
    if cfg!(windows) {
        "python"
    } else {
        "python3"
    }
}

fn cfg_with(plugin_dir: PathBuf, journal: PathBuf, tool_plugins: Vec<String>) -> EngineConfig {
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
        plugin_dir: Some(plugin_dir),
        tool_plugins,
    }
}

fn mk_entry(seq: u64, kind: &str, payload: Value) -> JournalEntry {
    JournalEntry {
        seq,
        kind: kind.to_string(),
        payload,
        workspace_epoch: 0,
        timestamp_ms: 1700000000000 + seq,
        model_id: "mock".into(),
        prompt_tokens: 0,
        completion_tokens: 0,
        usage_estimated: false,
        tool_wall_seconds: 0.0,
        estimated_cost_usd: None,
        task_contract_hash: "contract_h".into(),
        policy_hash: "policy_h".into(),
    }
}

fn mk_call_entry(
    seq: u64,
    cap: &str,
    caller: &str,
    args: Value,
    call_tree_id: Option<u64>,
    depth: Option<u64>,
    parent: Option<Value>,
    portable: bool,
) -> JournalEntry {
    let hash = if portable {
        content_hash_portable(cap, caller, &args).unwrap()
    } else {
        content_hash_legacy(cap, caller, &args)
    };
    let mut payload = json!({
        "event": "capability_call",
        "capability": cap,
        "capability_version": "1.2.0",
        "provider_plugin_id": "calc",
        "tool": "add",
        "caller": caller,
        "args": args,
        "args_hash": hash,
        "canonicalization": if portable { MODE_PORTABLE_CANONICAL_V2 } else { MODE_LEGACY_SERDE_V1 },
        "hash_version": HASH_DOMAIN,
        "seq": seq,
    });
    if let Some(tid) = call_tree_id {
        payload["call_tree_id"] = json!(tid);
    }
    if let Some(d) = depth {
        payload["depth"] = json!(d);
    }
    if let Some(p) = parent {
        payload["parent"] = p;
    }
    mk_entry(seq, KIND_ENGINE, payload)
}

fn mk_result_entry(
    seq: u64,
    call_seq: u64,
    cap: &str,
    caller: &str,
    result: Value,
    call_tree_id: Option<u64>,
    depth: Option<u64>,
    parent: Option<Value>,
    portable: bool,
) -> JournalEntry {
    let hash = if portable {
        content_hash_portable(cap, caller, &result).unwrap()
    } else {
        content_hash_legacy(cap, caller, &result)
    };
    let mut payload = json!({
        "event": "capability_result",
        "capability": cap,
        "capability_version": "1.2.0",
        "provider_plugin_id": "calc",
        "tool": "add",
        "caller": caller,
        "result": result,
        "result_hash": hash,
        "canonicalization": if portable { MODE_PORTABLE_CANONICAL_V2 } else { MODE_LEGACY_SERDE_V1 },
        "hash_version": HASH_DOMAIN,
        "call_seq": call_seq,
    });
    if let Some(tid) = call_tree_id {
        payload["call_tree_id"] = json!(tid);
    }
    if let Some(d) = depth {
        payload["depth"] = json!(d);
    }
    if let Some(p) = parent {
        payload["parent"] = p;
    }
    mk_entry(seq, KIND_ENGINE, payload)
}

fn write_counting_plugin(pdir: &Path, id: &str, counter_file: &Path) {
    let dir = pdir.join(id);
    fs::create_dir_all(&dir).unwrap();
    let counter_escaped = counter_file.to_string_lossy().replace('\\', "\\\\");
    let script = format!(
        r#"import json, sys, pathlib
COUNTER = pathlib.Path("{counter}")
def send(o):
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({{"id": init["id"], "ok": True, "result": {{"ready": True}}}})
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "execute":
        prev = int(COUNTER.read_text()) if COUNTER.exists() else 0
        COUNTER.write_text(str(prev + 1))
        a = req["params"]["args"].get("a", 0)
        b = req["params"]["args"].get("b", 0)
        send({{"id": req["id"], "ok": True, "result": {{"output": json.dumps({{"sum": a + b}})}}}})
    elif req.get("method") == "shutdown":
        send({{"id": req["id"], "ok": True, "result": {{}}}})
        break
"#,
        counter = counter_escaped
    );
    fs::write(dir.join("plugin.py"), script).unwrap();
    fs::write(
        dir.join("plugin.json"),
        json!({
            "id": id,
            "version": "1.2.3",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": [python_cmd(), "plugin.py"]},
            "tools": [{"name": "add", "parameters": {"type": "object"}}],
            "capabilities": [{"name": "sentinel.add", "version": "1.2.3", "tool": "add"}],
        })
        .to_string(),
    )
    .unwrap();
}

#[test]
fn replay_with_plugins_and_providers_disabled_performs_zero_execute_calls_and_no_journal_mutation() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    let counter_file = d.path().join("exec_count.txt");
    write_counting_plugin(&pdir, "sentinel", &counter_file);
    let journal = d.path().join("journal.jsonl");

    let live_result = {
        let mut rt = Engine::new(cfg_with(
            pdir.clone(),
            journal.clone(),
            vec!["sentinel".into()],
        ));
        assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
        rt.set_capability_policy(vec![("plugin:driver".into(), "sentinel.add".into())]);
        let res = rt
            .capability_call(
                "plugin:driver",
                "sentinel.add",
                json!({"a": 19, "b": 23}),
                5_000,
                &CancellationToken::new(),
            )
            .expect("live call");
        assert_eq!(res["sum"], 42);
        assert_eq!(fs::read_to_string(&counter_file).unwrap(), "1");

        // In-memory read-only replay must not mutate the live journal.
        let before_bytes = fs::read(&journal).unwrap();
        let in_mem = rt.replay_recorded_capabilities().unwrap();
        assert_eq!(in_mem.verified_pairs.len(), 1);
        assert_eq!(in_mem.verified_pairs[0].result["sum"], 42);
        assert_eq!(fs::read(&journal).unwrap(), before_bytes);
        assert_eq!(fs::read_to_string(&counter_file).unwrap(), "1");
        res
    };

    // Delete the entire plugin directory to guarantee no plugin can be spawned/executed.
    fs::remove_dir_all(&pdir).unwrap();
    let before_bytes = fs::read(&journal).unwrap();

    let report = Runtime::replay_capability_journal(&journal).expect("offline replay");
    assert_eq!(report.re_executed_count, 0);
    assert_eq!(report.verified_pairs.len(), 1);
    let pair = &report.verified_pairs[0];
    assert_eq!(pair.capability, "sentinel.add");
    assert_eq!(pair.capability_version.as_deref(), Some("1.2.3"));
    assert_eq!(pair.provider_plugin_id.as_deref(), Some("sentinel"));
    assert_eq!(pair.tool.as_deref(), Some("add"));
    assert_eq!(pair.caller, "plugin:driver");
    assert_eq!(pair.result, live_result);
    assert_eq!(pair.canonicalization, CanonicalizationMode::LegacySerdeV1);
    assert!(!pair.portable_conformance);
    assert!(report.has_legacy_non_portable);
    assert!(!report.has_portable_canonical);
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap(),
        "1",
        "replay must perform zero plugin execute calls"
    );
    assert_eq!(
        fs::read(&journal).unwrap(),
        before_bytes,
        "replay must not mutate journal"
    );
    assert!(
        !report
            .out_of_scope_records
            .iter()
            .any(|r| r.event.as_deref() == Some("completion_seal")),
        "replay must not produce completion seal"
    );
}

fn write_nested_plugins(pdir: &Path) {
    let calc_dir = pdir.join("calc_local");
    fs::create_dir_all(&calc_dir).unwrap();
    fs::write(
        calc_dir.join("calc.py"),
        r#"import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init["id"], "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "execute":
        a = req["params"]["args"]["a"]
        b = req["params"]["args"]["b"]
        send({"id": req["id"], "ok": True, "result": {"output": json.dumps({"sum": a + b})}})
    elif req.get("method") == "shutdown":
        send({"id": req["id"], "ok": True, "result": {}})
        break
"#,
    )
    .unwrap();
    fs::write(
        calc_dir.join("plugin.json"),
        json!({
            "id": "calc_local",
            "version": "1.2.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": [python_cmd(), "calc.py"]},
            "tools": [{"name": "add", "parameters": {"type": "object"}}],
            "capabilities": [{"name": "math.add", "version": "1.2.0", "tool": "add"}]
        })
        .to_string(),
    )
    .unwrap();

    let report_dir = pdir.join("report_local");
    fs::create_dir_all(&report_dir).unwrap();
    fs::write(
        report_dir.join("report.py"),
        r#"import json, sys
def send(o): sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
def recv(): return json.loads(sys.stdin.readline())
init = recv()
send({"id": init["id"], "ok": True, "result": {"ready": True}})
next_pid = 1
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "execute":
        text = req["params"]["args"]["text"]
        pid = next_pid
        next_pid += 1
        send({"id": pid, "method": "host.call", "params": {"capability": "math.add", "args": {"a": 1, "b": 2}}})
        resp = recv()
        s = resp["result"]["sum"]
        send({"id": req["id"], "ok": True, "result": {"output": json.dumps({"report": f"sum={s} text={text}"})}})
    elif req.get("method") == "shutdown":
        send({"id": req["id"], "ok": True, "result": {}})
        break
"#,
    )
    .unwrap();
    fs::write(
        report_dir.join("plugin.json"),
        json!({
            "id": "report_local",
            "version": "1.0.0",
            "protocol_version": "1",
            "roles": ["tool"],
            "backend": "subprocess",
            "entry": {"command": [python_cmd(), "report.py"]},
            "tools": [{"name": "compose", "parameters": {"type": "object"}}],
            "capabilities": [{"name": "report.compose", "version": "1.0.0", "tool": "compose"}],
            "dependencies": [{"capability": "math.add", "requirement": "^1.0.0"}]
        })
        .to_string(),
    )
    .unwrap();
}

#[test]
fn live_nested_call_replays_read_only_with_full_lineage() {
    let d = TempDir::new().unwrap();
    let pdir = d.path().join("plugins");
    write_nested_plugins(&pdir);
    let journal = d.path().join("journal.jsonl");
    {
        let mut rt = Engine::new(cfg_with(
            pdir,
            journal.clone(),
            vec!["calc_local".into(), "report_local".into()],
        ));
        assert!(rt.startup_error().is_none(), "{:?}", rt.startup_error());
        rt.set_capability_policy(vec![
            ("plugin:driver".into(), "report.compose".into()),
            ("plugin:report_local".into(), "math.add".into()),
        ]);
        let v = rt
            .capability_call(
                "plugin:driver",
                "report.compose",
                json!({"text": "c5"}),
                10_000,
                &CancellationToken::new(),
            )
            .unwrap();
        assert_eq!(v["report"], "sum=3 text=c5");
    }

    let report = Runtime::replay_capability_journal(&journal).unwrap();
    assert_eq!(report.verified_pairs.len(), 2);
    // Inner math.add completes before outer report.compose.
    assert_eq!(report.verified_pairs[0].capability, "math.add");
    assert_eq!(report.verified_pairs[0].depth, Some(1));
    assert_eq!(
        report.verified_pairs[0]
            .parent
            .as_ref()
            .unwrap()
            .capability,
        "report.compose"
    );
    assert_eq!(report.verified_pairs[1].capability, "report.compose");
    assert_eq!(report.verified_pairs[1].depth, Some(0));
    assert!(report.verified_pairs[1].parent.is_none());
    assert_eq!(
        report.results_for_capability("report.compose"),
        vec![&json!({"report": "sum=3 text=c5"})]
    );
}

#[test]
fn portable_canonical_encoding_and_replay_verification() {
    // Verify exact vbag-cap-json/2 rules: UTF-8 key sort, minimal escaping, `/` unescaped.
    let v = json!({
        "z": "x/y\"z\\\x08\x0c\n\r\t\x01\x1f",
        "a": [0, 1, -2, 1.5, true, false, null],
        "\u{10000}": "supplementary",
        "\u{e000}": "bmp-private"
    });
    let canonical = encode_vbag_cap_json_v2(&v).unwrap();
    let s = std::str::from_utf8(&canonical).unwrap();
    assert_eq!(
        s,
        "{\"a\":[0,1,-2,1.5,true,false,null],\"z\":\"x/y\\\"z\\\\\\b\\f\\n\\r\\t\\u0001\\u001f\",\"\u{e000}\":\"bmp-private\",\"\u{10000}\":\"supplementary\"}"
    );

    // Duplicate raw keys rejected (literal and escaped).
    assert!(matches!(
        canonicalize_vbag_cap_json_v2_str(r#"{"a":1,"a":2}"#),
        Err(ReplayError::CorruptJournal(_))
    ));
    assert!(matches!(
        canonicalize_vbag_cap_json_v2_str(r#"{"a":1,"\u0061":2}"#),
        Err(ReplayError::CorruptJournal(_))
    ));

    // Replay portable-canonical/2 pair.
    let entries = vec![
        mk_call_entry(
            1,
            "math.add",
            "plugin:driver",
            json!({"b": 2, "a": 1}),
            Some(1),
            Some(0),
            None,
            true,
        ),
        mk_result_entry(
            2,
            1,
            "math.add",
            "plugin:driver",
            json!({"sum": 3}),
            Some(1),
            Some(0),
            None,
            true,
        ),
    ];
    let report = replay_journal_entries(&entries).unwrap();
    assert_eq!(report.portable_encoding, PORTABLE_CANONICAL_ENCODING);
    assert_eq!(report.portable_encoding, "vbag-cap-json/2");
    assert!(report.has_portable_canonical);
    assert!(!report.has_legacy_non_portable);
    assert_eq!(
        report.verified_pairs[0].canonicalization,
        CanonicalizationMode::PortableCanonicalV2
    );
    assert_eq!(report.verified_pairs[0].canonical_encoding, "vbag-cap-json/2");
    assert!(report.verified_pairs[0].portable_conformance);
}

#[test]
fn historical_unlabelled_legacy_events_replay_as_non_portable() {
    let args = json!({"a": 2, "b": 3});
    let res = json!({"sum": 5});
    // Exact Phase 1/2 event shape without canonicalization, hash_version, depth, or capability_version.
    let entries = vec![
        mk_entry(
            1,
            KIND_ENGINE,
            json!({
                "event": "capability_call",
                "capability": "math.add",
                "caller": "plugin:driver",
                "args": args,
                "args_hash": content_hash("math.add", "plugin:driver", &args),
                "seq": 1,
                "call_tree_id": 1,
                "parent": null
            }),
        ),
        mk_entry(
            2,
            KIND_ENGINE,
            json!({
                "event": "capability_result",
                "capability": "math.add",
                "caller": "plugin:driver",
                "result": res,
                "result_hash": content_hash("math.add", "plugin:driver", &res),
                "call_seq": 1,
                "call_tree_id": 1
            }),
        ),
    ];
    let report = replay_journal_entries(&entries).unwrap();
    assert_eq!(report.verified_pairs.len(), 1);
    assert_eq!(
        report.verified_pairs[0].canonicalization,
        CanonicalizationMode::LegacySerdeV1
    );
    assert!(
        !report.verified_pairs[0].portable_conformance,
        "unlabelled historical events must never claim portable conformance"
    );
    assert!(report.has_legacy_non_portable);
    assert!(!report.has_portable_canonical);
}

#[test]
fn tampered_args_and_tampered_result_fail_closed() {
    let mut bad_args = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
        mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
    ];
    bad_args[0].payload["args"]["a"] = json!(99);
    assert!(matches!(
        replay_journal_entries(&bad_args),
        Err(ReplayError::HashMismatch(_))
    ));

    let mut bad_res = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
        mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
    ];
    bad_res[1].payload["result"]["sum"] = json!(999);
    assert!(matches!(
        replay_journal_entries(&bad_res),
        Err(ReplayError::HashMismatch(_))
    ));
}

#[test]
fn broken_call_result_pairing_and_truncated_open_call_fail_closed() {
    // Orphan result (no matching call_seq).
    let orphan_result = vec![mk_result_entry(
        1,
        99,
        "math.add",
        "plugin:driver",
        json!({"sum": 3}),
        Some(1),
        Some(0),
        None,
        true,
    )];
    assert!(matches!(
        replay_journal_entries(&orphan_result),
        Err(ReplayError::OutOfOrderOrDuplicateSeq(_))
    ));

    let orphan_after_other = vec![
        mk_entry(1, KIND_ENGINE, json!({"event": "run_start"})),
        mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
    ];
    assert!(matches!(
        replay_journal_entries(&orphan_after_other),
        Err(ReplayError::UnpairedResult(_))
    ));

    // Unclosed call (truncated journal before result).
    let unclosed = vec![mk_call_entry(
        1,
        "math.add",
        "plugin:driver",
        json!({"a": 1, "b": 2}),
        Some(1),
        Some(0),
        None,
        true,
    )];
    assert!(matches!(
        replay_journal_entries(&unclosed),
        Err(ReplayError::UnclosedCall(_))
    ));

    // Orphan dispatched capability_error.
    let orphan_err = vec![
        mk_entry(1, KIND_ENGINE, json!({"event": "run_start"})),
        mk_entry(
            2,
            KIND_ENGINE,
            json!({
                "event": "capability_error",
                "capability": "math.add",
                "caller": "plugin:driver",
                "code": "plugin_error",
                "error": "boom",
                "call_seq": 1,
                "call_tree_id": 1
            }),
        ),
    ];
    assert!(matches!(
        replay_journal_entries(&orphan_err),
        Err(ReplayError::UnpairedResult(_))
    ));
}

#[test]
fn mismatched_identity_version_caller_and_context_fail_closed() {
    let base_pair = || {
        vec![
            mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
            mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
        ]
    };

    // Capability name mismatch (with valid hash for the mismatched result name).
    let mut bad_cap = base_pair();
    bad_cap[1].payload["capability"] = json!("math.sub");
    bad_cap[1].payload["result_hash"] =
        json!(content_hash_portable("math.sub", "plugin:driver", &json!({"sum": 3})).unwrap());
    assert!(matches!(
        replay_journal_entries(&bad_cap),
        Err(ReplayError::IdentityMismatch(_))
    ));

    // Provider plugin id mismatch.
    let mut bad_provider = base_pair();
    bad_provider[1].payload["provider_plugin_id"] = json!("evil_calc");
    assert!(matches!(
        replay_journal_entries(&bad_provider),
        Err(ReplayError::IdentityMismatch(_))
    ));

    // Tool mismatch.
    let mut bad_tool = base_pair();
    bad_tool[1].payload["tool"] = json!("mul");
    assert!(matches!(
        replay_journal_entries(&bad_tool),
        Err(ReplayError::IdentityMismatch(_))
    ));

    // Capability version mismatch & invalid semver.
    let mut bad_ver = base_pair();
    bad_ver[1].payload["capability_version"] = json!("2.0.0");
    assert!(matches!(
        replay_journal_entries(&bad_ver),
        Err(ReplayError::VersionMismatch(_))
    ));
    let mut invalid_ver = base_pair();
    invalid_ver[0].payload["capability_version"] = json!("not-semver");
    assert!(matches!(
        replay_journal_entries(&invalid_ver),
        Err(ReplayError::VersionMismatch(_))
    ));

    // Caller mismatch.
    let mut bad_caller = base_pair();
    bad_caller[1].payload["caller"] = json!("plugin:other");
    bad_caller[1].payload["result_hash"] =
        json!(content_hash_portable("math.add", "plugin:other", &json!({"sum": 3})).unwrap());
    assert!(matches!(
        replay_journal_entries(&bad_caller),
        Err(ReplayError::CallerMismatch(_))
    ));

    // Context mismatches: call_tree_id, depth, parent.
    let mut bad_tree = base_pair();
    bad_tree[1].payload["call_tree_id"] = json!(2);
    assert!(matches!(
        replay_journal_entries(&bad_tree),
        Err(ReplayError::ContextMismatch(_))
    ));
    let mut bad_depth = base_pair();
    bad_depth[1].payload["depth"] = json!(1);
    assert!(matches!(
        replay_journal_entries(&bad_depth),
        Err(ReplayError::ContextMismatch(_))
    ));
    let mut bad_parent = base_pair();
    bad_parent[1].payload["parent"] = json!({
        "caller": "plugin:driver",
        "capability": "report.compose",
        "call_tree_id": 1,
        "depth": 0
    });
    assert!(matches!(
        replay_journal_entries(&bad_parent),
        Err(ReplayError::ContextMismatch(_))
    ));
}

#[test]
fn reordered_and_duplicate_records_fail_closed() {
    // Reordered entry seq (2 before 1).
    let reordered_seq = vec![
        mk_call_entry(2, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
        mk_result_entry(1, 2, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
    ];
    assert!(matches!(
        replay_journal_entries(&reordered_seq),
        Err(ReplayError::OutOfOrderOrDuplicateSeq(_))
    ));

    // Duplicate entry seq.
    let dup_seq = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
        mk_result_entry(1, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
    ];
    assert!(matches!(
        replay_journal_entries(&dup_seq),
        Err(ReplayError::OutOfOrderOrDuplicateSeq(_))
    ));

    // Duplicate call_seq results for the same call.
    let dup_call_seq = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
        mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
        mk_result_entry(3, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
    ];
    assert!(matches!(
        replay_journal_entries(&dup_call_seq),
        Err(ReplayError::DuplicateCallSeq(_))
    ));

    // Out-of-order LIFO nesting within the same call_tree_id (outer closes before inner).
    let parent = json!({"caller": "plugin:driver", "capability": "report.compose", "call_tree_id": 1, "depth": 0});
    let mut c_outer = mk_call_entry(1, "report.compose", "plugin:driver", json!({"text": "x"}), Some(1), Some(0), None, true);
    c_outer.payload["provider_plugin_id"] = json!("report");
    let mut r_outer = mk_result_entry(3, 1, "report.compose", "plugin:driver", json!({"report": "ok"}), Some(1), Some(0), None, true);
    r_outer.payload["provider_plugin_id"] = json!("report");
    let bad_lifo = vec![
        c_outer,
        mk_call_entry(2, "math.add", "plugin:report", json!({"a": 1, "b": 2}), Some(1), Some(1), Some(parent.clone()), true),
        r_outer,
        mk_result_entry(4, 2, "math.add", "plugin:report", json!({"sum": 3}), Some(1), Some(1), Some(parent), true),
    ];
    assert!(matches!(
        replay_journal_entries(&bad_lifo),
        Err(ReplayError::OutOfOrderNesting(_))
    ));
}

#[test]
fn legacy_vs_portable_mode_mismatch_and_unknown_versions_fail_closed() {
    // Call uses legacy-serde/1, result uses portable-canonical/2 -> rejected.
    let mixed = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, false),
        mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
    ];
    assert!(matches!(
        replay_journal_entries(&mixed),
        Err(ReplayError::ModeMismatch(_))
    ));

    // Conflicting canonicalization and hash_version on the same event.
    let mut conflicting = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
        mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 3}), Some(1), Some(0), None, true),
    ];
    conflicting[0].payload["hash_version"] = json!(MODE_LEGACY_SERDE_V1);
    assert!(matches!(
        replay_journal_entries(&conflicting),
        Err(ReplayError::ModeMismatch(_))
    ));

    // Unknown canonicalization version.
    let mut unknown_canon = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
    ];
    unknown_canon[0].payload["canonicalization"] = json!("jcs/99");
    assert!(matches!(
        replay_journal_entries(&unknown_canon),
        Err(ReplayError::UnsupportedVersion(_))
    ));

    // Unknown hash_version.
    let mut unknown_hv = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
    ];
    unknown_hv[0].payload["hash_version"] = json!("vbag-cap/99");
    assert!(matches!(
        replay_journal_entries(&unknown_hv),
        Err(ReplayError::UnsupportedVersion(_))
    ));

    // Unknown schema_version.
    let mut unknown_sv = vec![
        mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1, "b": 2}), Some(1), Some(0), None, true),
    ];
    unknown_sv[0].payload["schema_version"] = json!("2");
    assert!(matches!(
        replay_journal_entries(&unknown_sv),
        Err(ReplayError::UnsupportedVersion(_))
    ));
}

#[test]
fn corrupt_and_truncated_journals_fail_closed() {
    // Truncated JSON line.
    assert!(matches!(
        replay_journal_str("{\"seq\":1,\"kind\":\"ENGINE\""),
        Err(ReplayError::CorruptJournal(_))
    ));

    // Duplicate raw JSON key in a journal line (payload contains duplicate arg key).
    let entry = mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1}), Some(1), Some(0), None, true);
    let line = serde_json::to_string(&entry).unwrap().replace("\"a\":1", "\"a\":1,\"a\":2");
    assert!(matches!(
        replay_journal_str(&line),
        Err(ReplayError::CorruptJournal(_))
    ));

    // Blank line inside JSONL.
    let e1 = serde_json::to_string(&mk_entry(1, KIND_ENGINE, json!({"event": "x"}))).unwrap();
    let e2 = serde_json::to_string(&mk_entry(2, KIND_ENGINE, json!({"event": "y"}))).unwrap();
    assert!(matches!(
        replay_journal_str(&format!("{}\n\n{}\n", e1, e2)),
        Err(ReplayError::CorruptJournal(_))
    ));

    // Payload seq != enclosing entry seq.
    let mut mismatch_seq = mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1}), Some(1), Some(0), None, true);
    mismatch_seq.payload["seq"] = json!(999);
    assert!(matches!(
        replay_journal_entries(&[mismatch_seq]),
        Err(ReplayError::LineageMismatch(_))
    ));

    // Missing file fails closed with Io error.
    let d = TempDir::new().unwrap();
    assert!(matches!(
        replay_journal_file(&d.path().join("does_not_exist.jsonl")),
        Err(ReplayError::Io(_))
    ));
}

#[test]
fn out_of_scope_records_and_unknown_effects_listed_and_never_replayed() {
    let entries = vec![
        mk_entry(1, KIND_MODEL, json!({"event": "model_response", "text": "hi"})),
        mk_entry(2, KIND_TOOL, json!({"event": "tool_exec", "tool": "write_file", "path": "src/lib.rs"})),
        mk_entry(3, KIND_CHECKPOINT, json!({"tree_sha": "abc123", "label": "after_edit"})),
        mk_entry(4, KIND_VERIFIER, json!({"event": "verify", "verdict": "PASS"})),
        mk_call_entry(5, "math.add", "plugin:driver", json!({"a": 4, "b": 5}), Some(1), Some(0), None, true),
        mk_result_entry(6, 5, "math.add", "plugin:driver", json!({"sum": 9}), Some(1), Some(0), None, true),
        mk_call_entry(7, "slow.cap", "plugin:driver", json!({"ms": 5000}), Some(2), Some(0), None, true),
        mk_entry(
            8,
            KIND_ENGINE,
            json!({
                "event": "capability_error",
                "capability": "slow.cap",
                "caller": "plugin:driver",
                "code": "settlement_unknown",
                "error": "ActiveProcesses query failed",
                "call_seq": 7,
                "call_tree_id": 2,
                "depth": 0,
                "parent": null
            }),
        ),
        mk_entry(9, KIND_ENGINE, json!({"event": "plugin_end", "plugin_id": "slow", "outcome": "Unknown", "reason": "settlement_unknown"})),
        mk_entry(10, KIND_ENGINE, json!({"event": "cleanup_unknown"})),
        mk_entry(11, KIND_ENGINE, json!({"event": "capability_authorization_denied", "capability": "secret.op", "caller": "plugin:driver", "call_tree_id": 3, "parent": null})),
    ];

    let report = replay_journal_entries(&entries).unwrap();
    assert_eq!(report.re_executed_count, 0);
    assert_eq!(report.verified_pairs.len(), 1);
    assert_eq!(report.verified_pairs[0].result, json!({"sum": 9}));
    assert_eq!(report.capability_errors.len(), 1);
    assert_eq!(report.capability_errors[0].code, "settlement_unknown");
    assert_eq!(report.authorization_denials.len(), 1);
    assert!(report.has_unknown_effects);
    assert_eq!(report.unknown_effects.len(), 3);

    // Every required out-of-coverage domain is explicitly present in the report.
    let domains: Vec<&str> = report
        .out_of_coverage_domains
        .iter()
        .map(|d| d.domain.as_str())
        .collect();
    for expected in [
        "model_completions",
        "tool_effects_and_worktree_mutations",
        "canonical_history_and_reasoning_replay",
        "verifier_state_and_completion_seal",
        "receipts",
        "provider_state",
        "external_side_effects",
        "unknown_effects",
    ] {
        assert!(domains.contains(&expected), "missing domain {}", expected);
    }

    // All 6 non-capability-pair out-of-scope entries are recorded (seqs 1,2,3,4,9,10).
    let oos_seqs: Vec<u64> = report.out_of_scope_records.iter().map(|r| r.seq).collect();
    assert_eq!(oos_seqs, vec![1, 2, 3, 4, 9, 10]);
}

#[test]
fn model_issued_execute_host_nested_call_replays_cleanly() {
    let model_parent = json!({
        "caller": "model",
        "capability": "report_tool",
        "call_tree_id": 1,
        "depth": 0
    });
    let entries = vec![
        mk_call_entry(
            1,
            "math.add",
            "plugin:report",
            json!({"a": 10, "b": 20}),
            Some(1),
            Some(1),
            Some(model_parent.clone()),
            true,
        ),
        mk_result_entry(
            2,
            1,
            "math.add",
            "plugin:report",
            json!({"sum": 30}),
            Some(1),
            Some(1),
            Some(model_parent),
            true,
        ),
    ];
    let report = replay_journal_entries(&entries).unwrap();
    assert_eq!(report.verified_pairs.len(), 1);
    assert_eq!(report.verified_pairs[0].result["sum"], 30);
}

#[test]
fn f1_vbag_cap_json_v2_rejects_v1_and_out_of_profile_versions_and_tokens() {
    // Old vbag-cap-json/1 / portable-canonical/1 MUST be rejected with UnsupportedVersion.
    for (field, bad_val) in [
        ("canonicalization", "portable-canonical/1"),
        ("canonicalization", "vbag-cap-json/1"),
        ("hash_version", "portable-canonical/1"),
        ("canonical_encoding", "vbag-cap-json/1"),
        ("canonical_encoding", "unknown/1"),
    ] {
        let mut call = mk_call_entry(
            1,
            "math.add",
            "plugin:driver",
            json!({"a": 1}),
            Some(1),
            Some(0),
            None,
            true,
        );
        call.payload[field] = json!(bad_val);
        assert!(
            matches!(
                replay_journal_entries(&[call]),
                Err(ReplayError::UnsupportedVersion(_))
            ),
            "expected UnsupportedVersion for {}={}",
            field,
            bad_val
        );
    }

    // Mismatched canonical_encoding vs canonicalization -> ModeMismatch.
    let mut mismatch = mk_call_entry(
        1,
        "math.add",
        "plugin:driver",
        json!({"a": 1}),
        Some(1),
        Some(0),
        None,
        false,
    );
    mismatch.payload["canonical_encoding"] = json!("vbag-cap-json/2");
    assert!(matches!(
        replay_journal_entries(&[mismatch]),
        Err(ReplayError::ModeMismatch(_))
    ));

    // Out-of-profile numeric tokens rejected by vbag-cap-json/2.
    for raw in [
        r#"{"x":-0}"#,
        r#"{"x":18446744073709551616}"#,
        r#"{"x":-9223372036854775809}"#,
        r#"{"x":1e309}"#,
        r#"{"x":-1e309}"#,
        r#"{"x":NaN}"#,
        r#"{"x":01}"#,
        r#"{"x":.5}"#,
        r#"{"x":1.}"#,
    ] {
        assert!(
            matches!(
                canonicalize_vbag_cap_json_v2_str(raw),
                Err(ReplayError::CorruptJournal(_))
            ),
            "expected CorruptJournal for {}",
            raw
        );
    }
}

#[test]
fn f2_independent_python_vectors_and_live_to_disk_float_round_trip() {
    // Independently computed outside Rust (Python `struct` + exact integer Burger-Dybvig).
    let vectors: &[(&str, Value, &str, &str)] = &[
        (
            r#"{"x":51.248178375505404}"#,
            json!({"x": f64::from_bits(0x4049_9fc4_4f1b_2f60)}),
            r#"{"x":51.248178375505404}"#,
            "4b5267ab24b892c2a92fff9c0ffadd9ccb6c1ca0b8417f107530a8f01c2f663c",
        ),
        (
            r#"{"x":51.2481783755054}"#,
            json!({"x": f64::from_bits(0x4049_9fc4_4f1b_2f5f)}),
            r#"{"x":51.2481783755054}"#,
            "d8ef43f014423b3ad3636c192bb22807a7b1b3b91e722212a4d2ba046420da9c",
        ),
        (
            r#"{"x":51.24817837550541}"#,
            json!({"x": f64::from_bits(0x4049_9fc4_4f1b_2f61)}),
            r#"{"x":51.24817837550541}"#,
            "1891f2db0708c53b8e4f710dcd6d5f27e4b00a753d44893e22957a943b6e22a5",
        ),
        (
            r#"{"x":-0.0}"#,
            json!({"x": -0.0_f64}),
            r#"{"x":-0.0}"#,
            "f761abe6da1b67dc6049c62446b46c79dab5c590162f745b02bb49cf201ca8d0",
        ),
        (
            r#"{"x":5e-324}"#,
            json!({"x": f64::from_bits(1)}),
            r#"{"x":5e-324}"#,
            "573a9530c2830828bde19d33d9a113a526306878c6dd95a0fdfb195095191542",
        ),
        (
            r#"{"x":9007199254740993}"#,
            json!({"x": 9007199254740993_u64}),
            r#"{"x":9007199254740993}"#,
            "46821ea15032c6286703a7536e6c337bc67ac0e8a5e88356be9c3f52005f270a",
        ),
        (
            r#"{"x":1.0E-005}"#,
            json!({"x": 1e-5_f64}),
            r#"{"x":1e-5}"#,
            "b2fa9cc86116763f67cf669ea6845200856110679d852b5fd63c971efa0cc992",
        ),
        (
            r#"{"x":1e+16}"#,
            json!({"x": 1e16_f64}),
            r#"{"x":1e16}"#,
            "469c60dcd1b41c7bbebf70b4397a48e1322d500800148bfe020a43843a37f6be",
        ),
        (
            r#"{"x":1e+05}"#,
            json!({"x": 1e5_f64}),
            r#"{"x":100000.0}"#,
            "177a1ec93bd6ef149884d461dce89d31f893a2258fe35ada0537fbc9e755b030",
        ),
        (
            r#"{"x":1e-4}"#,
            json!({"x": 1e-4_f64}),
            r#"{"x":0.0001}"#,
            "3aa4dd8b2a450aeee47bed239cf2b9094358c645956130b4a57d9b47a8342ccf",
        ),
    ];

    for (raw_json, val, expected_canon, expected_digest) in vectors {
        let canon_from_str = canonicalize_vbag_cap_json_v2_str(raw_json).unwrap();
        let canon_from_val = encode_vbag_cap_json_v2(val).unwrap();
        assert_eq!(std::str::from_utf8(&canon_from_str).unwrap(), *expected_canon);
        assert_eq!(std::str::from_utf8(&canon_from_val).unwrap(), *expected_canon);
        let digest = content_hash_portable("math.eval", "plugin:driver", val).unwrap();
        assert_eq!(digest, *expected_digest, "vector={}", raw_json);
    }

    // Live-to-disk round-trip with the decisive F2 binary64 0x40499fc44f1b2f60 and
    // all edge values written via real Journal::append (legacy-serde/1 writer) AND portable-canonical/2.
    let d = TempDir::new().unwrap();
    let legacy_path = d.path().join("legacy.jsonl");
    let mut legacy_journal = Journal::new(Some(legacy_path.clone()));
    let mut seq_num = 1u64;
    for (idx, (_, val, _, _)) in vectors.iter().enumerate() {
        let call_seq = seq_num;
        let tree_id = (idx as u64) + 1;
        let call_hash = content_hash("math.eval", "plugin:driver", val);
        legacy_journal.append(
            KIND_ENGINE,
            json!({
                "event": "capability_call",
                "capability": "math.eval",
                "capability_version": "1.0.0",
                "provider_plugin_id": "calc",
                "tool": "eval",
                "caller": "plugin:driver",
                "args": val,
                "args_hash": call_hash,
                "canonicalization": MODE_LEGACY_SERDE_V1,
                "hash_version": HASH_DOMAIN,
                "seq": call_seq,
                "call_tree_id": tree_id,
                "depth": 0,
                "parent": null,
            }),
            0,
            "mock",
            0,
            0,
            false,
            0.0,
            None,
            "c",
            "p",
        );
        seq_num += 1;
        let res_hash = content_hash("math.eval", "plugin:driver", val);
        legacy_journal.append(
            KIND_ENGINE,
            json!({
                "event": "capability_result",
                "capability": "math.eval",
                "capability_version": "1.0.0",
                "provider_plugin_id": "calc",
                "tool": "eval",
                "caller": "plugin:driver",
                "result": val,
                "result_hash": res_hash,
                "canonicalization": MODE_LEGACY_SERDE_V1,
                "hash_version": HASH_DOMAIN,
                "call_seq": call_seq,
                "call_tree_id": tree_id,
                "depth": 0,
                "parent": null,
            }),
            0,
            "mock",
            0,
            0,
            false,
            0.0,
            None,
            "c",
            "p",
        );
        seq_num += 1;
    }

    let in_mem_legacy = replay_journal_entries(legacy_journal.entries()).unwrap();
    let disk_legacy = replay_journal_file(&legacy_path).unwrap();
    assert_eq!(in_mem_legacy, disk_legacy);
    assert_eq!(disk_legacy.verified_pairs.len(), vectors.len());
    assert_eq!(
        disk_legacy.verified_pairs[0].args["x"]
            .as_f64()
            .unwrap()
            .to_bits(),
        0x4049_9fc4_4f1b_2f60
    );

    // Portable-canonical/2 in-memory vs disk round-trip.
    let portable_path = d.path().join("portable.jsonl");
    let mut portable_journal = Journal::new(Some(portable_path.clone()));
    let mut pseq = 1u64;
    for (idx, (_, val, _, expected_digest)) in vectors.iter().enumerate() {
        let call_seq = pseq;
        let tree_id = (idx as u64) + 1;
        let digest = content_hash_portable("math.eval", "plugin:driver", val).unwrap();
        assert_eq!(&digest, expected_digest);
        portable_journal.append(
            KIND_ENGINE,
            json!({
                "event": "capability_call",
                "capability": "math.eval",
                "capability_version": "1.0.0",
                "provider_plugin_id": "calc",
                "tool": "eval",
                "caller": "plugin:driver",
                "args": val,
                "args_hash": digest,
                "canonicalization": MODE_PORTABLE_CANONICAL_V2,
                "hash_version": HASH_DOMAIN,
                "seq": call_seq,
                "call_tree_id": tree_id,
                "depth": 0,
                "parent": null,
            }),
            0,
            "mock",
            0,
            0,
            false,
            0.0,
            None,
            "c",
            "p",
        );
        pseq += 1;
        portable_journal.append(
            KIND_ENGINE,
            json!({
                "event": "capability_result",
                "capability": "math.eval",
                "capability_version": "1.0.0",
                "provider_plugin_id": "calc",
                "tool": "eval",
                "caller": "plugin:driver",
                "result": val,
                "result_hash": digest,
                "canonicalization": MODE_PORTABLE_CANONICAL_V2,
                "hash_version": HASH_DOMAIN,
                "call_seq": call_seq,
                "call_tree_id": tree_id,
                "depth": 0,
                "parent": null,
            }),
            0,
            "mock",
            0,
            0,
            false,
            0.0,
            None,
            "c",
            "p",
        );
        pseq += 1;
    }

    let in_mem_portable = replay_journal_entries(portable_journal.entries()).unwrap();
    let disk_portable = replay_journal_file(&portable_path).unwrap();
    assert_eq!(in_mem_portable, disk_portable);
    assert_eq!(disk_portable.verified_pairs.len(), vectors.len());
    for (i, (_, _, _, expected_digest)) in vectors.iter().enumerate() {
        assert_eq!(disk_portable.verified_pairs[i].args_hash, *expected_digest);
        assert_eq!(disk_portable.verified_pairs[i].result_hash, *expected_digest);
        assert!(disk_portable.verified_pairs[i].portable_conformance);
    }
}

#[test]
fn f3_labelled_result_metadata_omissions_and_nested_caller_mismatch_fail_closed() {
    // 1) Result-side capability_version missing, null, or empty on labelled portable pair.
    for removal in ["missing", "null", "empty"] {
        let mut entries = vec![
            mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1}), Some(1), Some(0), None, true),
            mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 1}), Some(1), Some(0), None, true),
        ];
        match removal {
            "missing" => {
                entries[1].payload.as_object_mut().unwrap().remove("capability_version");
            }
            "null" => {
                entries[1].payload["capability_version"] = Value::Null;
            }
            "empty" => {
                entries[1].payload["capability_version"] = json!("");
            }
            _ => unreachable!(),
        }
        assert!(
            replay_journal_entries(&entries).is_err(),
            "labelled result with {} capability_version must fail closed",
            removal
        );
    }

    // 2) Nested result-side parent missing or null on labelled pair.
    let parent = json!({"caller": "plugin:driver", "capability": "report.compose", "call_tree_id": 1, "depth": 0});
    for removal in ["missing", "null"] {
        let mut c_outer = mk_call_entry(1, "report.compose", "plugin:driver", json!({"text": "x"}), Some(1), Some(0), None, true);
        c_outer.payload["provider_plugin_id"] = json!("report");
        let c_inner = mk_call_entry(2, "math.add", "plugin:report", json!({"a": 1}), Some(1), Some(1), Some(parent.clone()), true);
        let mut r_inner = mk_result_entry(3, 2, "math.add", "plugin:report", json!({"sum": 1}), Some(1), Some(1), Some(parent.clone()), true);
        if removal == "missing" {
            r_inner.payload.as_object_mut().unwrap().remove("parent");
        } else {
            r_inner.payload["parent"] = Value::Null;
        }
        let mut r_outer = mk_result_entry(4, 1, "report.compose", "plugin:driver", json!({"report": "ok"}), Some(1), Some(0), None, true);
        r_outer.payload["provider_plugin_id"] = json!("report");
        assert!(
            matches!(
                replay_journal_entries(&[c_outer, c_inner, r_inner, r_outer]),
                Err(ReplayError::ContextMismatch(_))
            ),
            "nested result with {} parent must fail closed",
            removal
        );
    }

    // 3) Nested caller inconsistent with active parent's provider_plugin_id, even with valid hashes!
    let mut c_outer = mk_call_entry(1, "report.compose", "plugin:driver", json!({"text": "x"}), Some(1), Some(0), None, true);
    c_outer.payload["provider_plugin_id"] = json!("report");
    let c_bad_caller = mk_call_entry(2, "math.add", "plugin:imposter", json!({"a": 1}), Some(1), Some(1), Some(parent.clone()), true);
    let r_bad_caller = mk_result_entry(3, 2, "math.add", "plugin:imposter", json!({"sum": 1}), Some(1), Some(1), Some(parent.clone()), true);
    let mut r_outer = mk_result_entry(4, 1, "report.compose", "plugin:driver", json!({"report": "ok"}), Some(1), Some(0), None, true);
    r_outer.payload["provider_plugin_id"] = json!("report");
    assert!(matches!(
        replay_journal_entries(&[c_outer, c_bad_caller, r_bad_caller, r_outer]),
        Err(ReplayError::CallerMismatch(_))
    ));

    // 4) Sequential siblings under ONE model-issued execution legitimately share
    // the model parent snapshot and call_tree_id (execute_host emits no root call).
    // This MUST replay cleanly; treating it as tree-id reuse was a defect.
    let model_parent = json!({"caller": "model", "capability": "report_tool", "call_tree_id": 1, "depth": 0});
    let siblings = vec![
        mk_call_entry(1, "math.add", "plugin:report", json!({"a": 1}), Some(1), Some(1), Some(model_parent.clone()), true),
        mk_result_entry(2, 1, "math.add", "plugin:report", json!({"sum": 1}), Some(1), Some(1), Some(model_parent.clone()), true),
        mk_call_entry(3, "math.add", "plugin:report", json!({"a": 2}), Some(1), Some(1), Some(model_parent.clone()), true),
        mk_result_entry(4, 3, "math.add", "plugin:report", json!({"sum": 2}), Some(1), Some(1), Some(model_parent), true),
    ];
    let sibling_report = replay_journal_entries(&siblings).unwrap();
    assert_eq!(sibling_report.verified_pairs.len(), 2);
}

#[test]
fn f4_depth_overflow_near_bound_and_deep_json_fail_closed_without_panic() {
    // 1) parent.depth = u64::MAX on capability_call -> ReplayError, never panic/wrap.
    let max_parent = json!({"caller": "plugin:driver", "capability": "report.compose", "call_tree_id": 1, "depth": u64::MAX});
    let overflow_call = mk_call_entry(
        1,
        "math.add",
        "plugin:report",
        json!({"a": 1}),
        Some(1),
        Some(0),
        Some(max_parent.clone()),
        true,
    );
    assert!(matches!(
        replay_journal_entries(&[overflow_call]),
        Err(ReplayError::ContextMismatch(_))
    ));

    // Also u64::MAX on capability_authorization_denied -> ReplayError.
    let overflow_denial = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_authorization_denied",
            "capability": "math.add",
            "caller": "plugin:report",
            "call_tree_id": 1,
            "parent": max_parent,
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[overflow_denial]),
        Err(ReplayError::ContextMismatch(_))
    ));

    // 2) Near-bound depth: parent.depth = 7 (MAX_DEPTH - 1) on capability_call -> ContextMismatch (child depth 8 >= MAX_DEPTH).
    let near_parent = json!({"caller": "plugin:driver", "capability": "report.compose", "call_tree_id": 1, "depth": 7});
    let mut near_call = mk_call_entry(
        1,
        "math.add",
        "plugin:report",
        json!({"a": 1}),
        Some(1),
        Some(7),
        Some(near_parent.clone()),
        true,
    );
    near_call.payload["depth"] = json!(8);
    assert!(matches!(
        replay_journal_entries(&[near_call]),
        Err(ReplayError::ContextMismatch(_))
    ));

    // Pre-dispatch denial from depth 7 plugin (parent.depth == 7) is valid, whereas depth == 8 is rejected.
    let valid_d7_denial = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_authorization_denied",
            "capability": "math.add",
            "caller": "plugin:leaf",
            "call_tree_id": 1,
            "parent": near_parent,
        }),
    );
    assert!(replay_journal_entries(&[valid_d7_denial]).is_ok());

    let bad_d8_denial = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_authorization_denied",
            "capability": "math.add",
            "caller": "plugin:leaf",
            "call_tree_id": 1,
            "parent": {"caller": "plugin:driver", "capability": "report.compose", "call_tree_id": 1, "depth": 8},
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[bad_d8_denial]),
        Err(ReplayError::ContextMismatch(_))
    ));

    // 3) Deeply nested JSON objects and arrays (exceeding MAX_JSON_NESTING_DEPTH = 128)
    // fail with CorruptJournal before stack exhaustion.
    let deep_arr = "[".repeat(MAX_JSON_NESTING_DEPTH + 10) + &"]".repeat(MAX_JSON_NESTING_DEPTH + 10);
    let deep_obj = "{\"k\":".repeat(MAX_JSON_NESTING_DEPTH + 10) + "1" + &"}".repeat(MAX_JSON_NESTING_DEPTH + 10);
    for deep in [&deep_arr, &deep_obj] {
        assert!(matches!(
            canonicalize_vbag_cap_json_v2_str(deep),
            Err(ReplayError::CorruptJournal(_))
        ));
        let deep_line = format!(
            "{{\"seq\":1,\"kind\":\"ENGINE\",\"payload\":{{\"event\":\"x\",\"data\":{}}},\"workspace_epoch\":0,\"timestamp_ms\":1,\"model_id\":\"m\",\"prompt_tokens\":0,\"completion_tokens\":0,\"usage_estimated\":false,\"tool_wall_seconds\":0.0,\"estimated_cost_usd\":null,\"task_contract_hash\":\"c\",\"policy_hash\":\"p\"}}",
            deep
        );
        assert!(matches!(
            replay_journal_str(&deep_line),
            Err(ReplayError::CorruptJournal(_))
        ));
    }
}

#[test]
fn f5_wrong_kind_recognized_events_and_error_denial_validation_fail_closed() {
    // 1) Otherwise-valid recognized capability records placed inside wrong enclosing kind
    // (e.g. MODEL/TOOL) MUST fail closed, even when followed by a valid ENGINE pair.
    let mut wrong_kind_call = mk_call_entry(1, "math.add", "plugin:driver", json!({"a": 1}), Some(1), Some(0), None, true);
    wrong_kind_call.kind = KIND_MODEL.to_string();
    let mut wrong_kind_res = mk_result_entry(2, 1, "math.add", "plugin:driver", json!({"sum": 1}), Some(1), Some(0), None, true);
    wrong_kind_res.kind = KIND_MODEL.to_string();
    let wrong_pair = vec![
        wrong_kind_call,
        wrong_kind_res,
        mk_call_entry(3, "math.add", "plugin:driver", json!({"a": 2}), Some(2), Some(0), None, true),
        mk_result_entry(4, 3, "math.add", "plugin:driver", json!({"sum": 2}), Some(2), Some(0), None, true),
    ];
    assert!(matches!(
        replay_journal_entries(&wrong_pair),
        Err(ReplayError::MalformedEvent(_))
    ));

    let wrong_err = mk_entry(
        1,
        KIND_TOOL,
        json!({
            "event": "capability_error",
            "capability": "math.add",
            "caller": "plugin:driver",
            "code": "capability_not_found",
            "error": "missing",
            "call_tree_id": 1,
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[wrong_err]),
        Err(ReplayError::MalformedEvent(_))
    ));

    let wrong_denial = mk_entry(
        1,
        KIND_VERIFIER,
        json!({
            "event": "capability_authorization_denied",
            "capability": "math.add",
            "caller": "plugin:driver",
            "call_tree_id": 1,
            "parent": null,
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[wrong_denial]),
        Err(ReplayError::MalformedEvent(_))
    ));

    // 2) Unsupported canonicalization / hash_version on capability_error & capability_authorization_denied.
    let bad_err_canon = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_error",
            "capability": "math.add",
            "caller": "plugin:driver",
            "code": "capability_not_found",
            "error": "missing",
            "canonicalization": "jcs/99",
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[bad_err_canon]),
        Err(ReplayError::UnsupportedVersion(_))
    ));

    let bad_denial_hv = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_authorization_denied",
            "capability": "math.add",
            "caller": "plugin:driver",
            "hash_version": "vbag-cap/99",
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[bad_denial_hv]),
        Err(ReplayError::UnsupportedVersion(_))
    ));

    // Unsupported extra field on error / denial -> MalformedEvent.
    let extra_err_field = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_error",
            "code": "plugin_error",
            "error": "boom",
            "unexpected_field": 123,
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[extra_err_field]),
        Err(ReplayError::MalformedEvent(_))
    ));

    let extra_denial_field = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_authorization_denied",
            "capability": "math.add",
            "caller": "plugin:driver",
            "unexpected_field": true,
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[extra_denial_field]),
        Err(ReplayError::MalformedEvent(_))
    ));

    // 3) Denial with parent but no call_tree_id -> ContextMismatch.
    let denial_no_tid = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_authorization_denied",
            "capability": "math.add",
            "caller": "plugin:leaf",
            "parent": {"caller": "plugin:driver", "capability": "report.compose", "call_tree_id": 1, "depth": 0},
        }),
    );
    assert!(matches!(
        replay_journal_entries(&[denial_no_tid]),
        Err(ReplayError::ContextMismatch(_))
    ));

    // 4) Genuinely foreign/unknown events remain out-of-scope (R5.4 preserved).
    let foreign = vec![
        mk_entry(1, KIND_ENGINE, json!({"event": "capability_usage", "capability": "math.add", "tool_seconds": 0.1})),
        mk_entry(2, KIND_MODEL, json!({"event": "custom_model_trace", "tokens": 5})),
    ];
    let rep = replay_journal_entries(&foreign).unwrap();
    assert_eq!(rep.out_of_scope_records.len(), 2);
}

#[test]
fn f6_owner_adjudication_legacy_unversioned_and_explicit_mode_enforcement() {
    // Use 1e-5 where legacy-serde/1 ("0.00001") and vbag-cap-json/2 ("1e-5") produce DIFFERENT bytes.
    let val = json!({"eps": 1e-5_f64});
    let legacy_h = content_hash_legacy("math.eval", "plugin:driver", &val);
    let portable_h = content_hash_portable("math.eval", "plugin:driver", &val).unwrap();
    assert_ne!(legacy_h, portable_h);

    // 1) Unversioned pair with legacy hash -> accepted strictly as LegacySerdeV1, non-portable.
    let unversioned_legacy = vec![
        mk_entry(
            1,
            KIND_ENGINE,
            json!({
                "event": "capability_call",
                "capability": "math.eval",
                "caller": "plugin:driver",
                "args": val,
                "args_hash": legacy_h,
                "seq": 1,
                "call_tree_id": 1,
            }),
        ),
        mk_entry(
            2,
            KIND_ENGINE,
            json!({
                "event": "capability_result",
                "capability": "math.eval",
                "caller": "plugin:driver",
                "result": val,
                "result_hash": legacy_h,
                "call_seq": 1,
                "call_tree_id": 1,
            }),
        ),
    ];
    let rep = replay_journal_entries(&unversioned_legacy).unwrap();
    assert_eq!(rep.verified_pairs[0].canonicalization, CanonicalizationMode::LegacySerdeV1);
    assert!(!rep.verified_pairs[0].portable_conformance);

    // 2) Unversioned pair carrying a portable-only digest MUST NOT be probed against portable mode -> HashMismatch.
    let unversioned_portable_digest = vec![
        mk_entry(
            1,
            KIND_ENGINE,
            json!({
                "event": "capability_call",
                "capability": "math.eval",
                "caller": "plugin:driver",
                "args": val,
                "args_hash": portable_h,
                "seq": 1,
                "call_tree_id": 1,
            }),
        ),
    ];
    assert!(matches!(
        replay_journal_entries(&unversioned_portable_digest),
        Err(ReplayError::HashMismatch(_))
    ));

    // 3) Explicit portable-canonical/2 label with legacy-only digest -> HashMismatch.
    let mut explicit_portable_with_legacy = mk_call_entry(
        1,
        "math.eval",
        "plugin:driver",
        val.clone(),
        Some(1),
        Some(0),
        None,
        true,
    );
    explicit_portable_with_legacy.payload["args_hash"] = json!(legacy_h);
    assert!(matches!(
        replay_journal_entries(&[explicit_portable_with_legacy]),
        Err(ReplayError::HashMismatch(_))
    ));

    // 4) Unversioned pair where legacy == portable bytes (e.g. {"a":1}) is strictly LegacySerdeV1,
    // never AmbiguousHash and never portable.
    let overlap_val = json!({"a": 1});
    let overlap_h = content_hash("math.add", "plugin:driver", &overlap_val);
    assert_eq!(
        overlap_h,
        content_hash_portable("math.add", "plugin:driver", &overlap_val).unwrap()
    );
    let overlap_entries = vec![
        mk_entry(
            1,
            KIND_ENGINE,
            json!({
                "event": "capability_call",
                "capability": "math.add",
                "caller": "plugin:driver",
                "args": overlap_val,
                "args_hash": overlap_h,
                "seq": 1,
                "call_tree_id": 1,
            }),
        ),
        mk_entry(
            2,
            KIND_ENGINE,
            json!({
                "event": "capability_result",
                "capability": "math.add",
                "caller": "plugin:driver",
                "result": overlap_val,
                "result_hash": overlap_h,
                "call_seq": 1,
                "call_tree_id": 1,
            }),
        ),
    ];
    let overlap_rep = replay_journal_entries(&overlap_entries).unwrap();
    assert_eq!(
        overlap_rep.verified_pairs[0].canonicalization,
        CanonicalizationMode::LegacySerdeV1
    );
    assert!(!overlap_rep.verified_pairs[0].portable_conformance);
}


// ---- Third bounded correction round: controller adversarial regressions ----

#[test]
fn c5_third_round_numeric_boundaries_and_exponent_no_silent_change() {
    // 1e308 is a valid finite binary64 below the true overflow midpoint; a
    // one-bit-too-small cutoff would reject it.
    let out = canonicalize_vbag_cap_json_v2_str(r#"{"x":1e308}"#).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), r#"{"x":1e308}"#);

    // Exact cancellation: 1,000,001 fractional digits with exponent +1,000,001
    // is exactly 1. Clamping the exponent to 1,000,000 silently yields 0.1.
    let raw = format!("{{\"x\":0.{}1e1000001}}", "0".repeat(1_000_000));
    let out = canonicalize_vbag_cap_json_v2_str(&raw).unwrap();
    assert_eq!(String::from_utf8(out).unwrap(), r#"{"x":1.0}"#);

    // A genuine overflow must remain a hard failure, never a saturated value.
    assert!(canonicalize_vbag_cap_json_v2_str(r#"{"x":1e309}"#).is_err());
    assert!(canonicalize_vbag_cap_json_v2_str(&format!(
        "{{\"x\":1e{}}}", "9".repeat(40)
    ))
    .is_err());
}

#[test]
fn c5_third_round_labelled_child_requires_active_parent_provider() {
    // Active parent is recorded but unlabelled and has NO provider identity.
    // A labelled child must not verify against that incomplete attribution.
    let args = json!({"a": 1});
    let parent_args = json!({"text": "x"});
    let parent_snapshot = json!({
        "caller": "plugin:driver",
        "capability": "report.compose",
        "call_tree_id": 1,
        "depth": 0
    });
    let mut outer = mk_call_entry(
        1, "report.compose", "plugin:driver", parent_args, Some(1), Some(0), None, false,
    );
    outer.payload.as_object_mut().unwrap().remove("canonicalization");
    outer.payload.as_object_mut().unwrap().remove("hash_version");
    outer.payload.as_object_mut().unwrap().remove("provider_plugin_id");
    let mut outer_res = mk_result_entry(
        4, 1, "report.compose", "plugin:driver", json!({"ok": true}), Some(1), Some(0), None, false,
    );
    outer_res.payload.as_object_mut().unwrap().remove("canonicalization");
    outer_res.payload.as_object_mut().unwrap().remove("hash_version");
    outer_res.payload.as_object_mut().unwrap().remove("provider_plugin_id");

    let child = mk_call_entry(
        2, "math.add", "plugin:imposter", args, Some(1), Some(1), Some(parent_snapshot.clone()), true,
    );
    let child_res = mk_result_entry(
        3, 2, "math.add", "plugin:imposter", json!({"sum": 1}), Some(1), Some(1), Some(parent_snapshot), true,
    );
    let err = replay_journal_entries(&[outer, child, child_res, outer_res]).unwrap_err();
    assert!(
        matches!(
            err,
            ReplayError::IdentityMismatch(_)
                | ReplayError::CallerMismatch(_)
                | ReplayError::ContextMismatch(_)
        ),
        "labelled child under a provider-less active parent must fail closed, got {:?}",
        err
    );
}

#[test]
fn c5_third_round_encoding_label_cannot_upgrade_legacy_binding() {
    let val = json!({"eps": 1e-5_f64});
    let portable_h = content_hash_portable("math.eval", "plugin:driver", &val).unwrap();
    let legacy_h = content_hash_legacy("math.eval", "plugin:driver", &val);
    assert_ne!(legacy_h, portable_h);

    // No authoritative label: unversioned records are legacy by binding rule.
    // A canonical_encoding field alone must NOT select portable mode.
    let mut call = mk_entry(
        1,
        KIND_ENGINE,
        json!({
            "event": "capability_call",
            "capability": "math.eval",
            "caller": "plugin:driver",
            "args": val,
            "args_hash": portable_h,
            "capability_version": "1.2.0",
            "provider_plugin_id": "calc",
            "tool": "eval",
            "canonical_encoding": PORTABLE_CANONICAL_ENCODING,
            "seq": 1,
            "call_tree_id": 1,
            "depth": 0,
        }),
    );
    let mut result = mk_entry(
        2,
        KIND_ENGINE,
        json!({
            "event": "capability_result",
            "capability": "math.eval",
            "caller": "plugin:driver",
            "result": val,
            "result_hash": portable_h,
            "capability_version": "1.2.0",
            "provider_plugin_id": "calc",
            "tool": "eval",
            "canonical_encoding": PORTABLE_CANONICAL_ENCODING,
            "call_seq": 1,
            "call_tree_id": 1,
            "depth": 0,
        }),
    );
    assert!(replay_journal_entries(&[call.clone(), result.clone()]).is_err());

    // Adding an explicit portable canonicalization is the only way to select it.
    call.payload["canonicalization"] = json!(MODE_PORTABLE_CANONICAL_V2);
    result.payload["canonicalization"] = json!(MODE_PORTABLE_CANONICAL_V2);
    let report = replay_journal_entries(&[call, result]).unwrap();
    assert!(report.verified_pairs[0].portable_conformance);
}

#[test]
fn c5_third_round_malformed_unicode_escapes_rejected_before_hash_verification() {
    for bad in [
        r#"{"x":"\u+061"}"#,
        r#"{"x":"\u12g4"}"#,
        r#"{"x":"\u00"}"#,
    ] {
        let got = canonicalize_vbag_cap_json_v2_str(bad);
        assert!(
            matches!(got, Err(ReplayError::CorruptJournal(_))),
            "malformed escape must be rejected: {} -> {:?}",
            bad,
            got
        );
    }
    let good = canonicalize_vbag_cap_json_v2_str(r#"{"x":"\u0061"}"#).unwrap();
    assert_eq!(String::from_utf8(good).unwrap(), r#"{"x":"a"}"#);

    // Same rejection on the raw journal path, before any hash is checked.
    let bad_line = r#"{"seq":1,"kind":"engine","model_id":"\u+061","payload":{}}"#;
    assert!(matches!(
        replay_journal_str(bad_line),
        Err(ReplayError::CorruptJournal(_))
    ));
}

// ---- Fourth bounded correction round: rounding and model-parent lineage ----

#[test]
fn c5_fourth_round_b1_exact_overflow_midpoint() {
    // T = 2^1024 - 2^970. The exact decimal integers use .0 to select the
    // binary64 path rather than the separately bounded JSON integer path.
    let prefix = concat!(
        "17976931348623158079372897140530341507993413271003782693617377898044496829276",
        "47509466490179775872070963302864166928879109465555478519404026306574886715058",
        "20681908902000708383676273854845817711531764475730270069855571366959622842914",
        "81986083493647529271907416844436551070434271155969950809304288017790417449779"
    );
    for sign in ["", "-"] {
        for last in ['2', '3'] {
            let token = format!("{sign}{prefix}{last}.0");
            assert!(
                matches!(
                    canonicalize_vbag_cap_json_v2_str(&token),
                    Err(ReplayError::CorruptJournal(msg)) if msg.contains("overflows IEEE-754")
                ),
                "{token}"
            );
        }
        let token = format!("{sign}{prefix}1.0");
        assert_eq!(
            canonicalize_vbag_cap_json_v2_str(&token),
            Ok(format!("{sign}1.7976931348623157e308").into_bytes()),
            "T-1 magnitude must round to max finite"
        );
    }
}

#[test]
fn c5_fourth_round_b1_shifted_divisor_ties_and_finite_value() {
    for (token, expected) in [
        ("1.0000000000000002e17", "1.0000000000000002e17"),
        ("100000000000000008.0", "1e17"),
        ("100000000000000024.0", "1.0000000000000003e17"),
    ] {
        assert_eq!(
            canonicalize_vbag_cap_json_v2_str(token).unwrap(),
            expected.as_bytes(),
            "{token}"
        );
    }
}

#[test]
fn c5_fourth_round_b1_shifted_divisor_preserves_journal_round_trip() {
    let tmp = TempDir::new().unwrap();
    // The writer's decimal is four above these bits and twelve below the successor.
    let bits = 0x4376_3457_85d8_a001;
    let value = json!({"x": f64::from_bits(bits)});
    for portable in [false, true] {
        let path = tmp.path().join(format!("float-{portable}.jsonl"));
        let mut journal = Journal::new(Some(path.clone()));
        for entry in [
            mk_call_entry(
                1,
                "math.eval",
                "plugin:driver",
                value.clone(),
                Some(1),
                Some(0),
                None,
                portable,
            ),
            mk_result_entry(
                2,
                1,
                "math.eval",
                "plugin:driver",
                value.clone(),
                Some(1),
                Some(0),
                None,
                portable,
            ),
        ] {
            journal.append(
                KIND_ENGINE,
                entry.payload,
                0,
                "mock",
                0,
                0,
                false,
                0.0,
                None,
                "c",
                "p",
            );
        }
        assert_eq!(journal.write_failures, 0);
        assert!(fs::read_to_string(&path)
            .unwrap()
            .contains(r#"{"x":1.0000000000000002e+17}"#));
        let in_memory = replay_journal_entries(journal.entries()).unwrap();
        let disk = replay_journal_file(&path).unwrap();
        assert_eq!(disk, in_memory);
        let pair = &disk.verified_pairs[0];
        assert_eq!(pair.args["x"].as_f64().unwrap().to_bits(), bits);
        assert_eq!(pair.result["x"].as_f64().unwrap().to_bits(), bits);
    }
}

#[test]
fn c5_fourth_round_b2_model_parent_snapshot_is_bound_for_tree() {
    let pair = |seq, tree, model_tool: Option<&str>| {
        let parent = model_tool.map(|tool| {
            json!({
                "caller": "model", "capability": tool, "call_tree_id": tree, "depth": 0,
            })
        });
        let depth = Some(u64::from(parent.is_some()));
        [
            mk_call_entry(
                seq,
                "math.add",
                "plugin:report",
                json!({}),
                Some(tree),
                depth,
                parent.clone(),
                true,
            ),
            mk_result_entry(
                seq + 1,
                seq,
                "math.add",
                "plugin:report",
                json!(42),
                Some(tree),
                depth,
                parent,
                true,
            ),
        ]
    };
    let raw = |events: &[JournalEntry]| {
        let mut journal = String::new();
        for event in events {
            journal.push_str(&serde_json::to_string(event).unwrap());
            journal.push('\n');
        }
        replay_journal_str(&journal)
    };

    // Same-parent siblings and an interleaved independent model tree replay.
    let valid = [
        pair(1, 5, Some("report_tool")),
        pair(3, 6, Some("other_tool")),
        pair(5, 5, Some("report_tool")),
    ]
    .concat();
    let report = replay_journal_entries(&valid).unwrap();
    assert_eq!(report.verified_pairs.len(), 3);
    assert_eq!(
        report.verified_pairs[0].parent,
        report.verified_pairs[2].parent
    );
    assert_eq!(raw(&valid).unwrap(), report);

    // Each child still has matching call/result metadata and valid hashes.
    // What differs is the claimed model root, not its pair's integrity.
    for (first, second) in [
        (Some("report_tool"), Some("other_tool")),
        (Some("report_tool"), None),
        (None, Some("report_tool")),
    ] {
        let inconsistent = [pair(1, 5, first), pair(3, 5, second)].concat();
        for outcome in [replay_journal_entries(&inconsistent), raw(&inconsistent)] {
            assert!(
                matches!(outcome, Err(ReplayError::ContextMismatch(_))),
                "{first:?} -> {second:?}: {outcome:?}"
            );
        }
    }
}
