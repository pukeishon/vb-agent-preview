//! `vb-agent plugin check` conformance tests: the POC plugins must pass, and
//! deliberately broken plugins must fail with actionable diagnostics.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;
use vb_agent::plugin::{check_plugin, CheckReport, RoleFilter};

mod common;

fn plugins_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")
}

fn bin() -> PathBuf {
    common::vb_agent_bin()
}

fn check(id: &str, dir: &Path) -> CheckReport {
    let secret_envs: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS
        .iter()
        .map(|s| s.to_string())
        .collect();
    check_plugin(id, Some(dir), RoleFilter::All, &secret_envs)
}

fn write_plugin(id: &str, manifest: serde_json::Value, scripts: &[(&str, &str)]) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join(id);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("plugin.json"), serde_json::to_string_pretty(&manifest).unwrap()).unwrap();
    for (name, body) in scripts {
        fs::write(dir.join(name), body).unwrap();
    }
    d
}

fn loop_manifest(id: &str) -> serde_json::Value {
    json!({
        "id": id, "version": "0.1.0", "protocol_version": "1",
        "roles": ["loop"], "backend": "subprocess",
        "entry": {"command": ["python3", "loop.py"]}
    })
}

fn tool_manifest(id: &str, tools: serde_json::Value) -> serde_json::Value {
    json!({
        "id": id, "version": "0.1.0", "protocol_version": "1",
        "roles": ["tool"], "backend": "subprocess",
        "entry": {"command": ["python3", "tool.py"]},
        "tools": tools
    })
}

const INIT_REPLY: &str = r#"
import json, sys
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": 0, "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
"#;

fn diagnostics(r: &CheckReport) -> Vec<String> {
    let mut v: Vec<String> = r.manifest.diagnostics.iter().map(|d| d.message.clone()).collect();
    for role in &r.roles {
        v.extend(role.diagnostics.iter().map(|d| d.message.clone()));
    }
    v
}

#[test]
fn poc_react_loop_passes() {
    let r = check("poc-react-loop", &plugins_dir());
    assert!(r.passed, "diagnostics: {:?}", diagnostics(&r));
    assert_eq!(r.roles.len(), 1);
    assert_eq!(r.roles[0].role, "loop");
    assert!(r.roles[0].passed, "{:?}", r.roles[0].diagnostics);
    assert!(r.roles[0].observations.iter().any(|o| o.starts_with("llm_calls=")));
}

#[test]
fn poc_batch_loop_passes() {
    let r = check("poc-batch-loop", &plugins_dir());
    assert!(r.passed, "diagnostics: {:?}", diagnostics(&r));
    assert_eq!(r.roles[0].role, "loop");
    assert!(r.roles[0].passed, "{:?}", r.roles[0].diagnostics);
}

#[test]
fn poc_tool_wordcount_passes() {
    let r = check("poc-tool-wordcount", &plugins_dir());
    assert!(r.passed, "diagnostics: {:?}", diagnostics(&r));
    assert_eq!(r.roles.len(), 1);
    assert_eq!(r.roles[0].role, "tool");
    assert!(r.roles[0].passed, "{:?}", r.roles[0].diagnostics);
}

#[test]
fn bad_protocol_version_fails_manifest() {
    let mut m = loop_manifest("badproto");
    m["protocol_version"] = json!("999");
    let _d = write_plugin("badproto", m, &[("loop.py", "pass\n")]);
    let r = check("badproto", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("protocol_version")));
}

#[test]
fn bad_backend_fails_manifest() {
    let mut m = loop_manifest("badbackend");
    m["backend"] = json!("wasm");
    let _d = write_plugin("badbackend", m, &[("loop.py", "pass\n")]);
    let r = check("badbackend", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("backend")));
}

#[test]
fn reserved_only_role_fails() {
    let mut m = loop_manifest("hookonly");
    m["roles"] = json!(["hook"]);
    let _d = write_plugin("hookonly", m, &[("loop.py", "pass\n")]);
    let r = check("hookonly", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("no supported role")));
}

#[test]
fn bad_tool_name_fails() {
    let m = tool_manifest(
        "badtool",
        json!([{"name": "Word_Count", "description": "x",
                "parameters": {"type": "object", "properties": {}}}]),
    );
    let _d = write_plugin("badtool", m, &[("tool.py", "pass\n")]);
    let r = check("badtool", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("must match")));
}

#[test]
fn builtin_tool_shadow_fails() {
    let m = tool_manifest(
        "shadow",
        json!([{"name": "read_file", "description": "x",
                "parameters": {"type": "object", "properties": {}}}]),
    );
    let _d = write_plugin("shadow", m, &[("tool.py", "pass\n")]);
    let r = check("shadow", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("shadows a built-in")));
}

#[test]
fn unknown_method_fails_loop() {
    let body = INIT_REPLY.to_string()
        + r#"
sys.stdout.write(json.dumps({"id": 1, "method": "bogus.method", "params": {}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
sys.stdout.write(json.dumps({"id": 2, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
"#;
    let _d = write_plugin("unknownmethod", loop_manifest("unknownmethod"), &[("loop.py", &body)]);
    let r = check("unknownmethod", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("unknown method")));
}

#[test]
fn missing_init_reply_fails_loop() {
    let _d = write_plugin("noinit", loop_manifest("noinit"), &[("loop.py", "import sys, time\nsys.stdin.readline()\ntime.sleep(2)\n")]);
    let r = check("noinit", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("never replied to init")));
}

#[test]
fn undispatched_tool_call_fails_loop() {
    let body = INIT_REPLY.to_string()
        + r#"
sys.stdout.write(json.dumps({"id": 1, "method": "llm.complete", "params": {}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
sys.stdout.write(json.dumps({"id": 2, "method": "finish.try_complete", "params": {}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
sys.stdout.write(json.dumps({"id": 3, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
"#;
    let _d = write_plugin("nodispatch", loop_manifest("nodispatch"), &[("loop.py", &body)]);
    let r = check("nodispatch", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("never dispatched")));
}

#[test]
fn stale_messages_fail() {
    let body = INIT_REPLY.to_string()
        + r#"
mine = [{"role": "user", "content": "my own history"}]
sys.stdout.write(json.dumps({"id": 1, "method": "llm.complete", "params": {"messages": mine}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
sys.stdout.write(json.dumps({"id": 2, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
"#;
    let _d = write_plugin("stalemessages", loop_manifest("stalemessages"), &[("loop.py", &body)]);
    let r = check("stalemessages", _d.path());
    assert!(!r.passed);
    assert!(r.roles[0]
        .diagnostics
        .iter()
        .any(|d| d.message.contains("adopting") && d.severity == vb_agent::plugin::Severity::Error));
}

#[test]
fn wrong_tool_args_fail_loop() {
    let body = INIT_REPLY.to_string()
        + r#"
sys.stdout.write(json.dumps({"id": 1, "method": "llm.complete", "params": {}}) + "\n")
sys.stdout.flush()
resp = json.loads(sys.stdin.readline())
tc = resp["result"]["tool_calls"][0]
tc["args"] = {"path": "wrong.rs"}
sys.stdout.write(json.dumps({"id": 2, "method": "tools.execute", "params": tc}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
sys.stdout.write(json.dumps({"id": 3, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
"#;
    let _d = write_plugin("wrongargs", loop_manifest("wrongargs"), &[("loop.py", &body)]);
    let r = check("wrongargs", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("tool call mismatch")));
}

#[test]
fn out_of_order_batch_fail_loop() {
    let body = INIT_REPLY.to_string()
        + r#"
sys.stdout.write(json.dumps({"id": 1, "method": "llm.complete", "params": {}}) + "\n")
sys.stdout.flush()
resp = json.loads(sys.stdin.readline())
tcs = resp["result"]["tool_calls"]
for tc in reversed(tcs):
    sys.stdout.write(json.dumps({"id": 2, "method": "tools.execute", "params": tc}) + "\n")
    sys.stdout.flush()
    sys.stdin.readline()
sys.stdout.write(json.dumps({"id": 3, "method": "loop.done", "params": {}}) + "\n")
sys.stdout.flush()
"#;
    let _d = write_plugin("outoforder", loop_manifest("outoforder"), &[("loop.py", &body)]);
    let r = check("outoforder", _d.path());
    assert!(!r.passed);
    assert!(diagnostics(&r).iter().any(|m| m.contains("tool call mismatch")));
}

#[test]
fn cli_reports_pass_and_exit_codes() {
    let out = Command::new(bin())
        .args(["plugin", "check", "poc-react-loop", "--plugin-dir"])
        .arg(plugins_dir())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("result: PASS"), "{}", stdout);

    let out = Command::new(bin())
        .args(["plugin", "check", "poc-react-loop", "--role", "tool", "--plugin-dir"])
        .arg(plugins_dir())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "stdout: {}", String::from_utf8_lossy(&out.stdout));

    let out = Command::new(bin()).args(["plugin", "check"]).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}

// --- P1-4: conformance-check soundness (both directions) ---

fn loop_plugin(body: &str) -> (tempfile::TempDir, PathBuf) {
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("probe-loop");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        serde_json::to_string_pretty(&loop_manifest("probe-loop")).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("loop.py"), body).unwrap();
    (d, dir)
}

#[test]
fn args_raw_mismatch_fails_loop() {
    // A present args_raw that does not parse to the issued args must reject,
    // exactly as the runtime envelope gate does.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
tcs[0]["args_raw"] = '{"path":"wrong.rs"}'
for i, tc in enumerate(tcs):
    call(2 + i, "tools.execute", tc)
call(9, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(!r.passed, "args_raw mismatch must fail: {:?}", diagnostics(&r));
    assert!(
        diagnostics(&r).iter().any(|m| m.contains("args_raw") || m.contains("envelope")),
        "envelope diagnostic expected: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn consumed_id_reuse_fails_loop() {
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
for i, tc in enumerate(tcs):
    call(2 + i, "tools.execute", tc)
call(9, "tools.execute", tcs[0])
call(10, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(!r.passed, "consumed id reuse must fail: {:?}", diagnostics(&r));
    assert!(
        diagnostics(&r).iter().any(|m| m.contains("already consumed") || m.contains("TOOL_ID_REJECTED")),
        "consumed-id diagnostic expected: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn duplicate_assistant_append_fails_loop() {
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
call(1, "llm.complete", {})
call(2, "session.messages.append_assistant", {})
call(3, "session.messages.append_assistant", {})
call(4, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(!r.passed, "duplicate append must fail: {:?}", diagnostics(&r));
    assert!(
        diagnostics(&r).iter().any(|m| m.contains("already appended")),
        "append-lifecycle diagnostic expected: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn synthetic_deferral_passes_loop() {
    // Documented, production-valid: execute call 1, then answer call 2 with
    // an in-order synthetic tool reply before continuing.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
r = call(2, "session.messages.append_assistant", {})
r = call(3, "tools.execute", tcs[0])
r = call(4, "session.messages.append", {"messages": [{"role": "tool", "tool_call_id": tcs[1]["id"], "content": "Deferred by loop"}]})
msgs = r["result"]["messages"]
r = call(5, "llm.complete", {"messages": msgs})
r = call(6, "session.messages.append_assistant", {})
call(7, "finish.try_complete", {})
call(8, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(r.passed, "valid deferral must pass: {:?}", diagnostics(&r));
}

#[test]
fn transcript_pending_unissued_call_fails_loop() {
    // Production rejects a call that is pending in the transcript but was
    // never host-issued (TOOL_ENVELOPE_UNBOUND). The checker must agree: a
    // plugin that installs an unanswered assistant call via
    // session.messages.set and then executes it must not qualify.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
r = call(2, "session.messages.append_assistant", {})
r = call(3, "tools.execute", tcs[0])
r = call(4, "session.messages.append", {"messages": [{"role": "tool", "tool_call_id": tcs[1]["id"], "content": "Deferred by loop"}]})
msgs = r["result"]["messages"]
inject = msgs + [{"role": "assistant", "content": None, "tool_calls": [{"id": "never-issued", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"src/lib.rs\"}"}}]}]
r = call(5, "session.messages.set", {"messages": inject})
call(6, "tools.execute", {"id": "never-issued", "name": "read_file", "args": {"path": "src/lib.rs"}, "args_raw": "{\"path\":\"src/lib.rs\"}"})
call(7, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(
        !r.passed,
        "unissued transcript-pending call must fail: {:?}",
        diagnostics(&r)
    );
    assert!(
        diagnostics(&r).iter().any(|m| m.contains("no issued envelope")),
        "unbound-envelope diagnostic expected: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn host_directed_observation_passes_loop() {
    // A call the host never issued and that is not pending in the transcript is
    // a host-directed observation, which the runtime admits. The checker must
    // not reject it as unbound.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
for i, tc in enumerate(tcs):
    call(2 + i, "tools.execute", tc)
call(5, "tools.execute", {"id": "host-directed", "name": "read_file", "args": {"path": "src/lib.rs"}, "args_raw": "{\"path\":\"src/lib.rs\"}"})
call(6, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(
        r.passed,
        "host-directed observation must pass: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn transcript_pending_blocks_foreign_dispatch_fails_loop() {
    // Production rejects a foreign dispatch while a transcript-pending call
    // exists (ORDER_ERROR). The checker must agree: once the probe-issued
    // queue drains, a call installed via session.messages.set must still be
    // enforced from the validated transcript.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
r = call(2, "session.messages.append_assistant", {})
for i, tc in enumerate(tcs):
    r = call(3 + i, "tools.execute", tc)
msgs = r["result"]["messages"]
inject = msgs + [{"role": "assistant", "content": None, "tool_calls": [{"id": "x1", "type": "function", "function": {"name": "read_file", "arguments": "{\"path\":\"src/lib.rs\"}"}}]}]
r = call(6, "session.messages.set", {"messages": inject})
call(7, "tools.execute", {"id": "host-directed", "name": "read_file", "args": {"path": "src/lib.rs"}, "args_raw": "{\"path\":\"src/lib.rs\"}"})
call(8, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(
        !r.passed,
        "foreign dispatch while a transcript call is pending must fail: {:?}",
        diagnostics(&r)
    );
    assert!(
        diagnostics(&r).iter().any(|m| m.contains("expected x1")),
        "out-of-order diagnostic expected: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn withheld_append_assistant_passes_loop() {
    // Documented-valid: a plugin may withhold session.messages.append_assistant.
    // Production succeeds without appending orphan tool messages, so the
    // checker must not manufacture them either.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
for i, tc in enumerate(tcs):
    r = call(2 + i, "tools.execute", tc)
msgs = r["result"]["messages"]
r = call(5, "llm.complete", {"messages": msgs})
call(6, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(
        r.passed,
        "withheld append_assistant must pass: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn valid_summary_suffix_adoption_passes_loop() {
    // Documented, production-valid: withhold `session.messages.append_assistant`
    // while executing the batch so the host history stays at the pinned prefix,
    // then submit `prefix + [summary]` as an admissible exact-suffix extension.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
prefix = init["params"]["messages"]
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
for i, tc in enumerate(tcs):
    r = call(2 + i, "tools.execute", tc)
summary = prefix + [{"role": "assistant", "content": "Completed initial observation batch."}]
r = call(5, "llm.complete", {"messages": summary})
r = call(6, "session.messages.append_assistant", {})
call(7, "finish.try_complete", {})
call(8, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(r.passed, "valid suffix adoption must pass: {:?}", diagnostics(&r));
}

#[test]
fn modified_pinned_prefix_still_fails_loop() {
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
call(1, "llm.complete", {})
call(2, "session.messages.append_assistant", {})
call(3, "llm.complete", {"messages": [{"role": "user", "content": "cloned prefix"}]})
call(4, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(!r.passed, "pinned prefix change must fail: {:?}", diagnostics(&r));
}

#[test]
fn divergent_in_place_replacement_fails_loop() {
    // WP-7 exact-prefix provenance lineage: once an occurrence is present in
    // authoritative history, modifying it in place in `llm.complete` must be
    // rejected by the checker just like production.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r = call(1, "llm.complete", {})
tcs = r["result"]["tool_calls"]
call(2, "session.messages.append_assistant", {})
for i, tc in enumerate(tcs):
    r = call(3 + i, "tools.execute", tc)
forged = json.loads(json.dumps(r["result"]["messages"]))
forged[-1]["content"] = "in-place modified tool output"
call(10, "llm.complete", {"messages": forged})
call(11, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(
        !r.passed,
        "divergent in-place replacement in llm.complete must fail: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn budget_refused_llm_complete_leaves_checker_history_unchanged() {
    // Checker parity with production budget ordering: a third llm.complete
    // carrying an admissible exact-suffix extension fails with budget_exhausted
    // and must leave checker history unchanged on a subsequent session.messages.get.
    let body = INIT_REPLY.to_string()
        + r#"
import json
def call(id, method, params):
    sys.stdout.write(json.dumps({"id": id, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())
r1 = call(1, "llm.complete", {})
assert r1["ok"], r1
call(2, "session.messages.append_assistant", {})
for i, tc in enumerate(r1["result"]["tool_calls"]):
    call(3 + i, "tools.execute", tc)
r2 = call(5, "llm.complete", {})
assert r2["ok"], r2
call(6, "session.messages.append_assistant", {})
before = call(7, "session.messages.get", {})["result"]["messages"]
extended = list(before) + [{"role": "user", "content": "must not be installed on budget refusal"}]
r3 = call(8, "llm.complete", {"messages": extended})
assert not r3["ok"] and r3["error"]["code"] == "budget_exhausted", r3
after = call(9, "session.messages.get", {})["result"]["messages"]
assert after == before, f"checker history mutated on budget refusal: {after} != {before}"
call(10, "finish.try_complete", {})
call(11, "loop.done", {})
"#;
    let (_d, dir) = loop_plugin(&body);
    let r = check("probe-loop", &dir);
    assert!(
        r.passed,
        "budget-refused llm.complete must leave checker history unchanged: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn malformed_tool_response_fails_tool() {
    // A bare matching-id reply with no ok/envelope must not qualify.
    let body = r#"
import json, sys
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": 0, "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
sys.stdout.write(json.dumps({"id": 1}) + "\n")
sys.stdout.flush()
"#;
    let m = tool_manifest(
        "badreply",
        json!([{"name": "word_count", "description": "x",
                "parameters": {"type": "object", "properties": {"text": {"type": "string"}}}}]),
    );
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("badreply");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("plugin.json"), serde_json::to_string_pretty(&m).unwrap()).unwrap();
    fs::write(dir.join("tool.py"), body).unwrap();
    let r = check("badreply", d.path());
    assert!(!r.passed, "malformed tool reply must fail: {:?}", diagnostics(&r));
    assert!(
        diagnostics(&r).iter().any(|m| m.contains("ok") || m.contains("envelope")),
        "envelope diagnostic expected: {:?}",
        diagnostics(&r)
    );
}

#[test]
fn explicit_error_envelope_still_warns_not_fails_tool() {
    // A well-formed ok:false sample rejection remains a warning, not a failure.
    let body = r#"
import json, sys
init = json.loads(sys.stdin.readline())
sys.stdout.write(json.dumps({"id": 0, "ok": True, "result": {"ready": True}}) + "\n")
sys.stdout.flush()
sys.stdin.readline()
sys.stdout.write(json.dumps({"id": 1, "ok": False, "error": {"code": "invalid_args", "message": "bad"}}) + "\n")
sys.stdout.flush()
"#;
    let m = tool_manifest(
        "gooderror",
        json!([{"name": "word_count", "description": "x",
                "parameters": {"type": "object", "properties": {"text": {"type": "string"}}}}]),
    );
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("gooderror");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("plugin.json"), serde_json::to_string_pretty(&m).unwrap()).unwrap();
    fs::write(dir.join("tool.py"), body).unwrap();
    let r = check("gooderror", d.path());
    assert!(r.passed, "well-formed error envelope must pass: {:?}", diagnostics(&r));
}

// --- P1-5: tree-aware plugin cleanup ---

#[cfg(windows)]
fn process_alive(pid: u32) -> bool {
    // `tasklist` still lists a terminated-but-unreaped process; the exit code
    // is the authoritative liveness signal (259 = STILL_ACTIVE).
    use std::ffi::c_void;
    extern "system" {
        fn OpenProcess(dw: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn GetExitCodeProcess(h: *mut c_void, code: *mut u32) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
    }
    unsafe {
        let h = OpenProcess(0x1000, 0, pid); // PROCESS_QUERY_LIMITED_INFORMATION
        if h.is_null() {
            return false;
        }
        let mut code: u32 = 0;
        let ok = GetExitCodeProcess(h, &mut code) != 0;
        CloseHandle(h);
        ok && code == 259
    }
}

#[cfg(windows)]
#[test]
fn malformed_init_leaves_no_surviving_descendant() {
    // The plugin spawns a helper, then fails the init handshake. The helper
    // must not outlive the check.
    let body = r#"
import subprocess, sys, time
helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
open("helper.pid", "w").write(str(helper.pid))
sys.stdout.write("{not json\n")
sys.stdout.flush()
time.sleep(120)
"#;
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("leaky");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        serde_json::to_string_pretty(&loop_manifest("leaky")).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("loop.py"), body).unwrap();
    let r = check("leaky", d.path());
    assert!(!r.passed, "malformed init must fail");
    let pid: u32 = fs::read_to_string(dir.join("helper.pid"))
        .expect("helper pid file")
        .trim()
        .parse()
        .expect("parse helper pid");
    assert!(
        !process_alive(pid),
        "helper {} survived the conformance check",
        pid
    );
}

#[cfg(windows)]
fn wait_until_dead(pid: u32, timeout_ms: u64) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    while std::time::Instant::now() < deadline {
        if !process_alive(pid) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    !process_alive(pid)
}

#[cfg(windows)]
#[test]
fn malformed_tool_init_leaves_no_surviving_descendant() {
    // A tool plugin that fails the init handshake exercises `ChildGuard::drop`
    // directly: probe_tool returns without reaping.
    let body = r#"
import subprocess, sys, time
helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
open("helper.pid", "w").write(str(helper.pid))
sys.stdout.write("{not json\n")
sys.stdout.flush()
time.sleep(120)
"#;
    let m = tool_manifest(
        "toolleaky",
        json!([{"name": "word_count", "description": "x",
                "parameters": {"type": "object", "properties": {"text": {"type": "string"}}}}]),
    );
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("toolleaky");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("plugin.json"), serde_json::to_string_pretty(&m).unwrap()).unwrap();
    fs::write(dir.join("tool.py"), body).unwrap();
    let r = check("toolleaky", d.path());
    assert!(!r.passed, "malformed tool init must fail");
    let pid: u32 = fs::read_to_string(dir.join("helper.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        wait_until_dead(pid, 2000),
        "helper {} survived the tool check",
        pid
    );
}

#[cfg(windows)]
#[test]
fn early_exiting_plugin_leaves_no_surviving_descendant() {
    // The plugin exits immediately after spawning a helper, orphaning it.
    // `taskkill /T` cannot reach an orphaned child; the Job Object must.
    let body = r#"
import subprocess, sys
helper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
open("helper.pid", "w").write(str(helper.pid))
sys.stdout.write("{not json\n")
sys.stdout.flush()
"#;
    let d = tempfile::tempdir().unwrap();
    let dir = d.path().join("orphan");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("plugin.json"),
        serde_json::to_string_pretty(&loop_manifest("orphan")).unwrap(),
    )
    .unwrap();
    fs::write(dir.join("loop.py"), body).unwrap();
    let r = check("orphan", d.path());
    assert!(!r.passed, "malformed init must fail");
    let pid: u32 = fs::read_to_string(dir.join("helper.pid"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        wait_until_dead(pid, 2000),
        "orphaned helper {} survived the check",
        pid
    );
}
