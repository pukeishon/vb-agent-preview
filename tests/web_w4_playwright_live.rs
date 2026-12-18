//! Opt-in Windows-only live integration test for the optional external
//! `plugins/playwright-cdp` W4 `web_browser` adapter running real headless
//! Chromium through the real `WebSubsystem` against controller-owned loopback
//! HTTP/WebSocket servers.
//!
//! Explicitly `#[ignore]`d so mandatory offline `cargo test --offline --locked`
//! never launches a browser or requires Node/`node_modules`. Run explicitly by
//! the controller under the qualified `scheduler-script.py consume` path after
//! `npm ci --offline --ignore-scripts` in `plugins/playwright-cdp/`.

#![cfg(windows)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

use vb_agent::types::{CancellationToken, ToolCall};
use vb_agent::web::{
    BrowserDownloadPolicy, BrowserInteractionPolicy, BrowserJsEvalPolicy, EgressMode,
    VecJournalSink, WebPolicy, WebSubsystem,
};

const MINIMAL_PNG_1X1: &[u8] = &[
    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4,
    0x89, 0x00, 0x00, 0x00, 0x0A, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x00, 0x01, 0x00, 0x00,
    0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE,
    0x42, 0x60, 0x82,
];

fn make_call(name: &str, args: Value) -> ToolCall {
    ToolCall { extra_content: None,
        id: format!("live_{}", name),
        name: name.into(),
        args_raw: serde_json::to_string(&args).unwrap(),
        args,
    }
}

fn parse_tool_json(output: &str) -> Value {
    let idx = output
        .find('{')
        .unwrap_or_else(|| panic!("expected JSON object in tool output, got: {output}"));
    serde_json::from_str(&output[idx..])
        .unwrap_or_else(|e| panic!("failed to parse tool JSON ({e}): {output}"))
}

fn read_http_request_line(stream: &mut TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[..n]);
    text.lines().next().map(ToOwned::to_owned)
}

fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) {
    let header = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

struct LoopbackGuardServer {
    host: String,
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for LoopbackGuardServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect((self.host.as_str(), self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn spawn_denied_sink() -> (LoopbackGuardServer, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind denied sink");
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(false).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let hits = Arc::new(AtomicUsize::new(0));

    let stop_c = Arc::clone(&stop);
    let hits_c = Arc::clone(&hits);
    let handle = thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_c.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut stream) = conn {
                if let Some(_line) = read_http_request_line(&mut stream) {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    write_http_response(
                        &mut stream,
                        "200 OK",
                        "text/plain",
                        "",
                        b"DENIED_SINK_HIT",
                    );
                }
            }
        }
    });

    (
        LoopbackGuardServer {
            host: "127.0.0.1".into(),
            port,
            stop,
            handle: Some(handle),
        },
        hits,
    )
}

fn spawn_allowed_server(denied_port: u16) -> (LoopbackGuardServer, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind allowed server");
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let paths = Arc::new(Mutex::new(Vec::<String>::new()));

    let stop_c = Arc::clone(&stop);
    let paths_c = Arc::clone(&paths);
    let handle = thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_c.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut stream) = conn {
                let Some(line) = read_http_request_line(&mut stream) else {
                    continue;
                };
                let mut parts = line.split_whitespace();
                let method = parts.next().unwrap_or("GET");
                let path = parts.next().unwrap_or("/");
                paths_c.lock().unwrap().push(format!("{method} {path}"));

                match path {
                    "/page" => {
                        let html = format!(
                            r#"<!doctype html>
<html>
<head><title>W4 Loopback Allowed</title><link rel="icon" href="data:,"></head>
<body>
  <h1>W4 Loopback Control</h1>
  <img src="/ok.png" alt="ok" />
  <img src="http://127.0.0.1:{denied_port}/denied.png" alt="denied" />
  <a href="/dest">Allowed Link</a>
  <form method="POST" action="http://127.0.0.1:{denied_port}/denied-post">
    <input type="text" name="note" value="hello" aria-label="Note" />
    <button type="submit">Submit External Form</button>
  </form>
  <script>
    fetch('/api/ok').catch(() => {{}});
    fetch('http://127.0.0.1:{denied_port}/api/denied').catch(() => {{}});
    try {{
      const ws = new WebSocket('ws://127.0.0.1:{denied_port}/ws-denied');
      ws.onerror = () => {{}};
    }} catch (e) {{}}
  </script>
</body>
</html>"#
                        );
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "text/html; charset=utf-8",
                            "",
                            html.as_bytes(),
                        );
                    }
                    "/ok.png" => {
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "image/png",
                            "",
                            MINIMAL_PNG_1X1,
                        );
                    }
                    "/api/ok" => {
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            "",
                            br#"{"ok":true}"#,
                        );
                    }
                    "/redir-denied" => {
                        let loc = format!("Location: http://127.0.0.1:{denied_port}/landed\r\n");
                        write_http_response(
                            &mut stream,
                            "302 Found",
                            "text/plain",
                            &loc,
                            b"redirect",
                        );
                    }
                    "/redir-ok" => {
                        let loc = format!("Location: http://127.0.0.1:{port}/dest\r\n");
                        write_http_response(
                            &mut stream,
                            "302 Found",
                            "text/plain",
                            &loc,
                            b"redirect",
                        );
                    }
                    "/dest" => {
                        let html = b"<!doctype html><html><head><title>Allowed Destination</title><link rel=\"icon\" href=\"data:,\"></head><body><p>Arrived</p></body></html>";
                        write_http_response(
                            &mut stream,
                            "200 OK",
                            "text/html; charset=utf-8",
                            "",
                            html,
                        );
                    }
                    _ => {
                        write_http_response(
                            &mut stream,
                            "404 Not Found",
                            "text/plain",
                            "",
                            b"not found",
                        );
                    }
                }
            }
        }
    });

    (
        LoopbackGuardServer {
            host: "127.0.0.1".into(),
            port,
            stop,
            handle: Some(handle),
        },
        paths,
    )
}

#[test]
#[ignore = "opt-in Windows local-loopback browser integration; not the full BASE-DESIGN §6.2 qualification"]
fn w4_windows_live_playwright_cdp_loopback_enforcement_and_settlement() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let plugins_dir = manifest_dir.join("plugins");
    let adapter_dir = plugins_dir.join("playwright-cdp");
    assert!(
        adapter_dir.join("plugin.json").is_file(),
        "plugins/playwright-cdp/plugin.json must exist at {}",
        adapter_dir.display()
    );
    assert!(
        adapter_dir
            .join("node_modules")
            .join("playwright-core")
            .is_dir(),
        "controller must install pinned playwright-core@1.63.0 offline via `npm ci --offline --ignore-scripts` in {} before running this ignored live test",
        adapter_dir.display()
    );

    let (denied_srv, denied_hits) = spawn_denied_sink();
    let (allowed_srv, allowed_paths) = spawn_allowed_server(denied_srv.port);

    let tmp = TempDir::new().expect("temp dir");
    let worktree = tmp.path().join("worktree");
    std::fs::create_dir_all(&worktree).expect("create worktree");
    let profile_root = tmp.path().join("profiles");
    std::fs::create_dir_all(&profile_root).expect("create profile root");

    let allowed_host_port = format!("127.0.0.1:{}", allowed_srv.port);
    let allowed_origin = format!("http://127.0.0.1:{}", allowed_srv.port);

    let mut wp = WebPolicy::default();
    wp.enabled = true;
    wp.set_explicit_search_chain(vec!["builtin:ddg_html".into()]);
    wp.set_explicit_extract_chain(vec!["builtin:http".into()]);
    wp.egress_mode = EgressMode::AllowlistOnly;
    wp.allow_private_urls = true;
    wp.fetch_allow = vec![allowed_host_port.clone()];
    wp.browser.backend = Some("plugin:playwright-cdp".into());
    wp.browser.profile = Some("ephemeral".into());
    wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
    wp.browser.browser_allow = vec![allowed_host_port];
    wp.browser.allowed_origins = vec![allowed_origin.clone()];
    wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
    wp.browser.js_eval = BrowserJsEvalPolicy::Allow;
    wp.browser.downloads = BrowserDownloadPolicy::Deny;
    wp.browser.action_timeout_ms = 20_000;

    let mut ws = WebSubsystem::with_plugin_dir(
        wp,
        &worktree,
        "w4pwlive",
        vec!["TEST_SECRET_KEY".into()],
        Some(&plugins_dir),
    )
    .expect("create WebSubsystem for playwright-cdp");

    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // 1. Open mixed loopback page: allowed controls succeed; denied img/fetch/WS blocked with ZERO hits at denied sink
    let live_started = std::time::Instant::now();
    let page_url = format!("{allowed_origin}/page");
    let (open_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({ "url": page_url })),
        &cancel,
        Some(60.0),
        &mut sink,
    );
    assert!(open_res.ok, "browser_open failed: {}", open_res.output);
    let open_json = parse_tool_json(&open_res.output);
    assert_eq!(open_json["egress_enforcement"], "PARTIAL");
    assert_eq!(open_json["ownership"], "owned");
    let sid = open_json["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();

    // Brief wait so async script fetch/WS settle, then snapshot triggers delta drain
    let (wait_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({ "session_id": sid, "action": "wait", "wait_ms": 250 }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(wait_res.ok, "wait failed: {}", wait_res.output);
    let wait_json = parse_tool_json(&wait_res.output);
    let blocked_after_open = wait_json["network_counts"]["blocked_by_policy"]
        .as_u64()
        .unwrap_or(0);
    assert!(
        blocked_after_open >= 3,
        "expected >= 3 blocked requests (denied img + fetch + WS), got: {}",
        wait_json["network_counts"]
    );
    assert_eq!(
        denied_hits.load(Ordering::SeqCst),
        0,
        "denied loopback sink must receive ZERO requests"
    );

    // 2. CDP Accessibility snapshot captures interactive refs
    let (snap_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_snapshot",
            json!({ "session_id": sid, "mode": "interactive", "max_nodes": 50 }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(snap_res.ok, "browser_snapshot failed: {}", snap_res.output);
    let snap_json = parse_tool_json(&snap_res.output);
    let snap_id = snap_json["snapshot_id"]
        .as_str()
        .expect("snapshot_id")
        .to_string();
    let nodes = snap_json["nodes"].as_array().expect("nodes array");
    assert!(!nodes.is_empty(), "expected interactive AX nodes");

    // 3. Submit form targeting denied origin -> blocked before denied sink
    let btn = nodes
        .iter()
        .find(|n| {
            n["role"]
                .as_str()
                .unwrap_or("")
                .eq_ignore_ascii_case("button")
                && n["name"].as_str().unwrap_or("").contains("External Form")
        })
        .expect("expected Submit External Form button in CDP AX snapshot");
    let btn_ref = btn["ref"].as_str().unwrap().to_string();
    let (_sub_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({
                "session_id": sid,
                "snapshot_id": snap_id,
                "action": "submit",
                "ref": btn_ref,
            }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert_eq!(
        denied_hits.load(Ordering::SeqCst),
        0,
        "denied form POST must NEVER reach denied sink"
    );

    // 4. Denied 302 redirect hop -> fails closed, ZERO hit at denied sink
    let (redir_bad, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_navigate",
            json!({ "session_id": sid, "url": format!("{allowed_origin}/redir-denied") }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(!redir_bad.ok, "redirect to denied origin must fail closed");
    assert_eq!(
        denied_hits.load(Ordering::SeqCst),
        0,
        "denied redirect hop must NEVER reach denied sink"
    );

    // 5. Allowed 302 redirect hop -> succeeds to /dest
    let (redir_ok, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_navigate",
            json!({ "session_id": sid, "url": format!("{allowed_origin}/redir-ok") }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(redir_ok.ok, "allowed redirect failed: {}", redir_ok.output);
    let redir_ok_json = parse_tool_json(&redir_ok.output);
    assert_eq!(redir_ok_json["final_url"], format!("{allowed_origin}/dest"));
    assert!(
        redir_ok_json["network_counts"]["by_type"]["redirect"]
            .as_u64()
            .unwrap_or(0)
            >= 2,
        "expected >= 2 redirect hops counted (1 denied + 1 allowed), got: {}",
        redir_ok_json["network_counts"]
    );

    // 6. Screenshot stored outside worktree with verified PNG bytes & SHA-256
    let (shot_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_screenshot",
            json!({ "session_id": sid, "full_page": false, "format": "png" }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(
        shot_res.ok,
        "browser_screenshot failed: {}",
        shot_res.output
    );
    let shot_json = parse_tool_json(&shot_res.output);
    assert!(shot_json["bytes"].as_u64().unwrap_or(0) > 0);
    assert!(shot_json["width"].as_u64().unwrap_or(0) > 0);
    let artifact_path = Path::new(shot_json["artifact_path"].as_str().expect("artifact_path"));
    assert!(artifact_path.is_file());
    assert!(!artifact_path.starts_with(&worktree));

    // 7. Policy-gated browser_eval
    let (eval_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_eval",
            json!({ "session_id": sid, "expression": "1+1", "timeout_ms": 2000 }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(eval_res.ok, "browser_eval failed: {}", eval_res.output);
    let eval_json = parse_tool_json(&eval_res.output);
    assert_eq!(eval_json["result_json"], 2);
    let before_worker_counts = eval_json["network_counts"].clone();

    // Controller security regression: the same host policy applies to dedicated-Worker fetch and
    // WebSocket handshakes, and the denied loopback sink must never receive either request.
    let worker_script = format!(
        "self.onmessage = async () => {{\n\
         try {{ await fetch('http://127.0.0.1:{}/worker-allowed'); }} catch (_) {{}}\n\
         try {{ await fetch('http://127.0.0.1:{}/worker-denied'); }} catch (_) {{}}\n\
         try {{ const ws = new WebSocket('ws://127.0.0.1:{}/worker-ws-denied'); ws.onerror = () => {{}}; }} catch (_) {{}}\n\
         setTimeout(() => self.postMessage('worker-requests-fired'), 150);\n\
         }};",
        allowed_srv.port, denied_srv.port, denied_srv.port
    );
    let worker_script_json =
        serde_json::to_string(&worker_script).expect("serialize worker source");
    let worker_expression = format!(
        "(() => {{ const blob = new Blob([{}], {{ type: 'text/javascript' }}); const worker = new Worker(URL.createObjectURL(blob)); return new Promise(resolve => {{ worker.onmessage = event => resolve(event.data); worker.postMessage('go'); setTimeout(() => resolve('worker-timeout'), 1500); }}); }})()",
        worker_script_json
    );
    let (worker_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_eval",
            json!({ "session_id": sid, "expression": worker_expression, "timeout_ms": 5000 }),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    let worker_result = if worker_res.ok {
        parse_tool_json(&worker_res.output)["result_json"].clone()
    } else {
        Value::Null
    };
    let (worker_wait_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_act",
            json!({ "session_id": sid, "action": "wait", "wait_ms": 150 }),
        ),
        &cancel,
        Some(10.0),
        &mut sink,
    );
    let worker_wait_json = if worker_wait_res.ok {
        parse_tool_json(&worker_wait_res.output)
    } else {
        Value::Null
    };

    // 9. Close session -> Closed settlement + profile lock released + zero denied hits
    let (close_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({ "session_id": sid })),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(close_res.ok, "browser_close failed: {}", close_res.output);
    let close_json = parse_tool_json(&close_res.output);
    assert_eq!(close_json["settlement_outcome"], "Closed");
    assert_eq!(close_json["profile_lock_released"], true);

    // Surface the worker eval/wait tool errors here, after close settlement
    // evidence is captured, so a failure cannot be masked as a null
    // telemetry payload by the assertions below.
    assert!(
        worker_res.ok,
        "worker browser_eval failed: {}",
        worker_res.output
    );
    assert!(
        worker_wait_res.ok,
        "worker wait failed: {}",
        worker_wait_res.output
    );

    let before_types = &before_worker_counts["by_type"];
    let after_counts = &worker_wait_json["network_counts"];
    assert_eq!(after_counts["telemetry_available"], true);
    let after_types = &after_counts["by_type"];
    let delta = |kind: &str| {
        after_types[kind]
            .as_u64()
            .unwrap_or(0)
            .saturating_sub(before_types[kind].as_u64().unwrap_or(0))
    };
    let worker_request_delta = [
        "document",
        "redirect",
        "subresource",
        "xhr_fetch",
        "form_post",
        "websocket_handshake",
    ]
    .iter()
    .map(|kind| delta(kind))
    .sum::<u64>();
    assert!(
        delta("xhr_fetch") >= 2,
        "worker allowed + denied fetches must be counted: {after_types}"
    );
    assert!(
        delta("websocket_handshake") >= 1,
        "worker WebSocket handshake must be counted: {after_types}"
    );
    assert!(
        worker_request_delta >= 3,
        "worker requests missing from telemetry: {after_types}"
    );
    let blocked_delta = after_counts["blocked_by_policy"]
        .as_u64()
        .unwrap_or(0)
        .saturating_sub(
            before_worker_counts["blocked_by_policy"]
                .as_u64()
                .unwrap_or(0),
        );
    assert!(
        blocked_delta >= 2,
        "worker denied fetch + WebSocket must be blocked: {after_counts}"
    );

    let cumulative = &close_json["cumulative_network_counts"];
    assert_eq!(cumulative["telemetry_available"], true);
    let requests_total = cumulative["requests_total"]
        .as_u64()
        .expect("aggregate requests_total");
    let by_type_total = cumulative["by_type"]
        .as_object()
        .expect("aggregate by_type object")
        .values()
        .map(|v| v.as_u64().unwrap_or(0))
        .sum::<u64>();
    assert_eq!(
        requests_total, by_type_total,
        "aggregate totals must reconcile"
    );
    assert!(
        requests_total <= 15,
        "local live probe exceeded the W4 request ceiling: {cumulative}"
    );
    let elapsed_ms = live_started.elapsed().as_millis() as u64;
    assert!(
        elapsed_ms <= 120_000,
        "local live probe exceeded the W4 wall-clock ceiling: {elapsed_ms}ms"
    );
    eprintln!("W4_LOCAL_LOOPBACK_COUNTS={cumulative}");
    eprintln!("W4_LOCAL_LOOPBACK_ELAPSED_MS={elapsed_ms}");

    // The worker must have reached its positive control and its denied requests
    // must have been handled before the owned browser was settled.
    assert_eq!(worker_result, "worker-requests-fired");

    assert_eq!(
        denied_hits.load(Ordering::SeqCst),
        0,
        "denied sink must have received ZERO total requests across the entire session"
    );
    let observed_allowed = allowed_paths.lock().unwrap().clone();
    assert!(
        observed_allowed.iter().any(|p| p == "GET /page")
            && observed_allowed.iter().any(|p| p == "GET /ok.png")
            && observed_allowed.iter().any(|p| p == "GET /api/ok")
            && observed_allowed.iter().any(|p| p == "GET /worker-allowed")
            && observed_allowed.iter().any(|p| p == "GET /dest"),
        "expected allowed server hits for /page, /ok.png, /api/ok, /worker-allowed, /dest; got {:?}",
        observed_allowed
    );
}

// ============================================================================
// A02 Controller-Owned Real-Browser Regressions (B4, B5, B7, CTRL-CAP-01)
// ============================================================================

fn assert_adapter_present() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let plugins_dir = manifest_dir.join("plugins");
    let adapter_dir = plugins_dir.join("playwright-cdp");
    assert!(
        adapter_dir.join("plugin.json").is_file(),
        "plugins/playwright-cdp/plugin.json must exist at {}",
        adapter_dir.display()
    );
    assert!(
        adapter_dir
            .join("node_modules")
            .join("playwright-core")
            .is_dir(),
        "controller must install pinned playwright-core@1.63.0 offline in {} before running ignored live tests",
        adapter_dir.display()
    );
    plugins_dir
}

fn read_http_request_raw(stream: &mut TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 8192];
    let n = stream.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                _ => (b ^ c ^ d, 0xCA62_C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn ws_accept_header(sec_ws_key: &str) -> String {
    let mut concat = String::with_capacity(sec_ws_key.len() + 36);
    concat.push_str(sec_ws_key.trim());
    concat.push_str("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64_encode(&sha1_digest(concat.as_bytes()))
}

fn extract_header_value<'a>(raw_req: &'a str, header_name_lower: &str) -> Option<&'a str> {
    for line in raw_req.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(header_name_lower) {
                return Some(v.trim());
            }
        }
    }
    None
}

fn spawn_custom_loopback_server<F>(
    bind_addr: &str,
    handler: F,
) -> (LoopbackGuardServer, Arc<Mutex<Vec<String>>>)
where
    F: Fn(&str, &str, &str, &mut TcpStream) + Send + Sync + 'static,
{
    let listener = TcpListener::bind(bind_addr).expect("bind custom loopback server");
    let local_addr = listener.local_addr().unwrap();
    let host = local_addr.ip().to_string();
    let port = local_addr.port();
    let stop = Arc::new(AtomicBool::new(false));
    let paths = Arc::new(Mutex::new(Vec::<String>::new()));

    let stop_c = Arc::clone(&stop);
    let paths_c = Arc::clone(&paths);
    let handler_arc = Arc::new(handler);
    let handle = thread::spawn(move || {
        for conn in listener.incoming() {
            if stop_c.load(Ordering::SeqCst) {
                break;
            }
            if let Ok(mut stream) = conn {
                let paths_t = Arc::clone(&paths_c);
                let handler_t = Arc::clone(&handler_arc);
                thread::spawn(move || {
                    let Some(raw) = read_http_request_raw(&mut stream) else {
                        return;
                    };
                    let first_line = raw.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("GET").to_string();
                    let path = parts.next().unwrap_or("/").to_string();
                    paths_t.lock().unwrap().push(format!("{method} {path}"));
                    handler_t(&method, &path, &raw, &mut stream);
                });
            }
        }
    });

    (
        LoopbackGuardServer {
            host,
            port,
            stop,
            handle: Some(handle),
        },
        paths,
    )
}

fn resolve_pinned_headless_shell_exe() -> PathBuf {
    let root = match std::env::var("PLAYWRIGHT_BROWSERS_PATH") {
        Ok(val) if !val.trim().is_empty() && val.trim() != "0" => PathBuf::from(val.trim()),
        _ => {
            let local_app_data = std::env::var("LOCALAPPDATA")
                .expect("PLAYWRIGHT_BROWSERS_PATH or LOCALAPPDATA must be set");
            PathBuf::from(local_app_data).join("ms-playwright")
        }
    };
    let exe = root
        .join("chromium_headless_shell-1243")
        .join("chrome-headless-shell-win64")
        .join("chrome-headless-shell.exe");
    assert!(
        exe.is_file(),
        "pinned Chromium headless-shell binary must exist at {}",
        exe.display()
    );
    exe
}

fn http_get_loopback(port: u16, path: &str) -> Result<String, std::io::Error> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let mut out = String::new();
    let _ = stream.read_to_string(&mut out);
    Ok(out)
}

struct ChildDropGuard(Option<Child>);

impl Drop for ChildDropGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

static QUAL_ENV_MUTEX: Mutex<()> = Mutex::new(());

struct EnvVarGuard {
    key: &'static str,
    prev: Option<String>,
}

impl EnvVarGuard {
    fn set(key: &'static str, val: &str) -> Self {
        let prev = std::env::var(key).ok();
        std::env::set_var(key, val);
        Self { key, prev }
    }
}

impl Drop for EnvVarGuard {
    fn drop(&mut self) {
        if let Some(ref prev) = self.prev {
            std::env::set_var(self.key, prev);
        } else {
            std::env::remove_var(self.key);
        }
    }
}

#[test]
#[ignore = "opt-in Windows local-loopback B4 popup + cross-site OOPIF enforcement test; run by controller"]
fn w4_windows_live_playwright_cdp_popup_and_oopif_enforcement() {
    let plugins_dir = assert_adapter_present();
    let (denied_srv, denied_hits) = spawn_denied_sink();
    let denied_port = denied_srv.port;

    // Cross-site loopback OOPIF origin on 127.0.0.2 (distinct Chromium Site Isolation site from 127.0.0.1)
    let (oopif_srv, oopif_paths) =
        spawn_custom_loopback_server("127.0.0.2:0", move |_method, path, _raw, stream| {
            match path {
                "/oopif-frame" => {
                    let html = format!(
                        r#"<!doctype html>
<html>
<head><title>OOPIF Frame</title><link rel="icon" href="data:,"></head>
<body>
  <p>Cross-Site OOPIF</p>
  <script>
    fetch('/oopif-allowed').catch(() => {{}});
    fetch('http://127.0.0.1:{denied_port}/oopif-denied').catch(() => {{}});
  </script>
</body>
</html>"#
                    );
                    write_http_response(
                        stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        html.as_bytes(),
                    );
                }
                "/oopif-allowed" => {
                    write_http_response(stream, "200 OK", "application/json", "", br#"{"oopif":true}"#);
                }
                _ => {
                    write_http_response(stream, "404 Not Found", "text/plain", "", b"not found");
                }
            }
        });
    let oopif_port = oopif_srv.port;

    let (main_srv, main_paths) =
        spawn_custom_loopback_server("127.0.0.1:0", move |_method, path, _raw, stream| {
            match path {
                "/oopif-host" => {
                    let html = format!(
                        r#"<!doctype html>
<html>
<head><title>OOPIF & Popup Host</title><link rel="icon" href="data:,"></head>
<body>
  <h1>Host Page</h1>
  <iframe id="cross-site-frame" src="http://127.0.0.2:{oopif_port}/oopif-frame"></iframe>
</body>
</html>"#
                    );
                    write_http_response(
                        stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        html.as_bytes(),
                    );
                }
                "/popup-page" => {
                    let html = format!(
                        r#"<!doctype html>
<html>
<head><title>Popup Child</title><link rel="icon" href="data:,"></head>
<body>
  <p>Popup Child</p>
  <script>
    fetch('/popup-allowed').catch(() => {{}});
    fetch('http://127.0.0.1:{denied_port}/popup-denied').catch(() => {{}});
  </script>
</body>
</html>"#
                    );
                    write_http_response(
                        stream,
                        "200 OK",
                        "text/html; charset=utf-8",
                        "",
                        html.as_bytes(),
                    );
                }
                "/popup-allowed" => {
                    write_http_response(stream, "200 OK", "application/json", "", br#"{"popup":true}"#);
                }
                _ => {
                    write_http_response(stream, "404 Not Found", "text/plain", "", b"not found");
                }
            }
        });
    let main_port = main_srv.port;

    let tmp = TempDir::new().expect("temp dir");
    let worktree = tmp.path().join("worktree");
    std::fs::create_dir_all(&worktree).unwrap();
    let profile_root = tmp.path().join("profiles");
    std::fs::create_dir_all(&profile_root).unwrap();

    let main_host_port = format!("127.0.0.1:{main_port}");
    let oopif_host_port = format!("127.0.0.2:{oopif_port}");
    let main_origin = format!("http://127.0.0.1:{main_port}");
    let oopif_origin = format!("http://127.0.0.2:{oopif_port}");

    let mut wp = WebPolicy::default();
    wp.enabled = true;
    wp.set_explicit_search_chain(vec!["builtin:ddg_html".into()]);
    wp.set_explicit_extract_chain(vec!["builtin:http".into()]);
    wp.egress_mode = EgressMode::AllowlistOnly;
    wp.allow_private_urls = true;
    wp.fetch_allow = vec![main_host_port.clone(), oopif_host_port.clone()];
    wp.browser.backend = Some("plugin:playwright-cdp".into());
    wp.browser.profile = Some("ephemeral".into());
    wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
    wp.browser.browser_allow = vec![main_host_port, oopif_host_port];
    wp.browser.allowed_origins = vec![main_origin.clone(), oopif_origin];
    wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
    wp.browser.js_eval = BrowserJsEvalPolicy::Allow;
    wp.browser.downloads = BrowserDownloadPolicy::Deny;
    wp.browser.action_timeout_ms = 20_000;

    let mut ws = WebSubsystem::with_plugin_dir(
        wp,
        &worktree,
        "w4pwoopif",
        vec!["TEST_SECRET_KEY".into()],
        Some(&plugins_dir),
    )
    .expect("create WebSubsystem");

    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    let (open_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({ "url": format!("{main_origin}/oopif-host") })),
        &cancel,
        Some(60.0),
        &mut sink,
    );
    assert!(open_res.ok, "browser_open failed: {}", open_res.output);
    let sid = parse_tool_json(&open_res.output)["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();

    // Open popup window via eval
    let popup_expr = format!("Boolean(window.open('{main_origin}/popup-page', '_blank'))");
    let (pop_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_eval",
            json!({ "session_id": sid, "expression": popup_expr, "timeout_ms": 3000 }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(pop_res.ok, "popup eval failed: {}", pop_res.output);

    let (wait_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_act", json!({ "session_id": sid, "action": "wait", "wait_ms": 400 })),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(wait_res.ok, "wait failed: {}", wait_res.output);

    let (close_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({ "session_id": sid })),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(close_res.ok, "browser_close failed: {}", close_res.output);
    let close_json = parse_tool_json(&close_res.output);
    assert_eq!(close_json["settlement_outcome"], "Closed");
    assert_eq!(close_json["profile_lock_released"], true);

    assert_eq!(
        denied_hits.load(Ordering::SeqCst),
        0,
        "denied sink must receive ZERO hits from OOPIF or popup"
    );

    let obs_oopif = oopif_paths.lock().unwrap().clone();
    assert!(
        obs_oopif.iter().any(|p| p == "GET /oopif-frame")
            && obs_oopif.iter().any(|p| p == "GET /oopif-allowed"),
        "expected cross-site OOPIF hits /oopif-frame and /oopif-allowed, got {:?}",
        obs_oopif
    );
    let obs_main = main_paths.lock().unwrap().clone();
    assert!(
        obs_main.iter().any(|p| p == "GET /oopif-host")
            && obs_main.iter().any(|p| p == "GET /popup-page")
            && obs_main.iter().any(|p| p == "GET /popup-allowed"),
        "expected main/popup hits /oopif-host, /popup-page, /popup-allowed, got {:?}",
        obs_main
    );

    let cum = &close_json["cumulative_network_counts"];
    assert_eq!(cum["telemetry_available"], true);
    assert!(
        cum["by_type"]["document"].as_u64().unwrap_or(0) >= 3,
        "expected >= 3 document requests (main + OOPIF + popup), got {cum}"
    );
    assert!(
        cum["by_type"]["xhr_fetch"].as_u64().unwrap_or(0) >= 4,
        "expected >= 4 xhr_fetch requests (OOPIF allow/deny + popup allow/deny), got {cum}"
    );
    assert!(
        cum["blocked_by_policy"].as_u64().unwrap_or(0) >= 2,
        "expected >= 2 blocked requests (OOPIF denied + popup denied), got {cum}"
    );
    assert!(
        cum["requests_total"].as_u64().unwrap_or(99) <= 15,
        "exceeded 15-request ceiling: {cum}"
    );
    eprintln!("W4_B4_POPUP_OOPIF_COUNTS={cum}");
}

#[test]
#[ignore = "opt-in Windows local-loopback B5 dedicated-worker & WebSocket single-count test; run by controller"]
fn w4_windows_live_playwright_cdp_worker_and_websocket_enforcement() {
    let plugins_dir = assert_adapter_present();
    let (denied_srv, denied_hits) = spawn_denied_sink();
    let denied_port = denied_srv.port;

    let (allowed_srv, allowed_paths) =
        spawn_custom_loopback_server("127.0.0.1:0", move |_method, path, raw, stream| {
            if path == "/page-ws-ok" || path == "/worker-ws-ok" {
                if let Some(key) = extract_header_value(raw, "sec-websocket-key") {
                    let accept = ws_accept_header(key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                    thread::sleep(Duration::from_millis(250));
                    return;
                }
            }
            match path {
                "/ws-host" => {
                    let html = b"<!doctype html><html><head><title>Worker & WS Host</title><link rel=\"icon\" href=\"data:,\"></head><body><h1>WS Host</h1></body></html>";
                    write_http_response(stream, "200 OK", "text/html; charset=utf-8", "", html);
                }
                "/worker-fetch-ok" => {
                    write_http_response(stream, "200 OK", "application/json", "", br#"{"worker":true}"#);
                }
                _ => {
                    write_http_response(stream, "404 Not Found", "text/plain", "", b"not found");
                }
            }
        });
    let allowed_port = allowed_srv.port;

    let tmp = TempDir::new().expect("temp dir");
    let worktree = tmp.path().join("worktree");
    std::fs::create_dir_all(&worktree).unwrap();
    let profile_root = tmp.path().join("profiles");
    std::fs::create_dir_all(&profile_root).unwrap();

    let allowed_host_port = format!("127.0.0.1:{allowed_port}");
    let allowed_origin = format!("http://127.0.0.1:{allowed_port}");

    let mut wp = WebPolicy::default();
    wp.enabled = true;
    wp.set_explicit_search_chain(vec!["builtin:ddg_html".into()]);
    wp.set_explicit_extract_chain(vec!["builtin:http".into()]);
    wp.egress_mode = EgressMode::AllowlistOnly;
    wp.allow_private_urls = true;
    wp.fetch_allow = vec![allowed_host_port.clone()];
    wp.browser.backend = Some("plugin:playwright-cdp".into());
    wp.browser.profile = Some("ephemeral".into());
    wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
    wp.browser.browser_allow = vec![allowed_host_port];
    wp.browser.allowed_origins = vec![allowed_origin.clone()];
    wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
    wp.browser.js_eval = BrowserJsEvalPolicy::Allow;
    wp.browser.downloads = BrowserDownloadPolicy::Deny;
    wp.browser.action_timeout_ms = 20_000;

    let mut ws = WebSubsystem::with_plugin_dir(
        wp,
        &worktree,
        "w4pwb5ws",
        vec!["TEST_SECRET_KEY".into()],
        Some(&plugins_dir),
    )
    .expect("create WebSubsystem");

    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    let (open_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({ "url": format!("{allowed_origin}/ws-host") })),
        &cancel,
        Some(60.0),
        &mut sink,
    );
    assert!(open_res.ok, "browser_open failed: {}", open_res.output);
    let sid = parse_tool_json(&open_res.output)["session_id"]
        .as_str()
        .expect("session_id")
        .to_string();

    // Exercise 1 page allowed WS + dedicated worker (allowed fetch, denied fetch, allowed WS, denied WS)
    let worker_script = format!(
        "self.onmessage = async () => {{\n\
         const out = {{ fetchOk: false, fetchDeniedErr: false, wsOk: false, wsDeniedErr: false }};\n\
         try {{ const r = await fetch('http://127.0.0.1:{allowed_port}/worker-fetch-ok'); out.fetchOk = r.ok; }} catch (_) {{}}\n\
         try {{ await fetch('http://127.0.0.1:{denied_port}/worker-fetch-denied'); }} catch (_) {{ out.fetchDeniedErr = true; }}\n\
         await new Promise(res => {{\n\
           const ws1 = new WebSocket('ws://127.0.0.1:{allowed_port}/worker-ws-ok');\n\
           ws1.onopen = () => {{ out.wsOk = true; ws1.close(); res(); }};\n\
           ws1.onerror = () => res();\n\
           setTimeout(res, 1500);\n\
         }});\n\
         await new Promise(res => {{\n\
           const ws2 = new WebSocket('ws://127.0.0.1:{denied_port}/worker-ws-denied');\n\
           ws2.onerror = () => {{ out.wsDeniedErr = true; res(); }};\n\
           ws2.onclose = () => {{ out.wsDeniedErr = true; res(); }};\n\
           setTimeout(res, 1500);\n\
         }});\n\
         self.postMessage(out);\n\
         }};"
    );
    let worker_script_json = serde_json::to_string(&worker_script).unwrap();
    let eval_expr = format!(
        "(async () => {{\n\
           const pageWsOk = await new Promise(res => {{\n\
             const pws = new WebSocket('ws://127.0.0.1:{allowed_port}/page-ws-ok');\n\
             pws.onopen = () => {{ pws.close(); res(true); }};\n\
             pws.onerror = () => res(false);\n\
             setTimeout(() => res(false), 1500);\n\
           }});\n\
           const blob = new Blob([{worker_script_json}], {{ type: 'text/javascript' }});\n\
           const w = new Worker(URL.createObjectURL(blob));\n\
           const workerOut = await new Promise(res => {{\n\
             w.onmessage = ev => res(ev.data);\n\
             w.postMessage('go');\n\
             setTimeout(() => res({{ timeout: true }}), 3500);\n\
           }});\n\
           return {{ pageWsOk, workerOut }};\n\
         }})()"
    );

    let (eval_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_eval",
            json!({ "session_id": sid, "expression": eval_expr, "timeout_ms": 5000 }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(eval_res.ok, "B5 eval failed: {}", eval_res.output);
    let eval_json = parse_tool_json(&eval_res.output);
    assert_eq!(eval_json["result_json"]["pageWsOk"], true, "page allowed WS must open");
    assert_eq!(eval_json["result_json"]["workerOut"]["fetchOk"], true, "worker allowed fetch must succeed");
    assert_eq!(eval_json["result_json"]["workerOut"]["fetchDeniedErr"], true, "worker denied fetch must fail");
    assert_eq!(eval_json["result_json"]["workerOut"]["wsOk"], true, "worker allowed WS must open");
    assert_eq!(eval_json["result_json"]["workerOut"]["wsDeniedErr"], true, "worker denied WS must be blocked");

    let (close_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({ "session_id": sid })),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(close_res.ok, "browser_close failed: {}", close_res.output);
    let close_json = parse_tool_json(&close_res.output);
    assert_eq!(close_json["settlement_outcome"], "Closed");

    assert_eq!(
        denied_hits.load(Ordering::SeqCst),
        0,
        "denied sink must receive ZERO hits from worker fetch or worker WebSocket"
    );
    let obs_allowed = allowed_paths.lock().unwrap().clone();
    assert!(
        obs_allowed.iter().any(|p| p == "GET /worker-fetch-ok")
            && obs_allowed.iter().any(|p| p == "GET /worker-ws-ok")
            && obs_allowed.iter().any(|p| p == "GET /page-ws-ok"),
        "expected allowed hits for /worker-fetch-ok, /worker-ws-ok, /page-ws-ok; got {:?}",
        obs_allowed
    );

    let cum = &close_json["cumulative_network_counts"];
    assert_eq!(cum["by_type"]["document"].as_u64(), Some(1));
    assert_eq!(cum["by_type"]["xhr_fetch"].as_u64(), Some(2), "exact 2 worker fetches: {cum}");
    assert_eq!(
        cum["by_type"]["websocket_handshake"].as_u64(),
        Some(3),
        "exact 3 WebSocket handshakes (no double-counting!): {cum}"
    );
    assert_eq!(cum["blocked_by_policy"].as_u64(), Some(2), "exact 2 blocked (worker fetch + worker WS): {cum}");
    assert_eq!(cum["requests_total"].as_u64(), Some(6));
    eprintln!("W4_B5_WORKER_WS_COUNTS={cum}");
}

#[test]
#[ignore = "opt-in Windows local-loopback B7 attached-CDP Detached teardown test; run by controller"]
fn w4_windows_live_playwright_cdp_attached_detach_only() {
    let plugins_dir = assert_adapter_present();
    let chrome_exe = resolve_pinned_headless_shell_exe();

    let tmp = TempDir::new().expect("temp dir");
    let ext_user_data = tmp.path().join("external-browser-profile");
    std::fs::create_dir_all(&ext_user_data).unwrap();

    // Launch a controller-owned external Chromium headless-shell with a retained Child handle
    let child = Command::new(&chrome_exe)
        .arg("--headless")
        .arg("--remote-debugging-port=0")
        .arg(format!("--user-data-dir={}", ext_user_data.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        .arg("--disable-background-networking")
        .arg("about:blank")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn controller-owned external browser");
    let mut child_guard = ChildDropGuard(Some(child));

    // Wait for DevToolsActivePort written by Chromium into ext_user_data
    let port_file = ext_user_data.join("DevToolsActivePort");
    let deadline = Instant::now() + Duration::from_secs(10);
    let cdp_port: u16 = loop {
        if let Ok(content) = std::fs::read_to_string(&port_file) {
            if let Some(first_line) = content.lines().next() {
                if let Ok(p) = first_line.trim().parse::<u16>() {
                    if p > 0 {
                        break p;
                    }
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for DevToolsActivePort at {}",
            port_file.display()
        );
        thread::sleep(Duration::from_millis(50));
    };

    // Confirm /json/version responds with pinned version before attaching
    let ver_before = http_get_loopback(cdp_port, "/json/version")
        .expect("external browser /json/version must respond before attach");
    assert!(
        ver_before.contains("200 OK") && ver_before.contains("153.0.8010.12"),
        "unexpected /json/version before attach: {ver_before}"
    );

    let (denied_srv, denied_hits) = spawn_denied_sink();
    let denied_port = denied_srv.port;
    let (allowed_srv, allowed_paths) =
        spawn_custom_loopback_server("127.0.0.1:0", move |_method, path, _raw, stream| {
            let html = format!(
                "<!doctype html><html><head><title>Attached Page</title><link rel=\"icon\" href=\"data:,\"></head><body><img src=\"http://127.0.0.1:{denied_port}/denied.png\"/><p>Attached OK ({path})</p></body></html>"
            );
            write_http_response(stream, "200 OK", "text/html; charset=utf-8", "", html.as_bytes());
        });
    let allowed_port = allowed_srv.port;

    let worktree = tmp.path().join("worktree");
    std::fs::create_dir_all(&worktree).unwrap();
    let profile_root = tmp.path().join("host-profiles");
    std::fs::create_dir_all(&profile_root).unwrap();

    let make_attached_ws = |run_tag: &str| {
        let allowed_host_port = format!("127.0.0.1:{allowed_port}");
        let allowed_origin = format!("http://127.0.0.1:{allowed_port}");
        let mut wp = WebPolicy::default();
        wp.enabled = true;
        wp.set_explicit_search_chain(vec!["builtin:ddg_html".into()]);
        wp.set_explicit_extract_chain(vec!["builtin:http".into()]);
        wp.egress_mode = EgressMode::AllowlistOnly;
        wp.allow_private_urls = true;
        wp.fetch_allow = vec![allowed_host_port.clone()];
        wp.browser.backend = Some("plugin:playwright-cdp".into());
        wp.browser.attach_cdp_url = Some(format!("http://127.0.0.1:{cdp_port}"));
        wp.browser.profile = Some("attached-qa".into());
        wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
        wp.browser.browser_allow = vec![allowed_host_port];
        wp.browser.allowed_origins = vec![allowed_origin];
        wp.browser.interaction_policy = BrowserInteractionPolicy::ReadOnly;
        wp.browser.downloads = BrowserDownloadPolicy::Deny;
        wp.browser.action_timeout_ms = 20_000;

        WebSubsystem::with_plugin_dir(
            wp,
            &worktree,
            run_tag,
            vec!["TEST_SECRET_KEY".into()],
            Some(&plugins_dir),
        )
        .expect("create attached WebSubsystem")
    };

    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // First attached session: open page, enforce policy, then close -> Detached
    {
        let mut ws1 = make_attached_ws("w4pwatt1");
        let (open_res, _) = ws1.execute_tool_with_sink(
            &make_call(
                "browser_open",
                json!({ "url": format!("http://127.0.0.1:{allowed_port}/attached-1") }),
            ),
            &cancel,
            Some(60.0),
            &mut sink,
        );
        assert!(open_res.ok, "attached browser_open failed: {}", open_res.output);
        let open_json = parse_tool_json(&open_res.output);
        assert_eq!(open_json["ownership"], "attached");
        assert_eq!(open_json["egress_enforcement"], "PARTIAL");
        let sid = open_json["session_id"].as_str().expect("session_id").to_string();

        let (close_res, _) = ws1.execute_tool_with_sink(
            &make_call("browser_close", json!({ "session_id": sid })),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(close_res.ok, "attached browser_close failed: {}", close_res.output);
        let close_json = parse_tool_json(&close_res.output);
        assert_eq!(close_json["ownership"], "attached");
        assert_eq!(close_json["settlement_outcome"], "Detached");
        assert_eq!(close_json["profile_lock_released"], true);
        eprintln!("W4_B7_ATTACHED_S1_COUNTS={}", close_json["cumulative_network_counts"]);
    }

    // Prove external browser is STILL ALIVE, usable, and its profile dir is untouched
    let status_after = child_guard
        .0
        .as_mut()
        .unwrap()
        .try_wait()
        .expect("try_wait on external browser");
    assert!(
        status_after.is_none(),
        "external browser must remain alive after Detached teardown, got {:?}",
        status_after
    );
    let ver_after = http_get_loopback(cdp_port, "/json/version")
        .expect("external browser /json/version must still respond after detach");
    assert!(ver_after.contains("200 OK"), "external browser not responsive: {ver_after}");
    assert!(ext_user_data.is_dir(), "external browser user-data-dir must remain intact");

    // Second attached session on the SAME named profile proves profile.lock was released & re-acquirable AND browser is still usable
    {
        let mut ws2 = make_attached_ws("w4pwatt2");
        let (open2, _) = ws2.execute_tool_with_sink(
            &make_call(
                "browser_open",
                json!({ "url": format!("http://127.0.0.1:{allowed_port}/attached-2") }),
            ),
            &cancel,
            Some(60.0),
            &mut sink,
        );
        assert!(open2.ok, "second attached open (lock reacquisition) failed: {}", open2.output);
        let sid2 = parse_tool_json(&open2.output)["session_id"]
            .as_str()
            .expect("session_id")
            .to_string();
        let (close2, _) = ws2.execute_tool_with_sink(
            &make_call("browser_close", json!({ "session_id": sid2 })),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(close2.ok);
        let close2_json = parse_tool_json(&close2.output);
        assert_eq!(close2_json["settlement_outcome"], "Detached");
        eprintln!("W4_B7_ATTACHED_S2_COUNTS={}", close2_json["cumulative_network_counts"]);
    }

    assert_eq!(denied_hits.load(Ordering::SeqCst), 0);
    let obs = allowed_paths.lock().unwrap().clone();
    assert!(
        obs.iter().any(|p| p == "GET /attached-1") && obs.iter().any(|p| p == "GET /attached-2"),
        "expected /attached-1 and /attached-2 hits, got {:?}",
        obs
    );

    // Close external browser ONLY through retained owner handle and verify listener/process absence
    if let Some(mut owner_child) = child_guard.0.take() {
        let _ = owner_child.kill();
        let _ = owner_child.wait();
    }
    let closed_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(("127.0.0.1", cdp_port)).is_err() {
            break;
        }
        assert!(
            Instant::now() < closed_deadline,
            "CDP listener on port {cdp_port} remained open after owner kill"
        );
        thread::sleep(Duration::from_millis(50));
    }
    eprintln!("W4_B7_ATTACHED_DETACH_OK=true");
}

#[test]
#[ignore = "opt-in Windows local-loopback CTRL-CAP-01 in-flight request cap test; run by controller"]
fn w4_windows_live_playwright_cdp_inflight_request_cap() {
    let _env_lock = QUAL_ENV_MUTEX.lock().unwrap_or_else(|e| e.into_inner());
    let plugins_dir = assert_adapter_present();
    let _cap_guard = EnvVarGuard::set("VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL", "15");

    let hit_counter = Arc::new(AtomicUsize::new(0));
    let hit_counter_srv = Arc::clone(&hit_counter);
    let (srv, _paths) =
        spawn_custom_loopback_server("127.0.0.1:0", move |_method, path, _raw, stream| {
            hit_counter_srv.fetch_add(1, Ordering::SeqCst);
            match path {
                "/small" => {
                    let html = br#"<!doctype html>
<html>
<head><title>Below Cap</title><link rel="icon" href="data:,"></head>
<body>
  <script>
    fetch('/small-1').catch(() => {});
    fetch('/small-2').catch(() => {});
  </script>
</body>
</html>"#;
                    write_http_response(stream, "200 OK", "text/html; charset=utf-8", "", html);
                }
                "/fanout" => {
                    let html = br#"<!doctype html>
<html>
<head><title>Fanout Above Cap</title><link rel="icon" href="data:,"></head>
<body>
  <script>
    (async () => {
      const jobs = [];
      for (let i = 1; i <= 25; i++) {
        jobs.push(fetch('/fanout-item/' + i).catch(() => {}));
      }
      await Promise.all(jobs);
    })();
  </script>
</body>
</html>"#;
                    write_http_response(stream, "200 OK", "text/html; charset=utf-8", "", html);
                }
                _ => {
                    write_http_response(stream, "200 OK", "application/json", "", br#"{"ok":true}"#);
                }
            }
        });
    let port = srv.port;
    let allowed_host_port = format!("127.0.0.1:{port}");
    let allowed_origin = format!("http://127.0.0.1:{port}");

    let make_ws = |tmp_path: &Path, tag: &str| {
        let worktree = tmp_path.join(format!("wt-{tag}"));
        std::fs::create_dir_all(&worktree).unwrap();
        let profile_root = tmp_path.join(format!("prof-{tag}"));
        std::fs::create_dir_all(&profile_root).unwrap();

        let mut wp = WebPolicy::default();
        wp.enabled = true;
        wp.set_explicit_search_chain(vec!["builtin:ddg_html".into()]);
        wp.set_explicit_extract_chain(vec!["builtin:http".into()]);
        wp.egress_mode = EgressMode::AllowlistOnly;
        wp.allow_private_urls = true;
        wp.fetch_allow = vec![allowed_host_port.clone()];
        wp.browser.backend = Some("plugin:playwright-cdp".into());
        wp.browser.profile = Some("ephemeral".into());
        wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
        wp.browser.browser_allow = vec![allowed_host_port.clone()];
        wp.browser.allowed_origins = vec![allowed_origin.clone()];
        wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
        wp.browser.downloads = BrowserDownloadPolicy::Deny;
        wp.browser.action_timeout_ms = 20_000;

        WebSubsystem::with_plugin_dir(
            wp,
            &worktree,
            tag,
            vec!["TEST_SECRET_KEY".into()],
            Some(&plugins_dir),
        )
        .expect("create WebSubsystem")
    };

    let tmp = TempDir::new().expect("temp dir");
    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    // 1. Positive control below cap (3 requests <= 15) succeeds
    {
        hit_counter.store(0, Ordering::SeqCst);
        let mut ws_ok = make_ws(tmp.path(), "capok");
        let (open_res, _) = ws_ok.execute_tool_with_sink(
            &make_call("browser_open", json!({ "url": format!("{allowed_origin}/small") })),
            &cancel,
            Some(60.0),
            &mut sink,
        );
        assert!(open_res.ok, "positive control below cap failed: {}", open_res.output);
        let sid = parse_tool_json(&open_res.output)["session_id"]
            .as_str()
            .expect("session_id")
            .to_string();
        let (wait_res, _) = ws_ok.execute_tool_with_sink(
            &make_call("browser_act", json!({ "session_id": sid, "action": "wait", "wait_ms": 250 })),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(wait_res.ok, "wait below cap failed: {}", wait_res.output);
        let (close_res, _) = ws_ok.execute_tool_with_sink(
            &make_call("browser_close", json!({ "session_id": sid })),
            &cancel,
            Some(30.0),
            &mut sink,
        );
        assert!(close_res.ok);
        assert_eq!(hit_counter.load(Ordering::SeqCst), 3, "expected 3 positive-control hits");
    }

    // 2. Fan-out negative (1 document + 25 fetches = 26 attempted under cap=15):
    //    MUST abort in-flight so <= 15 hits reach sink and cap-specific block is observed!
    {
        hit_counter.store(0, Ordering::SeqCst);
        let mut ws_fan = make_ws(tmp.path(), "capfan");
        let (open_res, _) = ws_fan.execute_tool_with_sink(
            &make_call("browser_open", json!({ "url": format!("{allowed_origin}/fanout") })),
            &cancel,
            Some(60.0),
            &mut sink,
        );

        let mut cap_block_observed = !open_res.ok
            && open_res.output.contains("qualification_request_cap_reached");

        if open_res.ok {
            let sid = parse_tool_json(&open_res.output)["session_id"]
                .as_str()
                .expect("session_id")
                .to_string();
            let (wait_res, _) = ws_fan.execute_tool_with_sink(
                &make_call("browser_act", json!({ "session_id": sid, "action": "wait", "wait_ms": 400 })),
                &cancel,
                Some(30.0),
                &mut sink,
            );
            if !wait_res.ok && wait_res.output.contains("qualification_request_cap_reached") {
                cap_block_observed = true;
            }
            let (close_res, _) = ws_fan.execute_tool_with_sink(
                &make_call("browser_close", json!({ "session_id": sid })),
                &cancel,
                Some(30.0),
                &mut sink,
            );
            assert!(close_res.ok, "browser_close after cap abort failed: {}", close_res.output);
        }

        let observed_sink_hits = hit_counter.load(Ordering::SeqCst);
        assert!(
            observed_sink_hits <= 15,
            "in-flight fan-out cap violated: {observed_sink_hits} requests reached sink (limit 15)"
        );
        assert!(
            cap_block_observed,
            "expected qualification_request_cap_reached block error; open_res={}",
            open_res.output
        );
        eprintln!("W4_CTRL_CAP_01_FANOUT_SINK_HITS={observed_sink_hits}");
    }
}

#[test]
#[ignore = "opt-in bounded public https://example.com live qualification probe; run by controller with remaining aggregate budget in VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL"]
fn w4_windows_live_playwright_cdp_public_example_probe() {
    let plugins_dir = assert_adapter_present();
    let remaining_budget: u64 = std::env::var("VB_AGENT_W4_QUALIFICATION_MAX_REQUESTS_TOTAL")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v >= 1 && *v <= 15)
        .unwrap_or(15);

    let tmp = TempDir::new().expect("temp dir");
    let worktree = tmp.path().join("worktree");
    std::fs::create_dir_all(&worktree).unwrap();
    let profile_root = tmp.path().join("profiles");
    std::fs::create_dir_all(&profile_root).unwrap();

    let mut wp = WebPolicy::default();
    wp.enabled = true;
    wp.set_explicit_search_chain(vec!["builtin:ddg_html".into()]);
    wp.set_explicit_extract_chain(vec!["builtin:http".into()]);
    wp.egress_mode = EgressMode::AllowlistOnly;
    wp.fetch_allow = vec!["example.com".into()];
    wp.browser.backend = Some("plugin:playwright-cdp".into());
    wp.browser.profile = Some("ephemeral".into());
    wp.browser.profile_root = Some(profile_root.to_string_lossy().into_owned());
    wp.browser.browser_allow = vec!["example.com".into()];
    wp.browser.allowed_origins = vec!["https://example.com".into()];
    wp.browser.interaction_policy = BrowserInteractionPolicy::Interactive;
    wp.browser.js_eval = BrowserJsEvalPolicy::Allow;
    wp.browser.downloads = BrowserDownloadPolicy::Deny;
    wp.browser.action_timeout_ms = 20_000;

    let mut ws = WebSubsystem::with_plugin_dir(
        wp,
        &worktree,
        "w4pwpublic",
        vec!["TEST_SECRET_KEY".into()],
        Some(&plugins_dir),
    )
    .expect("create WebSubsystem");

    let cancel = CancellationToken::new();
    let mut sink = VecJournalSink::default();

    let live_started = std::time::Instant::now();
    let (open_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_open", json!({ "url": "https://example.com" })),
        &cancel,
        Some(60.0),
        &mut sink,
    );
    assert!(open_res.ok, "public browser_open failed: {}", open_res.output);
    let open_json = parse_tool_json(&open_res.output);
    assert_eq!(open_json["egress_enforcement"], "PARTIAL");
    assert_eq!(open_json["ownership"], "owned");
    let observed_url = open_json["final_url"]
        .as_str()
        .or_else(|| open_json["url"].as_str())
        .unwrap_or("");
    assert!(
        observed_url.starts_with("https://example.com"),
        "unexpected open url: {observed_url} open_json={open_json}"
    );
    eprintln!("W4_PUBLIC_PROBE_OPEN={open_json}");
    let sid = open_json["session_id"].as_str().expect("session_id").to_string();

    let (snap_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_snapshot",
            json!({ "session_id": sid, "mode": "interactive", "max_nodes": 50 }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(snap_res.ok, "public browser_snapshot failed: {}", snap_res.output);
    let snap_json = parse_tool_json(&snap_res.output);
    let nodes = snap_json["nodes"].as_array().expect("nodes array");
    assert!(!nodes.is_empty(), "expected interactive AX nodes on example.com");

    let (shot_res, _) = ws.execute_tool_with_sink(
        &make_call(
            "browser_screenshot",
            json!({ "session_id": sid, "full_page": false, "format": "png" }),
        ),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(shot_res.ok, "public browser_screenshot failed: {}", shot_res.output);
    let shot_json = parse_tool_json(&shot_res.output);
    let artifact_path = Path::new(shot_json["artifact_path"].as_str().expect("artifact_path"));
    assert!(artifact_path.is_file(), "screenshot artifact must exist");
    assert!(!artifact_path.starts_with(&worktree), "screenshot must be outside worktree");
    let png_bytes = std::fs::read(artifact_path).expect("read screenshot artifact");
    assert!(png_bytes.len() > 0, "screenshot must be non-empty");
    assert_eq!(&png_bytes[0..4], b"\x89PNG", "screenshot must be PNG bytes");
    let shot_sha256 = vb_agent::types::sha256_hex(&png_bytes);

    let (close_res, _) = ws.execute_tool_with_sink(
        &make_call("browser_close", json!({ "session_id": sid })),
        &cancel,
        Some(30.0),
        &mut sink,
    );
    assert!(close_res.ok, "public browser_close failed: {}", close_res.output);
    let close_json = parse_tool_json(&close_res.output);
    assert_eq!(close_json["settlement_outcome"], "Closed");
    assert_eq!(close_json["profile_lock_released"], true);

    let cumulative = &close_json["cumulative_network_counts"];
    assert_eq!(cumulative["telemetry_available"], true);
    let requests_total = cumulative["requests_total"].as_u64().expect("aggregate requests_total");
    let by_type_total = cumulative["by_type"]
        .as_object()
        .expect("aggregate by_type object")
        .values()
        .map(|v| v.as_u64().unwrap_or(0))
        .sum::<u64>();
    assert_eq!(requests_total, by_type_total, "aggregate totals must reconcile");
    assert!(
        requests_total >= 1 && requests_total <= remaining_budget,
        "public probe requests_total {requests_total} outside remaining budget {remaining_budget}: {cumulative}"
    );
    let elapsed_ms = live_started.elapsed().as_millis() as u64;
    assert!(elapsed_ms <= 120_000, "public probe exceeded 120s ceiling: {elapsed_ms}ms");
    eprintln!("W4_PUBLIC_PROBE_COUNTS={cumulative}");
    eprintln!("W4_PUBLIC_PROBE_ELAPSED_MS={elapsed_ms}");
    eprintln!("W4_PUBLIC_PROBE_SCREENSHOT_SHA256={shot_sha256}");
    eprintln!("W4_PUBLIC_PROBE_SCREENSHOT_BYTES={}", png_bytes.len());
}
