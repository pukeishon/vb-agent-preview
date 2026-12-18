//! Phase 3: OpenAiCompatProvider against a local mock HTTP server.
//! Deterministic, localhost-only — no real network, no credentials.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use vb_agent::provider::{MockProvider, ModelProvider, OpenAiCompatProvider};
use vb_agent::types::{CancellationToken, CompletionRequest, ModelPricing, ProviderError};

struct MockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<String>>>,
    _handle: JoinHandle<()>,
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn start_mock(responses: Vec<(u16, String)>) -> MockServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let handle = std::thread::spawn(move || {
        for (status, body) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            // Read request header + body (Content-Length aware).
            let mut buf: Vec<u8> = Vec::new();
            let mut tmp = [0u8; 4096];
            let header_end;
            loop {
                match stream.read(&mut tmp) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = find_subseq(&buf, b"\r\n\r\n") {
                            let header = String::from_utf8_lossy(&buf[..pos]).into_owned();
                            let cl: usize = header
                                .lines()
                                .find_map(|l| {
                                    let l = l.to_ascii_lowercase();
                                    l.strip_prefix("content-length:")?
                                        .trim()
                                        .parse()
                                        .ok()
                                })
                                .unwrap_or(0);
                            if buf.len() >= pos + 4 + cl {
                                header_end = pos + 4 + cl;
                                break;
                            }
                        }
                    }
                }
            }
            let _ = header_end;
            recorded
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).into_owned());
            let resp = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                reason(status),
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    MockServer {
        base_url: format!("http://127.0.0.1:{}", port),
        requests,
        _handle: handle,
    }
}

fn find_subseq(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

struct RedirectServer {
    base_url: String,
    requests: Arc<Mutex<Vec<String>>>,
    destination: TcpListener,
    _handle: JoinHandle<()>,
}

/// Origin that answers one request with a redirect to a second listener. The
/// destination is left nonblocking so a test can prove it received no request.
fn start_redirect_mock(status: u16) -> RedirectServer {
    let destination = TcpListener::bind("127.0.0.1:0").expect("bind redirect destination");
    destination
        .set_nonblocking(true)
        .expect("nonblocking redirect destination");
    let dest_port = destination.local_addr().unwrap().port();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind redirect origin");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let handle = std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let request = read_http_request(&mut stream);
        recorded.lock().unwrap().push(request);
        let resp = format!(
            "HTTP/1.1 {} {}\r\nLocation: http://127.0.0.1:{}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            status,
            reason(status),
            dest_port
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });
    RedirectServer {
        base_url: format!("http://127.0.0.1:{}", port),
        requests,
        destination,
        _handle: handle,
    }
}

/// Server that accepts one connection and delays its response — used to
/// prove in-flight cancellation actually aborts the request.
fn start_slow(delay: Duration, body: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind slow server");
    let port = listener.local_addr().unwrap().port();
    let body = body.to_string();
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        std::thread::sleep(delay);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });
    format!("http://127.0.0.1:{}", port)
}

fn req(messages: Vec<Value>, tools: Vec<Value>) -> CompletionRequest {
    req_with_deadline(messages, tools, None)
}

fn req_with_deadline(
    messages: Vec<Value>,
    tools: Vec<Value>,
    deadline_secs: Option<f64>,
) -> CompletionRequest {
    CompletionRequest {
        messages,
        model_id: "test-model".into(),
        max_output_tokens: 256,
        deadline_secs,
        tools,
    }
}

fn provider(base: &str) -> OpenAiCompatProvider {
    OpenAiCompatProvider::new(base, "test-key", "test-model")
        .with_timeout(Duration::from_secs(10))
        .with_backoff_base(Duration::from_millis(1))
        .with_retries(3)
}

fn ok_body(content: &str) -> String {
    json!({
        "choices": [{"message": {"role": "assistant", "content": content}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 12, "completion_tokens": 3}
    })
    .to_string()
}

#[test]
fn parses_text_and_usage() {
    let srv = start_mock(vec![(200, ok_body("hello"))]);
    let p = provider(&srv.base_url);
    let r = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &CancellationToken::new(),
        )
        .expect("complete");
    assert_eq!(r.text.as_deref(), Some("hello"));
    assert_eq!(r.usage.prompt_tokens, 12);
    assert_eq!(r.usage.completion_tokens, 3);
    assert!(!r.usage.estimated);
    assert!(r.tool_calls.is_empty());
}

#[test]
fn pc5_summary_completion_does_not_retry_retryable_http_failure() {
    let srv = start_mock(vec![
        (500, "boom".to_string()),
        (200, ok_body("must not be used")),
    ]);
    let p = provider(&srv.base_url);
    let err = p
        .complete_with_cache_hint_no_retry(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            None,
            &CancellationToken::new(),
        )
        .unwrap_err();
    assert!(
        matches!(err, ProviderError::Transport(ref msg) if msg.contains("HTTP 500")),
        "{err:?}"
    );
    assert_eq!(
        srv.requests.lock().unwrap().len(),
        1,
        "a retryable summary failure must not be retried on the wire"
    );
}

#[test]
fn pc5_summary_no_retry_transport_refuses_redirects() {
    for status in [307u16, 308] {
        let srv = start_redirect_mock(status);
        let p = provider(&srv.base_url);
        let err = p
            .complete_with_cache_hint_no_retry(
                &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
                None,
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert!(
            matches!(err, ProviderError::Transport(ref msg) if msg.contains(&format!("HTTP {status}"))),
            "{status}: {err:?}"
        );
        assert_eq!(
            srv.requests.lock().unwrap().len(),
            1,
            "{status}: exactly one POST must reach the original endpoint"
        );
        match srv.destination.accept() {
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Ok(_) => panic!("{status}: redirect destination received a request"),
            Err(e) => panic!("{status}: destination accept failed: {e}"),
        }
    }
}

#[test]
fn parses_tool_calls_and_sends_tools() {
    let body = json!({
        "choices": [{
            "message": {"role": "assistant", "content": null, "tool_calls": [{
                "id": "call_1", "type": "function",
                "function": {"name": "write_file",
                    "arguments": "{\"path\":\"src/lib.rs\",\"content\":\"x\"}"}
            }]},
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 40, "completion_tokens": 9}
    })
    .to_string();
    let srv = start_mock(vec![(200, body)]);
    let p = provider(&srv.base_url);
    let tools = vec![json!({"type": "function", "function": {"name": "write_file"}})];
    let r = p
        .complete(
            &req(vec![json!({"role": "user", "content": "fix it"})], tools),
            &CancellationToken::new(),
        )
        .expect("complete");
    assert_eq!(r.tool_calls.len(), 1);
    assert_eq!(r.tool_calls[0].id, "call_1");
    assert_eq!(r.tool_calls[0].name, "write_file");
    assert_eq!(r.tool_calls[0].args["path"], "src/lib.rs");
    assert_eq!(r.usage.completion_tokens, 9);
    assert!(r.text.is_none());

    // Request shape: model + tools + tool_choice auto.
    let recorded = srv.requests.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    let sent: Value = serde_json::from_str(
        recorded[0].split("\r\n\r\n").nth(1).expect("request body"),
    )
    .expect("request JSON");
    assert_eq!(sent["model"], "test-model");
    assert!(sent["tools"].is_array());
    assert_eq!(sent["tool_choice"], "auto");
    // hyper serializes header names lowercase on the wire.
    assert!(recorded[0]
        .to_ascii_lowercase()
        .contains("authorization: bearer test-key"));
}

#[test]
fn parses_reasoning_finish_and_usage_details() {
    // D1/D2: reasoning (alias reasoning_content), structured blocks,
    // finish_reason, returned model/provider, cached/reasoning usage.
    let body = json!({
        "model": "deepseek/deepseek-v4-flash",
        "provider": {"name": "GMICloud"},
        "choices": [{
            "message": {"role": "assistant", "content": null,
                "reasoning_content": "root cause is the phantom match",
                "reasoning_details": [{"type": "reasoning.text", "id": "rs_1", "summary": "s"}],
                "tool_calls": [{
                    "id": "call_9", "type": "function",
                    "function": {"name": "read_file",
                        "arguments": "{\"path\":\"src/parser.rs\",\"offset\":1546}"}
                }]},
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 12949, "completion_tokens": 744,
            "prompt_tokens_details": {"cached_tokens": 12800},
            "completion_tokens_details": {"reasoning_tokens": 607},
            "cost": 0.00087}
    })
    .to_string();
    let srv = start_mock(vec![(200, body)]);
    let p = provider(&srv.base_url);
    let r = p
        .complete(&req(vec![json!({"role": "user", "content": "fix"})], vec![]),
                  &CancellationToken::new())
        .expect("complete");
    assert_eq!(r.reasoning, Some(json!("root cause is the phantom match")));
    assert_eq!(r.reasoning_details, Some(json!([{"type": "reasoning.text", "id": "rs_1", "summary": "s"}])));
    assert_eq!(r.finish_reason.as_deref(), Some("tool_calls"));
    assert_eq!(r.returned_model.as_deref(), Some("deepseek/deepseek-v4-flash"));
    assert_eq!(r.provider_raw, Some(json!({"name": "GMICloud"})));
    assert_eq!(r.usage.reasoning_tokens, Some(607));
    assert_eq!(r.usage.cached_tokens, Some(12800));
    assert_eq!(r.usage.cost_usd, Some(0.00087));
    assert_eq!(r.tool_calls[0].args_raw, "{\"path\":\"src/parser.rs\",\"offset\":1546}");
    assert_eq!(r.tool_calls[0].args["offset"], 1546);
}

#[test]
fn f_d1_nonstreaming_mixed_reasoning_and_codex_items_preserved() {
    // F-D1: both populated `reasoning` and `reasoning_content` must survive
    // non-streaming parsing without one shadowing or dropping the other,
    // including mixed string + structured array values and empty `codex_reasoning_items`.
    let body = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "visible answer",
                "reasoning": "alpha thought",
                "reasoning_content": "beta thought",
                "codex_reasoning_items": []
            },
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5}
    })
    .to_string();
    let srv = start_mock(vec![(200, body)]);
    let p = provider(&srv.base_url);
    let r = p
        .complete(&user_req(), &CancellationToken::new())
        .expect("complete mixed reasoning");
    assert_eq!(r.reasoning, Some(json!("alpha thought")));
    assert_eq!(r.reasoning_key.as_deref(), Some("reasoning"));
    assert_eq!(r.reasoning_content, Some(json!("beta thought")));
    assert_eq!(r.codex_reasoning_items, Some(json!([])));

    let mixed_structured = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": "visible answer",
                "reasoning": "plain alias",
                "reasoning_content": [{"type": "thinking", "text": "structured alias"}],
                "codex_reasoning_items": {}
            },
            "finish_reason": "stop"
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5}
    })
    .to_string();
    let srv = start_mock(vec![(200, mixed_structured)]);
    let p = provider(&srv.base_url);
    let r = p
        .complete(&user_req(), &CancellationToken::new())
        .expect("complete mixed structured reasoning");
    assert_eq!(r.reasoning, Some(json!("plain alias")));
    assert_eq!(
        r.reasoning_content,
        Some(json!([{"type": "thinking", "text": "structured alias"}]))
    );
    assert_eq!(r.codex_reasoning_items, Some(json!({})));
}

#[test]
fn malformed_responses_fail_closed() {
    // C2: null/non-object message, non-array tool_calls, missing/duplicate
    // IDs, empty/non-string arguments, scalar args -> InvalidResponse.
    for bad in [
        json!({"choices": [{"message": null, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": "x"}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [{"function": {"name": "read_file", "arguments": "{}"}}]}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [
            {"id": "d1", "function": {"name": "read_file", "arguments": "{}"}},
            {"id": "d1", "function": {"name": "read_file", "arguments": "{}"}}]}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [
            {"id": "e1", "function": {"name": "read_file", "arguments": ""}}]}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
        json!({"choices": [{"message": {"role": "assistant", "tool_calls": [
            {"id": "s1", "function": {"name": "read_file", "arguments": "[1,2]"}}]}, "finish_reason": "tool_calls"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
    ] {
        let srv = start_mock(vec![(200, bad.to_string())]);
        let p = provider(&srv.base_url);
        let r = p.complete(&req(vec![json!({"role": "user", "content": "x"})], vec![]),
                           &CancellationToken::new());
        assert!(r.is_err(), "expected InvalidResponse for {}", bad);
    }
}

#[test]
fn partial_usage_fails_closed() {
    // C3: usage object missing token counts must not become zero.
    let body = json!({"choices": [{"message": {"role": "assistant", "content": "hi"}, "finish_reason": "stop"}],
                      "usage": {}}).to_string();
    let srv = start_mock(vec![(200, body)]);
    let p = provider(&srv.base_url);
    let r = p.complete(&req(vec![json!({"role": "user", "content": "x"})], vec![]),
                       &CancellationToken::new());
    assert!(r.is_err());
}

#[test]
fn null_reasoning_does_not_shadow_alias() {
    // C1: present null `reasoning` must not shadow populated alias.
    let body = json!({
        "choices": [{"message": {"role": "assistant", "content": null, "reasoning": null,
            "reasoning_content": "real state", "tool_calls": []},
            "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 5, "completion_tokens": 5}}).to_string();
    let srv = start_mock(vec![(200, body)]);
    let p = provider(&srv.base_url);
    let r = p.complete(&req(vec![json!({"role": "user", "content": "x"})], vec![]),
                       &CancellationToken::new()).expect("complete");
    assert_eq!(r.reasoning, Some(json!("real state")));
    assert_eq!(r.reasoning_key.as_deref(), Some("reasoning_content"));
}

#[test]
fn retries_then_succeeds() {
    let srv = start_mock(vec![
        (500, "boom".into()),
        (200, ok_body("recovered")),
    ]);
    let p = provider(&srv.base_url);
    let r = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &CancellationToken::new(),
        )
        .expect("complete after retry");
    assert_eq!(r.text.as_deref(), Some("recovered"));
    assert_eq!(srv.requests.lock().unwrap().len(), 2);
}

#[test]
fn rate_limited_after_retries() {
    let srv = start_mock(vec![
        (429, "slow down".into()),
        (429, "slow down".into()),
        (429, "slow down".into()),
        (429, "slow down".into()),
    ]);
    let p = provider(&srv.base_url);
    let err = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &CancellationToken::new(),
        )
        .expect_err("expect rate limited");
    match err {
        ProviderError::RateLimited => {}
        other => panic!("expected RateLimited, got {:?}", other),
    }
    assert_eq!(srv.requests.lock().unwrap().len(), 4); // 1 + 3 retries
}

#[test]
fn bad_request_is_transport_error_without_retry() {
    let srv = start_mock(vec![(400, "{\"error\":\"bad model\"}".into())]);
    let p = provider(&srv.base_url);
    let err = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &CancellationToken::new(),
        )
        .expect_err("expect transport error");
    match err {
        ProviderError::Transport(m) => {
            assert!(m.contains("400"), "error should name status: {}", m);
            assert!(m.contains("bad model"), "error should quote body: {}", m);
        }
        other => panic!("expected Transport, got {:?}", other),
    }
    assert_eq!(srv.requests.lock().unwrap().len(), 1);
}

#[test]
fn malformed_body_is_invalid_response() {
    let srv = start_mock(vec![(200, "not json at all".into())]);
    let p = provider(&srv.base_url);
    let err = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &CancellationToken::new(),
        )
        .expect_err("expect invalid response");
    match err {
        ProviderError::InvalidResponse(m) => assert!(m.contains("non-JSON"), "{}", m),
        other => panic!("expected InvalidResponse, got {:?}", other),
    }
}

#[test]
fn invalid_tool_arguments_are_invalid_response() {
    let body = json!({
        "choices": [{
            "message": {"role": "assistant", "content": null, "tool_calls": [{
                "id": "c1", "type": "function",
                "function": {"name": "write_file", "arguments": "{not json"}
            }]},
            "finish_reason": "tool_calls"
        }]
    })
    .to_string();
    let srv = start_mock(vec![(200, body)]);
    let p = provider(&srv.base_url);
    let err = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &CancellationToken::new(),
        )
        .expect_err("expect invalid response");
    match err {
        ProviderError::InvalidResponse(m) => assert!(m.contains("arguments"), "{}", m),
        other => panic!("expected InvalidResponse, got {:?}", other),
    }
}

#[test]
fn pre_cancelled_token_sends_nothing() {
    let srv = start_mock(vec![(200, ok_body("never"))]);
    let p = provider(&srv.base_url);
    let token = CancellationToken::new();
    token.cancel();
    let err = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &token,
        )
        .expect_err("expect cancelled");
    match err {
        ProviderError::Cancelled => {}
        other => panic!("expected Cancelled, got {:?}", other),
    }
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(srv.requests.lock().unwrap().len(), 0);
}

#[test]
fn list_models_parses_ids() {
    let srv = start_mock(vec![(200, json!({"data": [{"id": "m1"}, {"id": "m2"}]}).to_string())]);
    let p = provider(&srv.base_url);
    let ids = p.list_models().expect("list models");
    assert_eq!(ids, vec!["m1".to_string(), "m2".to_string()]);
}

#[test]
fn cost_is_unknown_without_pricing() {
    let srv = start_mock(vec![(200, ok_body("hello"))]);
    let p = provider(&srv.base_url);
    let r = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &CancellationToken::new(),
        )
        .expect("complete");
    assert_eq!(r.usage.cost_usd, None, "unknown pricing must not become $0");
}

#[test]
fn cost_is_computed_with_pricing() {
    let srv = start_mock(vec![(200, ok_body("hello"))]); // usage: 12 / 3
    let p = provider(&srv.base_url).with_pricing(ModelPricing {
        input_per_1m_usd: 2.0,
        output_per_1m_usd: 4.0,
        cached_input_per_1m_usd: None,
        cache_write_per_1m_usd: None,
    });
    let r = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &CancellationToken::new(),
        )
        .expect("complete");
    let expected = 12.0 / 1_000_000.0 * 2.0 + 3.0 / 1_000_000.0 * 4.0;
    let cost = r.usage.cost_usd.expect("priced cost");
    assert!(
        (cost - expected).abs() < 1e-12,
        "cost {} != expected {}",
        cost,
        expected
    );
}

#[test]
fn mid_flight_cancellation_aborts_hung_request() {
    let base = start_slow(Duration::from_secs(5), &ok_body("too late"));
    let p = provider(&base)
        .with_timeout(Duration::from_secs(30)); // only cancellation can stop it
    let token = CancellationToken::new();
    let canceller = token.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(300));
        canceller.cancel();
    });
    let started = Instant::now();
    let err = p
        .complete(
            &req(vec![json!({"role": "user", "content": "hi"})], vec![]),
            &token,
        )
        .expect_err("expect cancelled mid-flight");
    match err {
        ProviderError::Cancelled => {}
        other => panic!("expected Cancelled, got {:?}", other),
    }
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "abort took {:?}, server delay is 5s",
        started.elapsed()
    );
}

#[test]
fn zero_output_cap_rejects_without_sending() {
    let srv = start_mock(vec![(200, ok_body("must not be sent"))]);
    let mut request = req(vec![json!({"role": "user", "content": "hi"})], vec![]);
    request.max_output_tokens = 0;
    let p = provider(&srv.base_url);
    let err = p
        .complete(&request, &CancellationToken::new())
        .expect_err("zero cap must be rejected locally");
    assert!(matches!(err, ProviderError::InvalidResponse(_)));
    std::thread::sleep(Duration::from_millis(50));
    assert!(srv.requests.lock().unwrap().is_empty());
}

#[test]
fn missing_usage_is_unknown_not_known_zero() {
    let body = json!({
        "choices": [{"message": {"role": "assistant", "content": "hello"}, "finish_reason": "stop"}]
    })
    .to_string();
    let srv = start_mock(vec![(200, body)]);
    let p = provider(&srv.base_url);
    let response = p
        .complete(&req(vec![json!({"role": "user", "content": "hi"})], vec![]), &CancellationToken::new())
        .expect("missing usage remains a valid response");
    assert!(response.usage.estimated, "missing usage must be explicitly unknown");
    assert_eq!(response.usage.completion_tokens, 0);
    assert_eq!(response.usage.cost_origin.as_deref(), Some("unknown"));
}

#[test]
fn deadline_bounds_retry_backoff_and_invalid_values_do_not_panic() {
    let srv = start_mock(vec![(503, "retry".into())]);
    let p = provider(&srv.base_url)
        .with_timeout(Duration::from_secs(10))
        .with_retries(3)
        .with_backoff_base(Duration::from_millis(200));
    let started = Instant::now();
    let err = p
        .complete(
            &req_with_deadline(vec![json!({"role": "user", "content": "hi"})], vec![], Some(0.05)),
            &CancellationToken::new(),
        )
        .expect_err("retry must not outlive task deadline");
    assert!(matches!(err, ProviderError::Timeout));
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(srv.requests.lock().unwrap().len(), 1, "no retry after deadline");

    for bad in [f64::NAN, f64::INFINITY, -1.0, f64::MAX] {
        let srv = start_mock(vec![(200, ok_body("must not be sent"))]);
        let err = provider(&srv.base_url)
            .complete(
                &req_with_deadline(vec![json!({"role": "user", "content": "hi"})], vec![], Some(bad)),
                &CancellationToken::new(),
            )
            .expect_err("invalid deadline must be rejected");
        assert!(matches!(err, ProviderError::InvalidResponse(_)));
        std::thread::sleep(Duration::from_millis(20));
        assert!(srv.requests.lock().unwrap().is_empty());
    }

    // C8: Duration-representable but Instant-unrepresentable deadlines must
    // reject without sending, never degrade to an unbounded request.
    let huge = 1.844674407370955e19;
    if Duration::try_from_secs_f64(huge).is_ok()
        && std::time::Instant::now().checked_add(Duration::try_from_secs_f64(huge).unwrap()).is_none()
    {
        let srv = start_mock(vec![(200, ok_body("must not be sent"))]);
        let err = provider(&srv.base_url)
            .complete(
                &req_with_deadline(vec![json!({"role": "user", "content": "hi"})], vec![], Some(huge)),
                &CancellationToken::new(),
            )
            .expect_err("unrepresentable absolute deadline must be rejected");
        assert!(matches!(err, ProviderError::InvalidResponse(_)));
        std::thread::sleep(Duration::from_millis(20));
        assert!(srv.requests.lock().unwrap().is_empty());
    }
}

#[test]
fn unsupported_content_envelopes_are_rejected_atomically() {
    let bodies = [
        json!({"choices": [{"message": {"role": "assistant", "content": [{"type": "image_url", "text": "looks like text"}]}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
        json!({"choices": [{"message": {"role": "assistant", "content": 7}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
        json!({"choices": [{"message": {"role": "assistant", "content": "no", "refusal": "policy"}, "finish_reason": "stop"}], "usage": {"prompt_tokens": 1, "completion_tokens": 1}}),
    ];
    for body in bodies {
        let srv = start_mock(vec![(200, body.to_string())]);
        let err = provider(&srv.base_url)
            .complete(&req(vec![json!({"role": "user", "content": "hi"})], vec![]), &CancellationToken::new())
            .expect_err("unsupported envelope must fail closed");
        assert!(matches!(err, ProviderError::InvalidResponse(_)));
    }
}

#[test]
fn empty_text_array_is_preserved_as_empty_text() {
    let body = json!({
        "choices": [{"message": {"role": "assistant", "content": []}, "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1}
    });
    let srv = start_mock(vec![(200, body.to_string())]);
    let response = provider(&srv.base_url)
        .complete(&req(vec![json!({"role": "user", "content": "hi"})], vec![]), &CancellationToken::new())
        .expect("empty text envelope is supported");
    assert_eq!(response.text.as_deref(), Some(""));
}

// --- PA-1 Core T2: `--list-models` through resolved config ---

fn clean_vb_cmd() -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_vb-agent"));
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("VB_")
            || upper.starts_with("OPENAI_")
            || matches!(
                upper.as_str(),
                "SUBQ_API_KEY" | "OPENROUTER_API_KEY" | "GEMINI_API_KEY"
            )
        {
            cmd.env_remove(key);
        }
    }
    cmd
}

#[test]
fn t2_list_models_resolves_profile_and_api_key_env() {
    let srv = start_mock(vec![(
        200,
        json!({"data": [{"id": "subq-savant-1.4"}, {"id": "subq-mini"}]}).to_string(),
    )]);
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("profiles.yaml");
    std::fs::write(
        &cfg,
        format!(
            r#"
version: 1
profile: mock
profiles:
  mock:
    provider:
      kind: mock
  subq:
    provider:
      kind: openai
      base_url: "{}"
      model: "subq-savant-1.4"
      wire: chat
      api_key_env: TEST_SUBQ_KEY
"#,
            srv.base_url
        ),
    )
    .unwrap();

    // 1. `--list-models --config ... --profile subq` uses profile's base_url + api_key_env.
    let out = clean_vb_cmd()
        .env("TEST_SUBQ_KEY", "subq-secret-token")
        .args([
            "--list-models",
            "--config",
            cfg.to_str().unwrap(),
            "--profile",
            "subq",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={stderr}"
    );
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines, vec!["subq-savant-1.4", "subq-mini"]);
    let banners: Vec<&str> = stderr
        .lines()
        .filter(|l| l.starts_with("provider: "))
        .collect();
    assert_eq!(
        banners.len(),
        1,
        "expected one provider banner on stderr for --list-models:\n{stderr}"
    );
    assert!(banners[0].contains("kind=openai"), "{}", banners[0]);
    assert!(
        banners[0].contains("key_env=TEST_SUBQ_KEY(present)"),
        "{}",
        banners[0]
    );
    assert!(banners[0].contains("profile=subq"), "{}", banners[0]);
    assert!(
        !banners[0].contains("subq-secret-token"),
        "secret must not appear in banner: {}",
        banners[0]
    );
    let reqs = srv.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].starts_with("GET /models "), "req: {}", reqs[0]);
    assert!(
        reqs[0].contains("authorization: Bearer subq-secret-token")
            || reqs[0].contains("Authorization: Bearer subq-secret-token"),
        "missing bearer header for resolved api_key_env: {}",
        reqs[0]
    );
    drop(reqs);

    // 2. Missing key env fails naming the configured variable (never a canary value).
    let srv_unused = start_mock(vec![(200, json!({"data": []}).to_string())]);
    let cfg_unused = dir.path().join("profiles-unused.yaml");
    std::fs::write(
        &cfg_unused,
        format!(
            r#"
version: 1
profile: subq
profiles:
  subq:
    provider:
      kind: openai
      base_url: "{}"
      api_key_env: TEST_MISSING_SUBQ_KEY
"#,
            srv_unused.base_url
        ),
    )
    .unwrap();
    let missing_out = clean_vb_cmd()
        .env("OPENAI_API_KEY", "CANARY-OPENAI-SECRET-DO-NOT-USE")
        .args([
            "--list-models",
            "--config",
            cfg_unused.to_str().unwrap(),
            "--profile",
            "subq",
        ])
        .output()
        .unwrap();
    let missing_err = String::from_utf8_lossy(&missing_out.stderr);
    assert_eq!(missing_out.status.code(), Some(2), "stderr={missing_err}");
    assert!(
        missing_err.contains("TEST_MISSING_SUBQ_KEY"),
        "must name missing key env var: {missing_err}"
    );
    assert!(
        !missing_err.contains("CANARY-OPENAI-SECRET-DO-NOT-USE"),
        "must never leak unrelated secret value: {missing_err}"
    );
    assert!(
        srv_unused.requests.lock().unwrap().is_empty(),
        "must not send HTTP request when key env is missing"
    );

    // 3. Env override (`OPENAI_BASE_URL`) beats profile base_url (CLI > env > config).
    let srv_override = start_mock(vec![(
        200,
        json!({"data": [{"id": "override-model"}]}).to_string(),
    )]);
    let override_out = clean_vb_cmd()
        .env("TEST_SUBQ_KEY", "subq-secret-token")
        .env("OPENAI_BASE_URL", &srv_override.base_url)
        .args([
            "--list-models",
            "--config",
            cfg_unused.to_str().unwrap(), // points to srv_unused
            "--profile",
            "subq",
        ])
        .env("TEST_MISSING_SUBQ_KEY", "override-secret")
        .output()
        .unwrap();
    assert_eq!(
        override_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&override_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&override_out.stdout).trim(),
        "override-model"
    );
    assert_eq!(srv_override.requests.lock().unwrap().len(), 1);
    assert!(srv_unused.requests.lock().unwrap().is_empty());

    // 4. Explicit `mock` profile is rejected by `--list-models` (exit 2).
    let mock_out = clean_vb_cmd()
        .args([
            "--list-models",
            "--config",
            cfg.to_str().unwrap(),
            "--profile",
            "mock",
        ])
        .output()
        .unwrap();
    assert_eq!(
        mock_out.status.code(),
        Some(2),
        "explicit mock profile on --list-models must exit 2: {}",
        String::from_utf8_lossy(&mock_out.stderr)
    );
}

#[test]
fn pc5_cli_three_request_http_witness() {
    use vb_agent::session::SessionStore;

    // Report usage the way a real provider would for this seeded transcript
    // (~15 KB of message content, i.e. >= 3.8k tokens even under the runtime's
    // 4-chars/token heuristic, plus tool schemas and JSON framing). A 100-token
    // claim anchored the compaction trigger far below the 5000-token budget, so
    // the progressive-summary fork never fired. 6000 keeps the first request's
    // heuristic estimate (~3.8k) under the budget while the second request's
    // anchored estimate (6000 + the tool round) crosses it.
    const PROMPT_TOKENS: u64 = 6000;
    fn chat_text(text: &str) -> String {
        json!({
            "choices": [{"message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 100, "completion_tokens": 5}
        })
        .to_string()
    }
    fn chat_tool_call(id: &str, name: &str, args: &Value) -> String {
        json!({
            "choices": [{
                "message": {"role": "assistant", "content": null, "tool_calls": [{
                    "id": id, "type": "function",
                    "function": {"name": name, "arguments": args.to_string()}
                }]},
                "finish_reason": "tool_calls"
            }],
            "usage": {"prompt_tokens": PROMPT_TOKENS, "completion_tokens": 10}
        })
        .to_string()
    }
    fn body(raw: &str) -> Value {
        serde_json::from_str(raw.split("\r\n\r\n").nth(1).expect("http body")).unwrap()
    }

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("big.txt"), "0123456789abcdef\n".repeat(400)).unwrap();
    for args in [
        vec!["init"],
        vec!["config", "user.email", "t@e.com"],
        vec!["config", "user.name", "T"],
        vec!["add", "."],
        vec!["commit", "-m", "init"],
    ] {
        assert!(std::process::Command::new("git")
            .args(&args)
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success());
    }

    let sessions = tmp.path().join("sessions");
    let mut store = SessionStore::create(&sessions, &repo).unwrap();
    let sid = store.session_id().to_string();
    let q0 = format!("question 0 {}", "q".repeat(7000));
    store
        .append_pinned_prefix(
            &q0,
            &[
                json!({"role":"system","content":"host"}),
                json!({"role":"user","content":q0}),
            ],
        )
        .unwrap();
    store
        .append_message_with_origin(
            json!({"role":"assistant","content":format!("answer 0 {}", "a".repeat(7000))}),
            vb_agent::session::MessageOrigin::AssistantTerminal,
        )
        .unwrap();
    store
        .append_message_with_origin(
            json!({"role":"user","content":format!("question 1 {}", "q".repeat(600))}),
            vb_agent::session::MessageOrigin::UserTurn,
        )
        .unwrap();
    store
        .append_message_with_origin(
            json!({"role":"assistant","content":format!("answer 1 {}", "a".repeat(600))}),
            vb_agent::session::MessageOrigin::AssistantTerminal,
        )
        .unwrap();
    drop(store);

    let srv = start_mock(vec![
        (200, chat_tool_call("call_read", "read_file", &json!({"path":"big.txt","offset":1,"limit":2000}))),
        (200, chat_text("sealed summary of older turns")),
        (200, chat_text("finished")),
    ]);

    let out = clean_vb_cmd()
        .args([
            "ask", "--worktree", repo.to_str().unwrap(),
            "--config", "examples/provider-profiles.yaml", "--profile", "subq",
            "--compactor", "progressive-summary", "--resume", &sid,
            "--session-dir", sessions.to_str().unwrap(), "--approval-mode", "full",
            "--scope", "big.txt", "continue inspecting",
        ])
        .env("SUBQ_API_KEY", "fixture-key")
        .env("OPENAI_BASE_URL", &srv.base_url)
        .env("VB_CONTEXT_BUDGET", "5000")
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        matches!(out.status.code(), Some(0) | Some(1)),
        "unexpected exit: stdout={stdout}\nstderr={stderr}"
    );

    let reqs = srv.requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 3, "exactly three Chat requests: {reqs:#?}\nstdout={stdout}\nstderr={stderr}");
    let bodies: Vec<Value> = reqs.iter().map(|r| body(r)).collect();
    assert!(bodies.iter().all(|b| b["model"] == "subq-savant-1.4"), "{bodies:#?}");
    assert!(reqs.iter().all(|r| r.starts_with("POST /chat/completions ")), "{reqs:#?}");

    let first = &bodies[0];
    let first_messages = first["messages"].as_array().unwrap();
    let first_tools = first["tools"].as_array().unwrap().clone();
    assert!(!first_tools.is_empty());

    let summary_req = &bodies[1];
    let summary_messages = summary_req["messages"].as_array().unwrap();
    assert_eq!(
        &summary_messages[..first_messages.len()],
        first_messages.as_slice(),
        "request two extends request one"
    );
    assert!(
        summary_messages[first_messages.len()..]
            .iter()
            .any(|m| m["content"].as_str().is_some_and(|c| c.contains("Summarize only the earlier transcript messages"))),
        "summary instruction present"
    );
    assert!(
        summary_messages.iter().any(|m| m["tool_call_id"] == "call_read"),
        "actual tool round present"
    );
    assert_eq!(summary_req["tools"], first["tools"], "parent tool schemas retained");
    assert!(summary_req["max_tokens"].as_u64().is_some_and(|cap| cap > 0 && cap <= 2048));

    let final_req = &bodies[2];
    let final_messages = final_req["messages"].as_array().unwrap();
    let sealed: Vec<_> = final_messages
        .iter()
        .filter(|m| m["content"].as_str().is_some_and(|c| c.starts_with("[progressive-summary ")))
        .collect();
    assert_eq!(sealed.len(), 1, "one sealed summary in request three: {final_messages:#?}");
    assert_eq!(final_messages[0], first_messages[0], "pinned head unchanged");
    assert!(final_messages.iter().any(|m| m["tool_call_id"] == "call_read"), "protected tail retained");
    assert!(
        !final_messages.iter().any(|m| m["content"].as_str().is_some_and(|c| c.contains("Summarize only the earlier transcript messages"))),
        "summary instruction absent from request three"
    );

    let identity: Value = stderr
        .lines()
        .find_map(|line| line.strip_prefix("vb-agent-run: "))
        .map(|line| serde_json::from_str(line).unwrap())
        .expect("run identity");
    let session_bytes = std::fs::read_to_string(&sessions.join(format!("{sid}.jsonl"))).unwrap();
    let head = session_bytes
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|record| record["kind"] == "compaction")
        .filter_map(|record| {
            record["compactor"]
                .as_str()
                .and_then(|label| label.strip_prefix("vbag-summary-v2:"))
                .map(str::to_string)
        })
        .last()
        .expect("session-referenced v2 head");
    let side = vb_agent::journal::side_dir_for_worktree(&repo).unwrap();
    let hash = identity["effective_config_sha256"].as_str().unwrap();
    let snapshot: Value = serde_json::from_slice(
        &std::fs::read(side.join(format!("effective-config-{hash}.json"))).unwrap(),
    )
    .unwrap();
    let head_path = sessions.join(format!("{sid}.projection-v2.{head}.json"));
    let head_record: Value = serde_json::from_slice(
        &std::fs::read(&head_path).unwrap_or_else(|err| {
            let entries: Vec<_> = std::fs::read_dir(&sessions)
                .unwrap()
                .filter_map(|e| e.ok().map(|e| e.file_name()))
                .collect();
            panic!("cannot read {head_path:?}: {err}; session={sid}; entries={entries:?}")
        }),
    )
    .unwrap();
    assert_eq!(head_record["compactor"], snapshot["compactor"]);
    let pinned_len = head_record["pinned_len"].as_u64().unwrap() as usize;
    let start = head_record["start_occurrence"].as_u64().unwrap() as usize;
    let end = head_record["end_occurrence"].as_u64().unwrap() as usize;
    assert_eq!(start, pinned_len);
    assert_eq!(
        &final_messages[..pinned_len],
        &first_messages[..pinned_len],
        "all pinned messages unchanged"
    );
    let summary_idx = final_messages
        .iter()
        .position(|m| m["content"].as_str().is_some_and(|c| c.starts_with("[progressive-summary ")))
        .unwrap();
    assert_eq!(summary_idx, pinned_len);
    let tool_call = summary_messages
        .iter()
        .find(|m| m["tool_calls"][0]["id"] == "call_read")
        .expect("tool call in summary request");
    let tool_result = summary_messages
        .iter()
        .find(|m| m["tool_call_id"] == "call_read")
        .expect("tool result in summary request");
    let expected_after_summary: Vec<Value> = first_messages[end..]
        .iter()
        .cloned()
        .chain([tool_call.clone(), tool_result.clone()])
        .collect();
    assert_eq!(
        &final_messages[summary_idx + 1..],
        expected_after_summary.as_slice(),
        "protected suffix and tool round are unchanged, ordered, with no extras"
    );

    let journal = std::fs::read_to_string(identity["journal_path"].as_str().unwrap()).unwrap();
    assert!(journal.lines().any(|line| {
        let event: Value = serde_json::from_str(line).unwrap();
        event["payload"]["event"] == "aux_fork_completed"
            && event["payload"]["aux_kind"] == "compaction_summary"
    }));

    let reopened = SessionStore::open_for_resume(&sessions, &sid, &repo).unwrap();
    assert!(reopened.resumed().is_some());
    assert_eq!(srv.requests.lock().unwrap().len(), 3, "reopen cannot call a provider");
}

#[test]
fn t2_list_models_bare_env_back_compat() {
    let srv = start_mock(vec![(
        200,
        json!({"data": [{"id": "compat-model-1"}]}).to_string(),
    )]);
    let out = clean_vb_cmd()
        .env("OPENAI_API_KEY", "bare-env-secret")
        .env("OPENAI_BASE_URL", &srv.base_url)
        .arg("--list-models")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "stdout={stdout}\nstderr={stderr}");
    assert_eq!(stdout.trim(), "compat-model-1");
    let reqs = srv.requests.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(
        reqs[0].contains("authorization: Bearer bare-env-secret")
            || reqs[0].contains("Authorization: Bearer bare-env-secret"),
        "missing bearer token: {}",
        reqs[0]
    );
}

#[test]
fn pa1s_siwc_provider_disables_redirects_and_parses_catalog() {
    struct ConstToken(&'static str);
    impl vb_agent::siwc::TokenSource for ConstToken {
        fn access_token(&self) -> Result<String, vb_agent::siwc::SiwcError> {
            Ok(self.0.to_string())
        }
    }

    // 1. 302 redirect on /models is NOT followed (Policy::none() protects bearer token).
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let redir_handle = std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let mut sink = [0u8; 2048];
            let _ = stream.read(&mut sink);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
    });
    let p_redir = OpenAiCompatProvider::from_siwc(
        &format!("http://127.0.0.1:{port}"),
        "gpt-5.4",
        Arc::new(ConstToken("SIWC-NO-REDIRECT-TOK")),
    )
    .unwrap();
    let err = p_redir.list_models().unwrap_err();
    let _ = redir_handle.join();
    assert!(
        err.to_string().contains("302"),
        "redirect must be refused with 302 status, got: {err}"
    );

    // 2. SIWC catalog parses models[] (visibility == "list", server order) distinct from api_key data[].
    let srv = start_mock(vec![(
        200,
        json!({
            "models": [
                {"slug": "siwc-second", "visibility": "list"},
                {"slug": "siwc-hidden", "visibility": "hide"},
                {"slug": "siwc-first", "visibility": "list"}
            ]
        })
        .to_string(),
    )]);
    let p_siwc = OpenAiCompatProvider::from_siwc(
        &srv.base_url,
        "siwc-second",
        Arc::new(ConstToken("SIWC-CATALOG-TOK")),
    )
    .unwrap();
    let slugs = p_siwc.list_models().expect("siwc list_models");
    assert_eq!(slugs, vec!["siwc-second".to_string(), "siwc-first".to_string()]);
}

// ---------------------------------------------------------------------------
// PA-1b: Chat-completions SSE streaming (opt-in provider.stream)
// ---------------------------------------------------------------------------

struct SseMockServer {
    base_url: String,
    requests: Arc<Mutex<Vec<String>>>,
    _handle: JoinHandle<()>,
}

fn read_http_request(stream: &mut std::net::TcpStream) -> String {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_subseq(&buf, b"\r\n\r\n") {
                    let header = String::from_utf8_lossy(&buf[..pos]).into_owned();
                    let cl: usize = header
                        .lines()
                        .find_map(|l| {
                            let l = l.to_ascii_lowercase();
                            l.strip_prefix("content-length:")?.trim().parse().ok()
                        })
                        .unwrap_or(0);
                    if buf.len() >= pos + 4 + cl {
                        break;
                    }
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Streaming stub: each response is (status, byte-chunks, per-chunk pre-write delays).
fn start_sse_mock(responses: Vec<(u16, Vec<Vec<u8>>, Vec<Duration>)>) -> SseMockServer {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind sse mock server");
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let recorded = requests.clone();
    let handle = std::thread::spawn(move || {
        for (status, chunks, delays) in responses {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
            recorded.lock().unwrap().push(read_http_request(&mut stream));
            let total: usize = chunks.iter().map(|c| c.len()).sum();
            let head = format!(
                "HTTP/1.1 {} {}\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                status,
                reason(status),
                total
            );
            if stream.write_all(head.as_bytes()).is_err() {
                continue;
            }
            let _ = stream.flush();
            for (i, chunk) in chunks.iter().enumerate() {
                if let Some(d) = delays.get(i) {
                    std::thread::sleep(*d);
                }
                if stream.write_all(chunk).is_err() {
                    break;
                }
                let _ = stream.flush();
            }
        }
    });
    SseMockServer {
        base_url: format!("http://127.0.0.1:{port}"),
        requests,
        _handle: handle,
    }
}

fn sse_event(v: &Value) -> Vec<u8> {
    format!("data: {v}\n\n").into_bytes()
}

fn sse_done() -> Vec<u8> {
    b"data: [DONE]\n\n".to_vec()
}

fn chat_delta_chunk(delta: Value, finish_reason: Option<&str>) -> Value {
    json!({
        "model": "test-model",
        "choices": [{
            "index": 0,
            "delta": delta,
            "finish_reason": finish_reason,
        }],
    })
}

fn streaming_provider(base: &str) -> OpenAiCompatProvider {
    provider(base).with_stream_chat(true)
}

fn user_req() -> CompletionRequest {
    req(vec![json!({"role": "user", "content": "hi"})], vec![])
}

#[test]
fn pa1b_streaming_text_and_usage_matches_nonstreaming() {
    let chunks = vec![
        sse_event(&chat_delta_chunk(json!({"role": "assistant", "content": "Hel"}), None)),
        sse_event(&chat_delta_chunk(json!({"content": "lo "}), None)),
        sse_event(&chat_delta_chunk(json!({"content": "world"}), Some("stop"))),
        sse_event(&json!({
            "model": "test-model", "choices": [],
            "usage": {"prompt_tokens": 12, "completion_tokens": 3}
        })),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let sunk = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_rec = sunk.clone();
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |d: &str| {
            sink_rec.lock().unwrap().push(d.to_string());
        })
        .expect("stream_complete");
    assert_eq!(r.text.as_deref(), Some("Hello world"));
    assert_eq!(r.usage.prompt_tokens, 12);
    assert_eq!(r.usage.completion_tokens, 3);
    assert!(!r.usage.estimated, "include_usage chunk must give authoritative usage");
    assert_eq!(r.finish_reason.as_deref(), Some("stop"));
    assert_eq!(r.returned_model.as_deref(), Some("test-model"));
    assert_eq!(
        *sunk.lock().unwrap(),
        vec!["Hel".to_string(), "lo ".to_string(), "world".to_string()]
    );
    let recorded = srv.requests.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    let sent: Value =
        serde_json::from_str(recorded[0].split("\r\n\r\n").nth(1).expect("body")).unwrap();
    assert_eq!(sent["stream"], true);
    assert_eq!(sent["stream_options"]["include_usage"], true);
}

#[test]
fn pa1b_streaming_tool_calls_interleaved_fragments() {
    let frag = |index: usize, id: &str, name: &str, args: &str| {
        json!({"tool_calls": [{
            "index": index, "id": id, "type": "function",
            "function": {"name": name, "arguments": args}
        }]})
    };
    let chunks = vec![
        sse_event(&chat_delta_chunk(frag(1, "call_2", "write_file", "{\"pa"), None)),
        sse_event(&chat_delta_chunk(frag(0, "call_1", "read_file", "{\"path\":"), None)),
        // Later fragments carry empty id/name, as real providers do.
        sse_event(&chat_delta_chunk(frag(1, "", "", "th\":\"x\"}"), None)),
        sse_event(&chat_delta_chunk(frag(0, "", "", "\"a.txt\"}"), None)),
        sse_event(&chat_delta_chunk(json!({}), Some("tool_calls"))),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let sunk = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_rec = sunk.clone();
    let tools = vec![json!({"type": "function", "function": {"name": "read_file"}})];
    let r = p
        .stream_complete(
            &req(vec![json!({"role": "user", "content": "do it"})], tools),
            &CancellationToken::new(),
            &mut |d: &str| sink_rec.lock().unwrap().push(d.to_string()),
        )
        .expect("stream_complete tool calls");
    assert_eq!(r.tool_calls.len(), 2);
    assert_eq!(r.tool_calls[0].id, "call_1");
    assert_eq!(r.tool_calls[0].name, "read_file");
    assert_eq!(r.tool_calls[0].args["path"], "a.txt");
    assert_eq!(r.tool_calls[0].args_raw, "{\"path\":\"a.txt\"}");
    assert_eq!(r.tool_calls[1].id, "call_2");
    assert_eq!(r.tool_calls[1].name, "write_file");
    assert_eq!(r.tool_calls[1].args["path"], "x");
    assert!(r.text.is_none());
    assert!(sunk.lock().unwrap().is_empty(), "tool fragments must not sink");
}

#[test]
fn gemini_streamed_tool_call_extra_content_preserved() {
    // Gemini-shaped stream: extra_content.google.thought_signature rides
    // on the tool_call fragment and must survive assembly onto ToolCall.
    let frag = |extra: Value, args: &str| {
        let mut call = json!({
            "index": 0, "id": "call_g1", "type": "function",
            "function": {"name": "read_file", "arguments": args}
        });
        if !extra.is_null() {
            call["extra_content"] = extra;
        }
        json!({"tool_calls": [call]})
    };
    let chunks = vec![
        sse_event(&chat_delta_chunk(
            frag(json!({"google": {"thought_signature": "SIG-STUB-1"}}), "{\"path\":"),
            None,
        )),
        sse_event(&chat_delta_chunk(frag(Value::Null, "\"a.txt\"}"), None)),
        sse_event(&chat_delta_chunk(json!({}), Some("tool_calls"))),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .expect("stream_complete gemini-shaped tool call");
    assert_eq!(r.tool_calls.len(), 1);
    assert_eq!(r.tool_calls[0].args["path"], "a.txt");
    assert_eq!(
        r.tool_calls[0].extra_content,
        Some(json!({"google": {"thought_signature": "SIG-STUB-1"}}))
    );
}

#[test]
fn pa1b_streaming_incomplete_tool_args_at_done_is_invalid() {
    let chunks = vec![
        sse_event(&chat_delta_chunk(
            json!({"tool_calls": [{"index": 0, "id": "call_1", "type": "function",
                "function": {"name": "read_file", "arguments": "{\"path\":"}}]}),
            Some("tool_calls"),
        )),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let err = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .unwrap_err();
    assert!(
        matches!(err, ProviderError::InvalidResponse(ref m) if m.contains("arguments not JSON")),
        "got {err:?}"
    );
}

#[test]
fn pa1b_streaming_incomplete_tool_missing_id_at_done_is_invalid() {
    let chunks = vec![
        sse_event(&chat_delta_chunk(
            json!({"tool_calls": [{"index": 0, "type": "function",
                "function": {"name": "read_file", "arguments": "{\"path\":\"a\"}"}}]}),
            Some("tool_calls"),
        )),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let err = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .unwrap_err();
    assert!(
        matches!(err, ProviderError::InvalidResponse(ref m) if m.contains("missing id")),
        "got {err:?}"
    );
}

#[test]
fn pa1b_streaming_eof_before_done_is_truncated_error() {
    let chunks = vec![sse_event(&chat_delta_chunk(
        json!({"content": "partial-"}),
        None,
    ))];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let sunk = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_rec = sunk.clone();
    let err = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |d: &str| {
            sink_rec.lock().unwrap().push(d.to_string())
        })
        .unwrap_err();
    assert!(
        matches!(err, ProviderError::InvalidResponse(ref m) if m.contains("[DONE]")),
        "got {err:?}"
    );
    // Partial delta may have been sunk (provisional), but no Ok was returned.
    assert_eq!(sunk.lock().unwrap().len(), 1);
}

#[test]
fn pa1b_streaming_malformed_block_is_invalid() {
    let chunks = vec![b"data: {not-json\n\n".to_vec(), sse_done()];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let err = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .unwrap_err();
    assert!(
        matches!(err, ProviderError::InvalidResponse(ref m) if m.contains("malformed")),
        "got {err:?}"
    );
}

#[test]
fn pa1b_streaming_crlf_fragmented_utf8() {
    // CRLF-framed SSE, server writes single bytes (arbitrary TCP fragmentation
    // incl. splits inside multi-byte UTF-8 sequences).
    let mut wire: Vec<u8> = Vec::new();
    for part in [
        chat_delta_chunk(json!({"content": "café "}), None),
        chat_delta_chunk(json!({"content": "☕ ok"}), Some("stop")),
    ] {
        wire.extend_from_slice(format!("data: {part}\r\n\r\n").as_bytes());
    }
    wire.extend_from_slice(b"data: [DONE]\r\n\r\n");
    let byte_chunks: Vec<Vec<u8>> = wire.iter().map(|b| vec![*b]).collect();
    let delays = vec![Duration::from_millis(1); byte_chunks.len()];
    let srv = start_sse_mock(vec![(200, byte_chunks, delays)]);
    let p = streaming_provider(&srv.base_url);
    let sunk = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_rec = sunk.clone();
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |d: &str| {
            sink_rec.lock().unwrap().push(d.to_string())
        })
        .expect("fragmented stream");
    assert_eq!(r.text.as_deref(), Some("café ☕ ok"));
    assert_eq!(sunk.lock().unwrap().concat(), "café ☕ ok");
}

#[test]
fn pa1b_streaming_sink_receives_delta_before_stream_end() {
    let chunks = vec![
        sse_event(&chat_delta_chunk(json!({"content": "early-"}), None)),
        sse_event(&chat_delta_chunk(json!({"content": "late"}), Some("stop"))),
        sse_done(),
    ];
    let delays = vec![Duration::ZERO, Duration::from_millis(700), Duration::ZERO];
    let srv = start_sse_mock(vec![(200, chunks, delays)]);
    let base = srv.base_url.clone();
    let sunk = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_rec = sunk.clone();
    let handle = std::thread::spawn(move || {
        let p = streaming_provider(&base);
        p.stream_complete(&user_req(), &CancellationToken::new(), &mut |d: &str| {
            sink_rec.lock().unwrap().push(d.to_string());
        })
    });
    // Server still holds the stream (700ms) but the first delta must arrive.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if !sunk.lock().unwrap().is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "no delta arrived before stream end");
        std::thread::sleep(Duration::from_millis(10));
    }
    let r = handle.join().unwrap().expect("stream completes");
    assert_eq!(r.text.as_deref(), Some("early-late"));
    assert_eq!(sunk.lock().unwrap().concat(), "early-late");
}

#[test]
fn pa1b_streaming_without_usage_is_estimated() {
    // No usage chunk: parse fallback must stay estimated (conservative budget
    // accounting upstream charges the full remaining cap — never silent zero).
    let chunks = vec![
        sse_event(&chat_delta_chunk(json!({"content": "hi"}), Some("stop"))),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .expect("stream without usage");
    assert_eq!(r.text.as_deref(), Some("hi"));
    assert!(r.usage.estimated);
    assert_eq!(r.usage.prompt_tokens, 0);
    assert_eq!(r.usage.completion_tokens, 0);
    assert!(r.usage.cost_usd.is_none());
}

#[test]
fn pa1b_streaming_http500_retries_then_succeeds() {
    let ok = vec![
        sse_event(&chat_delta_chunk(json!({"content": "recovered"}), Some("stop"))),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![
        (500, vec![b"server boom".to_vec()], vec![]),
        (200, ok, vec![]),
    ]);
    let p = streaming_provider(&srv.base_url);
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .expect("retry then stream");
    assert_eq!(r.text.as_deref(), Some("recovered"));
    assert_eq!(srv.requests.lock().unwrap().len(), 2);
}

#[test]
fn pa1b_streaming_midstream_error_payload_no_retry() {
    let chunks = vec![
        sse_event(&chat_delta_chunk(json!({"content": "before-"}), None)),
        sse_event(&json!({"error": {"message": "mid-stream boom", "type": "server_error"}})),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let err = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .unwrap_err();
    assert!(
        matches!(err, ProviderError::Transport(ref m) if m.contains("stream error")),
        "got {err:?}"
    );
    assert_eq!(srv.requests.lock().unwrap().len(), 1, "no retry after first byte");
}

#[test]
fn pa1b_streaming_cancel_midstream() {
    let chunks = vec![
        sse_event(&chat_delta_chunk(json!({"content": "first-"}), None)),
        sse_event(&chat_delta_chunk(json!({"content": "second"}), Some("stop"))),
        sse_done(),
    ];
    let delays = vec![
        Duration::ZERO,
        Duration::from_millis(800),
        Duration::ZERO,
    ];
    let srv = start_sse_mock(vec![(200, chunks, delays)]);
    let p = streaming_provider(&srv.base_url);
    let token = Arc::new(CancellationToken::new());
    let tok = token.clone();
    let err = p
        .stream_complete(&user_req(), &token, &mut |_d: &str| {
            tok.cancel();
        })
        .unwrap_err();
    assert!(matches!(err, ProviderError::Cancelled), "got {err:?}");
}

#[test]
fn pa1b_streaming_deadline_midstream_times_out() {
    let chunks = vec![
        sse_event(&chat_delta_chunk(json!({"content": "first-"}), None)),
        sse_event(&chat_delta_chunk(json!({"content": "second"}), Some("stop"))),
        sse_done(),
    ];
    let delays = vec![
        Duration::ZERO,
        Duration::from_millis(800),
        Duration::ZERO,
    ];
    let srv = start_sse_mock(vec![(200, chunks, delays)]);
    let p = streaming_provider(&srv.base_url);
    let request = req_with_deadline(
        vec![json!({"role": "user", "content": "hi"})],
        vec![],
        Some(0.15),
    );
    let err = p
        .stream_complete(&request, &CancellationToken::new(), &mut |_| {})
        .unwrap_err();
    assert!(matches!(err, ProviderError::Timeout), "got {err:?}");
}

#[test]
fn pa1b_streaming_reasoning_content_preserved() {
    let chunks = vec![
        sse_event(&chat_delta_chunk(json!({"reasoning_content": "think "}), None)),
        sse_event(&chat_delta_chunk(
            json!({"reasoning_content": "hard", "content": "answer"}),
            Some("stop"),
        )),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .expect("reasoning stream");
    assert_eq!(r.text.as_deref(), Some("answer"));
    assert_eq!(
        r.reasoning.as_ref().and_then(|v| v.as_str()),
        Some("think hard")
    );
    assert_eq!(r.reasoning_key.as_deref(), Some("reasoning_content"));
}

#[test]
fn f_d1_streaming_array_reasoning_deltas_preserved() {
    // F-D1: streamed array-valued reasoning and reasoning_content deltas must
    // not be dropped by ChatStreamAssembler, including empty array `[]`.
    {
        let chunks = vec![
            sse_event(&chat_delta_chunk(
                json!({"reasoning": [{"type": "thinking", "text": "step-1"}]}),
                None,
            )),
            sse_event(&chat_delta_chunk(
                json!({"reasoning": [{"type": "thinking", "text": "step-2"}], "content": "answer"}),
                Some("stop"),
            )),
            sse_done(),
        ];
        let srv = start_sse_mock(vec![(200, chunks, vec![])]);
        let p = streaming_provider(&srv.base_url);
        let r = p
            .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
            .expect("streamed array reasoning");
        assert_eq!(r.text.as_deref(), Some("answer"));
        assert_eq!(
            r.reasoning,
            Some(json!([
                {"type": "thinking", "text": "step-1"},
                {"type": "thinking", "text": "step-2"}
            ]))
        );
        assert_eq!(r.reasoning_key.as_deref(), Some("reasoning"));
    }

    {
        let chunks = vec![
            sse_event(&chat_delta_chunk(
                json!({"reasoning_content": [{"type": "reasoning.text", "text": "rc-1"}]}),
                None,
            )),
            sse_event(&chat_delta_chunk(
                json!({"reasoning_content": [{"type": "reasoning.text", "text": "rc-2"}], "content": "answer"}),
                Some("stop"),
            )),
            sse_done(),
        ];
        let srv = start_sse_mock(vec![(200, chunks, vec![])]);
        let p = streaming_provider(&srv.base_url);
        let r = p
            .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
            .expect("streamed array reasoning_content");
        assert_eq!(
            r.reasoning,
            Some(json!([
                {"type": "reasoning.text", "text": "rc-1"},
                {"type": "reasoning.text", "text": "rc-2"}
            ]))
        );
        assert_eq!(r.reasoning_key.as_deref(), Some("reasoning_content"));
    }

    {
        let chunks = vec![
            sse_event(&chat_delta_chunk(json!({"reasoning": [], "content": "answer"}), Some("stop"))),
            sse_done(),
        ];
        let srv = start_sse_mock(vec![(200, chunks, vec![])]);
        let p = streaming_provider(&srv.base_url);
        let r = p
            .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
            .expect("streamed empty array reasoning");
        assert_eq!(r.reasoning, Some(json!([])));
        assert_eq!(r.reasoning_key.as_deref(), Some("reasoning"));
    }
}

#[test]
fn f_d1_nonstreaming_and_streaming_empty_opaque_fields_preserved() {
    // F-D1: opaque fields (reasoning_details, tool_calls[*].extra_content)
    // must be preserved even when empty (`[]` or `{}`), non-streaming and streaming.
    let body = json!({
        "choices": [{
            "message": {
                "role": "assistant",
                "content": null,
                "reasoning_details": [],
                "tool_calls": [{
                    "id": "call_opaque_1",
                    "type": "function",
                    "extra_content": [],
                    "function": {"name": "read_file", "arguments": "{\"path\":\"a.rs\"}"}
                }]
            },
            "finish_reason": "tool_calls"
        }],
        "usage": {"prompt_tokens": 5, "completion_tokens": 5}
    })
    .to_string();
    let srv = start_mock(vec![(200, body)]);
    let p = provider(&srv.base_url);
    let r = p
        .complete(&user_req(), &CancellationToken::new())
        .expect("complete empty opaque fields");
    assert_eq!(r.reasoning_details, Some(json!([])));
    assert_eq!(r.tool_calls[0].extra_content, Some(json!([])));

    let chunks = vec![
        sse_event(&chat_delta_chunk(
            json!({
                "reasoning_details": {},
                "tool_calls": [{
                    "index": 0,
                    "id": "call_opaque_2",
                    "type": "function",
                    "extra_content": {},
                    "function": {"name": "read_file", "arguments": "{\"path\":\"a.rs\"}"}
                }]
            }),
            Some("tool_calls"),
        )),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .expect("stream empty opaque fields");
    assert_eq!(r.reasoning_details, Some(json!({})));
    assert_eq!(r.tool_calls[0].extra_content, Some(json!({})));
}

#[test]
fn f_d1_streaming_mixed_aliases_and_opaque_chunks_preserved() {
    // F-D1: streaming deltas carrying BOTH `reasoning` and `reasoning_content`
    // (strings or arrays), multi-chunk `reasoning_details` (even followed by `[]`),
    // and empty `codex_reasoning_items` must all survive assembly losslessly.
    let chunks = vec![
        sse_event(&chat_delta_chunk(
            json!({
                "reasoning": "alpha ",
                "reasoning_content": [{"type": "thinking", "text": "part-1"}],
                "reasoning_details": [{"type": "reasoning.text", "id": "rd1", "text": "d1"}],
                "codex_reasoning_items": []
            }),
            None,
        )),
        sse_event(&chat_delta_chunk(
            json!({
                "reasoning": "done",
                "reasoning_content": [{"type": "thinking", "text": "part-2"}],
                "reasoning_details": [],
                "content": "answer"
            }),
            Some("stop"),
        )),
        sse_done(),
    ];
    let srv = start_sse_mock(vec![(200, chunks, vec![])]);
    let p = streaming_provider(&srv.base_url);
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_| {})
        .expect("stream mixed aliases and opaque chunks");
    assert_eq!(r.text.as_deref(), Some("answer"));
    assert_eq!(r.reasoning, Some(json!("alpha done")));
    assert_eq!(r.reasoning_key.as_deref(), Some("reasoning"));
    assert_eq!(
        r.reasoning_content,
        Some(json!([
            {"type": "thinking", "text": "part-1"},
            {"type": "thinking", "text": "part-2"}
        ]))
    );
    assert_eq!(
        r.reasoning_details,
        Some(json!([{"type": "reasoning.text", "id": "rd1", "text": "d1"}]))
    );
    assert_eq!(r.codex_reasoning_items, Some(json!([])));
}

#[test]
fn pa1b_stream_complete_without_optin_is_nonstreaming_and_sink_silent() {
    let srv = start_mock(vec![(200, ok_body("hello"))]);
    let p = provider(&srv.base_url); // no with_stream_chat
    let sunk = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink_rec = sunk.clone();
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |d: &str| {
            sink_rec.lock().unwrap().push(d.to_string())
        })
        .expect("non-streaming stream_complete");
    assert_eq!(r.text.as_deref(), Some("hello"));
    assert!(sunk.lock().unwrap().is_empty());
    let recorded = srv.requests.lock().unwrap();
    let sent: Value =
        serde_json::from_str(recorded[0].split("\r\n\r\n").nth(1).expect("body")).unwrap();
    assert!(sent.get("stream").is_none(), "non-streaming body must not carry stream");
    assert!(sent.get("stream_options").is_none());
}

#[test]
fn pa1b_stream_complete_mock_default_never_sinks() {
    let p = MockProvider::new(vec![MockProvider::text("mock-answer")]);
    let mut calls = 0usize;
    let r = p
        .stream_complete(&user_req(), &CancellationToken::new(), &mut |_d: &str| {
            calls += 1;
        })
        .expect("mock stream_complete");
    assert_eq!(r.text.as_deref(), Some("mock-answer"));
    assert_eq!(calls, 0);
}

#[test]
fn pc2_http_absent_hint_preserves_byte_identical_wire_shapes() {
    use vb_agent::config::{BreakpointLayout, CacheCapabilityRecord, CacheCountersDeclared, RetentionForm};
    use vb_agent::provider::WireApi;

    let full_cap = CacheCapabilityRecord {
        cache_key_support: true,
        breakpoint_layout: BreakpointLayout::Envelope,
        retention_form: RetentionForm::PromptCacheRetention,
        affinity_header: Some("x-prompt-affinity".into()),
        counters_declared: CacheCountersDeclared {
            cache_read: true,
            cache_write: true,
        },
        ..Default::default()
    };

    // Chat: absent hint with declared capability => byte-identical to default provider.
    let srv_chat = start_mock(vec![(200, ok_body("a")), (200, ok_body("b"))]);
    let request = req(
        vec![
            json!({"role": "system", "content": "sys"}),
            json!({"role": "user", "content": "hello"}),
        ],
        vec![],
    );
    let p_plain = provider(&srv_chat.base_url);
    let p_cap = provider(&srv_chat.base_url).with_cache_capability(full_cap.clone());
    p_plain.complete(&request, &CancellationToken::new()).unwrap();
    p_cap.complete(&request, &CancellationToken::new()).unwrap();
    let rec_chat = srv_chat.requests.lock().unwrap();
    let b0: Value = serde_json::from_str(rec_chat[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let b1: Value = serde_json::from_str(rec_chat[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(b0, b1, "absent hint on Chat must produce byte-identical body");
    assert!(!rec_chat[1].to_ascii_lowercase().contains("x-prompt-affinity"));

    // Responses: absent hint with declared capability => byte-identical to default Responses provider.
    let resp_ok = json!({
        "id": "resp_1",
        "status": "completed",
        "model": "test-model",
        "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}],
        "usage": {"input_tokens": 10, "output_tokens": 2}
    })
    .to_string();
    let srv_resp = start_mock(vec![(200, resp_ok.clone()), (200, resp_ok)]);
    let p_resp_plain = provider(&srv_resp.base_url).with_wire_api(WireApi::Responses);
    let p_resp_cap = provider(&srv_resp.base_url)
        .with_wire_api(WireApi::Responses)
        .with_cache_capability(full_cap);
    p_resp_plain.complete(&request, &CancellationToken::new()).unwrap();
    p_resp_cap.complete(&request, &CancellationToken::new()).unwrap();
    let rec_resp = srv_resp.requests.lock().unwrap();
    let r0: Value = serde_json::from_str(rec_resp[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let r1: Value = serde_json::from_str(rec_resp[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(r0, r1, "absent hint on Responses must produce byte-identical body");
    assert!(!rec_resp[1].to_ascii_lowercase().contains("x-prompt-affinity"));
}

#[test]
fn pc3_http_f1_f2_effective_wire_and_chat_retention_removed() {
    use vb_agent::config::{
        resolve, BreakpointLayout, CacheCapabilityRecord, CacheCountersDeclared, CliInput,
        ConfigFile, Profile, ProviderConfig, RetentionForm,
    };
    use vb_agent::provider::WireApi;
    use vb_agent::runtime::{ContextPolicy, EngineConfig, Runtime};
    use vb_agent::session::SessionStore;
    use vb_agent::types::{Budget, TaskContract};
    use std::collections::BTreeMap;

    let make_cfg = |cap_wire: Option<&str>| {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "default".into(),
            Profile {
                provider: Some(ProviderConfig {
                    kind: Some("openai".into()),
                    model: Some("test-model".into()),
                    wire: Some("responses".into()),
                    cache_capability: Some(CacheCapabilityRecord {
                        wire: cap_wire.map(str::to_string),
                        cache_key_support: true,
                        breakpoint_layout: BreakpointLayout::Envelope,
                        retention_form: RetentionForm::PromptCacheRetention,
                        counters_declared: CacheCountersDeclared {
                            cache_read: true,
                            cache_write: false,
                        },
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            },
        );
        ConfigFile {
            version: Some(1),
            profile: None,
            profiles: Some(profiles),
            ..Default::default()
        }
    };

    // 1. config wire=responses, env unset => dispatches /responses with hashed prompt_cache_key (raw sid absent).
    let resp_ok = json!({
        "id": "resp_pc3",
        "status": "completed",
        "model": "test-model",
        "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}],
        "usage": {"input_tokens": 50, "output_tokens": 5, "input_tokens_details": {"cached_tokens": 20}}
    })
    .to_string();
    let srv_resp = start_mock(vec![(200, resp_ok)]);
    let r_resp = resolve(&CliInput::default(), Some(&make_cfg(Some("responses"))), |_| None).unwrap();
    assert_eq!(r_resp.wire, WireApi::Responses);
    let p_resp = provider(&srv_resp.base_url)
        .with_wire_api(r_resp.wire)
        .with_cache_capability_opt(r_resp.cache_capability.clone());

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("README.md"), "hi\n").unwrap();
    for args in [
        vec!["init"],
        vec!["config", "user.email", "test@example.com"],
        vec!["config", "user.name", "Test"],
        vec!["add", "."],
        vec!["commit", "-m", "init"],
    ] {
        assert!(std::process::Command::new("git")
            .args(&args)
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success());
    }
    let sessions = tmp.path().join("sessions");
    let raw_sid = "sess-http-raw-secret-id";
    let store = SessionStore::create_with_id(&sessions, raw_sid, &repo).unwrap();
    let mut rt = Runtime::new_general(
        EngineConfig {
            model_id: "test-model".into(),
            worktree: repo.clone(),
            index_path: tmp.path().join("idx"),
            journal_path: tmp.path().join("j.jsonl"),
            policy: vb_agent::default_policy(),
            scope_paths: vec![],
            loop_kind: vb_agent::loops::LoopKind::React,
            plugin_dir: None,
            tool_plugins: vec![],
            context_budget_tokens: 0,
            context_policy: ContextPolicy::Truncate,
            generated_roots: vb_agent::runtime::default_generated_roots(),
            candidate_overrides: vec![],
        },
        vec![],
        None,
        None,
        Some(store),
    )
    .unwrap();
    let contract = TaskContract {
        task_id: "pc3-http".into(),
        goal: "hello".into(),
        scope_paths: vec![],
        test_command: vec![],
        verification: None,
        max_budget: Budget {
            max_steps: 2,
            max_wall_seconds: 30.0,
            max_tool_seconds: 5.0,
            max_output_tokens: 1024,
        },
        base_ref: "HEAD".into(),
    };
    let expected_scope = rt.affinity_scope();
    assert!(!expected_scope.contains(raw_sid));
    let _outcome = rt.run_general(&contract, &p_resp, &CancellationToken::new());
    let rec_resp = srv_resp.requests.lock().unwrap();
    assert_eq!(rec_resp.len(), 1);
    assert!(rec_resp[0].starts_with("POST /responses "));
    assert!(!rec_resp[0].contains(raw_sid), "raw session id must never hit the wire");
    let resp_body: Value =
        serde_json::from_str(rec_resp[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(resp_body["prompt_cache_key"], expected_scope);
    assert!(resp_body.get("prompt_cache_retention").is_none());

    // 2. config wire=responses, env=chat => dispatches /chat/completions, zero prompt_cache_retention.
    let srv_chat = start_mock(vec![(200, ok_body("chat-ok"))]);
    let r_chat = resolve(&CliInput::default(), Some(&make_cfg(None)), |k| {
        (k == "OPENAI_WIRE_API").then(|| "chat".into())
    })
    .unwrap();
    assert_eq!(r_chat.wire, WireApi::Chat);
    let p_chat = provider(&srv_chat.base_url)
        .with_wire_api(r_chat.wire)
        .with_cache_capability_opt(r_chat.cache_capability.clone());
    p_chat
        .complete(
            &req(
                vec![
                    json!({"role": "system", "content": "sys"}),
                    json!({"role": "user", "content": "hello"}),
                ],
                vec![],
            ),
            &CancellationToken::new(),
        )
        .unwrap();
    let rec_chat = srv_chat.requests.lock().unwrap();
    assert!(rec_chat[0].starts_with("POST /chat/completions "));
    let chat_body: Value = serde_json::from_str(rec_chat[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert!(chat_body.get("prompt_cache_retention").is_none());
}

#[test]
fn pc4_siwc_offline_wire_qualification_matrix() {
    use std::sync::Arc;
    use vb_agent::config::{
        BreakpointLayout, CacheCapabilityRecord, CacheCountersDeclared, EffortTransitionForm,
        RetentionForm,
    };
    use vb_agent::provider::WireApi;
    use vb_agent::runtime::{ContextPolicy, EngineConfig, Runtime};
    use vb_agent::session::SessionStore;
    use vb_agent::siwc::{SiwcError, TokenSource};
    use vb_agent::types::{Budget, TaskContract};

    struct StaticToken(&'static str);
    impl TokenSource for StaticToken {
        fn access_token(&self) -> Result<String, SiwcError> {
            Ok(self.0.to_string())
        }
    }

    let sse_ok = concat!(
        "event: response.completed\n",
        "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_siwc_pc4\",\"status\":\"completed\",\"model\":\"gpt-5.4\",\"output\":[{\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"siwc-ok\"}]}],\"usage\":{\"input_tokens\":40,\"output_tokens\":4}}}\n\n"
    )
    .to_string();

    // 1. Default SIWC route: literal POST /responses, zero cache fields, zero affinity headers.
    let srv_default = start_mock(vec![(200, sse_ok.clone())]);
    let p_default = OpenAiCompatProvider::from_siwc(
        &srv_default.base_url,
        "gpt-5.4",
        Arc::new(StaticToken("siwc-tok-1")),
    )
    .unwrap();
    let base_req = req(
        vec![
            json!({"role": "system", "content": "sys"}),
            json!({"role": "user", "content": "hello"}),
        ],
        vec![],
    );
    let r = p_default.complete(&base_req, &CancellationToken::new()).unwrap();
    assert_eq!(r.text.as_deref(), Some("siwc-ok"));
    let rec0 = srv_default.requests.lock().unwrap();
    assert_eq!(rec0.len(), 1);
    assert!(rec0[0].starts_with("POST /responses "), "literal SIWC wire path must be POST /responses");
    let body0: Value = serde_json::from_str(rec0[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body0["store"], false);
    assert_eq!(body0["stream"], true);
    for forbidden in [
        "prompt_cache_key",
        "prompt_cache_retention",
        "prompt_cache_options",
        "previous_response_id",
        "cache_control",
    ] {
        assert!(body0.get(forbidden).is_none(), "default SIWC must omit {forbidden}");
    }
    assert!(!body0.to_string().contains("cache_control"));

    // 2. SIWC with full declared capabilities + Runtime affinity hint + appended effort update:
    //    denylisted fields clamped, prompt_cache_key OFF, breakpoints no-op, affinity header clamped,
    //    appended effort update no-op.
    let srv_clamped = start_mock(vec![(200, sse_ok.clone())]);
    let full_cap = CacheCapabilityRecord {
        wire: Some("responses".into()),
        cache_key_support: true,
        breakpoint_layout: BreakpointLayout::Envelope,
        retention_form: RetentionForm::PromptCacheRetention,
        affinity_header: Some("x-siwc-affinity".into()),
        effort_transition_form: EffortTransitionForm::OpenAiConfigurationUpdate,
        counters_declared: CacheCountersDeclared {
            cache_read: true,
            cache_write: true,
        },
        ..Default::default()
    };
    let p_clamped = OpenAiCompatProvider::from_siwc(
        &srv_clamped.base_url,
        "gpt-5.4",
        Arc::new(StaticToken("siwc-tok-2")),
    )
    .unwrap()
    .with_cache_capability(full_cap.clone());

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("README.md"), "hi\n").unwrap();
    for args in [
        vec!["init"],
        vec!["config", "user.email", "t@e.com"],
        vec!["config", "user.name", "T"],
        vec!["add", "."],
        vec!["commit", "-m", "init"],
    ] {
        assert!(std::process::Command::new("git")
            .args(&args)
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success());
    }
    let store = SessionStore::create_with_id(&tmp.path().join("sessions"), "siwc-raw-sid-secret", &repo).unwrap();
    let mut rt = Runtime::new_general(
        EngineConfig {
            model_id: "gpt-5.4".into(),
            worktree: repo.clone(),
            index_path: tmp.path().join("idx"),
            journal_path: tmp.path().join("j.jsonl"),
            policy: vb_agent::default_policy(),
            scope_paths: vec![],
            loop_kind: vb_agent::loops::LoopKind::React,
            plugin_dir: None,
            tool_plugins: vec![],
            context_budget_tokens: 0,
            context_policy: ContextPolicy::Truncate,
            generated_roots: vb_agent::runtime::default_generated_roots(),
            candidate_overrides: vec![],
        },
        vec![],
        None,
        None,
        Some(store),
    )
    .unwrap();
    let contract = TaskContract {
        task_id: "pc4-siwc".into(),
        goal: "hello".into(),
        scope_paths: vec![],
        test_command: vec![],
        verification: None,
        max_budget: Budget {
            max_steps: 2,
            max_wall_seconds: 30.0,
            max_tool_seconds: 5.0,
            max_output_tokens: 1024,
        },
        base_ref: "HEAD".into(),
    };
    let _ = rt.run_general(&contract, &p_clamped, &CancellationToken::new());
    let rec_c = srv_clamped.requests.lock().unwrap();
    assert_eq!(rec_c.len(), 1);
    assert!(rec_c[0].starts_with("POST /responses "));
    assert!(!rec_c[0].to_ascii_lowercase().contains("x-siwc-affinity"));
    assert!(!rec_c[0].contains("siwc-raw-sid-secret"));
    let body_c: Value = serde_json::from_str(rec_c[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    for forbidden in [
        "prompt_cache_key",
        "prompt_cache_retention",
        "prompt_cache_options",
        "previous_response_id",
        "cache_control",
    ] {
        assert!(body_c.get(forbidden).is_none(), "clamped SIWC must omit {forbidden}");
    }

    // 3. GET /models catalog makes NO capability claim (even if catalog advertises hypothetical flags).
    let models_json = json!({
        "models": [{
            "slug": "gpt-5.4",
            "visibility": "list",
            "prompt_cache_key": true,
            "supports_reasoning_effort_update": true,
            "cache_capabilities": {"prompt_cache_key": true, "prompt_cache_retention": true}
        }]
    })
    .to_string();
    let srv_models = start_mock(vec![(200, models_json), (200, sse_ok)]);
    let p_models = OpenAiCompatProvider::from_siwc(
        &srv_models.base_url,
        "gpt-5.4",
        Arc::new(StaticToken("siwc-tok-3")),
    )
    .unwrap();
    let slugs = p_models.list_models().unwrap();
    assert_eq!(slugs, vec!["gpt-5.4".to_string()]);
    assert!(
        p_models.cache_capability().is_none(),
        "/models catalog must NEVER synthesize or claim cache/effort capabilities"
    );
    let req_with_effort = req(
        vec![
            json!({"role": "system", "content": "sys"}),
            vb_agent::runtime::build_effort_update_message("high"),
            json!({"role": "user", "content": "hi"}),
        ],
        vec![],
    );
    p_models.complete(&req_with_effort, &CancellationToken::new()).unwrap();
    let rec_m = srv_models.requests.lock().unwrap();
    assert_eq!(rec_m.len(), 2);
    assert!(rec_m[0].starts_with("GET /models "), "literal SIWC models path");
    assert!(rec_m[1].starts_with("POST /responses "));
    let body_m: Value = serde_json::from_str(rec_m[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert!(body_m.get("prompt_cache_key").is_none());
    assert!(!body_m.to_string().contains("configuration_update"));
    assert_eq!(body_m["input"].as_array().unwrap().len(), 2);

    // 4. Non-SIWC Responses affinity header emitted ONLY in declared form (hashed scope).
    let resp_ok = json!({
        "id": "resp_aff",
        "status": "completed",
        "model": "test-model",
        "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "ok"}]}],
        "usage": {"input_tokens": 10, "output_tokens": 2}
    })
    .to_string();
    let srv_aff = start_mock(vec![(200, resp_ok.clone()), (200, resp_ok)]);
    let p_aff_decl = provider(&srv_aff.base_url)
        .with_wire_api(WireApi::Responses)
        .with_cache_capability(CacheCapabilityRecord {
            wire: Some("responses".into()),
            affinity_header: Some("x-declared-affinity".into()),
            ..Default::default()
        });
    let p_aff_none = provider(&srv_aff.base_url)
        .with_wire_api(WireApi::Responses)
        .with_cache_capability(CacheCapabilityRecord::none());
    let store2 = SessionStore::create_with_id(&tmp.path().join("sessions2"), "raw-aff-secret", &repo).unwrap();
    let expected_hash = store2.affinity_scope();
    let mut rt_aff = Runtime::new_general(
        EngineConfig {
            model_id: "test-model".into(),
            worktree: repo.clone(),
            index_path: tmp.path().join("idx2"),
            journal_path: tmp.path().join("j2.jsonl"),
            policy: vb_agent::default_policy(),
            scope_paths: vec![],
            loop_kind: vb_agent::loops::LoopKind::React,
            plugin_dir: None,
            tool_plugins: vec![],
            context_budget_tokens: 0,
            context_policy: ContextPolicy::Truncate,
            generated_roots: vb_agent::runtime::default_generated_roots(),
            candidate_overrides: vec![],
        },
        vec![],
        None,
        None,
        Some(store2),
    )
    .unwrap();
    let _ = rt_aff.run_general(&contract, &p_aff_decl, &CancellationToken::new());
    let _ = p_aff_none.complete(&base_req, &CancellationToken::new()).unwrap();
    let rec_a = srv_aff.requests.lock().unwrap();
    assert!(rec_a[0].starts_with("POST /responses "));
    assert!(
        rec_a[0].to_ascii_lowercase().contains(&format!("x-declared-affinity: {expected_hash}")),
        "declared affinity header must carry hashed scope: {}",
        rec_a[0]
    );
    assert!(!rec_a[0].contains("raw-aff-secret"));
    assert!(!rec_a[1].to_ascii_lowercase().contains("x-declared-affinity"));
}

#[test]
fn pc4_http_aux_fork_one_shot_and_effort_update_wire_shapes() {
    use vb_agent::config::{
        BreakpointLayout, CacheCapabilityRecord, EffortTransitionForm, RetentionForm,
    };
    use vb_agent::provider::WireApi;
    use vb_agent::runtime::{
        AuxCallKind, AuxForkOutcome, AuxForkRequest, ContextPolicy, EngineConfig, Runtime,
    };
    use vb_agent::session::SessionStore;
    use vb_agent::types::{Budget, TaskContract};

    let resp_ok = |txt: &str| {
        json!({
            "id": format!("resp_{txt}"),
            "status": "completed",
            "model": "test-model",
            "output": [{"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": txt}]}],
            "usage": {"input_tokens": 50, "output_tokens": 5}
        })
        .to_string()
    };

    let srv = start_mock(vec![
        (200, resp_ok("parent")),
        (200, resp_ok("aux")),
        (200, resp_ok("after-effort")),
    ]);
    let cap = CacheCapabilityRecord {
        wire: Some("responses".into()),
        cache_key_support: true,
        breakpoint_layout: BreakpointLayout::Envelope,
        retention_form: RetentionForm::PromptCacheRetention,
        affinity_header: Some("x-prompt-affinity".into()),
        effort_transition_form: EffortTransitionForm::OpenAiConfigurationUpdate,
        ..Default::default()
    };
    let p = provider(&srv.base_url)
        .with_wire_api(WireApi::Responses)
        .with_provider_profile("default")
        .with_cache_capability(cap);

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("README.md"), "hi\n").unwrap();
    for args in [
        vec!["init"],
        vec!["config", "user.email", "t@e.com"],
        vec!["config", "user.name", "T"],
        vec!["add", "."],
        vec!["commit", "-m", "init"],
    ] {
        assert!(std::process::Command::new("git")
            .args(&args)
            .current_dir(&repo)
            .output()
            .unwrap()
            .status
            .success());
    }
    let sessions_dir = tmp.path().join("sessions");
    let store = SessionStore::create(&sessions_dir, &repo).unwrap();
    let sid = store.session_id().to_string();
    let make_engine_cfg = |name: &str| EngineConfig {
        model_id: "test-model".into(),
        worktree: repo.clone(),
        index_path: tmp.path().join(format!("{name}.idx")),
        journal_path: tmp.path().join(format!("{name}.jsonl")),
        policy: vb_agent::default_policy(),
        scope_paths: vec![],
        loop_kind: vb_agent::loops::LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        context_budget_tokens: 0,
        context_policy: ContextPolicy::Truncate,
        generated_roots: vb_agent::runtime::default_generated_roots(),
        candidate_overrides: vec![],
    };
    let mut rt = Runtime::new_general(make_engine_cfg("run1"), vec![], None, None, Some(store)).unwrap();
    let contract = TaskContract {
        task_id: "pc4-http-aux".into(),
        goal: "hello".into(),
        scope_paths: vec![],
        test_command: vec![],
        verification: None,
        max_budget: Budget {
            max_steps: 4,
            max_wall_seconds: 30.0,
            max_tool_seconds: 5.0,
            max_output_tokens: 1024,
        },
        base_ref: "HEAD".into(),
    };
    let cancel = CancellationToken::new();

    // 1. Main call emits prompt_cache_key + x-prompt-affinity.
    let _out1 = rt.run_general(&contract, &p, &cancel);

    // 2. One-shot aux fork over HTTP: emits ZERO cache fields and ZERO affinity header!
    let aux_out = rt.complete_auxiliary_fork(
        &AuxForkRequest {
            kind: AuxCallKind::Title,
            instruction: "Give a short title.".into(),
            max_output_tokens: 32,
            deadline_secs: Some(10.0),
            one_shot: Some(true),
            model_override: None,
        },
        &p,
        &cancel,
    );
    assert!(matches!(aux_out, AuxForkOutcome::Completed { one_shot_suppressed: true, .. }));

    // 3. Appended reasoning-effort update persisted + resumed over HTTP:
    //    emits OpenAI configuration_update item in input[].
    rt.transition_reasoning_effort("high", &p).unwrap();
    drop(rt);
    let reopened = SessionStore::open_for_resume(&sessions_dir, &sid, &repo).unwrap();
    let mut rt2 = Runtime::new_general(make_engine_cfg("run2"), vec![], None, None, Some(reopened)).unwrap();
    let _out2 = rt2.run_general(&contract, &p, &cancel);

    let rec = srv.requests.lock().unwrap();
    assert_eq!(rec.len(), 3);
    assert!(rec[0].starts_with("POST /responses "));
    let b0: Value = serde_json::from_str(rec[0].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert!(b0.get("prompt_cache_key").is_some());
    assert!(rec[0].to_ascii_lowercase().contains("x-prompt-affinity:"));

    assert!(rec[1].starts_with("POST /responses "));
    let b1: Value = serde_json::from_str(rec[1].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert!(b1.get("prompt_cache_key").is_none(), "one-shot aux HTTP must omit prompt_cache_key");
    assert!(b1.get("prompt_cache_retention").is_none());
    assert!(!rec[1].to_ascii_lowercase().contains("x-prompt-affinity:"));

    assert!(rec[2].starts_with("POST /responses "));
    let b2: Value = serde_json::from_str(rec[2].split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let input2 = b2["input"].as_array().unwrap();
    assert!(
        input2.iter().any(|item| *item == json!({"type": "configuration_update", "reasoning": {"effort": "high"}})),
        "Responses wire must carry configuration_update item: {b2}"
    );
}


