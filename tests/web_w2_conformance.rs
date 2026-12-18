//! Offline conformance tests & negative controls for Increment W2:
//! Web Search (`builtin:ddg_html`), Built-in HTTP Adapters (`http:searxng`,
//! `http:firecrawl`, `http:crawl4ai`, `http:jina`), and Explicit Fallback Chains.
//!
//! Runs 100% offline (`cargo test --offline --locked`) against local loopback
//! stub HTTP servers and deterministic mock DNS resolvers. Zero live internet
//! dependency; does NOT execute REV1 §7.2 live-network qualification.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;

use vb_agent::config::{self, CliInput, ConfigError, ConfigFile, Profile, Snapshot};
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::loops::LoopKind;
use vb_agent::policy::{default_policy, AllowedCommand};
use vb_agent::provider::MockProvider;
use vb_agent::types::{
    Budget, CancellationToken, TaskContract, VerificationPlan, VerificationStep, Verdict,
};
use vb_agent::web::{
    parse_ddg_html_response, parse_searxng_json, unwrap_ddg_redirect_url, BackendFailure,
    ChainEntryInput, DialRemap, DnsResolver, EgressMode, HttpAdapterConfig, ResolvedChainEntry,
    RobotsPolicy, WebAdaptersConfig, WebConfigInput, WebExtractConfigInput, WebPolicy,
    WebPolicyConfigInput, WebSearchConfigInput, BUILTIN_DDG_HTML_BACKEND, BUILTIN_HTTP_BACKEND,
    HTTP_CRAWL4AI_BACKEND, HTTP_FIRECRAWL_BACKEND, HTTP_JINA_BACKEND, HTTP_SEARXNG_BACKEND,
};

// ---------------------------------------------------------------------------
// Deterministic local loopback HTTP stub server (supports GET & POST bodies,
// optional artificial delay for fair-share timeout testing)
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct StubResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay_ms: u64,
}

impl StubResponse {
    fn ok(content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            reason: "OK",
            headers: vec![("Content-Type".into(), content_type.into())],
            body: body.into(),
            delay_ms: 0,
        }
    }

    fn status_text(status: u16, reason: &'static str, body: &str) -> Self {
        Self {
            status,
            reason,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: body.as_bytes().to_vec(),
            delay_ms: 0,
        }
    }
}

struct StubRequest {
    method: String,
    path: String,
    #[allow(dead_code)]
    headers: BTreeMap<String, String>,
    body: String,
}

struct StubHttpServer {
    addr: SocketAddr,
    hits: Arc<AtomicUsize>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl StubHttpServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(&StubRequest, usize) -> StubResponse + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_c = Arc::clone(&hits);
        let stop_c = Arc::clone(&stop);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let hit_num = hits_c.fetch_add(1, Ordering::SeqCst) + 1;
                        let handler_c = Arc::clone(&handler);
                        // Spawn per-connection thread so a sleeping primary stub cannot
                        // block concurrent connections to other endpoints.
                        thread::spawn(move || {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                            let mut raw_buf = Vec::new();
                            let mut chunk = [0u8; 4096];
                            let mut header_end = None;
                            let mut content_len = 0usize;
                            loop {
                                match stream.read(&mut chunk) {
                                    Ok(0) => break,
                                    Ok(n) => {
                                        raw_buf.extend_from_slice(&chunk[..n]);
                                        if header_end.is_none() {
                                            if let Some(pos) =
                                                raw_buf.windows(4).position(|w| w == b"\r\n\r\n")
                                            {
                                                header_end = Some(pos + 4);
                                                let hdr_str =
                                                    String::from_utf8_lossy(&raw_buf[..pos]);
                                                for l in hdr_str.lines() {
                                                    if let Some((k, v)) = l.split_once(':') {
                                                        if k.trim().eq_ignore_ascii_case(
                                                            "content-length",
                                                        ) {
                                                            content_len =
                                                                v.trim().parse().unwrap_or(0);
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        if let Some(hend) = header_end {
                                            if raw_buf.len() >= hend + content_len {
                                                break;
                                            }
                                        }
                                    }
                                    Err(_) => break,
                                }
                            }
                            let Some(hend) = header_end else { return };
                            let hdr_str = String::from_utf8_lossy(&raw_buf[..hend - 4]);
                            let mut lines = hdr_str.lines();
                            let req_line = lines.next().unwrap_or("");
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("GET").to_string();
                            let path = parts.next().unwrap_or("/").to_string();
                            let mut headers = BTreeMap::new();
                            for l in lines {
                                if let Some((k, v)) = l.split_once(':') {
                                    headers.insert(
                                        k.trim().to_ascii_lowercase(),
                                        v.trim().to_string(),
                                    );
                                }
                            }
                            let body_slice =
                                &raw_buf[hend..(hend + content_len).min(raw_buf.len())];
                            let body = String::from_utf8_lossy(body_slice).into_owned();

                            let resp = handler_c(
                                &StubRequest {
                                    method,
                                    path,
                                    headers,
                                    body,
                                },
                                hit_num,
                            );
                            if resp.delay_ms > 0 {
                                thread::sleep(Duration::from_millis(resp.delay_ms));
                            }
                            let mut out = format!(
                                "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                                resp.status,
                                resp.reason,
                                resp.body.len()
                            );
                            for (k, v) in &resp.headers {
                                out.push_str(&format!("{}: {}\r\n", k, v));
                            }
                            out.push_str("\r\n");
                            let _ = stream.write_all(out.as_bytes());
                            let _ = stream.write_all(&resp.body);
                            let _ = stream.flush();
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for StubHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct MockDns {
    map: BTreeMap<String, Vec<IpAddr>>,
}

impl MockDns {
    fn new(entries: &[(&str, IpAddr)]) -> Self {
        let mut map = BTreeMap::new();
        for (h, ip) in entries {
            map.entry((*h).to_ascii_lowercase())
                .or_insert_with(Vec::new)
                .push(*ip);
        }
        Self { map }
    }
}

impl DnsResolver for MockDns {
    fn resolve_host(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        self.map
            .get(&key)
            .map(|ips| ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
            .ok_or_else(|| format!("NXDOMAIN {}", host))
    }
}

fn remap_to_stub(stub_addr: SocketAddr) -> DialRemap {
    Arc::new(move |_validated| vec![stub_addr])
}

fn init_git_worktree(root: &Path) {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(root)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    fs::write(root.join("hello.txt"), "initial\n").unwrap();
    run_git(&["init"]);
    run_git(&["config", "core.autocrlf", "false"]);
    run_git(&["config", "user.email", "test@vb-agent.invalid"]);
    run_git(&["config", "user.name", "vb-test"]);
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", "init"]);
}

fn git_status_short(root: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["status", "--short"])
        .output()
        .expect("git status");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn make_contract() -> TaskContract {
    TaskContract {
        task_id: "w2-test".into(),
        goal: "Test W2 web search, HTTP adapters, and fallback chains".into(),
        scope_paths: vec![".".into()],
        test_command: Vec::new(),
        verification: Some(VerificationPlan {
            steps: vec![VerificationStep {
                id: "noop".into(),
                command: vec!["git".into(), "status".into()],
                expect: "exit_0".into(),
                discriminating: false,
            }],
            baseline_capture: Vec::new(),
            all_must_pass: true,
            at_least_one_discriminating_improves: false,
        }),
        max_budget: Budget {
            max_steps: 12,
            max_wall_seconds: 60.0,
            max_tool_seconds: 60.0,
            max_output_tokens: 10_000,
        },
        base_ref: "HEAD".into(),
    }
}

fn build_runtime(tmp: &TempDir, wp: WebPolicy) -> (Engine, std::path::PathBuf, std::path::PathBuf) {
    let worktree = tmp.path().join("repo");
    fs::create_dir_all(&worktree).unwrap();
    init_git_worktree(&worktree);
    let side_dir = vb_agent::journal::side_dir_for_worktree(&worktree).unwrap();
    fs::create_dir_all(&side_dir).unwrap();
    let journal_path =
        vb_agent::journal::allocate_run_journal_path(&worktree, &side_dir).unwrap();

    let mut policy = default_policy();
    policy
        .allowed_commands
        .push(AllowedCommand::new("git", vec![vec!["status".into()]]));
    policy.web = Some(wp);

    let cfg = EngineConfig {
        model_id: "mock".into(),
        worktree: worktree.clone(),
        index_path: side_dir.join("index.tmp"),
        journal_path: journal_path.clone(),
        policy,
        scope_paths: vec![".".into()],
        loop_kind: LoopKind::React,
        plugin_dir: None,
        tool_plugins: vec![],
        context_budget_tokens: 32_768,
        context_policy: vb_agent::ContextPolicy::Truncate,
        generated_roots: vec![],
        candidate_overrides: vec![],
    };
    (Engine::new(cfg), worktree, journal_path)
}

fn find_tool_entry<'a>(journal_entries: &'a [Value], tool_id: &str) -> &'a Value {
    journal_entries
        .iter()
        .find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == tool_id)
        .unwrap_or_else(|| panic!("missing TOOL journal entry for {}", tool_id))
}

fn parse_tool_json(journal_entries: &[Value], tool_id: &str) -> Value {
    let entry = find_tool_entry(journal_entries, tool_id);
    let output = entry["payload"]["output"].as_str().expect("tool output str");
    let json_start = output.find('{').expect("JSON envelope in tool output");
    serde_json::from_str(&output[json_start..]).expect("valid JSON envelope")
}

// ===========================================================================
// 1. builtin:ddg_html stub parse, redirect unwrapping, & bot challenge detection
// ===========================================================================

#[test]
fn w2_ddg_html_stub_parse_unwrap_and_bot_challenge_detection() {
    // Unit verification of redirect unwrapping & ad skipping
    assert_eq!(
        unwrap_ddg_redirect_url(
            "//duckduckgo.com/l/?uddg=https%3A%2F%2Fdocs.rs%2Freqwest%2Flatest&rut=abc"
        )
        .as_deref(),
        Some("https://docs.rs/reqwest/latest")
    );
    assert_eq!(
        unwrap_ddg_redirect_url("https://duckduckgo.com/y.js?ad_provider=bing"),
        None
    );

    // Challenge HTML on HTTP 200 MUST emit typed RateLimited(challenge_detected=true), never empty ok
    let challenge_html = r#"<html><body><div class="anomaly-modal">Unfortunately, bots use DuckDuckGo too.</div></body></html>"#;
    let ch_err = parse_ddg_html_response(challenge_html, 5).unwrap_err();
    assert!(matches!(
        ch_err,
        BackendFailure::RateLimited {
            challenge_detected: true,
            ..
        }
    ));

    // Unrecognized HTTP 200 interstitial with zero organic hits MUST also fail (not clean 0 hits / ok)
    let unknown_empty = "<html><body><div>Please verify you are human</div></body></html>";
    assert!(matches!(
        parse_ddg_html_response(unknown_empty, 5),
        Err(BackendFailure::RateLimited {
            challenge_detected: true,
            ..
        })
    ));

    // Matched positive control: genuine explicit no-results page returns Ok(vec![])
    let genuine_empty = r#"<html><body><div class="no-results">No results.</div></body></html>"#;
    assert_eq!(parse_ddg_html_response(genuine_empty, 5).unwrap().len(), 0);

    // End-to-end Runtime test against stub DDG HTTP POST server
    let seen_post_body = Arc::new(std::sync::Mutex::new(String::new()));
    let seen_c = Arc::clone(&seen_post_body);
    let ddg_stub = StubHttpServer::start(move |req, hit| {
        assert_eq!(req.method, "POST");
        *seen_c.lock().unwrap() = req.body.clone();
        if hit == 1 {
            StubResponse::ok(
                "text/html",
                r#"<html><body>
                  <div class="result">
                    <a class="result__a" href="//duckduckgo.com/y.js?ad=1">Sponsored Ad</a>
                    <a class="result__snippet">Buy stuff</a>
                  </div>
                  <div class="result">
                    <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fdoc.rust-lang.org%2Fbook%2F&amp;rut=1">The <b>Rust</b> Book &amp; Guide</a>
                    <a class="result__snippet">Official Rust programming language guide &amp; examples.</a>
                  </div>
                  <div class="result">
                    <a class="result__a" href="https://docs.rs/reqwest">reqwest - Rust</a>
                    <div class="result__snippet">Higher level HTTP client for Rust.</div>
                  </div>
                </body></html>"#,
            )
        } else {
            // Second call simulates HTTP 202 DDG bot challenge
            StubResponse::status_text(202, "Accepted", "challenge")
        }
    });

    let tmp = TempDir::new().unwrap();
    let mut wp = WebPolicy::default();
    // Explicit single-backend DDG chain isolates DDG HTTP 202 challenge behavior offline.
    wp.search_chain = vec![BUILTIN_DDG_HTML_BACKEND.into()];
    let (mut engine, worktree, journal_path) = build_runtime(&tmp, wp);

    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("ddg.public.test", pub_ip)]));
    {
        let web = engine.web_mut().unwrap();
        web.install_test_hooks(dns, Some(remap_to_stub(ddg_stub.addr)), None);
        web.set_ddg_endpoint_for_test(format!("http://ddg.public.test:{}/html/", ddg_stub.port()));
    }

    let provider = MockProvider::new(vec![
        MockProvider::tool_call(
            "s1",
            "web_search",
            json!({"query": "rust reqwest", "limit": 5, "recency": "week"}),
        ),
        MockProvider::tool_call("s2", "web_search", json!({"query": "trigger challenge"})),
        MockProvider::text("done"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert_eq!(git_status_short(&worktree).trim(), "");

    let post_body = seen_post_body.lock().unwrap().clone();
    assert!(post_body.contains("q="));

    let entries: Vec<Value> = fs::read_to_string(&journal_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // Verify s1 parsed organic hits, unwrapped uddg=, skipped ad, registered ref_id,
    // and begins with the untrusted web_search framing header (F5).
    let s1_raw = find_tool_entry(&entries, "s1")["payload"]["output"]
        .as_str()
        .unwrap();
    assert!(
        s1_raw.starts_with("[UNTRUSTED web_search result]\n"),
        "web_search tool output must begin with [UNTRUSTED web_search result] header; got: {:?}",
        &s1_raw[..s1_raw.len().min(80)]
    );
    let s1 = parse_tool_json(&entries, "s1");
    assert_eq!(s1["served_by"], BUILTIN_DDG_HTML_BACKEND);
    assert!(s1["fallback_from"].is_null());
    let hits = s1["hits"].as_array().unwrap();
    assert_eq!(hits.len(), 2, "ad must be skipped, 2 organic hits returned");
    assert_eq!(hits[0]["url"], "https://doc.rust-lang.org/book/");
    assert_eq!(hits[0]["title"], "The Rust Book & Guide");
    assert!(hits[0]["ref_id"].as_str().unwrap().starts_with("web_"));
    assert_eq!(hits[1]["url"], "https://docs.rs/reqwest");

    // Verify s2 failed closed on HTTP 202 challenge with challenge_detected=true
    let s2_tool = entries
        .iter()
        .find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == "s2")
        .unwrap();
    assert_eq!(s2_tool["payload"]["ok"], false);
    let s2 = parse_tool_json(&entries, "s2");
    assert_eq!(s2["attempted"][0]["outcome"], "rate_limited");
    assert_eq!(s2["attempted"][0]["challenge_detected"], true);
}

// ===========================================================================
// 2. http:searxng JSON parse, score sort, & unresponsive_engines fallback
// ===========================================================================

#[test]
fn w2_searxng_json_parse_score_sort_and_unresponsive_engines_fallback() {
    // Unit verification of deterministic descending score sort & tie preservation
    let raw = json!({
        "results": [
            {"title": "Low", "url": "https://a.test/low", "content": "low", "score": 0.2},
            {"title": "TopA", "url": "https://a.test/top1", "content": "top1", "score": 0.95, "publishedDate": "2026-10-01"},
            {"title": "Mid", "url": "https://a.test/mid", "content": "mid", "score": 0.6},
            {"title": "TopB", "url": "https://a.test/top2", "content": "top2", "score": 0.95}
        ],
        "unresponsive_engines": []
    });
    let sorted = parse_searxng_json(&raw, 10).unwrap();
    let titles: Vec<&str> = sorted.iter().map(|h| h.title.as_str()).collect();
    assert_eq!(titles, vec!["TopA", "TopB", "Mid", "Low"]);
    assert_eq!(sorted[0].published_at.as_deref(), Some("2026-10-01"));

    // Stub SearXNG returns unresponsive engines on call 1, healthy sorted results on call 2
    let searxng = StubHttpServer::start(|_req, hit| {
        if hit == 1 {
            StubResponse::ok(
                "application/json",
                json!({
                    "results": [],
                    "unresponsive_engines": [["google", "timeout"], ["bing", "captcha"]]
                })
                .to_string(),
            )
        } else {
            StubResponse::ok(
                "application/json",
                json!({
                    "results": [
                        {"title": "Second", "url": "https://s.test/2", "content": "s2", "score": 1.0},
                        {"title": "First", "url": "https://s.test/1", "content": "s1", "score": 5.0}
                    ],
                    "unresponsive_engines": []
                })
                .to_string(),
            )
        }
    });
    let ddg_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "text/html",
            r#"<html><body><a class="result__a" href="https://fallback.test/doc">DDG Fallback Hit</a><a class="result__snippet">Served by DDG</a></body></html>"#,
        )
    });

    let tmp = TempDir::new().unwrap();
    let mut wp = WebPolicy::default();
    wp.search_chain = vec![HTTP_SEARXNG_BACKEND.into(), BUILTIN_DDG_HTML_BACKEND.into()];
    wp.adapters.searxng.url = Some(searxng.url());

    let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("ddg.public.test", pub_ip)]));
    {
        let web = engine.web_mut().unwrap();
        web.install_test_hooks(dns, Some(remap_to_stub(ddg_stub.addr)), None);
        web.set_ddg_endpoint_for_test(format!("http://ddg.public.test:{}/html/", ddg_stub.port()));
    }

    let provider = MockProvider::new(vec![
        MockProvider::tool_call("q1", "web_search", json!({"query": "unresponsive test"})),
        MockProvider::tool_call("q2", "web_search", json!({"query": "recovered searxng"})),
        MockProvider::text("done"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);

    let entries: Vec<Value> = fs::read_to_string(&journal_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // q1 fell back from http:searxng -> builtin:ddg_html on empty_with_unresponsive_engines
    let q1 = parse_tool_json(&entries, "q1");
    assert_eq!(q1["served_by"], BUILTIN_DDG_HTML_BACKEND);
    assert_eq!(q1["fallback_from"], HTTP_SEARXNG_BACKEND);
    assert_eq!(q1["hits"][0]["title"], "DDG Fallback Hit");
    assert!(q1["degraded_reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r.as_str().unwrap().contains("empty_with_unresponsive_engines")));

    // q2 non-stickily retried http:searxng first and sorted results by score!
    let q2 = parse_tool_json(&entries, "q2");
    assert_eq!(q2["served_by"], HTTP_SEARXNG_BACKEND);
    assert!(q2["fallback_from"].is_null());
    assert_eq!(q2["hits"][0]["title"], "First");
    assert_eq!(q2["hits"][1]["title"], "Second");
}

// ===========================================================================
// 3. Mixed search/extract backends in one run (SearXNG search + Firecrawl fetch
//    via ref_id)
// ===========================================================================

#[test]
fn w2_mixed_search_and_extract_backends_in_one_runtime_run() {
    let target_url = "http://docs.public.test/guide";
    let searxng = StubHttpServer::start(move |_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "results": [
                    {"title": "Guide Doc", "url": target_url, "content": "Architecture guide", "score": 9.0}
                ]
            })
            .to_string(),
        )
    });
    let firecrawl = StubHttpServer::start(move |req, _| {
        assert_eq!(req.method, "POST");
        assert!(req.path.ends_with("/v2/scrape"));
        StubResponse::ok(
            "application/json",
            json!({
                "success": true,
                "data": {
                    "markdown": "# Guide Doc\n\nExtracted via Firecrawl sidecar.",
                    "metadata": {
                        "title": "Guide Doc",
                        "url": target_url,
                        "statusCode": 200
                    }
                }
            })
            .to_string(),
        )
    });

    let tmp = TempDir::new().unwrap();
    let mut wp = WebPolicy::default();
    wp.search_chain = vec![HTTP_SEARXNG_BACKEND.into()];
    wp.extract_chain = vec![HTTP_FIRECRAWL_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()];
    wp.adapters.searxng.url = Some(searxng.url());
    wp.adapters.firecrawl.url = Some(firecrawl.url());
    wp.robots_txt = RobotsPolicy::Ignore;

    let (mut engine, worktree, journal_path) = build_runtime(&tmp, wp);
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("docs.public.test", pub_ip)]));
    engine.web_mut().unwrap().install_test_hooks(dns, None, None);

    let expected_ref = engine
        .web_mut()
        .unwrap()
        .citations()
        .ref_id_for_url(target_url);

    let provider = MockProvider::new(vec![
        MockProvider::tool_call("c1", "web_search", json!({"query": "guide doc"})),
        MockProvider::tool_call("c2", "web_fetch", json!({"url": expected_ref})),
        MockProvider::text("completed mixed search+extract"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);
    assert_eq!(git_status_short(&worktree).trim(), "");

    let entries: Vec<Value> = fs::read_to_string(&journal_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let c1_raw = find_tool_entry(&entries, "c1")["payload"]["output"]
        .as_str()
        .unwrap();
    assert!(
        c1_raw.starts_with("[UNTRUSTED web_search result]\n"),
        "web_search tool output must start with untrusted framing header"
    );
    let c1 = parse_tool_json(&entries, "c1");
    assert_eq!(c1["served_by"], HTTP_SEARXNG_BACKEND);
    assert_eq!(c1["hits"][0]["ref_id"], expected_ref);

    let c2_raw = find_tool_entry(&entries, "c2")["payload"]["output"]
        .as_str()
        .unwrap();
    assert!(
        c2_raw.starts_with("[UNTRUSTED web_fetch result]\n"),
        "web_fetch tool output must start with untrusted framing header"
    );
    let c2 = parse_tool_json(&entries, "c2");
    assert_eq!(c2["results"][0]["served_by"], HTTP_FIRECRAWL_BACKEND);
    assert!(c2["results"][0]["content"]
        .as_str()
        .unwrap()
        .contains("Extracted via Firecrawl sidecar"));
    assert_eq!(searxng.hits(), 1);
    assert_eq!(firecrawl.hits(), 1);
}

// ===========================================================================
// 4. Primary 429 & fair-share timeout failover + receipts + non-sticky retry
// ===========================================================================

#[test]
fn w2_primary_429_and_fair_share_timeout_failover_non_sticky() {
    // Part A: Search chain [http:searxng, http:firecrawl] -> 429 on call 1, recovers on call 2
    let searxng = StubHttpServer::start(|_req, hit| {
        if hit == 1 {
            StubResponse {
                status: 429,
                reason: "Too Many Requests",
                headers: vec![
                    ("Content-Type".into(), "text/plain".into()),
                    ("Retry-After".into(), "30".into()),
                ],
                body: b"rate limit exceeded".to_vec(),
                delay_ms: 0,
            }
        } else {
            StubResponse::ok(
                "application/json",
                json!({
                    "results": [{"title": "Primary Recovered", "url": "https://p.test/ok", "content": "back", "score": 2.0}]
                })
                .to_string(),
            )
        }
    });
    let firecrawl_search = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "success": true,
                "data": [{"title": "Secondary Served", "url": "https://sec.test/ok", "description": "from firecrawl"}]
            })
            .to_string(),
        )
    });

    // Part B: Extract chain [http:firecrawl, builtin:http] -> primary hangs past fair-share slice,
    // secondary builtin:http receives its fair-share budget and succeeds!
    let slow_firecrawl = StubHttpServer::start(|_req, _| StubResponse {
        status: 200,
        reason: "OK",
        headers: vec![("Content-Type".into(), "application/json".into())],
        body: b"{}".to_vec(),
        delay_ms: 2500,
    });
    let fast_origin = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "text/html",
            "<html><head><title>Native Fast</title></head><body><main><p>Served by native fallback within fair-share budget.</p></main></body></html>",
        )
    });

    let tmp = TempDir::new().unwrap();
    let mut wp = WebPolicy::default();
    wp.search_chain = vec![HTTP_SEARXNG_BACKEND.into(), HTTP_FIRECRAWL_BACKEND.into()];
    wp.extract_chain = vec![HTTP_CRAWL4AI_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()];
    wp.adapters.searxng.url = Some(searxng.url());
    wp.adapters.firecrawl.url = Some(firecrawl_search.url());
    wp.adapters.crawl4ai.url = Some(slow_firecrawl.url());
    wp.fetch_timeout_ms = 1400; // 700ms fair-share for slow primary, 700ms remaining for builtin:http
    wp.robots_txt = RobotsPolicy::Ignore;

    let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("fast.public.test", pub_ip)]));
    engine
        .web_mut()
        .unwrap()
        .install_test_hooks(dns, Some(remap_to_stub(fast_origin.addr)), None);

    let fast_url = format!("http://fast.public.test:{}/doc", fast_origin.port());
    let provider = MockProvider::new(vec![
        MockProvider::tool_call("s1", "web_search", json!({"query": "first call"})),
        MockProvider::tool_call("s2", "web_search", json!({"query": "second call non-sticky"})),
        MockProvider::tool_call("f1", "web_fetch", json!({"url": fast_url})),
        MockProvider::text("done"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);

    let entries: Vec<Value> = fs::read_to_string(&journal_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // s1: 429 on searxng -> firecrawl served with honest receipt & web_degraded event
    let s1 = parse_tool_json(&entries, "s1");
    assert_eq!(s1["served_by"], HTTP_FIRECRAWL_BACKEND);
    assert_eq!(s1["fallback_from"], HTTP_SEARXNG_BACKEND);
    assert_eq!(s1["degraded_reasons"], json!(["http:searxng:rate_limited"]));
    assert!(entries.iter().any(|e| {
        e["payload"]["event"] == "web_degraded"
            && e["payload"]["capability"] == "web_search"
            && e["payload"]["served_by"] == HTTP_FIRECRAWL_BACKEND
            && e["payload"]["fallback_from"] == HTTP_SEARXNG_BACKEND
    }));

    // s2: non-sticky -> retried primary http:searxng first and succeeded!
    let s2 = parse_tool_json(&entries, "s2");
    assert_eq!(s2["served_by"], HTTP_SEARXNG_BACKEND);
    assert!(s2["fallback_from"].is_null());
    assert_eq!(s2["degraded_reasons"], json!([]));
    assert_eq!(searxng.hits(), 2);
    assert_eq!(firecrawl_search.hits(), 1);

    // f1: slow primary timed out within its fair-share budget -> builtin:http served cleanly
    let f1 = parse_tool_json(&entries, "f1");
    assert_eq!(f1["results"][0]["served_by"], BUILTIN_HTTP_BACKEND);
    assert_eq!(f1["results"][0]["fallback_from"], HTTP_CRAWL4AI_BACKEND);
    assert_eq!(
        f1["results"][0]["degraded_reasons"],
        json!(["http:crawl4ai:timeout"])
    );
    assert!(f1["results"][0]["content"]
        .as_str()
        .unwrap()
        .contains("Served by native fallback within fair-share budget"));
    assert!(entries.iter().any(|e| {
        e["payload"]["event"] == "web_degraded"
            && e["payload"]["capability"] == "web_fetch"
            && e["payload"]["served_by"] == BUILTIN_HTTP_BACKEND
            && e["payload"]["fallback_from"] == HTTP_CRAWL4AI_BACKEND
    }));
}

// ===========================================================================
// 5. Exhausted chain fails closed — zero undeclared external/cloud egress
// ===========================================================================

#[test]
fn w2_exhausted_chain_fails_closed_with_zero_undeclared_egress() {
    let searxng = StubHttpServer::start(|_, _| StubResponse::status_text(503, "Service Unavailable", "down"));
    let ddg = StubHttpServer::start(|_, _| StubResponse::status_text(429, "Too Many Requests", "challenge"));
    // Unconfigured spy adapter (present in adapters config, NOT in search.chain!)
    let unconfigured_spy = StubHttpServer::start(|_, _| {
        StubResponse::ok("application/json", json!({"success": true, "data": []}).to_string())
    });

    let tmp = TempDir::new().unwrap();
    let mut wp = WebPolicy::default();
    wp.egress_mode = EgressMode::PublicInternet;
    wp.search_chain = vec![HTTP_SEARXNG_BACKEND.into(), BUILTIN_DDG_HTML_BACKEND.into()];
    wp.adapters.searxng.url = Some(searxng.url());
    wp.adapters.firecrawl.url = Some(unconfigured_spy.url());

    let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("ddg.public.test", pub_ip)]));
    {
        let web = engine.web_mut().unwrap();
        web.install_test_hooks(dns, Some(remap_to_stub(ddg.addr)), None);
        web.set_ddg_endpoint_for_test(format!("http://ddg.public.test:{}/html/", ddg.port()));
    }

    let provider = MockProvider::new(vec![
        MockProvider::tool_call("ex1", "web_search", json!({"query": "will exhaust"})),
        MockProvider::text("handled exhaustion"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);

    let entries: Vec<Value> = fs::read_to_string(&journal_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let tool = entries
        .iter()
        .find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == "ex1")
        .unwrap();
    assert_eq!(tool["payload"]["ok"], false);
    assert_eq!(tool["payload"]["policy"], "WEB_CHAIN_EXHAUSTED");

    let ex1 = parse_tool_json(&entries, "ex1");
    let err = ex1["error"].as_str().unwrap();
    assert!(err.contains("WEB_CHAIN_EXHAUSTED"));
    assert!(err.contains(HTTP_SEARXNG_BACKEND));
    assert!(err.contains(BUILTIN_DDG_HTML_BACKEND));
    assert_eq!(ex1["attempted"].as_array().unwrap().len(), 2);
    assert_eq!(
        unconfigured_spy.hits(),
        0,
        "undeclared backend must NEVER be contacted even under public_internet"
    );
}

// ===========================================================================
// 6. Origin-error non-failover (Firecrawl 404/403 does NOT fall back to builtin:http)
//    with matched positive control (Firecrawl 503 DOES fall back to builtin:http)
// ===========================================================================

#[test]
fn w2_origin_error_does_not_fail_over_with_matched_provider_failover_control() {
    let origin_stub = StubHttpServer::start(|_, _| {
        StubResponse::ok("text/plain", "native builtin:http served")
    });
    let firecrawl = StubHttpServer::start(|req, _| {
        if req.body.contains("/missing") {
            StubResponse::ok(
                "application/json",
                json!({
                    "success": false,
                    "is_origin_error": true,
                    "error": "Target returned 404 Not Found",
                    "data": {
                        "metadata": {
                            "url": "http://origin.public.test/missing",
                            "statusCode": 404
                        }
                    }
                })
                .to_string(),
            )
        } else if req.body.contains("/forbidden") {
            StubResponse::ok(
                "application/json",
                json!({
                    "success": false,
                    "data": {
                        "metadata": {
                            "url": "http://origin.public.test/forbidden",
                            "statusCode": 403
                        }
                    }
                })
                .to_string(),
            )
        } else {
            // Provider error (503) -> MUST fail over to builtin:http (matched positive control)
            StubResponse::status_text(503, "Service Unavailable", "firecrawl worker overloaded")
        }
    });

    let tmp = TempDir::new().unwrap();
    let mut wp = WebPolicy::default();
    wp.extract_chain = vec![HTTP_FIRECRAWL_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()];
    wp.adapters.firecrawl.url = Some(firecrawl.url());
    wp.robots_txt = RobotsPolicy::Ignore;

    let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("origin.public.test", pub_ip)]));
    engine
        .web_mut()
        .unwrap()
        .install_test_hooks(dns, Some(remap_to_stub(origin_stub.addr)), None);

    let url_404 = format!("http://origin.public.test:{}/missing", origin_stub.port());
    let url_403 = format!("http://origin.public.test:{}/forbidden", origin_stub.port());
    let url_503_fallback = format!("http://origin.public.test:{}/healthy", origin_stub.port());

    let provider = MockProvider::new(vec![
        MockProvider::tool_call("f404", "web_fetch", json!({"url": url_404})),
        MockProvider::tool_call("f403", "web_fetch", json!({"url": url_403})),
        MockProvider::tool_call("f503", "web_fetch", json!({"url": url_503_fallback})),
        MockProvider::text("done"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);

    let entries: Vec<Value> = fs::read_to_string(&journal_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // Negative control 1 & 2: 404 and 403 origin errors MUST NOT fall back to builtin:http
    let r404 = parse_tool_json(&entries, "f404");
    assert_eq!(r404["results"][0]["status"], 404);
    assert_eq!(r404["results"][0]["attempted"].as_array().unwrap().len(), 1);
    assert_eq!(
        r404["results"][0]["attempted"][0]["backend"],
        HTTP_FIRECRAWL_BACKEND
    );

    let r403 = parse_tool_json(&entries, "f403");
    assert_eq!(r403["results"][0]["status"], 403);
    assert_eq!(r403["results"][0]["attempted"].as_array().unwrap().len(), 1);

    // Matched positive control: provider 503 DID fall back to builtin:http (exactly 1 hit total!)
    let r503 = parse_tool_json(&entries, "f503");
    assert_eq!(r503["results"][0]["served_by"], BUILTIN_HTTP_BACKEND);
    assert_eq!(r503["results"][0]["fallback_from"], HTTP_FIRECRAWL_BACKEND);
    assert_eq!(r503["results"][0]["content"], "native builtin:http served");
    assert_eq!(
        origin_stub.hits(),
        1,
        "origin stub must only be hit by the 503 provider failover, NEVER by 404/403 origin errors"
    );
}

// ===========================================================================
// 7. Bad redirect (`final_url`) from external extractors (Firecrawl, Crawl4AI,
//    Jina) discards body & returns WEB_POLICY_DENIED / WEB_SSRF_BLOCKED
// ===========================================================================

#[test]
fn w2_external_extractor_bad_final_url_discards_body_and_blocks() {
    let builtin_spy = StubHttpServer::start(|_, _| StubResponse::ok("text/plain", "should not run"));
    let firecrawl = StubHttpServer::start(|req, _| {
        let reported_url = if req.body.contains("/to-imds") {
            "http://169.254.169.254/latest/meta-data"
        } else if req.body.contains("/to-denied") {
            "http://denied.public.test/secret"
        } else if req.body.contains("/to-unlisted") {
            "http://unlisted.public.test/secret"
        } else {
            "http://allowed.public.test/good"
        };
        let body = if reported_url.contains("allowed.public.test") {
            "SAFE_ALLOWED_BODY"
        } else {
            "LEAKED_INTERNAL_DATA_MUST_BE_DISCARDED"
        };
        StubResponse::ok(
            "application/json",
            json!({
                "success": true,
                "data": {
                    "markdown": body,
                    "metadata": {
                        "title": "Redirected",
                        "url": reported_url,
                        "statusCode": 200
                    }
                }
            })
            .to_string(),
        )
    });
    let jina = StubHttpServer::start(|req, _| {
        let reported = if req.path.contains("to-private") {
            "http://127.0.0.1:9000/internal"
        } else {
            "http://allowed.public.test/jina-ok"
        };
        let body = if reported.contains("allowed.public.test") {
            "SAFE_JINA_BODY"
        } else {
            "LEAKED_JINA_DATA_MUST_BE_DISCARDED"
        };
        StubResponse::ok(
            "application/json",
            json!({
                "data": {
                    "title": "Jina",
                    "url": reported,
                    "content": body
                }
            })
            .to_string(),
        )
    });

    let tmp = TempDir::new().unwrap();
    let mut wp = WebPolicy::default();
    wp.egress_mode = EgressMode::AllowlistOnly;
    wp.fetch_allow = vec![
        "allowed.public.test".into(),
        format!("127.0.0.1:{}", firecrawl.port()),
    ];
    wp.fetch_deny = vec!["denied.public.test".into()];
    wp.allow_private_urls = false;
    wp.extract_chain = vec![HTTP_FIRECRAWL_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()];
    wp.adapters.firecrawl.url = Some(firecrawl.url());
    wp.adapters.jina.url = Some(jina.url());

    let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[
        ("allowed.public.test", pub_ip),
        ("denied.public.test", pub_ip),
        ("unlisted.public.test", pub_ip),
    ]));
    engine
        .web_mut()
        .unwrap()
        .install_test_hooks(dns.clone(), Some(remap_to_stub(builtin_spy.addr)), None);

    let provider = MockProvider::new(vec![
        MockProvider::tool_call("b1", "web_fetch", json!({"url": "http://allowed.public.test/to-imds"})),
        MockProvider::tool_call("b2", "web_fetch", json!({"url": "http://allowed.public.test/to-denied"})),
        MockProvider::tool_call("b3", "web_fetch", json!({"url": "http://allowed.public.test/to-unlisted"})),
        MockProvider::tool_call("ok1", "web_fetch", json!({"url": "http://allowed.public.test/good"})),
        MockProvider::text("done"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);

    let journal_text = fs::read_to_string(&journal_path).unwrap();
    assert!(
        !journal_text.contains("LEAKED_INTERNAL_DATA_MUST_BE_DISCARDED"),
        "discarded body must never appear in tool output or journal"
    );
    assert_eq!(
        builtin_spy.hits(),
        0,
        "guard-blocked external final_url must NOT fall back to builtin:http"
    );

    let entries: Vec<Value> = journal_text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        entries
            .iter()
            .find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == "b1")
            .unwrap()["payload"]["policy"],
        "WEB_SSRF_BLOCKED"
    );
    assert_eq!(
        entries
            .iter()
            .find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == "b2")
            .unwrap()["payload"]["policy"],
        "WEB_POLICY_DENIED"
    );
    assert_eq!(
        entries
            .iter()
            .find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == "b3")
            .unwrap()["payload"]["policy"],
        "WEB_POLICY_DENIED"
    );
    let ok1 = parse_tool_json(&entries, "ok1");
    assert_eq!(ok1["results"][0]["content"], "SAFE_ALLOWED_BODY");

    // Also test `http:jina` discarding private-IP final_url vs allowing matched public final_url.
    let tmp2 = TempDir::new().unwrap();
    let mut wp2 = WebPolicy::default();
    wp2.egress_mode = EgressMode::AllowlistOnly;
    wp2.fetch_allow = vec![
        "allowed.public.test".into(),
        format!("127.0.0.1:{}", jina.port()),
    ];
    wp2.extract_chain = vec![HTTP_JINA_BACKEND.into()];
    wp2.adapters.jina.url = Some(jina.url());
    let (mut engine2, _, journal_path2) = build_runtime(&tmp2, wp2);
    engine2.web_mut().unwrap().install_test_hooks(dns, None, None);
    let p2 = MockProvider::new(vec![
        MockProvider::tool_call("j1", "web_fetch", json!({"url": "http://allowed.public.test/to-private"})),
        MockProvider::tool_call("j2", "web_fetch", json!({"url": "http://allowed.public.test/jina-ok"})),
        MockProvider::text("done"),
    ]);
    let rec2 = engine2.run(&make_contract(), &p2, &CancellationToken::new());
    assert_eq!(rec2.verdict, Verdict::Complete);
    let jt2 = fs::read_to_string(&journal_path2).unwrap();
    assert!(!jt2.contains("LEAKED_JINA_DATA_MUST_BE_DISCARDED"));
    assert!(jt2.contains("SAFE_JINA_BODY"));
}

// ===========================================================================
// 8. Config validation, explicit optional: true chains, deployment caps,
//    secret-free snapshot, query secret refusal, and real CLI exit-2 check
// ===========================================================================

#[test]
fn w2_config_validation_optional_chains_caps_and_cli_exit2() {
    let env_empty = |_: &str| -> Option<String> { None };
    let make_cf = |web: WebConfigInput| ConfigFile {
        version: Some(1),
        profile: Some("default".into()),
        profiles: Some(BTreeMap::from([(
            "default".into(),
            Profile {
                web: Some(web),
                ..Default::default()
            },
        )])),
    };

    // 1. Invalid selectors fail closed
    for bad in [
        // Unknown search backend
        WebConfigInput {
            enabled: Some(true),
            search: Some(WebSearchConfigInput {
                chain: Some(vec!["http:bogus".into()]),
                ..Default::default()
            }),
            ..Default::default()
        },
        // Wrong capability: http:searxng in extract.chain
        WebConfigInput {
            enabled: Some(true),
            extract: Some(WebExtractConfigInput {
                chain: Some(vec![HTTP_SEARXNG_BACKEND.into()]),
                ..Default::default()
            }),
            adapters: Some(WebAdaptersConfig {
                searxng: HttpAdapterConfig {
                    url: Some("http://127.0.0.1:8888".into()),
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        },
        // Empty search chain
        WebConfigInput {
            enabled: Some(true),
            search: Some(WebSearchConfigInput {
                chain: Some(vec![]),
                ..Default::default()
            }),
            ..Default::default()
        },
        // Duplicate backend in chain
        WebConfigInput {
            enabled: Some(true),
            search: Some(WebSearchConfigInput {
                chain: Some(vec![
                    BUILTIN_DDG_HTML_BACKEND.into(),
                    BUILTIN_DDG_HTML_BACKEND.into(),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        },
        // Sole configured backend missing required URL
        WebConfigInput {
            enabled: Some(true),
            search: Some(WebSearchConfigInput {
                chain: Some(vec![HTTP_SEARXNG_BACKEND.into()]),
                ..Default::default()
            }),
            ..Default::default()
        },
        // Multi-element chain with missing URL WITHOUT `optional: true`
        WebConfigInput {
            enabled: Some(true),
            search: Some(WebSearchConfigInput {
                chain: Some(vec![
                    HTTP_SEARXNG_BACKEND.into(),
                    BUILTIN_DDG_HTML_BACKEND.into(),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        },
        // Multi-element chain where ALL entries are optional & unconfigured -> 0 runnable -> fail closed
        WebConfigInput {
            enabled: Some(true),
            search: Some(WebSearchConfigInput {
                chain: Some(vec![
                    ChainEntryInput::Detailed {
                        backend: HTTP_SEARXNG_BACKEND.into(),
                        optional: true,
                    },
                    ChainEntryInput::Detailed {
                        backend: HTTP_FIRECRAWL_BACKEND.into(),
                        optional: true,
                    },
                ]),
                ..Default::default()
            }),
            ..Default::default()
        },
        // Adapter endpoint pointing to IMDS -> rejected fail closed
        WebConfigInput {
            enabled: Some(true),
            search: Some(WebSearchConfigInput {
                chain: Some(vec![HTTP_SEARXNG_BACKEND.into()]),
                ..Default::default()
            }),
            adapters: Some(WebAdaptersConfig {
                searxng: HttpAdapterConfig {
                    url: Some("http://169.254.169.254/".into()),
                    ..Default::default()
                },
                ..Default::default()
            }),
            ..Default::default()
        },
        // Invalid egress_mode
        WebConfigInput {
            enabled: Some(true),
            policy: Some(WebPolicyConfigInput {
                egress_mode: Some("invalid_mode".into()),
                ..Default::default()
            }),
            ..Default::default()
        },
    ] {
        assert!(
            matches!(
                config::resolve(&CliInput::default(), Some(&make_cf(bad)), env_empty),
                Err(ConfigError::InvalidValue { .. })
            ),
            "invalid web config must fail closed"
        );
    }

    // 2. Explicit `optional: true` in multi-element chain marks missing backend `unconfigured`
    //    while keeping configured fallback runnable, and records env key NAME only (never value).
    let cf_opt = make_cf(WebConfigInput {
        enabled: Some(true),
        search: Some(WebSearchConfigInput {
            chain: Some(vec![
                ChainEntryInput::Detailed {
                    backend: HTTP_SEARXNG_BACKEND.into(),
                    optional: true,
                },
                BUILTIN_DDG_HTML_BACKEND.into(),
            ]),
            max_queries: Some(2),
            max_results: Some(3),
            default_limit: Some(2),
            ..Default::default()
        }),
        extract: Some(WebExtractConfigInput {
            chain: Some(vec![HTTP_FIRECRAWL_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()]),
            ..Default::default()
        }),
        ..Default::default()
    });
    let resolved = config::resolve(&CliInput::default(), Some(&cf_opt), |k| match k {
        "FIRECRAWL_API_URL" => Some("http://127.0.0.1:3002".into()),
        "FIRECRAWL_API_KEY" => Some("fc-SUPER-SECRET-KEY-999999".into()),
        _ => None,
    })
    .unwrap();
    let wp = resolved.policy.web.as_ref().unwrap();
    assert_eq!(
        wp.search_chain_entries,
        vec![
            ResolvedChainEntry {
                backend: HTTP_SEARXNG_BACKEND.into(),
                optional: true,
                unconfigured: true,
            },
            ResolvedChainEntry {
                backend: BUILTIN_DDG_HTML_BACKEND.into(),
                optional: false,
                unconfigured: false,
            },
        ]
    );
    assert_eq!(wp.adapters.firecrawl.api_key_env.as_deref(), Some("FIRECRAWL_API_KEY"));
    let snap = Snapshot::from_resolved(&resolved, false, "mhash");
    let snap_json = snap.to_json();
    assert!(!snap_json.contains("fc-SUPER-SECRET-KEY-999999"));
    assert!(snap_json.contains("\"unconfigured\":true"));

    // 3. Deployment caps + optional unconfigured skip + query secret refusal in Runtime
    let ddg = StubHttpServer::start(|_, _| {
        StubResponse::ok(
            "text/html",
            r#"<html><body>
              <a class="result__a" href="https://r.test/1">R1</a><a class="result__snippet">S1</a>
              <a class="result__a" href="https://r.test/2">R2</a><a class="result__snippet">S2</a>
              <a class="result__a" href="https://r.test/3">R3</a><a class="result__snippet">S3</a>
              <a class="result__a" href="https://r.test/4">R4</a><a class="result__snippet">S4</a>
              <a class="result__a" href="https://r.test/5">R5</a><a class="result__snippet">S5</a>
            </body></html>"#,
        )
    });
    let tmp = TempDir::new().unwrap();
    let (mut engine, _, journal_path) = build_runtime(&tmp, wp.clone());
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("ddg.public.test", pub_ip)]));
    {
        let web = engine.web_mut().unwrap();
        web.install_test_hooks(dns, Some(remap_to_stub(ddg.addr)), None);
        web.set_ddg_endpoint_for_test(format!("http://ddg.public.test:{}/html/", ddg.port()));
    }

    let secret_q = "find ghp_SecretQueryNeverLeak1234567890";
    let provider = MockProvider::new(vec![
        // Exceeds deployment max_queries=2 -> rejected
        MockProvider::tool_call("cap_q", "web_search", json!({"queries": ["a", "b", "c"]})),
        // Requests limit=20 -> clamped to deployment max_results=3; skips unconfigured searxng -> ddg serves
        MockProvider::tool_call("cap_l", "web_search", json!({"query": "ok", "limit": 20})),
        // Secret in query -> refused before egress
        MockProvider::tool_call("sec_q", "web_search", json!({"query": secret_q})),
        MockProvider::text("done"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);

    let jtext = fs::read_to_string(&journal_path).unwrap();
    let entries: Vec<Value> = jtext
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let sec_ev = entries
        .iter()
        .find(|e| e["payload"]["event"] == "web_secret_blocked" && e["payload"]["tool"] == "web_search")
        .expect("web_secret_blocked event must be journaled for web_search");
    assert!(!sec_ev.to_string().contains("ghp_SecretQueryNeverLeak1234567890"));
    assert_eq!(
        entries
            .iter()
            .find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == "cap_q")
            .unwrap()["payload"]["ok"],
        false
    );
    let cap_l = parse_tool_json(&entries, "cap_l");
    assert_eq!(cap_l["served_by"], BUILTIN_DDG_HTML_BACKEND);
    assert_eq!(cap_l["hits"].as_array().unwrap().len(), 3, "model cannot exceed search_max_results=3");
    assert_eq!(cap_l["attempted"][0]["outcome"], "unconfigured_optional");
    let sec_tool = entries
        .iter()
        .find(|e| e["kind"] == "TOOL" && e["payload"]["id"] == "sec_q")
        .unwrap();
    assert_eq!(sec_tool["payload"]["policy"], "WEB_SECRET_IN_URL");
    assert!(!sec_tool["payload"]["output"]
        .as_str()
        .unwrap()
        .contains("ghp_SecretQueryNeverLeak1234567890"));
    assert_eq!(ddg.hits(), 1, "only cap_l should have hit DDG stub");

    // 4. Real CLI startup exit-2 verification for invalid web backend selector
    let cli_tmp = TempDir::new().unwrap();
    let bad_cfg_path = cli_tmp.path().join("bad-web.yaml");
    fs::write(
        &bad_cfg_path,
        "version: 1\nprofile: default\nprofiles:\n  default:\n    web:\n      enabled: true\n      search:\n        chain: [http:nonexistent]\n",
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_vb-agent"))
        .args([
            "demo",
            "--config",
            bad_cfg_path.to_str().unwrap(),
            "--no-session",
        ])
        .output()
        .expect("spawn vb-agent");
    assert_eq!(
        out.status.code(),
        Some(2),
        "invalid web selector must fail startup with exit 2; stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// ===========================================================================
// 9. F1 — Strict egress (`allowlist_only` & `fetch_deny`) constrains ALL
//    search backends (`builtin:ddg_html`, `http:searxng`, `http:firecrawl`,
//    `http:jina`) with zero outbound requests when disallowed + matched
//    positive controls.
// ===========================================================================

#[test]
fn w2_f1_strict_egress_constrains_all_search_backends() {
    let ddg_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "text/html",
            r#"<html><body><a class="result__a" href="https://docs.public.test/guide">DDG Hit</a><a class="result__snippet">Snippet</a></body></html>"#,
        )
    });
    let searxng_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "results": [{"title": "SearXNG Hit", "url": "https://docs.public.test/sx", "content": "sx", "score": 1.0}],
                "unresponsive_engines": []
            })
            .to_string(),
        )
    });
    let firecrawl_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "success": true,
                "data": [{"title": "FC Hit", "url": "https://docs.public.test/fc", "description": "fc"}]
            })
            .to_string(),
        )
    });
    let jina_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "data": [{"title": "Jina Hit", "url": "https://docs.public.test/jn", "description": "jn"}]
            })
            .to_string(),
        )
    });

    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("ddg.public.test", pub_ip)]));
    let ddg_ep = format!("http://ddg.public.test:{}/html/", ddg_stub.port());

    // Negative control A: `allowlist_only` without DDG host in `fetch_allow` blocks `builtin:ddg_html`
    // with zero outbound hits and emits `web_policy_denied`.
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.egress_mode = EgressMode::AllowlistOnly;
        wp.fetch_allow = vec!["docs.public.test".into()];
        wp.search_chain = vec![BUILTIN_DDG_HTML_BACKEND.into()];

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        {
            let web = engine.web_mut().unwrap();
            web.install_test_hooks(dns.clone(), Some(remap_to_stub(ddg_stub.addr)), None);
            web.set_ddg_endpoint_for_test(ddg_ep.clone());
        }
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("ddg_deny", "web_search", json!({"query": "rust docs"})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let tool = find_tool_entry(&entries, "ddg_deny");
        assert_eq!(tool["payload"]["ok"], false);
        assert_eq!(tool["payload"]["policy"], "WEB_POLICY_DENIED");
        assert_eq!(
            ddg_stub.hits(),
            0,
            "builtin:ddg_html must make ZERO outbound requests when disallowed by allowlist_only"
        );
        assert!(
            entries.iter().any(|e| {
                e["payload"]["event"] == "web_policy_denied"
                    && e["payload"]["tool"] == "web_search"
                    && e["payload"]["backend"] == BUILTIN_DDG_HTML_BACKEND
            }),
            "web_policy_denied event must be journaled for blocked search backend"
        );
    }

    // Negative control B: `allowlist_only` without adapter origins in `fetch_allow` blocks
    // `http:searxng`, `http:firecrawl`, and `http:jina` search adapters with zero outbound hits.
    for (backend, setup_url) in [
        (HTTP_SEARXNG_BACKEND, searxng_stub.url()),
        (HTTP_FIRECRAWL_BACKEND, firecrawl_stub.url()),
        (HTTP_JINA_BACKEND, jina_stub.url()),
    ] {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.egress_mode = EgressMode::AllowlistOnly;
        wp.fetch_allow = vec!["docs.public.test".into()];
        wp.search_chain = vec![backend.into()];
        match backend {
            HTTP_SEARXNG_BACKEND => wp.adapters.searxng.url = Some(setup_url),
            HTTP_FIRECRAWL_BACKEND => wp.adapters.firecrawl.url = Some(setup_url),
            HTTP_JINA_BACKEND => wp.adapters.jina.search_url = Some(setup_url),
            _ => unreachable!(),
        }
        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("ad_deny", "web_search", json!({"query": "rust docs"})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let tool = find_tool_entry(&entries, "ad_deny");
        assert_eq!(tool["payload"]["ok"], false, "backend {} must be denied", backend);
        assert_eq!(
            tool["payload"]["policy"], "WEB_POLICY_DENIED",
            "backend {} must report WEB_POLICY_DENIED",
            backend
        );
        assert!(
            entries.iter().any(|e| {
                e["payload"]["event"] == "web_policy_denied"
                    && e["payload"]["tool"] == "web_search"
                    && e["payload"]["backend"] == backend
            }),
            "web_policy_denied event must be journaled for {}",
            backend
        );
    }
    assert_eq!(searxng_stub.hits(), 0, "searxng must receive 0 hits under allowlist_only");
    assert_eq!(firecrawl_stub.hits(), 0, "firecrawl must receive 0 hits under allowlist_only");
    assert_eq!(jina_stub.hits(), 0, "jina must receive 0 hits under allowlist_only");

    // Negative control C: `fetch_deny` under `public_internet` also blocks `builtin:ddg_html`.
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.egress_mode = EgressMode::PublicInternet;
        wp.fetch_deny = vec!["ddg.public.test".into()];
        wp.search_chain = vec![BUILTIN_DDG_HTML_BACKEND.into()];

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        {
            let web = engine.web_mut().unwrap();
            web.install_test_hooks(dns.clone(), Some(remap_to_stub(ddg_stub.addr)), None);
            web.set_ddg_endpoint_for_test(ddg_ep.clone());
        }
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("ddg_fdeny", "web_search", json!({"query": "blocked by deny"})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let tool = find_tool_entry(&entries, "ddg_fdeny");
        assert_eq!(tool["payload"]["ok"], false);
        assert_eq!(tool["payload"]["policy"], "WEB_POLICY_DENIED");
        assert_eq!(ddg_stub.hits(), 0, "fetch_deny must prevent outbound DDG request");
    }

    // Matched positive controls D: explicitly allowlisting the search endpoint under `allowlist_only`
    // permits both `builtin:ddg_html` and `http:searxng`.
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.egress_mode = EgressMode::AllowlistOnly;
        wp.fetch_allow = vec![
            format!("ddg.public.test:{}", ddg_stub.port()),
            format!("127.0.0.1:{}", searxng_stub.port()),
        ];
        wp.search_chain = vec![HTTP_SEARXNG_BACKEND.into()];
        wp.adapters.searxng.url = Some(searxng_stub.url());

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("sx_ok", "web_search", json!({"query": "allowed searxng"})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);
        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let sx_ok = parse_tool_json(&entries, "sx_ok");
        assert_eq!(sx_ok["served_by"], HTTP_SEARXNG_BACKEND);
        assert_eq!(sx_ok["hits"].as_array().unwrap().len(), 1);
        assert_eq!(searxng_stub.hits(), 1);
    }
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.egress_mode = EgressMode::AllowlistOnly;
        wp.fetch_allow = vec![format!("ddg.public.test:{}", ddg_stub.port())];
        wp.search_chain = vec![BUILTIN_DDG_HTML_BACKEND.into()];

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        {
            let web = engine.web_mut().unwrap();
            web.install_test_hooks(dns.clone(), Some(remap_to_stub(ddg_stub.addr)), None);
            web.set_ddg_endpoint_for_test(ddg_ep.clone());
        }
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("ddg_ok", "web_search", json!({"query": "allowed ddg"})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);
        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ddg_ok = parse_tool_json(&entries, "ddg_ok");
        assert_eq!(ddg_ok["served_by"], BUILTIN_DDG_HTML_BACKEND);
        assert_eq!(ddg_ok["hits"].as_array().unwrap().len(), 1);
        assert_eq!(ddg_stub.hits(), 1);
    }

    // Matched positive control E: default `public_internet` DDG path still works unchanged.
    {
        let tmp = TempDir::new().unwrap();
        let wp = WebPolicy::default();
        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        {
            let web = engine.web_mut().unwrap();
            web.install_test_hooks(dns, Some(remap_to_stub(ddg_stub.addr)), None);
            web.set_ddg_endpoint_for_test(ddg_ep);
        }
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("ddg_pub", "web_search", json!({"query": "public internet"})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);
        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ddg_pub = parse_tool_json(&entries, "ddg_pub");
        assert_eq!(ddg_pub["served_by"], BUILTIN_DDG_HTML_BACKEND);
        assert_eq!(ddg_stub.hits(), 2);
    }
}

// ===========================================================================
// 10. F2 — Empty external extraction fails over cleanly (never reported as
//     `extraction_status: "ok"`), while genuinely empty origin document via
//     `builtin:http` stays a clean typed result with zero spurious failover.
// ===========================================================================

#[test]
fn w2_f2_empty_external_extraction_fails_over_while_empty_origin_stays_ok() {
    let origin_stub = StubHttpServer::start(|req, _| {
        if req.path.contains("/genuine-empty") {
            StubResponse::ok("text/plain", "")
        } else {
            StubResponse::ok(
                "text/html",
                "<html><head><title>Origin Fallback</title></head><body><main><p>Recovered content from builtin:http.</p></main></body></html>",
            )
        }
    });
    let firecrawl_stub = StubHttpServer::start(|req, _| {
        let md = if req.body.contains("/non-empty") {
            "# Non-Empty\n\nValid Firecrawl markdown."
        } else {
            "   \n\t  "
        };
        let url_in_req = if req.body.contains("/non-empty") {
            "http://docs.public.test/non-empty"
        } else if req.body.contains("/empty-sole") {
            "http://docs.public.test/empty-sole"
        } else {
            "http://docs.public.test/empty-fc"
        };
        StubResponse::ok(
            "application/json",
            json!({
                "success": true,
                "data": {
                    "markdown": md,
                    "metadata": {
                        "title": "Page",
                        "url": url_in_req,
                        "statusCode": 200
                    }
                }
            })
            .to_string(),
        )
    });
    let crawl4ai_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "results": [{
                    "url": "http://docs.public.test/empty-c4",
                    "status_code": 200,
                    "markdown": { "fit_markdown": "  \n " }
                }]
            })
            .to_string(),
        )
    });

    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("docs.public.test", pub_ip)]));

    // Part A: `[http:firecrawl, builtin:http]` — non-empty stops chain, whitespace-empty fails over
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.extract_chain = vec![HTTP_FIRECRAWL_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()];
        wp.adapters.firecrawl.url = Some(firecrawl_stub.url());
        wp.robots_txt = RobotsPolicy::Ignore;

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        engine
            .web_mut()
            .unwrap()
            .install_test_hooks(dns.clone(), Some(remap_to_stub(origin_stub.addr)), None);

        let url_ok = format!("http://docs.public.test:{}/non-empty", origin_stub.port());
        let url_empty = format!("http://docs.public.test:{}/empty-fc", origin_stub.port());
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("fc_ok", "web_fetch", json!({"url": url_ok})),
            MockProvider::tool_call("fc_empty", "web_fetch", json!({"url": url_empty})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        // Matched positive control: non-empty firecrawl terminates chain
        let r_ok = parse_tool_json(&entries, "fc_ok");
        assert_eq!(r_ok["results"][0]["served_by"], HTTP_FIRECRAWL_BACKEND);
        assert_eq!(r_ok["results"][0]["extraction_status"], "ok");
        assert!(r_ok["results"][0]["fallback_from"].is_null());

        // Whitespace-empty firecrawl advances chain to builtin:http with provenance
        let r_emp = parse_tool_json(&entries, "fc_empty");
        assert_eq!(r_emp["results"][0]["served_by"], BUILTIN_HTTP_BACKEND);
        assert_eq!(r_emp["results"][0]["fallback_from"], HTTP_FIRECRAWL_BACKEND);
        assert_eq!(r_emp["results"][0]["extraction_status"], "ok");
        assert_eq!(r_emp["results"][0]["attempted"][0]["outcome"], "empty_extraction");
        assert!(r_emp["results"][0]["degraded_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "http:firecrawl:empty_extraction"));
        assert!(r_emp["results"][0]["content"]
            .as_str()
            .unwrap()
            .contains("Recovered content from builtin:http"));
        assert_eq!(origin_stub.hits(), 1, "origin should only be hit by failover, not non-empty");
    }

    // Part B: Sole external backend returning empty extraction must NOT report `extraction_status: "ok"`
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.extract_chain = vec![HTTP_FIRECRAWL_BACKEND.into()];
        wp.adapters.firecrawl.url = Some(firecrawl_stub.url());

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        engine.web_mut().unwrap().install_test_hooks(dns.clone(), None, None);

        let provider = MockProvider::new(vec![
            MockProvider::tool_call(
                "fc_sole",
                "web_fetch",
                json!({"url": "http://docs.public.test/empty-sole"}),
            ),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let tool = find_tool_entry(&entries, "fc_sole");
        assert_eq!(tool["payload"]["ok"], false, "sole empty extraction must not succeed");
        let parsed = parse_tool_json(&entries, "fc_sole");
        assert_eq!(
            parsed["results"][0]["extraction_status"], "empty_extraction",
            "empty external extraction must report typed empty_extraction status, never ok"
        );
        assert_eq!(parsed["results"][0]["attempted"][0]["outcome"], "empty_extraction");
    }

    // Part C: `http:crawl4ai` whitespace-empty extraction also fails over to `builtin:http`
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.extract_chain = vec![HTTP_CRAWL4AI_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()];
        wp.adapters.crawl4ai.url = Some(crawl4ai_stub.url());
        wp.robots_txt = RobotsPolicy::Ignore;

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        engine
            .web_mut()
            .unwrap()
            .install_test_hooks(dns.clone(), Some(remap_to_stub(origin_stub.addr)), None);

        let url_c4 = format!("http://docs.public.test:{}/empty-c4", origin_stub.port());
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("c4_empty", "web_fetch", json!({"url": url_c4})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let r_c4 = parse_tool_json(&entries, "c4_empty");
        assert_eq!(r_c4["results"][0]["served_by"], BUILTIN_HTTP_BACKEND);
        assert_eq!(r_c4["results"][0]["fallback_from"], HTTP_CRAWL4AI_BACKEND);
        assert_eq!(r_c4["results"][0]["attempted"][0]["outcome"], "empty_extraction");
    }

    // Part D: Matched genuine-empty origin control — `[builtin:http, http:firecrawl]` fetching
    // a legitimately empty origin document (`HTTP 200 text/plain ""`) stays clean typed ok with
    // ZERO spurious failover to firecrawl.
    {
        let fc_hits_before = firecrawl_stub.hits();
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.extract_chain = vec![BUILTIN_HTTP_BACKEND.into(), HTTP_FIRECRAWL_BACKEND.into()];
        wp.adapters.firecrawl.url = Some(firecrawl_stub.url());
        wp.robots_txt = RobotsPolicy::Ignore;

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        engine
            .web_mut()
            .unwrap()
            .install_test_hooks(dns, Some(remap_to_stub(origin_stub.addr)), None);

        let url_empty_origin = format!(
            "http://docs.public.test:{}/genuine-empty",
            origin_stub.port()
        );
        let provider = MockProvider::new(vec![
            MockProvider::tool_call("gen_empty", "web_fetch", json!({"url": url_empty_origin})),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let tool = find_tool_entry(&entries, "gen_empty");
        assert_eq!(tool["payload"]["ok"], true);
        let parsed = parse_tool_json(&entries, "gen_empty");
        assert_eq!(parsed["results"][0]["served_by"], BUILTIN_HTTP_BACKEND);
        assert_eq!(parsed["results"][0]["extraction_status"], "ok");
        assert_eq!(parsed["results"][0]["content"], "");
        assert!(parsed["results"][0]["fallback_from"].is_null());
        assert_eq!(
            firecrawl_stub.hits(),
            fc_hits_before,
            "legitimately empty origin body must NOT trigger spurious failover"
        );
    }
}

// ===========================================================================
// 11. F3 — Malformed SearXNG response (`200 {}`) fails over as
//     `provider_unavailable`, while well-formed `{"results": [], "unresponsive_engines": []}`
//     stays a clean empty success without fallback.
// ===========================================================================

#[test]
fn w2_f3_searxng_malformed_empty_object_fails_over_while_genuine_no_results_stays_ok() {
    // Unit check: missing `results` array fails with ProviderUnavailable; explicit empty array succeeds.
    assert!(matches!(
        parse_searxng_json(&json!({}), 5),
        Err(BackendFailure::ProviderUnavailable(_))
    ));
    assert!(matches!(
        parse_searxng_json(&json!({"results": "not-an-array"}), 5),
        Err(BackendFailure::ProviderUnavailable(_))
    ));
    assert_eq!(
        parse_searxng_json(&json!({"results": [], "unresponsive_engines": []}), 5)
            .unwrap()
            .len(),
        0
    );

    let searxng = StubHttpServer::start(|req, _| {
        if req.path.contains("genuine_empty") {
            StubResponse::ok(
                "application/json",
                json!({"results": [], "unresponsive_engines": []}).to_string(),
            )
        } else if req.path.contains("malformed_obj") {
            StubResponse::ok("application/json", "{}".to_string())
        } else {
            StubResponse::ok(
                "application/json",
                json!({
                    "results": [
                        {"title": "Low", "url": "https://s.test/low", "content": "l", "score": 0.5},
                        {"title": "High", "url": "https://s.test/high", "content": "h", "score": 4.2}
                    ],
                    "unresponsive_engines": []
                })
                .to_string(),
            )
        }
    });
    let ddg_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "text/html",
            r#"<html><body><a class="result__a" href="https://fallback.test/recovered">DDG Recovered Hit</a><a class="result__snippet">Fallback worked</a></body></html>"#,
        )
    });

    let tmp = TempDir::new().unwrap();
    let mut wp = WebPolicy::default();
    wp.search_chain = vec![HTTP_SEARXNG_BACKEND.into(), BUILTIN_DDG_HTML_BACKEND.into()];
    wp.adapters.searxng.url = Some(searxng.url());

    let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("ddg.public.test", pub_ip)]));
    {
        let web = engine.web_mut().unwrap();
        web.install_test_hooks(dns, Some(remap_to_stub(ddg_stub.addr)), None);
        web.set_ddg_endpoint_for_test(format!("http://ddg.public.test:{}/html/", ddg_stub.port()));
    }

    let provider = MockProvider::new(vec![
        MockProvider::tool_call("sx_zero", "web_search", json!({"query": "genuine_empty"})),
        MockProvider::tool_call("sx_bad", "web_search", json!({"query": "malformed_obj"})),
        MockProvider::tool_call("sx_ok", "web_search", json!({"query": "ranked_hits"})),
        MockProvider::text("done"),
    ]);
    let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
    assert_eq!(receipt.verdict, Verdict::Complete);

    let entries: Vec<Value> = fs::read_to_string(&journal_path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    // Well-formed empty result: clean typed ok, zero hits, NO fallback
    let zero = parse_tool_json(&entries, "sx_zero");
    assert_eq!(zero["served_by"], HTTP_SEARXNG_BACKEND);
    assert!(zero["fallback_from"].is_null());
    assert_eq!(zero["hits"].as_array().unwrap().len(), 0);

    // Malformed `200 {}`: typed `provider_unavailable`, advances chain to DDG
    let bad = parse_tool_json(&entries, "sx_bad");
    assert_eq!(bad["served_by"], BUILTIN_DDG_HTML_BACKEND);
    assert_eq!(bad["fallback_from"], HTTP_SEARXNG_BACKEND);
    assert_eq!(bad["attempted"][0]["outcome"], "provider_unavailable");
    assert_eq!(
        bad["degraded_reasons"],
        json!(["http:searxng:provider_unavailable"])
    );
    assert_eq!(bad["hits"][0]["title"], "DDG Recovered Hit");
    assert_eq!(ddg_stub.hits(), 1, "only malformed response should trigger DDG fallback");

    // Matched ranked results control still sorts descending by score
    let ranked = parse_tool_json(&entries, "sx_ok");
    assert_eq!(ranked["served_by"], HTTP_SEARXNG_BACKEND);
    assert_eq!(ranked["hits"][0]["title"], "High");
    assert_eq!(ranked["hits"][1]["title"], "Low");
}

// ===========================================================================
// 12. F4 — Jina plain-markdown `final_url_verification`: rejected fail-closed
//     under strict policy (`allowlist_only` or non-empty `fetch_deny`) with
//     zero body exposure; accepted with explicit `unverifiable` marker under
//     non-strict `public_internet`.
// ===========================================================================

#[test]
fn w2_f4_jina_plain_markdown_final_url_verification_strict_vs_non_strict() {
    let builtin_spy = StubHttpServer::start(|_, _| StubResponse::ok("text/plain", "should not run"));
    let jina_stub = StubHttpServer::start(|req, _| {
        if req.path.contains("/json-ok") {
            StubResponse::ok(
                "application/json",
                json!({
                    "data": {
                        "title": "Verified Jina JSON",
                        "url": "http://allowed.public.test/json-ok",
                        "content": "VERIFIED_JINA_JSON_BODY"
                    }
                })
                .to_string(),
            )
        } else if req.path.contains("/plain-strict") {
            StubResponse::ok(
                "text/markdown",
                "# Unverified Strict\nSECRET_UNVERIFIED_STRICT_JINA_BODY",
            )
        } else if req.path.contains("/plain-deny") {
            StubResponse::ok(
                "text/markdown",
                "# Unverified Deny\nSECRET_UNVERIFIED_DENY_JINA_BODY",
            )
        } else {
            StubResponse::ok(
                "text/markdown",
                "# Open Markdown\nNON_STRICT_PLAIN_JINA_BODY",
            )
        }
    });

    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[("allowed.public.test", pub_ip)]));

    // Case A: Strict `allowlist_only` -> JSON verified succeeds; plain markdown is rejected with
    // WEB_POLICY_DENIED, zero body exposure, `final_url_verification: "unverifiable"`, no fallback.
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.egress_mode = EgressMode::AllowlistOnly;
        wp.fetch_allow = vec![
            "allowed.public.test".into(),
            format!("127.0.0.1:{}", jina_stub.port()),
        ];
        wp.extract_chain = vec![HTTP_JINA_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()];
        wp.adapters.jina.url = Some(jina_stub.url());

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        engine.web_mut().unwrap().install_test_hooks(
            dns.clone(),
            Some(remap_to_stub(builtin_spy.addr)),
            None,
        );

        let provider = MockProvider::new(vec![
            MockProvider::tool_call(
                "j_json",
                "web_fetch",
                json!({"url": "http://allowed.public.test/json-ok"}),
            ),
            MockProvider::tool_call(
                "j_plain",
                "web_fetch",
                json!({"url": "http://allowed.public.test/plain-strict"}),
            ),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let jtext = fs::read_to_string(&journal_path).unwrap();
        assert!(
            !jtext.contains("SECRET_UNVERIFIED_STRICT_JINA_BODY"),
            "rejected plain-markdown body must NEVER appear in tool output or journal"
        );
        let entries: Vec<Value> = jtext
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        // Matched positive control: JSON response with verified `final_url`
        let j_json = parse_tool_json(&entries, "j_json");
        assert_eq!(j_json["results"][0]["content"], "VERIFIED_JINA_JSON_BODY");
        assert_eq!(j_json["results"][0]["final_url_verification"], "verified");

        // Negative control: plain-markdown under `allowlist_only` rejected fail-closed
        let j_plain_tool = find_tool_entry(&entries, "j_plain");
        assert_eq!(j_plain_tool["payload"]["ok"], false);
        assert_eq!(j_plain_tool["payload"]["policy"], "WEB_POLICY_DENIED");
        let j_plain = parse_tool_json(&entries, "j_plain");
        assert_eq!(j_plain["results"][0]["final_url_verification"], "unverifiable");
        assert!(entries.iter().any(|e| {
            e["payload"]["event"] == "web_policy_denied"
                && e["payload"]["backend"] == HTTP_JINA_BACKEND
                && e["payload"]["final_url_verification"] == "unverifiable"
        }));
        assert_eq!(
            builtin_spy.hits(),
            0,
            "strict final_url_verification denial must NOT fall back to builtin:http"
        );
    }

    // Case B: `public_internet` with non-empty `fetch_deny` also requires post-redirect
    // verification and rejects plain-markdown fail-closed.
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.egress_mode = EgressMode::PublicInternet;
        wp.fetch_deny = vec!["denied.public.test".into()];
        wp.extract_chain = vec![HTTP_JINA_BACKEND.into(), BUILTIN_HTTP_BACKEND.into()];
        wp.adapters.jina.url = Some(jina_stub.url());

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        engine.web_mut().unwrap().install_test_hooks(
            dns.clone(),
            Some(remap_to_stub(builtin_spy.addr)),
            None,
        );

        let provider = MockProvider::new(vec![
            MockProvider::tool_call(
                "j_deny",
                "web_fetch",
                json!({"url": "http://allowed.public.test/plain-deny"}),
            ),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let jtext = fs::read_to_string(&journal_path).unwrap();
        assert!(!jtext.contains("SECRET_UNVERIFIED_DENY_JINA_BODY"));
        let entries: Vec<Value> = jtext
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let j_deny_tool = find_tool_entry(&entries, "j_deny");
        assert_eq!(j_deny_tool["payload"]["ok"], false);
        assert_eq!(j_deny_tool["payload"]["policy"], "WEB_POLICY_DENIED");
        assert_eq!(builtin_spy.hits(), 0);
    }

    // Case C: Non-strict `public_internet` (empty `fetch_deny`) accepts plain-markdown WITH
    // explicit `final_url_verification: "unverifiable"` in result + journal & degraded_reasons.
    {
        let tmp = TempDir::new().unwrap();
        let mut wp = WebPolicy::default();
        wp.egress_mode = EgressMode::PublicInternet;
        wp.fetch_deny = vec![];
        wp.extract_chain = vec![HTTP_JINA_BACKEND.into()];
        wp.adapters.jina.url = Some(jina_stub.url());

        let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
        engine.web_mut().unwrap().install_test_hooks(dns, None, None);

        let provider = MockProvider::new(vec![
            MockProvider::tool_call(
                "j_open",
                "web_fetch",
                json!({"url": "http://allowed.public.test/plain-open"}),
            ),
            MockProvider::text("done"),
        ]);
        let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
        assert_eq!(receipt.verdict, Verdict::Complete);

        let entries: Vec<Value> = fs::read_to_string(&journal_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let j_open_tool = find_tool_entry(&entries, "j_open");
        assert_eq!(j_open_tool["payload"]["ok"], true);
        let j_open = parse_tool_json(&entries, "j_open");
        assert_eq!(j_open["results"][0]["final_url_verification"], "unverifiable");
        assert!(j_open["results"][0]["content"]
            .as_str()
            .unwrap()
            .contains("NON_STRICT_PLAIN_JINA_BODY"));
        assert!(j_open["results"][0]["degraded_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "final_url_unverifiable"));
        assert!(entries.iter().any(|e| {
            e["payload"]["event"] == "web_fetch_call"
                && e["payload"]["served_by"] == HTTP_JINA_BACKEND
                && e["payload"]["final_url_verification"] == "unverifiable"
        }));
    }
}

// ===========================================================================
// 13. Extraction adapter service endpoints (`http:firecrawl`, `http:crawl4ai`,
//     `http:jina`) obey `WebPolicy` allow/deny rules BEFORE any request is
//     sent, in addition to target URL validation (matched positive & negative
//     controls at the production `Engine::run` -> `web_fetch` dispatch boundary).
// ===========================================================================

#[test]
fn w2_extract_adapter_endpoints_obey_web_policy_allow_and_deny() {
    let builtin_spy =
        StubHttpServer::start(|_, _| StubResponse::ok("text/plain", "should not run"));
    let firecrawl_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "success": true,
                "data": {
                    "markdown": "FC_ENDPOINT_ALLOWED",
                    "metadata": {
                        "title": "Firecrawl Page",
                        "url": "http://allowed.public.test/page",
                        "statusCode": 200
                    }
                }
            })
            .to_string(),
        )
    });
    let crawl4ai_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "results": [{
                    "url": "http://allowed.public.test/page",
                    "status_code": 200,
                    "markdown": "C4_ENDPOINT_ALLOWED",
                    "metadata": { "title": "Crawl4AI Page" }
                }]
            })
            .to_string(),
        )
    });
    let jina_stub = StubHttpServer::start(|_req, _| {
        StubResponse::ok(
            "application/json",
            json!({
                "data": {
                    "title": "Jina Page",
                    "url": "http://allowed.public.test/page",
                    "content": "JINA_ENDPOINT_ALLOWED"
                }
            })
            .to_string(),
        )
    });

    let pub_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let dns = Arc::new(MockDns::new(&[
        ("allowed.public.test", pub_ip),
        ("unlisted.public.test", pub_ip),
    ]));

    let adapters: [(&str, &StubHttpServer, &str); 3] = [
        (
            HTTP_FIRECRAWL_BACKEND,
            &firecrawl_stub,
            "FC_ENDPOINT_ALLOWED",
        ),
        (HTTP_CRAWL4AI_BACKEND, &crawl4ai_stub, "C4_ENDPOINT_ALLOWED"),
        (HTTP_JINA_BACKEND, &jina_stub, "JINA_ENDPOINT_ALLOWED"),
    ];

    let configure_adapter = |wp: &mut WebPolicy, backend: &str, url: String| match backend {
        HTTP_FIRECRAWL_BACKEND => wp.adapters.firecrawl.url = Some(url),
        HTTP_CRAWL4AI_BACKEND => wp.adapters.crawl4ai.url = Some(url),
        HTTP_JINA_BACKEND => wp.adapters.jina.url = Some(url),
        _ => unreachable!(),
    };

    for (backend, stub, expected_body) in adapters {
        // Negative control A: `allowlist_only` admits target URL (`allowed.public.test`)
        // but does NOT admit adapter endpoint `127.0.0.1:<port>` -> rejected before dispatch,
        // stub observes ZERO hits, and chain does NOT fall back to `builtin:http`.
        {
            let tmp = TempDir::new().unwrap();
            let mut wp = WebPolicy::default();
            wp.egress_mode = EgressMode::AllowlistOnly;
            wp.fetch_allow = vec!["allowed.public.test".into()];
            wp.extract_chain = vec![backend.into(), BUILTIN_HTTP_BACKEND.into()];
            configure_adapter(&mut wp, backend, stub.url());

            let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
            engine.web_mut().unwrap().install_test_hooks(
                dns.clone(),
                Some(remap_to_stub(builtin_spy.addr)),
                None,
            );
            let provider = MockProvider::new(vec![
                MockProvider::tool_call(
                    "allow_deny",
                    "web_fetch",
                    json!({"url": "http://allowed.public.test/page"}),
                ),
                MockProvider::text("done"),
            ]);
            let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
            assert_eq!(receipt.verdict, Verdict::Complete);

            let entries: Vec<Value> = fs::read_to_string(&journal_path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let tool = find_tool_entry(&entries, "allow_deny");
            assert_eq!(
                tool["payload"]["ok"], false,
                "{} must fail when endpoint is absent from fetch_allow",
                backend
            );
            assert_eq!(
                tool["payload"]["policy"], "WEB_POLICY_DENIED",
                "{} must report WEB_POLICY_DENIED when endpoint is not in fetch_allow",
                backend
            );
            assert!(
                entries.iter().any(|e| {
                    e["payload"]["event"] == "web_policy_denied"
                        && e["payload"]["backend"] == backend
                }),
                "web_policy_denied event must be journaled for denied {} endpoint",
                backend
            );
            assert_eq!(
                stub.hits(),
                0,
                "{} stub must observe ZERO requests when disallowed by allowlist_only",
                backend
            );
            assert_eq!(
                builtin_spy.hits(),
                0,
                "denied {} endpoint must NOT fall back to builtin:http",
                backend
            );
        }

        // Negative control B: `public_internet` with `fetch_deny` matching the adapter
        // endpoint `127.0.0.1:<port>` -> rejected before dispatch, stub observes ZERO hits.
        {
            let tmp = TempDir::new().unwrap();
            let mut wp = WebPolicy::default();
            wp.egress_mode = EgressMode::PublicInternet;
            wp.fetch_deny = vec![format!("127.0.0.1:{}", stub.port())];
            wp.extract_chain = vec![backend.into(), BUILTIN_HTTP_BACKEND.into()];
            configure_adapter(&mut wp, backend, stub.url());

            let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
            engine.web_mut().unwrap().install_test_hooks(
                dns.clone(),
                Some(remap_to_stub(builtin_spy.addr)),
                None,
            );
            let provider = MockProvider::new(vec![
                MockProvider::tool_call(
                    "fdeny",
                    "web_fetch",
                    json!({"url": "http://allowed.public.test/page"}),
                ),
                MockProvider::text("done"),
            ]);
            let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
            assert_eq!(receipt.verdict, Verdict::Complete);

            let entries: Vec<Value> = fs::read_to_string(&journal_path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let tool = find_tool_entry(&entries, "fdeny");
            assert_eq!(
                tool["payload"]["ok"], false,
                "{} must fail when endpoint matches fetch_deny",
                backend
            );
            assert_eq!(
                tool["payload"]["policy"], "WEB_POLICY_DENIED",
                "{} must report WEB_POLICY_DENIED when endpoint matches fetch_deny",
                backend
            );
            assert!(
                entries.iter().any(|e| {
                    e["payload"]["event"] == "web_policy_denied"
                        && e["payload"]["backend"] == backend
                }),
                "web_policy_denied event must be journaled for fetch_deny on {}",
                backend
            );
            assert_eq!(
                stub.hits(),
                0,
                "{} stub must observe ZERO requests when blocked by fetch_deny",
                backend
            );
            assert_eq!(builtin_spy.hits(), 0);
        }

        // Matched positive control + target-URL enforcement coexistence:
        // `allowlist_only` admits BOTH `allowed.public.test` and `127.0.0.1:<port>`.
        // Allowed target reaches stub (1 hit, expected body); unlisted target is still
        // rejected BEFORE hitting stub (still 1 hit total).
        {
            let tmp = TempDir::new().unwrap();
            let mut wp = WebPolicy::default();
            wp.egress_mode = EgressMode::AllowlistOnly;
            wp.fetch_allow = vec![
                "allowed.public.test".into(),
                format!("127.0.0.1:{}", stub.port()),
            ];
            wp.extract_chain = vec![backend.into(), BUILTIN_HTTP_BACKEND.into()];
            configure_adapter(&mut wp, backend, stub.url());

            let (mut engine, _, journal_path) = build_runtime(&tmp, wp);
            engine.web_mut().unwrap().install_test_hooks(
                dns.clone(),
                Some(remap_to_stub(builtin_spy.addr)),
                None,
            );
            let provider = MockProvider::new(vec![
                MockProvider::tool_call(
                    "ok_call",
                    "web_fetch",
                    json!({"url": "http://allowed.public.test/page"}),
                ),
                MockProvider::tool_call(
                    "bad_target",
                    "web_fetch",
                    json!({"url": "http://unlisted.public.test/blocked"}),
                ),
                MockProvider::text("done"),
            ]);
            let receipt = engine.run(&make_contract(), &provider, &CancellationToken::new());
            assert_eq!(receipt.verdict, Verdict::Complete);

            let entries: Vec<Value> = fs::read_to_string(&journal_path)
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();

            let ok_tool = find_tool_entry(&entries, "ok_call");
            assert_eq!(
                ok_tool["payload"]["ok"], true,
                "{} must succeed when both target and endpoint are allowlisted",
                backend
            );
            let ok_json = parse_tool_json(&entries, "ok_call");
            assert_eq!(ok_json["results"][0]["served_by"], backend);
            assert_eq!(ok_json["results"][0]["content"], expected_body);

            let bad_tool = find_tool_entry(&entries, "bad_target");
            assert_eq!(
                bad_tool["payload"]["ok"], false,
                "{} must still reject unlisted target URL even when endpoint is allowlisted",
                backend
            );
            assert_eq!(bad_tool["payload"]["policy"], "WEB_POLICY_DENIED");
            assert_eq!(
                stub.hits(),
                1,
                "{} stub must be reached exactly once (positive control only, never unlisted target)",
                backend
            );
            assert_eq!(builtin_spy.hits(), 0);
        }
    }
}
