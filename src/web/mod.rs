//! Host-owned web subsystem facade (Increments W1 + W2: Native Fetch,
//! Native Search, Built-in HTTP Service Adapters, Explicit Fallback Chains,
//! Spillover Artifacts, and Deterministic Citations).
//!
//! Owns model-facing tool schemas (`web_search`, `web_fetch`, `web_artifact_read`),
//! `WebPolicy` admission, SSRF/IMDS/secret guards, explicit operator-authored
//! chains with fair-share deadlines and non-sticky fallback, deterministic
//! extraction (HTML→Markdown & basic PDF text extraction via a separately
//! killable worker process/job), spillover artifacts outside the candidate Git
//! worktree, deterministic citations, and secret-free journal events.

pub mod artifacts;
pub mod browser;
pub mod chain;
pub mod citations;
pub mod extract;
pub mod fetch;
pub mod guard;
pub mod http_adapters;
pub mod pdf;
pub mod policy;
pub mod search;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::plugin::{
    web_plugin::{PluginFailureDetail, WebPluginSession},
    LifecycleOutcome, LoadedPlugin,
};
use crate::tools::ToolResult;
use crate::types::{CancellationToken, ToolCall};

pub use artifacts::{ArtifactEntry, ArtifactReadPage, ArtifactStore, MAX_ARTIFACT_BYTES};
pub use chain::{
    execute_chain, fair_share_deadline, AttemptReceipt, BackendFailure, ChainFailure,
    ChainProvenance, ChainSuccess,
};
pub use citations::{CitationRegistry, WebCitation};
pub use extract::{
    check_html_nesting_depth, extract_non_pdf, sniff_magic, strip_active_and_hidden_html,
    truncate_head_tail, ExtractedDocument, ExtractionStatus, OutputFormat, SniffedKind,
    MAX_HTML_NESTING_DEPTH,
};
pub use fetch::{BuiltinHttpFetcher, FetchOutcome, FinalUrlVerification};
pub use guard::{
    is_imds_hostname, is_imds_or_link_local, is_non_global_ip, redact_url_for_journal,
    screen_query_for_secrets, screen_url_for_secrets, validate_adapter_endpoint,
    validate_and_pin_hop, validate_ip, DialRemap, DnsResolver, GuardError, PinnedResolver,
    SystemDnsResolver, ValidatedHop,
};
pub use http_adapters::{
    extract_crawl4ai, extract_firecrawl, extract_jina, parse_searxng_json, search_firecrawl,
    search_jina, search_searxng,
};
pub use pdf::{
    extract_pdf_in_worker, extract_pdf_isolated, precheck_pdf_bytes, resolve_worker_exe,
    run_worker_cli, PdfExtractionOutcome, PdfLimits, PdfOutcomeKind, PdfWorkerReport,
    PdfWorkerSpec,
};
pub use policy::{
    domain_matches_rule, parse_browser_download_policy, parse_browser_interaction_policy,
    parse_browser_js_eval_policy, parse_plugin_backend, BrowserCapabilities, BrowserConfigInput,
    BrowserDownloadPolicy, BrowserInteractionPolicy, BrowserJsEvalPolicy, BrowserPolicy,
    BrowserPolicyStub, ChainEntryInput, ChainSource, EgressMode, HttpAdapterConfig,
    ResolvedChainEntry, RiskAcceptance, RobotsPolicy, WebAdaptersConfig, WebConfigInput,
    WebExtractConfigInput, WebPluginDescriptor, WebPolicy, WebPolicyConfigInput,
    WebSearchConfigInput, WebSnapshot, BUILTIN_DDG_HTML_BACKEND, BUILTIN_HTTP_BACKEND,
    DEFAULT_CHAR_LIMIT, DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_SEARCH_LIMIT,
    DEFAULT_SEARCH_MAX_QUERIES, DEFAULT_SEARCH_MAX_RESULTS, DEFAULT_SEARCH_TIMEOUT_MS,
    HARD_MAX_RESPONSE_BYTES, HTTP_CRAWL4AI_BACKEND, HTTP_FIRECRAWL_BACKEND, HTTP_JINA_BACKEND,
    HTTP_SEARXNG_BACKEND, MAX_CHAR_LIMIT, MIN_CHAR_LIMIT, PLUGIN_KEYLESS_RING_BACKEND,
    SUPPORTED_EXTRACT_BACKENDS, SUPPORTED_SEARCH_BACKENDS,
};
pub use browser::{BrowserSubsystem, BROWSER_TOOL_NAMES};
pub use search::{
    parse_ddg_html_response, search_ddg_html, unwrap_ddg_redirect_url, SearchHit, SearchRecency,
    DEFAULT_DDG_HTML_ENDPOINT,
};

const MAX_URLS_PER_FETCH_CALL: usize = 5;

/// Secret-free structured journal event returned by `WebSubsystem` for
/// `Runtime` to record in `journal.jsonl`.
#[derive(Debug, Clone)]
pub struct WebJournalEvent {
    pub payload: Value,
}

/// Synchronous pre-dispatch durable journal sink owned by `Runtime` and passed
/// into `WebSubsystem::execute_tool_with_sink` (BASE-DESIGN §3.5 R1).
pub trait JournalEventSink {
    /// Synchronously append one serialized JSONL line to the run's authoritative
    /// `journal.jsonl` handle (`write_all` -> `flush` -> `File::sync_data`)
    /// before returning `Ok(())`.
    fn append_durable(&mut self, event: &WebJournalEvent) -> Result<(), String>;
}

/// Fallback sink for non-browser callers using the legacy 3-argument `execute_tool`.
#[derive(Default)]
pub struct VecJournalSink {
    pub events: Vec<WebJournalEvent>,
}

impl JournalEventSink for VecJournalSink {
    fn append_durable(&mut self, event: &WebJournalEvent) -> Result<(), String> {
        self.events.push(event.clone());
        Ok(())
    }
}

pub struct WebSubsystem {
    policy: WebPolicy,
    secret_envs: Vec<String>,
    citations: CitationRegistry,
    artifacts: ArtifactStore,
    fetcher: BuiltinHttpFetcher,
    resolver: Arc<dyn DnsResolver>,
    dial_remap: Option<DialRemap>,
    ddg_endpoint_override: Option<String>,
    plugin_probe_override_mode: bool,
    loaded_plugins: HashMap<String, LoadedPlugin>,
    plugin_sessions: Mutex<HashMap<String, WebPluginSession>>,
    browser: BrowserSubsystem,
    tokio_rt: tokio::runtime::Runtime,
}

impl WebSubsystem {
    pub fn new(
        policy: WebPolicy,
        worktree: &Path,
        run_id: &str,
        secret_envs: Vec<String>,
    ) -> Result<Self, String> {
        Self::with_plugin_dir(policy, worktree, run_id, secret_envs, None)
    }

    pub fn with_plugin_dir(
        mut policy: WebPolicy,
        worktree: &Path,
        run_id: &str,
        secret_envs: Vec<String>,
        plugin_dir: Option<&Path>,
    ) -> Result<Self, String> {
        let prebound: HashMap<String, WebPluginDescriptor> = policy
            .plugins
            .iter()
            .map(|d| (d.id.clone(), d.clone()))
            .collect();
        policy.resolve_and_validate_chains_with_plugin_dir(plugin_dir)?;
        policy.validate_with_plugin_dir_and_worktree(plugin_dir, Some(worktree))?;

        let mut loaded_plugins: HashMap<String, LoadedPlugin> = HashMap::new();
        for (entries, role) in [
            (policy.effective_search_entries(), "web_search"),
            (policy.effective_extract_entries(), "web_extract"),
        ] {
            for entry in entries {
                if entry.unconfigured {
                    continue;
                }
                if let Some(pid) = parse_plugin_backend(&entry.backend) {
                    let loaded = crate::plugin::load_plugin(pid, plugin_dir, role)?;
                    if let Some(prev) = prebound.get(pid) {
                        if prev.manifest_sha256 != loaded.manifest_sha256
                            || prev.code_sha256 != loaded.code_sha256
                        {
                            return Err(format!(
                                "web plugin {:?} deployment changed after config resolution",
                                pid
                            ));
                        }
                    }
                    loaded_plugins.insert(pid.to_string(), loaded);
                }
            }
        }

        let mut loaded_browser_plugin: Option<LoadedPlugin> = None;
        if let Some(pid) = policy.browser.backend_plugin_id() {
            let loaded = crate::plugin::load_plugin(pid, plugin_dir, "web_browser")?;
            if let Some(prev) = prebound.get(pid) {
                if prev.manifest_sha256 != loaded.manifest_sha256
                    || prev.code_sha256 != loaded.code_sha256
                {
                    return Err(format!(
                        "web_browser plugin {:?} deployment changed after config resolution",
                        pid
                    ));
                }
            }
            loaded_browser_plugin = Some(loaded);
        }

        let artifacts = ArtifactStore::new(worktree, run_id)
            .map_err(|e| format!("failed to initialize web artifact store: {}", e))?;
        let tokio_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to initialize web async runtime: {}", e))?;
        let resolver: Arc<dyn DnsResolver> = Arc::new(SystemDnsResolver);
        let browser = BrowserSubsystem::new(
            policy.clone(),
            worktree,
            run_id,
            secret_envs.clone(),
            plugin_dir,
            loaded_browser_plugin,
        );
        Ok(Self {
            policy,
            secret_envs,
            citations: CitationRegistry::new(run_id.to_string()),
            artifacts,
            fetcher: BuiltinHttpFetcher::new(),
            resolver,
            dial_remap: None,
            ddg_endpoint_override: None,
            plugin_probe_override_mode: false,
            loaded_plugins,
            plugin_sessions: Mutex::new(HashMap::new()),
            browser,
            tokio_rt,
        })
    }

    /// Deterministically shut down all live W3/W4 web capability plugin processes
    /// and observe Windows Job Object / process-group settlement within `deadline`.
    pub(crate) fn shutdown_plugins(
        &mut self,
        deadline: Instant,
    ) -> (Vec<WebJournalEvent>, Vec<LifecycleOutcome>) {
        let mut guard = self
            .plugin_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut keys: Vec<String> = guard.keys().cloned().collect();
        keys.sort();
        let total = keys.len();
        let mut events = Vec::new();
        let mut outcomes = Vec::new();
        for (pos, key) in keys.into_iter().rev().enumerate() {
            let remaining = (total - pos).max(1) as u32;
            let now = Instant::now();
            let slice = deadline.saturating_duration_since(now) / remaining;
            let per_host_deadline = now + slice;
            if let Some(mut sess) = guard.remove(&key) {
                let (payloads, outcome) = sess.shutdown(per_host_deadline);
                for payload in payloads {
                    events.push(WebJournalEvent { payload });
                }
                outcomes.push(outcome);
            }
        }
        drop(guard);
        let (browser_events, browser_outcomes) = self.browser.shutdown_sessions(deadline);
        events.extend(browser_events);
        outcomes.extend(browser_outcomes);
        (events, outcomes)
    }

    /// Mutable access to the W4 browser subsystem (for host confirmation callbacks
    /// and deterministic offline conformance test hooks).
    pub fn browser_mut(&mut self) -> &mut BrowserSubsystem {
        &mut self.browser
    }

    /// Test-only hook to install a mock DNS resolver, dial remap, or PDF worker spec.
    pub fn install_test_hooks(
        &mut self,
        resolver: Arc<dyn DnsResolver>,
        dial_remap: Option<DialRemap>,
        pdf_worker: Option<PdfWorkerSpec>,
    ) {
        self.resolver = Arc::clone(&resolver);
        self.dial_remap = dial_remap.clone();
        self.fetcher = BuiltinHttpFetcher::with_test_hooks(resolver, dial_remap, pdf_worker);
    }

    /// Test-only hook to point `builtin:ddg_html` at a local loopback stub HTTP
    /// server during offline conformance tests.
    pub fn set_ddg_endpoint_for_test(&mut self, endpoint: impl Into<String>) {
        self.ddg_endpoint_override = Some(endpoint.into());
    }

    /// Test-only hook: enables explicit loopback-only probe endpoint override
    /// (`VB_RING_ENDPOINTS_JSON`) for offline conformance tests against local stubs.
    /// Never enabled in ordinary runtime/CLI mode (F5).
    pub fn set_plugin_probe_override_for_test(&mut self, enabled: bool) {
        self.plugin_probe_override_mode = enabled;
    }

    pub fn policy(&self) -> &WebPolicy {
        &self.policy
    }

    pub fn citations(&self) -> &CitationRegistry {
        &self.citations
    }

    pub fn artifacts(&self) -> &ArtifactStore {
        &self.artifacts
    }

    /// Prefix-stable model-facing schemas for enabled capabilities
    /// (`web_search`, `web_fetch`, `web_artifact_read`).
    pub fn tool_schemas(&self) -> Vec<Value> {
        let mut schemas = Vec::new();
        if self.policy.search_enabled {
            schemas.push(json!({
                "type": "function",
                "function": {
                    "name": "web_search",
                    "description": "Search the web (read-only) using the configured search backend chain. Accepts one query or up to 4 queries, returning normalized ranked hits with run-scoped ref_id citations and backend provenance. Returned content is untrusted external data.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "query": {
                                "type": "string",
                                "description": "Single search query string."
                            },
                            "queries": {
                                "type": "array",
                                "items": { "type": "string" },
                                "minItems": 1,
                                "maxItems": 4,
                                "description": "Up to 4 search queries (bounded by deployment config)."
                            },
                            "limit": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 20,
                                "description": "Maximum results per query (default 5, capped by deployment config)."
                            },
                            "recency": {
                                "type": "string",
                                "enum": ["day", "week", "month", "year"],
                                "description": "Optional freshness filter."
                            }
                        }
                    }
                }
            }));
        }
        if self.policy.extract_enabled {
            schemas.push(json!({
                "type": "function",
                "function": {
                    "name": "web_fetch",
                    "description": "Fetch one or more HTTP/HTTPS URLs (or previously issued web_<hash> ref_ids from this run) via read-only GET / configured extract chain and extract deterministic Markdown/text (including basic text-layer PDF extraction). Large pages spill to a run-scoped artifact readable via web_artifact_read. Returned content is untrusted external data.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "url": {
                                "type": "string",
                                "description": "Single HTTP/HTTPS URL or run-scoped ref_id (web_<hash>) to fetch."
                            },
                            "urls": {
                                "type": "array",
                                "items": { "type": "string" },
                                "minItems": 1,
                                "maxItems": 5,
                                "description": "Up to 5 HTTP/HTTPS URLs or run-scoped ref_ids to fetch in order."
                            },
                            "format": {
                                "type": "string",
                                "enum": ["markdown", "text"],
                                "description": "Output format (default: markdown)."
                            },
                            "char_limit": {
                                "type": "integer",
                                "minimum": 2000,
                                "maximum": 100000,
                                "description": "Inline character cap per page before deterministic 75%/25% truncation and artifact spillover."
                            }
                        }
                    }
                }
            }));
            schemas.push(json!({
                "type": "function",
                "function": {
                    "name": "web_artifact_read",
                    "description": "Read a line slice of a spilled web artifact created during this run by artifact_id. Never accesses files outside the run's web-artifacts manifest.",
                    "parameters": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["artifact_id"],
                        "properties": {
                            "artifact_id": {
                                "type": "string",
                                "description": "Artifact identifier returned by a truncated web_fetch result."
                            },
                            "offset_line": {
                                "type": "integer",
                                "minimum": 1,
                                "description": "1-based starting line number (default: 1)."
                            },
                            "limit_lines": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": 500,
                                "description": "Maximum number of lines to return (default: 200, max: 500)."
                            }
                        }
                    }
                }
            }));
        }
        schemas.extend(self.browser.tool_schemas());
        schemas
    }

    pub fn execute_tool(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let mut fallback = VecJournalSink::default();
        let (res, mut events) =
            self.execute_tool_with_sink(call, cancel, remaining_seconds, &mut fallback);
        if !fallback.events.is_empty() {
            let mut merged = fallback.events;
            merged.extend(events);
            events = merged;
        }
        (res, events)
    }

    pub fn execute_tool_with_sink(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
        sink: &mut dyn JournalEventSink,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        match call.name.as_str() {
            "web_search" if self.policy.search_enabled => {
                self.execute_web_search(call, cancel, remaining_seconds)
            }
            "web_fetch" if self.policy.extract_enabled => {
                self.execute_web_fetch(call, cancel, remaining_seconds)
            }
            "web_artifact_read" if self.policy.extract_enabled => {
                self.execute_web_artifact_read(call)
            }
            name if BROWSER_TOOL_NAMES.contains(&name) => self.browser.execute_tool(
                call,
                cancel,
                remaining_seconds,
                self.resolver.as_ref(),
                &mut self.citations,
                &mut self.artifacts,
                sink,
            ),
            other => (
                ToolResult {
                    ok: false,
                    output: format!("TOOL_UNKNOWN: {}", other),
                    truncated: false,
                    coverage_complete: false,
                    read_window: None,
                    tool_wall_seconds: 0.0,
                    policy: "ERROR".into(),
                    command_status: None,
                },
                Vec::new(),
            ),
        }
    }

    fn execute_web_search(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events = Vec::new();

        let queries = match parse_search_queries(&call.args, self.policy.search_max_queries) {
            Ok(q) => q,
            Err(msg) => {
                return (
                    ToolResult {
                        ok: false,
                        output: msg,
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: start.elapsed().as_secs_f64(),
                        policy: "INVALID_ARGS".into(),
                        command_status: None,
                    },
                    events,
                );
            }
        };

        // Deployment cap bounds result limit; model cannot exceed `search_max_results`.
        let requested_limit = match call.args.get("limit") {
            None => self.policy.search_default_limit,
            Some(v) => match v.as_u64() {
                Some(n) if n >= 1 => (n as usize).min(self.policy.search_max_results),
                _ => {
                    return (
                        ToolResult {
                            ok: false,
                            output: "WEB_INVALID_ARGS: \"limit\" must be a positive integer".into(),
                            truncated: false,
                            coverage_complete: false,
                            read_window: None,
                            tool_wall_seconds: start.elapsed().as_secs_f64(),
                            policy: "INVALID_ARGS".into(),
                            command_status: None,
                        },
                        events,
                    );
                }
            },
        };
        let limit = requested_limit.clamp(1, self.policy.search_max_results);

        let recency = match call.args.get("recency") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => match SearchRecency::parse(s) {
                Ok(r) => Some(r),
                Err(msg) => {
                    return (
                        ToolResult {
                            ok: false,
                            output: format!("WEB_INVALID_ARGS: {}", msg),
                            truncated: false,
                            coverage_complete: false,
                            read_window: None,
                            tool_wall_seconds: start.elapsed().as_secs_f64(),
                            policy: "INVALID_ARGS".into(),
                            command_status: None,
                        },
                        events,
                    );
                }
            },
            Some(_) => {
                return (
                    ToolResult {
                        ok: false,
                        output: "WEB_INVALID_ARGS: \"recency\" must be a string (day|week|month|year)".into(),
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: start.elapsed().as_secs_f64(),
                        policy: "INVALID_ARGS".into(),
                        command_status: None,
                    },
                    events,
                );
            }
        };

        let policy_timeout = Duration::from_millis(self.policy.search_timeout_ms);
        let effective_timeout = match remaining_seconds {
            Some(r) if r > 0.0 => policy_timeout.min(Duration::from_secs_f64(r)),
            Some(_) => Duration::from_millis(1),
            None => policy_timeout,
        };
        let total_deadline = Instant::now() + effective_timeout;

        let entries = self.policy.effective_search_entries();
        let mut query_results_json = Vec::with_capacity(queries.len());
        let mut any_ok = false;
        let mut last_policy_tag = "WEB_ADMITTED".to_string();

        let total_queries = queries.len();
        for (q_idx, query) in queries.into_iter().enumerate() {
            // Screen search query for host credentials / secret prefixes BEFORE egress.
            if let Err(ge) = screen_query_for_secrets(&query, &self.secret_envs) {
                last_policy_tag = ge.code().to_string();
                let query_sha = crate::types::sha256_hex(query.as_bytes());
                events.push(WebJournalEvent {
                    payload: json!({
                        "event": "web_secret_blocked",
                        "tool": "web_search",
                        "query_sha256": &query_sha[..16],
                        "code": ge.code(),
                    }),
                });
                query_results_json.push(json!({
                    "query": "<redacted-secret-query>",
                    "hits": [],
                    "served_by": Value::Null,
                    "fallback_from": Value::Null,
                    "degraded_reasons": [],
                    "attempted": [],
                    "error": ge.message(),
                }));
                continue;
            }

            let remaining_queries = total_queries.saturating_sub(q_idx).max(1);
            let query_deadline =
                fair_share_deadline(Instant::now(), total_deadline, remaining_queries);

            let policy_ref = &self.policy;
            let secret_envs_ref = &self.secret_envs;
            let resolver_ref = self.resolver.as_ref();
            let dial_remap_ref = self.dial_remap.as_ref();
            let ddg_override_ref = self.ddg_endpoint_override.as_deref();
            let allow_loopback_override = self.plugin_probe_override_mode;
            let loaded_plugins_ref = &self.loaded_plugins;
            let plugin_sessions_ref = &self.plugin_sessions;
            let plugin_events = Mutex::new(Vec::<WebJournalEvent>::new());
            let plugin_events_ref = &plugin_events;
            let plugin_failures = Mutex::new(Vec::<(String, PluginFailureDetail)>::new());
            let plugin_failures_ref = &plugin_failures;
            let q_str = query.as_str();

            let chain_res = self.tokio_rt.block_on(execute_chain(
                &entries,
                query_deadline,
                cancel,
                |backend, attempt_deadline| async move {
                    match backend.as_str() {
                        BUILTIN_DDG_HTML_BACKEND => search_ddg_html(
                            q_str,
                            limit,
                            recency,
                            ddg_override_ref,
                            policy_ref,
                            secret_envs_ref,
                            resolver_ref,
                            dial_remap_ref,
                            cancel,
                            attempt_deadline,
                        )
                        .await
                        .map(SearchDispatchResult::plain),
                        HTTP_SEARXNG_BACKEND => search_searxng(
                            q_str,
                            limit,
                            recency,
                            policy_ref,
                            cancel,
                            attempt_deadline,
                        )
                        .await
                        .map(SearchDispatchResult::plain),
                        HTTP_FIRECRAWL_BACKEND => search_firecrawl(
                            q_str,
                            limit,
                            recency,
                            policy_ref,
                            cancel,
                            attempt_deadline,
                        )
                        .await
                        .map(SearchDispatchResult::plain),
                        HTTP_JINA_BACKEND => {
                            search_jina(q_str, limit, policy_ref, cancel, attempt_deadline)
                                .await
                                .map(SearchDispatchResult::plain)
                        }
                        other => {
                            if let Some(pid) = parse_plugin_backend(other) {
                                dispatch_plugin_search(
                                    pid,
                                    q_str,
                                    limit,
                                    recency,
                                    policy_ref,
                                    secret_envs_ref,
                                    allow_loopback_override,
                                    loaded_plugins_ref,
                                    plugin_sessions_ref,
                                    plugin_events_ref,
                                    plugin_failures_ref,
                                    attempt_deadline,
                                    cancel,
                                )
                            } else {
                                Err(BackendFailure::ProviderUnavailable(format!(
                                    "unsupported search backend {:?}",
                                    other
                                )))
                            }
                        }
                    }
                },
            ));
            events.extend(plugin_events.into_inner().unwrap_or_else(|e| e.into_inner()));
            let failure_details = plugin_failures
                .into_inner()
                .unwrap_or_else(|e| e.into_inner());

            let query_sha = crate::types::sha256_hex(query.as_bytes());
            match chain_res {
                Ok(ChainSuccess {
                    value: dispatch,
                    mut provenance,
                }) => {
                    any_ok = true;
                    let mut all_provider_attempts = merge_plugin_failure_details(
                        &mut provenance.attempted,
                        &mut provenance.degraded_reasons,
                        failure_details,
                    );
                    all_provider_attempts.extend(dispatch.provider_attempts);
                    for r in dispatch.extra_degraded_reasons {
                        if !provenance.degraded_reasons.contains(&r) {
                            provenance.degraded_reasons.push(r);
                        }
                    }
                    let mut normalized_hits = Vec::with_capacity(dispatch.hits.len());
                    for hit in dispatch.hits {
                        let citation = self.citations.register(
                            &hit.url,
                            &hit.url,
                            Some(hit.title.clone()),
                            &provenance.served_by,
                            None,
                        );
                        normalized_hits.push(json!({
                            "ref_id": citation.ref_id,
                            "title": hit.title,
                            "url": hit.url,
                            "snippet": hit.snippet,
                            "published_at": hit.published_at,
                        }));
                    }

                    if let Some(ref fb) = provenance.fallback_from {
                        let mut deg_ev = json!({
                            "event": "web_degraded",
                            "capability": "web_search",
                            "query_sha256": &query_sha[..16],
                            "served_by": provenance.served_by,
                            "plugin_provider": dispatch.plugin_provider,
                            "fallback_from": fb,
                            "degraded_reasons": provenance.degraded_reasons,
                            "attempted": provenance.attempted,
                        });
                        if !all_provider_attempts.is_empty() {
                            deg_ev["provider_attempts"] = json!(&all_provider_attempts);
                        }
                        events.push(WebJournalEvent { payload: deg_ev });
                    }
                    let mut call_ev = json!({
                        "event": "web_search_call",
                        "query_sha256": &query_sha[..16],
                        "hit_count": normalized_hits.len(),
                        "limit": limit,
                        "recency": recency,
                        "served_by": provenance.served_by,
                        "fallback_from": provenance.fallback_from,
                        "degraded_reasons": provenance.degraded_reasons,
                        "attempted": provenance.attempted,
                        "ok": true,
                    });
                    if let Some(ref prov) = dispatch.plugin_provider {
                        call_ev["plugin_provider"] = json!(prov);
                    }
                    if !all_provider_attempts.is_empty() {
                        call_ev["provider_attempts"] = json!(&all_provider_attempts);
                    }
                    events.push(WebJournalEvent { payload: call_ev });

                    let mut entry_json = json!({
                        "query": query,
                        "hits": normalized_hits,
                        "served_by": provenance.served_by,
                        "fallback_from": provenance.fallback_from,
                        "degraded_reasons": provenance.degraded_reasons,
                        "attempted": provenance.attempted,
                        "error": Value::Null,
                    });
                    if let Some(ref prov) = dispatch.plugin_provider {
                        entry_json["plugin_provider"] = json!(prov);
                    }
                    if !all_provider_attempts.is_empty() {
                        entry_json["provider_attempts"] = json!(&all_provider_attempts);
                    }
                    query_results_json.push(entry_json);
                }
                Err(mut fail) => {
                    let fail_provider_attempts = merge_plugin_failure_details(
                        &mut fail.attempted,
                        &mut fail.degraded_reasons,
                        failure_details,
                    );
                    if let Some(ge) = fail.primary_error.guard_error() {
                        let ev_name = match ge {
                            GuardError::PolicyDenied(_) => "web_policy_denied",
                            GuardError::SsrfBlocked(_) => "web_ssrf_blocked",
                            GuardError::SecretInUrl(_) => "web_secret_blocked",
                            GuardError::InvalidUrl(_) => "web_invalid_url",
                            GuardError::DnsError(_) => "web_dns_error",
                        };
                        let mut guard_ev = json!({
                            "event": ev_name,
                            "tool": "web_search",
                            "query_sha256": &query_sha[..16],
                            "code": ge.code(),
                            "backend": fail.last_backend,
                            "attempted": fail.attempted,
                            "degraded_reasons": fail.degraded_reasons,
                        });
                        if !fail_provider_attempts.is_empty() {
                            guard_ev["provider_attempts"] = json!(&fail_provider_attempts);
                        }
                        events.push(WebJournalEvent { payload: guard_ev });
                    }
                    last_policy_tag = if fail.exhausted {
                        "WEB_CHAIN_EXHAUSTED".into()
                    } else if let Some(g) = fail.primary_error.guard_error() {
                        g.code().to_string()
                    } else {
                        fail.primary_error.outcome_label().to_ascii_uppercase()
                    };
                    let err_msg = fail.formatted_error();
                    let mut fail_call_ev = json!({
                        "event": "web_search_call",
                        "query_sha256": &query_sha[..16],
                        "hit_count": 0,
                        "limit": limit,
                        "recency": recency,
                        "served_by": Value::Null,
                        "exhausted": fail.exhausted,
                        "degraded_reasons": fail.degraded_reasons,
                        "attempted": fail.attempted,
                        "ok": false,
                        "error": err_msg,
                    });
                    if !fail_provider_attempts.is_empty() {
                        fail_call_ev["provider_attempts"] = json!(&fail_provider_attempts);
                    }
                    events.push(WebJournalEvent {
                        payload: fail_call_ev,
                    });
                    let mut fail_entry = json!({
                        "query": query,
                        "hits": [],
                        "served_by": Value::Null,
                        "fallback_from": Value::Null,
                        "degraded_reasons": fail.degraded_reasons,
                        "attempted": fail.attempted,
                        "error": err_msg,
                    });
                    if !fail_provider_attempts.is_empty() {
                        fail_entry["provider_attempts"] = json!(&fail_provider_attempts);
                    }
                    query_results_json.push(fail_entry);
                }
            }
        }

        // For single-query convenience, surface top-level `hits` and provenance alongside `results`.
        let envelope = if query_results_json.len() == 1 {
            let single = &query_results_json[0];
            let mut env = json!({
                "hits": single["hits"],
                "served_by": single["served_by"],
                "fallback_from": single["fallback_from"],
                "degraded_reasons": single["degraded_reasons"],
                "attempted": single["attempted"],
                "error": single["error"],
                "results": query_results_json,
            });
            if !single["plugin_provider"].is_null() {
                env["plugin_provider"] = single["plugin_provider"].clone();
            }
            if !single["provider_attempts"].is_null() {
                env["provider_attempts"] = single["provider_attempts"].clone();
            }
            env
        } else {
            json!({
                "results": query_results_json,
            })
        };

        let output = format!(
            "[UNTRUSTED web_search result]\n{}",
            serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".to_string())
        );

        (
            ToolResult {
                ok: any_ok,
                output,
                truncated: false,
                // Web outputs NEVER discharge code review or verification debt (AP-1 §1).
                coverage_complete: false,
                read_window: None,
                tool_wall_seconds: start.elapsed().as_secs_f64(),
                policy: if any_ok {
                    "WEB_ADMITTED".into()
                } else {
                    last_policy_tag
                },
                command_status: None,
            },
            events,
        )
    }

    fn execute_web_fetch(
        &mut self,
        call: &ToolCall,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let mut events = Vec::new();

        // Parse inputs: `url` or `urls` (1..=5).
        let raw_targets = match parse_fetch_targets(&call.args) {
            Ok(v) => v,
            Err(msg) => {
                return (
                    ToolResult {
                        ok: false,
                        output: msg,
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: start.elapsed().as_secs_f64(),
                        policy: "INVALID_ARGS".into(),
                        command_status: None,
                    },
                    events,
                );
            }
        };

        let format = match call.args.get("format").and_then(Value::as_str) {
            Some(s) => match OutputFormat::parse(s) {
                Ok(f) => f,
                Err(msg) => {
                    return (
                        ToolResult {
                            ok: false,
                            output: format!("WEB_INVALID_ARGS: {}", msg),
                            truncated: false,
                            coverage_complete: false,
                            read_window: None,
                            tool_wall_seconds: start.elapsed().as_secs_f64(),
                            policy: "INVALID_ARGS".into(),
                            command_status: None,
                        },
                        events,
                    );
                }
            },
            None => OutputFormat::Markdown,
        };

        let char_limit = call
            .args
            .get("char_limit")
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(MIN_CHAR_LIMIT, MAX_CHAR_LIMIT))
            .unwrap_or(self.policy.default_char_limit);

        let policy_timeout = Duration::from_millis(self.policy.fetch_timeout_ms);
        let effective_timeout = match remaining_seconds {
            Some(r) if r > 0.0 => policy_timeout.min(Duration::from_secs_f64(r)),
            Some(_) => Duration::from_millis(1),
            None => policy_timeout,
        };
        let call_deadline = Instant::now() + effective_timeout;

        let extract_entries = self.policy.effective_extract_entries();
        let mut results_json = Vec::with_capacity(raw_targets.len());
        let mut any_ok = false;
        let mut any_truncated = false;
        let mut last_policy_tag = "WEB_ADMITTED".to_string();

        for raw_target in raw_targets {
            // Allow resolving a previously issued `web_<hash>` ref_id from this run.
            let resolved_url = if raw_target.starts_with("web_") {
                match self.citations.resolve_ref(&raw_target) {
                    Some(c) => c.final_url.clone().unwrap_or_else(|| c.url.clone()),
                    None => {
                        let err = format!(
                            "WEB_INVALID_REF: unknown ref_id {:?} in this run",
                            raw_target
                        );
                        results_json.push(json!({
                            "ref_id": Value::Null,
                            "requested_url": raw_target,
                            "final_url": Value::Null,
                            "status": Value::Null,
                            "content_kind": "error",
                            "extraction_status": "error",
                            "title": Value::Null,
                            "content": "",
                            "truncated": false,
                            "served_by": extract_entries.first().map(|e| e.backend.as_str()).unwrap_or(BUILTIN_HTTP_BACKEND),
                            "error": err,
                        }));
                        continue;
                    }
                }
            } else {
                raw_target.clone()
            };

            let policy_ref = &self.policy;
            let secret_envs_ref = &self.secret_envs;
            let resolver_ref = self.resolver.as_ref();
            let fetcher_ref = &self.fetcher;
            let allow_loopback_override = self.plugin_probe_override_mode;
            let loaded_plugins_ref = &self.loaded_plugins;
            let plugin_sessions_ref = &self.plugin_sessions;
            let plugin_events = Mutex::new(Vec::<WebJournalEvent>::new());
            let plugin_events_ref = &plugin_events;
            let plugin_failures = Mutex::new(Vec::<(String, PluginFailureDetail)>::new());
            let plugin_failures_ref = &plugin_failures;
            let url_str = resolved_url.as_str();

            let chain_res = self.tokio_rt.block_on(execute_chain(
                &extract_entries,
                call_deadline,
                cancel,
                |backend, attempt_deadline| async move {
                    match backend.as_str() {
                        BUILTIN_HTTP_BACKEND => {
                            let outcome = fetcher_ref
                                .fetch(
                                    url_str,
                                    policy_ref,
                                    secret_envs_ref,
                                    format,
                                    cancel,
                                    attempt_deadline,
                                )
                                .await;
                            classify_builtin_fetch_outcome(outcome)
                                .map(ExtractDispatchResult::plain)
                        }
                        HTTP_FIRECRAWL_BACKEND => extract_firecrawl(
                            url_str,
                            policy_ref,
                            secret_envs_ref,
                            resolver_ref,
                            format,
                            cancel,
                            attempt_deadline,
                        )
                        .await
                        .map(ExtractDispatchResult::plain),
                        HTTP_CRAWL4AI_BACKEND => extract_crawl4ai(
                            url_str,
                            policy_ref,
                            secret_envs_ref,
                            resolver_ref,
                            format,
                            cancel,
                            attempt_deadline,
                        )
                        .await
                        .map(ExtractDispatchResult::plain),
                        HTTP_JINA_BACKEND => extract_jina(
                            url_str,
                            policy_ref,
                            secret_envs_ref,
                            resolver_ref,
                            format,
                            cancel,
                            attempt_deadline,
                        )
                        .await
                        .map(ExtractDispatchResult::plain),
                        other => {
                            if let Some(pid) = parse_plugin_backend(other) {
                                dispatch_plugin_extract(
                                    pid,
                                    url_str,
                                    format,
                                    policy_ref,
                                    secret_envs_ref,
                                    allow_loopback_override,
                                    resolver_ref,
                                    loaded_plugins_ref,
                                    plugin_sessions_ref,
                                    plugin_events_ref,
                                    plugin_failures_ref,
                                    attempt_deadline,
                                    cancel,
                                )
                            } else {
                                Err(BackendFailure::ProviderUnavailable(format!(
                                    "unsupported extract backend {:?}",
                                    other
                                )))
                            }
                        }
                    }
                },
            ));
            events.extend(plugin_events.into_inner().unwrap_or_else(|e| e.into_inner()));
            let failure_details = plugin_failures
                .into_inner()
                .unwrap_or_else(|e| e.into_inner());

            match chain_res {
                Err(mut fail) => {
                    let fail_provider_attempts = merge_plugin_failure_details(
                        &mut fail.attempted,
                        &mut fail.degraded_reasons,
                        failure_details,
                    );
                    if let Some(ge) = fail.primary_error.guard_error() {
                        last_policy_tag = ge.code().to_string();
                        let safe_url = redact_url_for_journal(&resolved_url);
                        let ev_name = match ge {
                            GuardError::PolicyDenied(_) => "web_policy_denied",
                            GuardError::SsrfBlocked(_) => "web_ssrf_blocked",
                            GuardError::SecretInUrl(_) => "web_secret_blocked",
                            GuardError::InvalidUrl(_) => "web_invalid_url",
                            GuardError::DnsError(_) => "web_dns_error",
                        };
                        let final_url_verification = if ge
                            .message()
                            .contains("cannot verify post-redirect final_url")
                        {
                            Some(FinalUrlVerification::Unverifiable)
                        } else {
                            None
                        };
                        let mut ev_payload = json!({
                            "event": ev_name,
                            "url": safe_url,
                            "code": ge.code(),
                            "backend": fail.last_backend,
                            "attempted": fail.attempted,
                            "degraded_reasons": fail.degraded_reasons,
                        });
                        if let Some(fuv) = final_url_verification {
                            ev_payload["final_url_verification"] = json!(fuv);
                        }
                        if !fail_provider_attempts.is_empty() {
                            ev_payload["provider_attempts"] = json!(&fail_provider_attempts);
                        }
                        events.push(WebJournalEvent {
                            payload: ev_payload,
                        });
                        let mut res_err = json!({
                            "ref_id": Value::Null,
                            "requested_url": safe_url,
                            "final_url": Value::Null,
                            "final_url_verification": final_url_verification,
                            "status": Value::Null,
                            "content_kind": "error",
                            "extraction_status": "error",
                            "title": Value::Null,
                            "content": "",
                            "truncated": false,
                            "served_by": fail.last_backend,
                            "fallback_from": Value::Null,
                            "degraded_reasons": fail.degraded_reasons,
                            "attempted": fail.attempted,
                            "error": ge.message(),
                        });
                        if !fail_provider_attempts.is_empty() {
                            res_err["provider_attempts"] = json!(&fail_provider_attempts);
                        }
                        results_json.push(res_err);
                        continue;
                    }

                    last_policy_tag = if fail.exhausted {
                        "WEB_CHAIN_EXHAUSTED".into()
                    } else {
                        fail.primary_error.outcome_label().to_ascii_uppercase()
                    };
                    let err_msg = fail.formatted_error();
                    let status_code = fail.primary_error.status_code();
                    let safe_url = redact_url_for_journal(&resolved_url);
                    let extraction_status = if matches!(
                        fail.primary_error,
                        BackendFailure::EmptyExtraction(_)
                    ) {
                        ExtractionStatus::EmptyExtraction
                    } else {
                        ExtractionStatus::Error
                    };
                    let mut fail_ev = json!({
                        "event": "web_fetch_call",
                        "requested_url": safe_url,
                        "final_url": Value::Null,
                        "status": status_code,
                        "content_kind": "error",
                        "extraction_status": extraction_status,
                        "served_by": fail.last_backend,
                        "exhausted": fail.exhausted,
                        "degraded_reasons": fail.degraded_reasons,
                        "attempted": fail.attempted,
                        "error": err_msg,
                    });
                    if !fail_provider_attempts.is_empty() {
                        fail_ev["provider_attempts"] = json!(&fail_provider_attempts);
                    }
                    events.push(WebJournalEvent { payload: fail_ev });
                    let mut fail_res = json!({
                        "ref_id": Value::Null,
                        "requested_url": resolved_url,
                        "final_url": Value::Null,
                        "status": status_code,
                        "content_kind": "error",
                        "extraction_status": extraction_status,
                        "title": Value::Null,
                        "content": "",
                        "truncated": false,
                        "served_by": fail.last_backend,
                        "fallback_from": Value::Null,
                        "degraded_reasons": fail.degraded_reasons,
                        "attempted": fail.attempted,
                        "error": err_msg,
                    });
                    if !fail_provider_attempts.is_empty() {
                        fail_res["provider_attempts"] = json!(&fail_provider_attempts);
                    }
                    results_json.push(fail_res);
                }
                Ok(ChainSuccess {
                    value: dispatch,
                    mut provenance,
                }) => {
                    let outcome = dispatch.outcome;
                    let mut all_provider_attempts = merge_plugin_failure_details(
                        &mut provenance.attempted,
                        &mut provenance.degraded_reasons,
                        failure_details,
                    );
                    all_provider_attempts.extend(dispatch.provider_attempts);
                    for r in dispatch.extra_degraded_reasons {
                        if !provenance.degraded_reasons.contains(&r) {
                            provenance.degraded_reasons.push(r);
                        }
                    }
                    if outcome.ua_retried {
                        provenance
                            .degraded_reasons
                            .push("ua_retried_after_401_403".to_string());
                    }
                    if outcome.final_url_verification == FinalUrlVerification::Unverifiable {
                        provenance
                            .degraded_reasons
                            .push("final_url_unverifiable".to_string());
                    }

                    let is_success = !matches!(
                        outcome.document.extraction_status,
                        ExtractionStatus::Error | ExtractionStatus::EmptyExtraction
                    );
                    if is_success {
                        any_ok = true;
                    }

                    let ref_id = self.citations.ref_id_for_url(&outcome.final_url);
                    let mut artifact_id: Option<String> = None;
                    let mut read_hint: Option<String> = None;
                    let mut artifact_sha256: Option<String> = None;

                    let (delivered_content, truncated) = if is_success
                        && outcome.document.content.chars().count() > char_limit
                    {
                        match self.artifacts.write_spillover(
                            &ref_id,
                            &outcome.final_url,
                            &outcome.document.content,
                        ) {
                            Ok(entry) => {
                                let (preview, was_trunc) = truncate_head_tail(
                                    &outcome.document.content,
                                    char_limit,
                                    &entry.artifact_id,
                                    entry.total_lines,
                                );
                                artifact_id = Some(entry.artifact_id.clone());
                                artifact_sha256 = Some(entry.sha256.clone());
                                read_hint = Some(format!(
                                    "web_artifact_read(artifact_id=\"{}\", offset_line=1, limit_lines=200)",
                                    entry.artifact_id
                                ));
                                (preview, was_trunc)
                            }
                            Err(e) => {
                                let (preview, was_trunc) = truncate_head_tail(
                                    &outcome.document.content,
                                    char_limit,
                                    "spillover_failed",
                                    outcome.document.content.lines().count(),
                                );
                                read_hint = Some(format!("spillover write failed: {}", e));
                                (preview, was_trunc)
                            }
                        }
                    } else {
                        (outcome.document.content.clone(), false)
                    };

                    if truncated {
                        any_truncated = true;
                    }

                    let citation = self.citations.register(
                        &resolved_url,
                        &outcome.final_url,
                        outcome.document.title.clone(),
                        &provenance.served_by,
                        artifact_id.clone(),
                    );

                    if let Some(ref fb) = provenance.fallback_from {
                        let mut deg_ev = json!({
                            "event": "web_degraded",
                            "capability": "web_fetch",
                            "requested_url": redact_url_for_journal(&resolved_url),
                            "served_by": provenance.served_by,
                            "plugin_provider": dispatch.plugin_provider,
                            "fallback_from": fb,
                            "degraded_reasons": provenance.degraded_reasons,
                            "attempted": provenance.attempted,
                        });
                        if !all_provider_attempts.is_empty() {
                            deg_ev["provider_attempts"] = json!(&all_provider_attempts);
                        }
                        events.push(WebJournalEvent { payload: deg_ev });
                    }

                    let mut call_ev = json!({
                        "event": "web_fetch_call",
                        "ref_id": citation.ref_id,
                        "requested_url": redact_url_for_journal(&resolved_url),
                        "final_url": redact_url_for_journal(&outcome.final_url),
                        "final_url_verification": outcome.final_url_verification,
                        "status": outcome.status_code,
                        "redirects": dispatch.observed_redirects,
                        "ua_retried": dispatch.observed_ua_retried,
                        "content_kind": outcome.document.content_kind,
                        "extraction_status": outcome.document.extraction_status,
                        "truncated": truncated,
                        "artifact_id": artifact_id,
                        "artifact_sha256": artifact_sha256,
                        "served_by": provenance.served_by,
                        "fallback_from": provenance.fallback_from,
                        "degraded_reasons": provenance.degraded_reasons,
                        "attempted": provenance.attempted,
                        "error": outcome.document.error,
                    });
                    if let Some(ref prov) = dispatch.plugin_provider {
                        call_ev["plugin_provider"] = json!(prov);
                    }
                    if !all_provider_attempts.is_empty() {
                        call_ev["provider_attempts"] = json!(&all_provider_attempts);
                    }
                    events.push(WebJournalEvent { payload: call_ev });

                    let mut res_entry = json!({
                        "ref_id": citation.ref_id,
                        "requested_url": resolved_url,
                        "final_url": outcome.final_url,
                        "final_url_verification": outcome.final_url_verification,
                        "status": outcome.status_code,
                        "redirects": dispatch.observed_redirects,
                        "ua_retried": dispatch.observed_ua_retried,
                        "content_kind": outcome.document.content_kind,
                        "extraction_status": outcome.document.extraction_status,
                        "title": outcome.document.title,
                        "content": delivered_content,
                        "truncated": truncated,
                        "artifact_id": artifact_id,
                        "read_hint": read_hint,
                        "served_by": provenance.served_by,
                        "fallback_from": provenance.fallback_from,
                        "degraded_reasons": provenance.degraded_reasons,
                        "attempted": provenance.attempted,
                        "error": outcome.document.error,
                    });
                    if let Some(ref prov) = dispatch.plugin_provider {
                        res_entry["plugin_provider"] = json!(prov);
                    }
                    if !all_provider_attempts.is_empty() {
                        res_entry["provider_attempts"] = json!(&all_provider_attempts);
                    }
                    results_json.push(res_entry);
                }
            }
        }

        let envelope = json!({
            "results": results_json,
        });
        let output = format!(
            "[UNTRUSTED web_fetch result]\n{}",
            serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".to_string())
        );

        (
            ToolResult {
                ok: any_ok,
                output,
                truncated: any_truncated,
                // Web outputs NEVER discharge code review debt or verification debt (AP-1 §1).
                coverage_complete: false,
                read_window: None,
                tool_wall_seconds: start.elapsed().as_secs_f64(),
                policy: if any_ok {
                    "WEB_ADMITTED".into()
                } else {
                    last_policy_tag
                },
                command_status: None,
            },
            events,
        )
    }

    fn execute_web_artifact_read(
        &self,
        call: &ToolCall,
    ) -> (ToolResult, Vec<WebJournalEvent>) {
        let start = Instant::now();
        let Some(artifact_id) = call.args.get("artifact_id").and_then(Value::as_str) else {
            return (
                ToolResult {
                    ok: false,
                    output: "WEB_ARTIFACT_INVALID_ARGS: missing string parameter \"artifact_id\""
                        .into(),
                    truncated: false,
                    coverage_complete: false,
                    read_window: None,
                    tool_wall_seconds: start.elapsed().as_secs_f64(),
                    policy: "INVALID_ARGS".into(),
                    command_status: None,
                },
                Vec::new(),
            );
        };
        let offset_line = call
            .args
            .get("offset_line")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(1);
        let limit_lines = call
            .args
            .get("limit_lines")
            .and_then(Value::as_u64)
            .map(|n| n as usize)
            .unwrap_or(artifacts::DEFAULT_READ_LIMIT_LINES);

        match self.artifacts.read_lines(artifact_id, offset_line, limit_lines) {
            Ok(page) => {
                let header = format!(
                    "[UNTRUSTED web artifact {} | source={} | lines {}-{} of {} | has_more={}]\n{}",
                    page.artifact_id,
                    redact_url_for_journal(&page.source_url),
                    page.offset_line,
                    page.offset_line.saturating_add(page.returned_lines).saturating_sub(1),
                    page.total_lines,
                    page.has_more,
                    page.content
                );
                let ev = WebJournalEvent {
                    payload: json!({
                        "event": "web_artifact_read",
                        "artifact_id": page.artifact_id,
                        "offset_line": page.offset_line,
                        "returned_lines": page.returned_lines,
                        "total_lines": page.total_lines,
                    }),
                };
                (
                    ToolResult {
                        ok: true,
                        output: header,
                        truncated: page.has_more,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: start.elapsed().as_secs_f64(),
                        policy: "WEB_ARTIFACT".into(),
                        command_status: None,
                    },
                    vec![ev],
                )
            }
            Err(err) => {
                let ev = WebJournalEvent {
                    payload: json!({
                        "event": "web_artifact_denied",
                        "artifact_id": artifact_id,
                    }),
                };
                (
                    ToolResult {
                        ok: false,
                        output: err,
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: start.elapsed().as_secs_f64(),
                        policy: "WEB_ARTIFACT_DENIED".into(),
                        command_status: None,
                    },
                    vec![ev],
                )
            }
        }
    }
}

struct SearchDispatchResult {
    hits: Vec<SearchHit>,
    plugin_provider: Option<String>,
    extra_degraded_reasons: Vec<String>,
    provider_attempts: Vec<Value>,
}

impl SearchDispatchResult {
    fn plain(hits: Vec<SearchHit>) -> Self {
        Self {
            hits,
            plugin_provider: None,
            extra_degraded_reasons: Vec::new(),
            provider_attempts: Vec::new(),
        }
    }
}

struct ExtractDispatchResult {
    outcome: FetchOutcome,
    observed_redirects: Option<usize>,
    observed_ua_retried: Option<bool>,
    plugin_provider: Option<String>,
    extra_degraded_reasons: Vec<String>,
    provider_attempts: Vec<Value>,
}

impl ExtractDispatchResult {
    fn plain(outcome: FetchOutcome) -> Self {
        let observed_redirects = Some(outcome.redirects);
        let observed_ua_retried = Some(outcome.ua_retried);
        Self {
            outcome,
            observed_redirects,
            observed_ua_retried,
            plugin_provider: None,
            extra_degraded_reasons: Vec::new(),
            provider_attempts: Vec::new(),
        }
    }
}

/// Merge structured per-provider failure attribution (`provider_attempts`,
/// `degraded_reasons`, `retry_after_ms`) from failed plugin calls into the
/// chain's `attempted[]`, `degraded_reasons`, and flat `provider_attempts` (F4).
fn merge_plugin_failure_details(
    attempted: &mut [AttemptReceipt],
    degraded_reasons: &mut Vec<String>,
    details: Vec<(String, PluginFailureDetail)>,
) -> Vec<Value> {
    let mut flat_attempts: Vec<Value> = Vec::new();
    for (backend, detail) in details {
        if let Some(slot) = attempted
            .iter_mut()
            .find(|a| a.backend == backend && a.outcome != "ok" && a.provider_attempts.is_empty())
        {
            if !detail.provider_attempts.is_empty() {
                slot.provider_attempts = detail.provider_attempts.clone();
            }
            if !detail.degraded_reasons.is_empty() {
                slot.degraded_reasons = detail.degraded_reasons.clone();
            }
            if slot.retry_after_ms.is_none() {
                slot.retry_after_ms = detail.retry_after_ms;
            }
        }
        for r in detail.degraded_reasons {
            if !degraded_reasons.contains(&r) {
                degraded_reasons.push(r);
            }
        }
        flat_attempts.extend(detail.provider_attempts);
    }
    flat_attempts
}

fn infer_response_content_kind(reported: Option<&str>, content: &str) -> String {
    if let Some(k) = reported {
        let norm = k.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            return norm;
        }
    }
    // Derive conservatively from the actual response content rather than
    // echoing the caller's requested `format` (F3).
    let trimmed = content.trim_start();
    if trimmed.starts_with('#')
        || trimmed.contains("\n# ")
        || trimmed.contains("\n## ")
        || trimmed.contains("```")
        || trimmed.contains("](http")
    {
        "markdown".into()
    } else if !trimmed.is_empty() {
        "text".into()
    } else {
        "unknown".into()
    }
}

/// Filter a plugin's declared `endpoints` through `WebPolicy::check_fetch_origin`.
/// Returns `Ok(None)` when the plugin declares no external endpoints,
/// `Ok(Some(admitted))` when at least one declared endpoint passes policy, or
/// `Err(BackendFailure::Guard(PolicyDenied))` when declared endpoints exist and
/// ZERO of them pass policy (host blocks before spawning/calling the plugin).
fn filter_plugin_endpoints(
    loaded: &LoadedPlugin,
    policy: &WebPolicy,
) -> Result<Option<Vec<String>>, BackendFailure> {
    if loaded.manifest.endpoints.is_empty() {
        return Ok(None);
    }
    let mut admitted = Vec::new();
    let mut last_err = String::new();
    for raw in &loaded.manifest.endpoints {
        let parsed = validate_adapter_endpoint(&format!("plugin:{}", loaded.manifest.id), raw)
            .map_err(BackendFailure::ProviderUnavailable)?;
        match policy.check_fetch_origin(&parsed) {
            Ok(()) => admitted.push(raw.clone()),
            Err(m) => last_err = m,
        }
    }
    if admitted.is_empty() {
        return Err(BackendFailure::Guard(GuardError::PolicyDenied(if last_err.is_empty() {
            format!(
                "WEB_POLICY_DENIED: no declared endpoint for plugin:{} is admitted by WebPolicy",
                loaded.manifest.id
            )
        } else {
            last_err
        })));
    }
    Ok(Some(admitted))
}

fn ensure_web_plugin_session<'a>(
    sessions: &'a mut HashMap<String, WebPluginSession>,
    loaded: &LoadedPlugin,
    secret_envs: &[String],
    allow_loopback_override: bool,
    plugin_events: &Mutex<Vec<WebJournalEvent>>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<&'a mut WebPluginSession, BackendFailure> {
    let pid = loaded.manifest.id.as_str();
    let needs_spawn = sessions.get(pid).map(|s| s.is_dead()).unwrap_or(true);
    if needs_spawn {
        sessions.remove(pid);
        let (sess, start_ev) = WebPluginSession::spawn(
            loaded,
            secret_envs,
            false,
            allow_loopback_override,
            deadline,
            cancel,
        )?;
        plugin_events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(WebJournalEvent { payload: start_ev });
        sessions.insert(pid.to_string(), sess);
    }
    Ok(sessions.get_mut(pid).expect("just inserted web plugin session"))
}

fn record_plugin_failure_detail(
    plugin_failures: &Mutex<Vec<(String, PluginFailureDetail)>>,
    plugin_id: &str,
    detail: PluginFailureDetail,
) {
    if !detail.provider_attempts.is_empty()
        || !detail.degraded_reasons.is_empty()
        || detail.retry_after_ms.is_some()
    {
        plugin_failures
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((format!("plugin:{}", plugin_id), detail));
    }
}

#[allow(clippy::too_many_arguments)]
fn dispatch_plugin_search(
    plugin_id: &str,
    query: &str,
    limit: usize,
    recency: Option<SearchRecency>,
    policy: &WebPolicy,
    secret_envs: &[String],
    allow_loopback_override: bool,
    loaded_plugins: &HashMap<String, LoadedPlugin>,
    plugin_sessions: &Mutex<HashMap<String, WebPluginSession>>,
    plugin_events: &Mutex<Vec<WebJournalEvent>>,
    plugin_failures: &Mutex<Vec<(String, PluginFailureDetail)>>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<SearchDispatchResult, BackendFailure> {
    let loaded = loaded_plugins.get(plugin_id).ok_or_else(|| {
        BackendFailure::ProviderUnavailable(format!("plugin:{} is not loaded", plugin_id))
    })?;
    let allowed_endpoints = filter_plugin_endpoints(loaded, policy)?;

    let mut sessions = plugin_sessions.lock().unwrap_or_else(|e| e.into_inner());
    let sess = ensure_web_plugin_session(
        &mut sessions,
        loaded,
        secret_envs,
        allow_loopback_override,
        plugin_events,
        deadline,
        cancel,
    )?;
    let (res, evs) = sess.call_search(
        query,
        limit,
        recency,
        policy,
        allowed_endpoints.as_deref(),
        deadline,
        cancel,
    );
    if !evs.is_empty() {
        let mut pe = plugin_events.lock().unwrap_or_else(|e| e.into_inner());
        for payload in evs {
            pe.push(WebJournalEvent { payload });
        }
    }
    let mut out = match res {
        Ok(o) => o,
        Err(pce) => {
            record_plugin_failure_detail(plugin_failures, plugin_id, pce.detail);
            return Err(pce.failure);
        }
    };
    if recency.is_some()
        && !out.recency_applied
        && !out
            .degraded_reasons
            .iter()
            .any(|r| r.contains("recency_not_supported"))
    {
        out.degraded_reasons
            .push(format!("plugin:{}:recency_not_supported", plugin_id));
    }
    Ok(SearchDispatchResult {
        hits: out.hits,
        plugin_provider: out.provider,
        extra_degraded_reasons: out.degraded_reasons,
        provider_attempts: out.provider_attempts,
    })
}

#[allow(clippy::too_many_arguments)]
fn dispatch_plugin_extract(
    plugin_id: &str,
    requested_url: &str,
    format: OutputFormat,
    policy: &WebPolicy,
    secret_envs: &[String],
    allow_loopback_override: bool,
    resolver: &dyn DnsResolver,
    loaded_plugins: &HashMap<String, LoadedPlugin>,
    plugin_sessions: &Mutex<HashMap<String, WebPluginSession>>,
    plugin_events: &Mutex<Vec<WebJournalEvent>>,
    plugin_failures: &Mutex<Vec<(String, PluginFailureDetail)>>,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<ExtractDispatchResult, BackendFailure> {
    // 1. Pre-dispatch host guard on requested target URL (SSRF/IMDS/allow/deny/secret).
    let pre_hop = validate_and_pin_hop(requested_url, policy, secret_envs, resolver)
        .map_err(BackendFailure::Guard)?;

    // 2. Host WebPolicy guard on plugin's declared service endpoints before spawn/call.
    let loaded = loaded_plugins.get(plugin_id).ok_or_else(|| {
        BackendFailure::ProviderUnavailable(format!("plugin:{} is not loaded", plugin_id))
    })?;
    let allowed_endpoints = filter_plugin_endpoints(loaded, policy)?;

    let mut sessions = plugin_sessions.lock().unwrap_or_else(|e| e.into_inner());
    let sess = ensure_web_plugin_session(
        &mut sessions,
        loaded,
        secret_envs,
        allow_loopback_override,
        plugin_events,
        deadline,
        cancel,
    )?;
    let (res, evs) = sess.call_extract(
        pre_hop.wire_url.as_str(),
        format,
        policy,
        allowed_endpoints.as_deref(),
        deadline,
        cancel,
    );
    if !evs.is_empty() {
        let mut pe = plugin_events.lock().unwrap_or_else(|e| e.into_inner());
        for payload in evs {
            pe.push(WebJournalEvent { payload });
        }
    }
    let mut out = match res {
        Ok(o) => o,
        Err(pce) => {
            record_plugin_failure_detail(plugin_failures, plugin_id, pce.detail);
            return Err(pce.failure);
        }
    };

    // 3. Post-call host origin-error check (non-failover; preserves plugin attribution).
    if out.is_origin_error || out.status_code.is_some_and(|s| s >= 400) {
        let code = out.status_code.unwrap_or(502);
        record_plugin_failure_detail(
            plugin_failures,
            plugin_id,
            PluginFailureDetail {
                provider_attempts: out.provider_attempts,
                degraded_reasons: out.degraded_reasons,
                retry_after_ms: None,
            },
        );
        return Err(BackendFailure::OriginError {
            status: code,
            message: format!(
                "WEB_ORIGIN_HTTP_ERROR: plugin:{} reported origin HTTP {}",
                plugin_id, code
            ),
        });
    }

    // 4. Mandatory post-call host `final_url` re-validation (and F3/F4 truthfulness).
    // External plugins delegate HTTP transport; a reported `final_url` is
    // validated against host WebPolicy/SSRF guards and marked `delegated_reported`
    // (never `verified`, which is reserved for host-observed redirects).
    let requires_final_url_verification =
        policy.egress_mode == EgressMode::AllowlistOnly || !policy.fetch_deny.is_empty();
    let (validated_final, final_url_verification) = match out.final_url.as_deref() {
        Some(reported) => {
            let hop = match validate_and_pin_hop(reported, policy, secret_envs, resolver) {
                Ok(h) => h,
                Err(ge) => {
                    record_plugin_failure_detail(
                        plugin_failures,
                        plugin_id,
                        PluginFailureDetail {
                            provider_attempts: out.provider_attempts,
                            degraded_reasons: out.degraded_reasons,
                            retry_after_ms: None,
                        },
                    );
                    return Err(BackendFailure::Guard(ge));
                }
            };
            if !out
                .degraded_reasons
                .iter()
                .any(|r| r.contains("final_url_delegated"))
            {
                out.degraded_reasons
                    .push(format!("plugin:{}:final_url_delegated", plugin_id));
            }
            (hop.wire_url.to_string(), FinalUrlVerification::DelegatedReported)
        }
        None => {
            if requires_final_url_verification {
                record_plugin_failure_detail(
                    plugin_failures,
                    plugin_id,
                    PluginFailureDetail {
                        provider_attempts: out.provider_attempts,
                        degraded_reasons: out.degraded_reasons,
                        retry_after_ms: None,
                    },
                );
                return Err(BackendFailure::Guard(GuardError::PolicyDenied(format!(
                    "WEB_POLICY_DENIED: plugin:{} omitted final_url and cannot verify post-redirect final_url under strict policy",
                    plugin_id
                ))));
            }
            (pre_hop.wire_url.to_string(), FinalUrlVerification::Unverifiable)
        }
    };

    // 5. F2 empty-extraction check (failover-eligible, never reported as `ok`).
    if out.content.trim().is_empty() && out.status_code != Some(204) {
        record_plugin_failure_detail(
            plugin_failures,
            plugin_id,
            PluginFailureDetail {
                provider_attempts: out.provider_attempts,
                degraded_reasons: out.degraded_reasons,
                retry_after_ms: None,
            },
        );
        return Err(BackendFailure::EmptyExtraction(format!(
            "plugin:{} returned empty extracted content",
            plugin_id
        )));
    }

    // 6. F3 truthful `content_kind`, format-degradation, and robots-delegation disclosure.
    let actual_content_kind =
        infer_response_content_kind(out.content_kind.as_deref(), &out.content);
    if format == OutputFormat::Text
        && actual_content_kind != "text"
        && !out
            .degraded_reasons
            .iter()
            .any(|r| r.contains("format_not_supported"))
    {
        out.degraded_reasons
            .push(format!("plugin:{}:format_not_supported", plugin_id));
    }
    if policy.robots_txt == RobotsPolicy::Respect
        && !out
            .degraded_reasons
            .iter()
            .any(|r| r.contains("robots_delegated"))
    {
        out.degraded_reasons
            .push(format!("plugin:{}:robots_delegated", plugin_id));
    }

    let outcome = FetchOutcome {
        requested_url: requested_url.to_string(),
        final_url: validated_final,
        final_url_verification,
        status_code: Some(out.status_code.unwrap_or(200)),
        redirects: out.redirects.unwrap_or(0),
        ua_retried: out.ua_retried.unwrap_or(false),
        served_by: format!("plugin:{}", plugin_id),
        document: ExtractedDocument {
            content_kind: actual_content_kind,
            extraction_status: ExtractionStatus::Ok,
            title: out.title,
            content: out.content,
            error: None,
        },
        guard_error: None,
        worker_pid: None,
        terminated_by_host: false,
    };

    Ok(ExtractDispatchResult {
        outcome,
        observed_redirects: out.redirects,
        observed_ua_retried: out.ua_retried,
        plugin_provider: out.provider,
        extra_degraded_reasons: out.degraded_reasons,
        provider_attempts: out.provider_attempts,
    })
}

/// Map `builtin:http`'s `FetchOutcome` into `Result<FetchOutcome, BackendFailure>`
/// so `execute_chain` applies strict failover eligibility rules consistently.
fn classify_builtin_fetch_outcome(outcome: FetchOutcome) -> Result<FetchOutcome, BackendFailure> {
    if let Some(ge) = outcome.guard_error {
        return Err(BackendFailure::Guard(ge));
    }
    if outcome.document.extraction_status != ExtractionStatus::Error {
        return Ok(outcome);
    }
    let err = outcome
        .document
        .error
        .clone()
        .unwrap_or_else(|| "WEB_EXTRACT_ERROR: unknown error".into());
    if err.contains("WEB_CANCELLED") || err.contains("pdf_cancelled") {
        return Err(BackendFailure::Cancelled(err));
    }
    if err.contains("WEB_TIMEOUT") || err.contains("pdf_timeout") {
        return Err(BackendFailure::Timeout(err));
    }
    if err.contains("WEB_TRANSPORT_ERROR") {
        return Err(BackendFailure::Transport(err));
    }
    if err.contains("WEB_HTTP_ERROR") {
        return Err(BackendFailure::OriginError {
            status: outcome.status_code.unwrap_or(502),
            message: err,
        });
    }
    if err.contains("WEB_ROBOTS_DISALLOWED") {
        return Err(BackendFailure::RobotsDisallowed(err));
    }
    if err.contains("WEB_FETCH_TOO_LARGE") {
        return Err(BackendFailure::FetchTooLarge(err));
    }
    Err(BackendFailure::ExtractMalformed(err))
}

fn parse_search_queries(args: &Value, max_queries: usize) -> Result<Vec<String>, String> {
    let single = args.get("query").and_then(Value::as_str);
    let multi = args.get("queries").and_then(Value::as_array);
    match (single, multi) {
        (Some(_), Some(_)) => {
            Err("WEB_INVALID_ARGS: provide either \"query\" or \"queries\", not both".into())
        }
        (Some(q), None) => {
            if q.trim().is_empty() {
                Err("WEB_INVALID_ARGS: \"query\" must not be empty".into())
            } else {
                Ok(vec![q.trim().to_string()])
            }
        }
        (None, Some(arr)) => {
            if arr.is_empty() || arr.len() > max_queries {
                return Err(format!(
                    "WEB_INVALID_ARGS: \"queries\" must contain 1..={} items (deployment cap)",
                    max_queries
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err("WEB_INVALID_ARGS: every entry in \"queries\" must be a string".into());
                };
                if s.trim().is_empty() {
                    return Err("WEB_INVALID_ARGS: entries in \"queries\" must not be empty".into());
                }
                out.push(s.trim().to_string());
            }
            Ok(out)
        }
        (None, None) => {
            Err("WEB_INVALID_ARGS: missing required \"query\" or \"queries\" parameter".into())
        }
    }
}

fn parse_fetch_targets(args: &Value) -> Result<Vec<String>, String> {
    let single = args.get("url").and_then(Value::as_str);
    let multi = args.get("urls").and_then(Value::as_array);
    match (single, multi) {
        (Some(_), Some(_)) => {
            Err("WEB_INVALID_ARGS: provide either \"url\" or \"urls\", not both".into())
        }
        (Some(u), None) => {
            if u.trim().is_empty() {
                Err("WEB_INVALID_ARGS: \"url\" must not be empty".into())
            } else {
                Ok(vec![u.trim().to_string()])
            }
        }
        (None, Some(arr)) => {
            if arr.is_empty() || arr.len() > MAX_URLS_PER_FETCH_CALL {
                return Err(format!(
                    "WEB_INVALID_ARGS: \"urls\" must contain 1..={} items",
                    MAX_URLS_PER_FETCH_CALL
                ));
            }
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err("WEB_INVALID_ARGS: every entry in \"urls\" must be a string".into());
                };
                if s.trim().is_empty() {
                    return Err("WEB_INVALID_ARGS: entries in \"urls\" must not be empty".into());
                }
                out.push(s.trim().to_string());
            }
            Ok(out)
        }
        (None, None) => {
            Err("WEB_INVALID_ARGS: missing required \"url\" or \"urls\" parameter".into())
        }
    }
}
