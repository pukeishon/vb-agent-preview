//! External loop plugins: subprocess JSON-RPC backend (trusted plugins only).
//!
//! A plugin is a directory containing `plugin.json` plus an entry command.
//! The host spawns it, sends an `init` request, then pumps newline-delimited
//! JSON requests from the plugin. The plugin drives the run by calling host
//! services (`llm.complete`, `tools.execute`, `finish.try_complete`, ...);
//! all budgets, policy, journaling, verification, cancellation, and receipt
//! construction stay in [`crate::runtime::Runtime`]. The plugin can ask to
//! finish; it can never forge a receipt.
//!
//! Security boundary (explicit): subprocess + kill is lifecycle isolation
//! only. It does NOT restrict filesystem or network access. Plugins run
//! with this user's privileges and must be trusted. Sandboxing
//! (AppContainer/WASM) is deferred; this module refuses any backend other
//! than `subprocess`.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{mpsc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::journal::KIND_ENGINE;
use crate::loops::{AgentLoop, LoopOutcome};
use crate::provider::ModelProvider;
use crate::runtime::Runtime;
use crate::types::{sha256_hex, CancellationToken, CompletionResponse, GeneralOutcome, Receipt, TaskContract, ToolCall, Usage};

/// Wire protocol version spoken on plugin stdio. Refused on mismatch.
pub const PROTOCOL_VERSION: &str = "1";

/// Maximum single RPC line accepted from a plugin (defense vs runaway output).
const MAX_RPC_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Sentinel never producible as a valid JSON line (contains a raw NUL).
const OVERSIZED_LINE_SENTINEL: &str = "\0_OVERSIZED_RPC_LINE";

/// Bounded common cleanup window for rollback/teardown (C4-R4.3). One absolute
/// deadline shared by every host in a teardown pass.
pub const DEFAULT_CLEANUP_WINDOW: Duration = Duration::from_secs(5);

/// Terminal teardown outcome (C4-R4.4). `Unknown` is never reported as success.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub enum LifecycleOutcome {
    Closed,
    Unknown,
    Failed,
}

impl LifecycleOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            LifecycleOutcome::Closed => "Closed",
            LifecycleOutcome::Unknown => "Unknown",
            LifecycleOutcome::Failed => "Failed",
        }
    }
}

/// Fault-injection mode for testing bounded C4 teardown outcomes.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupFault {
    /// Simulate an unkillable child that does not exit within the cleanup window.
    Hang,
    /// Simulate a termination operation error without reaping the child.
    TerminateError,
}

/// C6 test-only settlement observation faults. Production always uses `Real`.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementFault {
    Real,
    QueryFailed,
    Stuck,
}

fn settlement_probe(fault: SettlementFault) -> crate::process::SettlementProbe {
    match fault {
        SettlementFault::Real => crate::process::SettlementProbe::Real,
        SettlementFault::QueryFailed => crate::process::SettlementProbe::QueryFailed,
        SettlementFault::Stuck => crate::process::SettlementProbe::Stuck,
    }
}

fn settlement_event(role: &str, plugin_id: &str, evidence: &crate::process::SettlementEvidence) -> Value {
    let mut v = evidence.to_value();
    v["event"] = json!("plugin_settlement");
    v["plugin_id"] = json!(plugin_id);
    v["role"] = json!(role);
    v
}

/// Bounded line reader: reads to newline without ever accumulating more
/// than `MAX_RPC_LINE_BYTES + chunk` bytes. Newline-free floods stop the
/// reader at the cap instead of buffering the whole line.
fn spawn_line_reader(mut stdout: std::process::ChildStdout) -> mpsc::Receiver<String> {
    // Bounded queue: a plugin spewing many small lines faster than the host
    // processes them applies backpressure to its own pipe once 64 lines are
    // buffered (plus in-flight chunks), instead of growing a host channel
    // without limit. Normal plugins (request-response per line) never hit
    // the bound.
    let (line_tx, line_rx) = mpsc::sync_channel::<String>(64);
    std::thread::spawn(move || {
        let _ = read_rpc_lines(&mut stdout, |line, _| {
            let text = line.map_or_else(|| OVERSIZED_LINE_SENTINEL.to_owned(), |bytes| {
                String::from_utf8_lossy(bytes).trim_end().to_string()
            });
            line_tx.send(text).is_ok()
        });
    });
    line_rx
}

/// `None` identifies oversize; `complete=false` identifies an EOF fragment.
/// An IO error is distinct from EOF for roles that commit at stream closure.
fn read_rpc_lines(stdout: &mut impl Read, mut frame: impl FnMut(Option<&[u8]>, bool) -> bool) -> std::io::Result<()> {
    let mut line = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stdout.read(&mut chunk)?;
        if n == 0 {
            if !line.is_empty() { frame(Some(&line), false); }
            return Ok(());
        }
        for &b in &chunk[..n] {
            if b == b'\n' {
                if !frame(Some(&line), true) { return Ok(()); }
                line.clear();
            } else if line.len() == MAX_RPC_LINE_BYTES {
                frame(None, false);
                return Ok(());
            } else {
                line.push(b);
            }
        }
    }
}

#[path = "compactor_plugin.rs"]
pub(crate) mod compactor_plugin;

#[path = "web_plugin.rs"]
pub(crate) mod web_plugin;

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    match Option::<OneOrMany>::deserialize(deserializer)? {
        None => Ok(Vec::new()),
        Some(OneOrMany::One(s)) => Ok(vec![s]),
        Some(OneOrMany::Many(v)) => Ok(v),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub protocol_version: String,
    pub roles: Vec<String>,
    pub backend: String,
    pub entry: PluginEntry,
    /// Tool declarations for the `tool` role: `{name, description, parameters}`
    /// where `parameters` is a JSON Schema object. Ignored for other roles.
    #[serde(default)]
    pub tools: Vec<PluginToolDecl>,
    /// Capability declarations for the composition seam (optional; absent =
    /// the plugin exposes no named capability). Not part of the frozen protocol.
    #[serde(default)]
    pub capabilities: Vec<crate::broker::CapabilityDecl>,
    /// Capability dependencies for the composition seam (optional).
    #[serde(default)]
    pub dependencies: Vec<crate::broker::DependencyDecl>,
    /// Optional credential env var names declared by a `web_search` or
    /// `web_extract` plugin (names only; never values). Passed through ONLY to
    /// the selected plugin that declares them, never to other plugins, and
    /// never bypassing the host's LLM `secret_envs`.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub api_key_env: Vec<String>,
    /// Optional upstream service endpoint URLs declared by a `web_search` or
    /// `web_extract` plugin. Validated against the IMDS floor at load time and
    /// filtered through `WebPolicy::check_fetch_origin` before dispatch.
    #[serde(default)]
    pub endpoints: Vec<String>,
    /// Required capability declaration block for `web_browser` role plugins (W4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_capabilities: Option<crate::web::browser::policy::BrowserCapabilities>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginToolDecl {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub parameters: serde_json::Value,
}

impl PluginToolDecl {
    /// OpenAI function schema as served to the model.
    pub fn schema(&self) -> Value {
        let params = if self.parameters.is_null() {
            json!({"type": "object", "properties": {}})
        } else {
            self.parameters.clone()
        };
        json!({
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": params,
            }
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginEntry {
    pub command: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct LoadedPlugin {
    pub manifest: PluginManifest,
    pub dir: PathBuf,
    /// sha256 of the raw `plugin.json` bytes.
    pub manifest_sha256: String,
    /// sha256 of each entry-command file inside the plugin directory,
    /// keyed by path relative to the plugin dir. Informational identity
    /// for reproducibility; not yet enforced.
    pub code_sha256: Vec<(String, String)>,
}

impl LoadedPlugin {
    pub(crate) fn require_role(&self, role: &str) -> Result<(), String> {
        if !matches!(
            role,
            "loop" | "tool" | "compactor" | "web_search" | "web_extract" | "web_browser"
        ) {
            return Err(format!("unsupported active role {:?}", role));
        }
        if !self.manifest.roles.iter().any(|r| r == role) {
            return Err(format!("plugin does not declare the {:?} role", role));
        }
        Ok(())
    }
}

fn plugin_code_hashes(dir: &Path, manifest: &PluginManifest) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut seen: Vec<PathBuf> = Vec::new();
    for part in &manifest.entry.command {
        if part.is_empty() {
            continue;
        }
        let cand = if Path::new(part).is_absolute() {
            PathBuf::from(part)
        } else {
            dir.join(part)
        };
        // Only files inside the plugin directory count as plugin code;
        // interpreters (python3, node, ...) are environment, not identity.
        if cand.is_file() && cand.starts_with(dir) && !seen.contains(&cand) {
            if let Ok(bytes) = fs::read(&cand) {
                let rel = cand
                    .strip_prefix(dir)
                    .unwrap_or(&cand)
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, sha256_hex(&bytes)));
                seen.push(cand);
            }
        }
    }
    out.sort();
    out
}

/// Built-in bundled plugin IDs eligible for provenance-bound bundled discovery
/// when not overridden by `--plugin-dir`, `VB_PLUGIN_DIR`, or `VB_PLUGIN_PATH`.
const BUNDLED_AUTO_DISCOVER_IDS: &[&str] = &["keyless-ring"];

/// Authentic bundled `keyless-ring` artifact bytes embedded purely to compute
/// the expected cryptographic identity (SHA-256) at runtime with ZERO
/// build-host filesystem paths embedded in the binary (F6, AP-1 R6.3).
const BUNDLED_KEYLESS_RING_MANIFEST: &[u8] =
    include_bytes!("../plugins/keyless-ring/plugin.json");
const BUNDLED_KEYLESS_RING_SCRIPT: &[u8] =
    include_bytes!("../plugins/keyless-ring/keyless_ring.py");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PluginOrigin {
    /// Resolved from explicit operator configuration (`--plugin-dir`,
    /// `VB_PLUGIN_DIR`, or `VB_PLUGIN_PATH`).
    Explicit,
    /// Resolved from the application's single trusted bundled install root;
    /// MUST pass pinned cryptographic identity verification before execution.
    Bundled,
}

fn bundled_plugin_expected_identity(id: &str) -> Option<&'static (String, Vec<(String, String)>)> {
    match id {
        "keyless-ring" => {
            static EXPECTED: OnceLock<(String, Vec<(String, String)>)> = OnceLock::new();
            Some(EXPECTED.get_or_init(|| {
                let manifest_sha = sha256_hex(BUNDLED_KEYLESS_RING_MANIFEST);
                let code_hashes = vec![(
                    "keyless_ring.py".to_string(),
                    sha256_hex(BUNDLED_KEYLESS_RING_SCRIPT),
                )];
                (manifest_sha, code_hashes)
            }))
        }
        _ => None,
    }
}

/// Single provenance-bound bundled plugin root (F6):
/// - If `VB_BUNDLED_PLUGIN_DIR` is explicitly configured (non-empty), use ONLY
///   that root.
/// - Otherwise, use ONLY `<exe_dir>/plugins` directly adjacent to the running
///   executable.
///
/// Never consults `std::env::current_dir()`, never traverses arbitrary
/// ancestors, and never embeds compile-time `CARGO_MANIFEST_DIR` paths.
fn bundled_plugin_root() -> Option<PathBuf> {
    if let Ok(d) = std::env::var("VB_BUNDLED_PLUGIN_DIR") {
        let trimmed = d.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    Some(exe_dir.join("plugins"))
}

/// Locate a plugin directory by id along with its trust origin:
/// 1. Explicit operator roots (`plugin_dir`, `VB_PLUGIN_DIR`, `VB_PLUGIN_PATH`)
///    -> `PluginOrigin::Explicit` (preserves existing explicit-plugin policy).
/// 2. For bundled default web plugins (`keyless-ring`) only, the single
///    provenance-bound `bundled_plugin_root()` -> `PluginOrigin::Bundled`
///    (subject to mandatory pinned identity verification in `load_manifest`).
fn find_plugin_dir_with_origin(
    id: &str,
    plugin_dir: Option<&Path>,
) -> Option<(PathBuf, PluginOrigin)> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(d) = plugin_dir {
        roots.push(d.to_path_buf());
    }
    if let Ok(d) = std::env::var("VB_PLUGIN_DIR") {
        if !d.is_empty() {
            roots.push(PathBuf::from(d));
        }
    }
    if let Ok(p) = std::env::var("VB_PLUGIN_PATH") {
        for r in std::env::split_paths(&p) {
            roots.push(r);
        }
    }
    for root in roots {
        for cand in [root.join(id), root.clone()] {
            if cand.join("plugin.json").is_file() {
                return Some((cand, PluginOrigin::Explicit));
            }
        }
    }
    if BUNDLED_AUTO_DISCOVER_IDS.contains(&id) {
        if let Some(root) = bundled_plugin_root() {
            let cand = root.join(id);
            if cand.join("plugin.json").is_file() {
                return Some((cand, PluginOrigin::Bundled));
            }
        }
    }
    None
}

/// Typed existence check used by `WebPolicy` optional-entry validation so
/// invalid/corrupted/tampered manifests fail closed instead of matching error text.
pub(crate) fn plugin_exists(id: &str, plugin_dir: Option<&Path>) -> bool {
    find_plugin_dir_with_origin(id, plugin_dir).is_some()
}

/// Built-in tool names (including `run_tests`/`run_lint` aliases and host web/browser tools).
/// A plugin tool may never shadow these.
pub const BUILTIN_TOOL_NAMES: [&str; 30] = [
    crate::planning::SAVE,
    crate::planning::READ,
    crate::task_plan::NAME,
    crate::memory::MEMORY_SEARCH_TOOL,
    crate::memory::MEMORY_OPEN_TOOL,
    crate::memory::MEMORY_SAVE_TOOL,
    "read_file", "read_files", "write_file", "apply_patch", "apply_patch_v4a", "run_command", "run_tests", "run_lint", "git_diff",
    "list_files", "search_files", "git_status", "git_snapshot", "load_skill",
    "web_search", "web_fetch", "web_artifact_read",
    "browser_open", "browser_navigate", "browser_snapshot", "browser_act",
    "browser_screenshot", "browser_close", "browser_eval",
];

fn valid_env_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn validate_web_plugin_fields(manifest: &PluginManifest) -> Result<(), String> {
    for env_name in &manifest.api_key_env {
        if !valid_env_var_name(env_name) {
            return Err(format!(
                "invalid api_key_env name {:?} in plugin {:?}: expected [A-Za-z_][A-Za-z0-9_]*",
                env_name, manifest.id
            ));
        }
    }
    for ep in &manifest.endpoints {
        crate::web::guard::validate_adapter_endpoint(&format!("plugin:{}", manifest.id), ep)?;
    }
    Ok(())
}

fn valid_tool_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Load and validate a plugin manifest. Refusals are errors, never panics.
/// Role and tool-name checks are applied by [`load_plugin`]; this entry point
/// validates the manifest itself and is used by the conformance check.
pub fn load_manifest(id: &str, plugin_dir: Option<&Path>) -> Result<LoadedPlugin, String> {
    let (dir, origin) = find_plugin_dir_with_origin(id, plugin_dir)
        .ok_or_else(|| format!("plugin {:?} not found (pass --plugin-dir or set VB_PLUGIN_PATH)", id))?;
    let raw = fs::read_to_string(dir.join("plugin.json"))
        .map_err(|e| format!("read plugin.json: {}", e))?;
    let m: PluginManifest =
        serde_json::from_str(&raw).map_err(|e| format!("parse plugin.json: {}", e))?;
    if m.id != id {
        return Err(format!("plugin.json id {:?} != requested {:?}", m.id, id));
    }
    if m.protocol_version != PROTOCOL_VERSION {
        return Err(format!(
            "protocol_version {:?} != host {:?}",
            m.protocol_version, PROTOCOL_VERSION
        ));
    }
    if m.backend != "subprocess" {
        return Err(format!(
            "backend {:?} unsupported by this host (only 'subprocess'; trusted plugins only)",
            m.backend
        ));
    }
    if m.entry.command.is_empty() || m.entry.command[0].is_empty() {
        return Err("plugin entry.command is empty".into());
    }
    if !m.api_key_env.is_empty() || !m.endpoints.is_empty() {
        validate_web_plugin_fields(&m)?;
    }
    let manifest_sha256 = sha256_hex(raw.as_bytes());
    let code_sha256 = plugin_code_hashes(&dir, &m);
    if origin == PluginOrigin::Bundled {
        let Some((expected_manifest_sha, expected_code_sha)) = bundled_plugin_expected_identity(id)
        else {
            return Err(format!(
                "bundled plugin {:?} identity verification failed: no pinned bundled identity",
                id
            ));
        };
        if &manifest_sha256 != expected_manifest_sha || &code_sha256 != expected_code_sha {
            return Err(format!(
                "bundled plugin {:?} identity verification failed at {}: expected manifest_sha256={} code_sha256={:?}, got manifest_sha256={} code_sha256={:?}",
                id,
                dir.display(),
                expected_manifest_sha,
                expected_code_sha,
                manifest_sha256,
                code_sha256
            ));
        }
    }
    Ok(LoadedPlugin { manifest: m, dir, manifest_sha256, code_sha256 })
}

/// Load and validate a plugin manifest for a specific role. Refusals are
/// errors, never panics. `required_role` is the role the caller needs
/// (`"loop"`, `"tool"`, `"compactor"`, `"web_search"`, or `"web_extract"`).
pub fn load_plugin(id: &str, plugin_dir: Option<&Path>, required_role: &str) -> Result<LoadedPlugin, String> {
    if required_role == "compactor" && !crate::compactor::valid_plugin_id(id) {
        return Err("invalid compactor plugin id".into());
    }
    if matches!(required_role, "web_search" | "web_extract" | "web_browser")
        && crate::web::policy::parse_plugin_backend(&format!("plugin:{}", id)).is_none()
    {
        return Err(format!("invalid web plugin id {:?}", id));
    }
    let loaded = load_manifest(id, plugin_dir)?;
    for role in &loaded.manifest.roles {
        // Reserved declarations remain inert, as in `plugin check`.
        if !matches!(
            role.as_str(),
            "loop"
                | "tool"
                | "compactor"
                | "web_search"
                | "web_extract"
                | "web_browser"
                | "hook"
                | "provider"
        ) {
            return Err(format!("unknown role {:?}", role));
        }
    }
    loaded.require_role(required_role)?;
    if matches!(required_role, "web_search" | "web_extract" | "web_browser") {
        validate_web_plugin_fields(&loaded.manifest)?;
    }
    if required_role == "web_browser" || loaded.manifest.roles.iter().any(|r| r == "web_browser") {
        match loaded.manifest.browser_capabilities.as_ref() {
            Some(caps) => caps.validate()?,
            None => {
                return Err(format!(
                    "web_browser plugin {:?} is missing required browser_capabilities",
                    loaded.manifest.id
                ));
            }
        }
    } else if let Some(ref caps) = loaded.manifest.browser_capabilities {
        caps.validate()?;
    }
    if required_role == "compactor" && (loaded.manifest.version.trim().is_empty()
        || loaded.manifest.version.len() > 128
        || loaded.code_sha256.is_empty()) {
        return Err("compactor requires a version and at least one hashed entry file".into());
    }
    if required_role == "tool" {
        let m = &loaded.manifest;
        if m.tools.is_empty() {
            return Err("tool-role plugin declares no tools".into());
        }
        let mut seen: Vec<&str> = Vec::new();
        for t in &m.tools {
            if !valid_tool_name(&t.name) {
                return Err(format!("tool name {:?} must match [a-z][a-z0-9_]*", t.name));
            }
            if BUILTIN_TOOL_NAMES.contains(&t.name.as_str()) {
                return Err(format!("tool name {:?} shadows a built-in tool", t.name));
            }
            if seen.contains(&t.name.as_str()) {
                return Err(format!("duplicate tool name {:?}", t.name));
            }
            seen.push(&t.name);
        }
    }
    Ok(loaded)
}

/// Severity of a conformance diagnostic.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// One actionable conformance finding.
#[derive(Debug, Clone, Serialize)]
pub struct Diagnostic {
    pub severity: Severity,
    pub phase: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
}

impl Diagnostic {
    fn error(phase: &str, message: impl Into<String>, help: Option<String>) -> Self {
        Self { severity: Severity::Error, phase: phase.into(), message: message.into(), help }
    }
    fn warning(phase: &str, message: impl Into<String>, help: Option<String>) -> Self {
        Self { severity: Severity::Warning, phase: phase.into(), message: message.into(), help }
    }
    fn info(phase: &str, message: impl Into<String>, help: Option<String>) -> Self {
        Self { severity: Severity::Info, phase: phase.into(), message: message.into(), help }
    }
}

/// Manifest validation result.
#[derive(Debug, Default, Serialize)]
pub struct ManifestReport {
    pub passed: bool,
    pub id: Option<String>,
    pub version: Option<String>,
    pub protocol_version: Option<String>,
    pub backend: Option<String>,
    pub roles: Vec<String>,
    pub entry: Option<Vec<String>>,
    pub manifest_sha256: Option<String>,
    pub code_sha256: Vec<(String, String)>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Per-role conformance result.
#[derive(Debug, Serialize)]
pub struct RoleReport {
    pub role: String,
    pub passed: bool,
    pub diagnostics: Vec<Diagnostic>,
    pub observations: Vec<String>,
}

impl RoleReport {
    fn new(role: &str) -> Self {
        Self { role: role.into(), passed: true, diagnostics: Vec::new(), observations: Vec::new() }
    }
}

/// Full conformance report for `vb-agent plugin check`.
#[derive(Debug, Serialize)]
pub struct CheckReport {
    pub plugin_id: String,
    pub plugin_dir: Option<String>,
    pub manifest: ManifestReport,
    pub roles: Vec<RoleReport>,
    pub passed: bool,
}

/// Which roles to probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleFilter {
    All,
    Loop,
    Tool,
    Compactor,
    WebSearch,
    WebExtract,
    WebBrowser,
}

/// The credential env var names the host strips by default. The run path
/// supplies the effective `api_key_env`; the standalone `plugin check`
/// command has no config context, so it strips this default set plus the
/// name heuristic.
pub const DEFAULT_SECRET_ENVS: &[&str] = &["OPENAI_API_KEY"];

/// Run the conformance check for a plugin id.
///
/// `secret_envs` are the env var names the host treats as credentials; they
/// are stripped from the probe's plugin subprocesses exactly as the runtime
/// strips them, so the check exercises the same spawn environment.
pub fn check_plugin(
    id: &str,
    plugin_dir: Option<&Path>,
    filter: RoleFilter,
    secret_envs: &[String],
) -> CheckReport {
    let manifest = check_manifest(id, plugin_dir);
    let mut roles = Vec::new();
    let declared = manifest.roles.clone();
    let wanted: Vec<&str> = match filter {
        RoleFilter::All => declared
            .iter()
            .map(|s| s.as_str())
            .filter(|r| {
                matches!(
                    *r,
                    "loop" | "tool" | "compactor" | "web_search" | "web_extract" | "web_browser"
                )
            })
            .collect(),
        RoleFilter::Loop => vec!["loop"],
        RoleFilter::Tool => vec!["tool"],
        RoleFilter::Compactor => vec!["compactor"],
        RoleFilter::WebSearch => vec!["web_search"],
        RoleFilter::WebExtract => vec!["web_extract"],
        RoleFilter::WebBrowser => vec!["web_browser"],
    };
    for role in wanted {
        if !declared.iter().any(|r| r == role) {
            let mut rr = RoleReport::new(role);
            rr.passed = false;
            rr.diagnostics.push(Diagnostic::error(
                "manifest",
                format!("plugin does not declare the {:?} role", role),
                Some("add the role to the manifest \"roles\" array".into()),
            ));
            roles.push(rr);
            continue;
        }
        let loaded = match load_plugin(id, plugin_dir, role) {
            Ok(l) => l,
            Err(e) => {
                let mut rr = RoleReport::new(role);
                rr.passed = false;
                rr.diagnostics.push(Diagnostic::error("manifest", e, None));
                roles.push(rr);
                continue;
            }
        };
        let mut rr = match role {
            "loop" => probe_loop(&loaded, secret_envs),
            "tool" => probe_tool(&loaded, secret_envs),
            "compactor" => compactor_plugin::probe(&loaded, secret_envs),
            "web_search" => web_plugin::probe_web_search(&loaded, secret_envs),
            "web_extract" => web_plugin::probe_web_extract(&loaded, secret_envs),
            "web_browser" => web_plugin::probe_web_browser(&loaded, secret_envs),
            _ => unreachable!(),
        };
        rr.role = role.into();
        roles.push(rr);
    }
    let passed = manifest.passed && roles.iter().all(|r| r.passed);
    CheckReport {
        plugin_id: id.into(),
        plugin_dir: plugin_dir.map(|p| p.to_string_lossy().into_owned()),
        manifest,
        roles,
        passed,
    }
}

fn check_manifest(id: &str, plugin_dir: Option<&Path>) -> ManifestReport {
    let mut report = ManifestReport { id: Some(id.into()), ..Default::default() };
    let loaded = match load_manifest(id, plugin_dir) {
        Ok(l) => l,
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "manifest",
                e,
                Some("check plugin.json and the plugin search directory".into()),
            ));
            return report;
        }
    };
    let m = &loaded.manifest;
    report.passed = true;
    report.id = Some(m.id.clone());
    report.version = Some(m.version.clone());
    report.protocol_version = Some(m.protocol_version.clone());
    report.backend = Some(m.backend.clone());
    report.roles = m.roles.clone();
    report.entry = Some(m.entry.command.clone());
    report.manifest_sha256 = Some(loaded.manifest_sha256.clone());
    report.code_sha256 = loaded.code_sha256.clone();

    let mut has_supported = false;
    let mut has_web_role = false;
    let mut has_browser_role = false;
    for r in &m.roles {
        match r.as_str() {
            "loop" | "tool" | "compactor" => has_supported = true,
            "web_search" | "web_extract" => {
                has_supported = true;
                has_web_role = true;
            }
            "web_browser" => {
                has_supported = true;
                has_web_role = true;
                has_browser_role = true;
            }
            "hook" | "provider" => report.diagnostics.push(Diagnostic::info(
                "manifest",
                format!("role {:?} is reserved and not implemented by this host", r),
                Some("supported roles: loop, tool, compactor, web_search, web_extract, web_browser".into()),
            )),
            other => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "manifest",
                    format!("unknown role {:?}", other),
                    Some("supported roles: loop, tool, compactor, web_search, web_extract, web_browser".into()),
                ));
            }
        }
    }
    if has_web_role || !m.api_key_env.is_empty() || !m.endpoints.is_empty() {
        if let Err(e) = validate_web_plugin_fields(m) {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error("manifest", e, None));
        }
    }
    if has_browser_role {
        match m.browser_capabilities.as_ref() {
            Some(caps) => {
                if let Err(e) = caps.validate() {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error("manifest", e, None));
                }
            }
            None => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "manifest",
                    format!(
                        "web_browser plugin {:?} is missing required browser_capabilities",
                        m.id
                    ),
                    Some("add a valid browser_capabilities object to plugin.json".into()),
                ));
            }
        }
    } else if let Some(ref caps) = m.browser_capabilities {
        if let Err(e) = caps.validate() {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error("manifest", e, None));
        }
    }
    if !has_supported {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "manifest",
            "no supported role declared",
            Some(
                "add \"loop\", \"tool\", \"compactor\", \"web_search\", \"web_extract\", or \"web_browser\" to the manifest \"roles\" array"
                    .into(),
            ),
        ));
    }
    report
}

/// Serialize a completion result and attach the host's authoritative messages.
fn completion_result_value(resp: &CompletionResponse, messages: &[Value]) -> Value {
    let mut v = serde_json::to_value(resp).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("messages".into(), json!(messages));
    }
    v
}

/// Reap the plugin child: grace for a cooperative exit, then kill. Returns
/// the exit code, or `None` when the child had to be killed.
fn reap_child(child_opt: Option<&mut Option<Child>>) -> Option<i32> {
    // `take` so a subsequent `ChildGuard::drop` sees `None` and does not call
    // `kill_child` a second time on an already-reaped child.
    let mut child = child_opt?.take()?;
    if let Ok(Some(st)) = child.try_wait() {
        return Some(st.code().unwrap_or(-1));
    }
    std::thread::sleep(Duration::from_millis(200));
    match child.try_wait() {
        Ok(Some(st)) => Some(st.code().unwrap_or(-1)),
        _ => {
            kill_child_bounded(&mut child, None, Instant::now() + DEFAULT_CLEANUP_WINDOW, None, None);
            None
        }
    }
}

/// Owns the plugin child and guarantees it is killed and reaped on every
/// exit path (including early returns), so a misbehaving plugin cannot leak.
struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }
    fn opt(&mut self) -> &mut Option<Child> {
        &mut self.0
    }
    fn reap(&mut self) -> Option<i32> {
        reap_child(Some(&mut self.0))
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(c) = self.0.as_mut() {
            // Tree-aware cleanup: a plugin can spawn helpers that outlive it,
            // and an early return (e.g. a malformed init reply) must not leave
            // them running. Immediate-child kill/wait would leak them.
            kill_child_bounded(c, None, Instant::now() + DEFAULT_CLEANUP_WINDOW, None, None);
        }
    }
}


/// Init only grants readiness on a successful response, never a request or refusal.
fn is_ready_init_response(frame: &Value) -> bool {
    frame.get("id").and_then(Value::as_u64) == Some(0)
        && frame.get("method").is_none()
        && frame.get("ok").and_then(Value::as_bool) == Some(true)
}

fn probe_loop(loaded: &LoadedPlugin, secret_envs: &[String]) -> RoleReport {
    let mut report = RoleReport::new("loop");
    let spawned = match spawn_plugin(loaded, secret_envs) {
        Ok(c) => c,
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "spawn",
                format!("failed to spawn plugin: {}", e),
                Some("check entry.command and the interpreter path".into()),
            ));
            return report;
        }
    };
    let SpawnedPlugin { child, start: _, guard: _tree } = spawned;
    let mut child = child;
    let stdin = child.stdin.take().expect("plugin stdin");
    let writer = spawn_stdin_writer(stdin);
    let stdout = child.stdout.take().expect("plugin stdout");
    let stderr_h = child.stderr.take().expect("plugin stderr");
    let line_rx = spawn_line_reader(stdout);
    let err_rx = spawn_stderr_tail(stderr_h);
    let mut guard = ChildGuard::new(child);
    let cancel = CancellationToken::new();

    let mut messages: Vec<Value> = vec![
        json!({"role": "system", "content": "plugin conformance check"}),
        json!({"role": "user", "content": "fix add(a, b) so add(1, 2) == 3"}),
    ];
    let pinned_prefix = messages.clone();
    let mut llm_calls = 0usize;
    let mut tool_calls = 0usize;
    let mut saw_init_reply = false;
    let mut saw_finish = false;
    let mut saw_general_finish = false;
    let mut saw_loop_done = false;
    // Issued-but-unanswered tool call ids, in batch order. An id is discharged
    // by an in-order `tools.execute` or by an in-order synthetic tool reply in
    // a validated history mutation.
    let mut pending: Vec<String> = Vec::new();
    // Ids already executed in this attempt; a consumed id must not re-run.
    let mut consumed: std::collections::HashSet<String> = std::collections::HashSet::new();
    // The exact envelopes the host issued (id -> name + parsed args).
    let mut issued: std::collections::HashMap<String, (String, Value)> =
        std::collections::HashMap::new();
    let mut last_completion: Option<CompletionResponse> = None;
    // One assistant append per completion (protocol: call it once).
    let mut assistant_appended = false;

    let init = json!({
        "id": 0, "method": "init",
        "params": {
            "protocol_version": PROTOCOL_VERSION,
            "contract": {
                "task_id": "plugin-check", "goal": "conformance check",
                "scope_paths": ["src"], "test_command": ["cargo", "test"],
                "verification": null,
                "max_budget": {"max_steps": 8, "max_wall_seconds": 60.0,
                               "max_tool_seconds": 60.0, "max_output_tokens": 100000},
                "base_ref": "HEAD"
            },
            "tool_schemas": [],
            "messages": messages,
            "plugin": {"id": loaded.manifest.id, "version": loaded.manifest.version}
        }
    });
    if write_line_deadline(&writer, &init, Duration::from_secs(10), None, guard.opt()).is_err() {
        report.passed = false;
        report.diagnostics
            .push(Diagnostic::error("handshake", "failed to write init to the plugin", None));
        return report;
    }

    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if saw_loop_done {
            break;
        }
        let remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(r) => r,
            None => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "timeout",
                    "plugin did not finish within 30s",
                    Some("check for a loop that never calls loop.done".into()),
                ));
                break;
            }
        };
        let line = match line_rx.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(l) => l,
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };
        if line == OVERSIZED_LINE_SENTINEL {
            report.passed = false;
            report.diagnostics
                .push(Diagnostic::error("protocol", "plugin line exceeds the protocol cap", None));
            break;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "protocol",
                    format!("malformed JSON line: {}", e),
                    Some("stdout must be one JSON object per line; diagnostics go to stderr".into()),
                ));
                break;
            }
        };
        if !saw_init_reply {
            if !is_ready_init_response(&req) {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "handshake",
                    "first plugin message must be a successful init response (id 0, no method, ok=true)",
                    Some("reply to init with {\"id\": 0, \"ok\": true, \"result\": {...}}".into()),
                ));
                break;
            }
            saw_init_reply = true;
            continue;
        }
        let id = req.get("id").and_then(|v| v.as_u64());
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let Some(id) = id else {
            report.passed = false;
            report.diagnostics
                .push(Diagnostic::error("protocol", "request missing numeric id", None));
            break;
        };
        if method.is_empty() {
            report.passed = false;
            report.diagnostics
                .push(Diagnostic::error("protocol", "request missing method", None));
            break;
        }
        // The probe's finish response is always COMPLETE. Match the host's
        // post-completion RPC gate before dispatching or mutating probe state.
        if (saw_finish || saw_general_finish) && method != "loop.done" {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "completion",
                format!("request {:?} after COMPLETE", method),
                Some("after a complete receipt send loop.done and exit".into()),
            ));
            let resp = json!({"id": id, "ok": false,
                "error": {"code": "plugin_finished", "message": "receipt already issued; plugin must exit"}});
            if write_line_deadline(&writer, &resp, Duration::from_secs(10), Some(&cancel), guard.opt()).is_err() {
                break;
            }
            continue;
        }
        let resp: Value = match method {
            "llm.complete" => {
                llm_calls += 1;
                let candidate: Vec<Value> = match req.pointer("/params/messages") {
                    Some(v) => match v.as_array() {
                        Some(a) => a.clone(),
                        None => {
                            report.passed = false;
                            report.diagnostics.push(Diagnostic::error(
                                "messages",
                                "llm.complete messages must be an array",
                                None,
                            ));
                            let resp = json!({"id": id, "ok": false,
                                   "error": {"code": "invalid_params", "message": "messages must be an array"}});
                            if write_line_deadline(&writer, &resp, Duration::from_secs(10), Some(&cancel), guard.opt()).is_err() {
                                break;
                            }
                            continue;
                        }
                    },
                    None => messages.clone(),
                };
                // Same gate as the runtime: the candidate must satisfy the
                // pinned-prefix, pairing, and exact-prefix provenance lineage
                // rules (identical round-trip, exact-prefix truncation, or
                // exact-suffix extension). Divergent in-place modification,
                // reordering, or insertion before existing occurrences is
                // rejected fail-closed.
                let mut rejected: Option<String> = None;
                match crate::runtime::validate_history(&candidate, &pinned_prefix) {
                    Ok(()) => {
                        let common = messages
                            .iter()
                            .zip(candidate.iter())
                            .take_while(|(a, b)| a == b)
                            .count();
                        if common < messages.len() && common < candidate.len() {
                            rejected = Some(format!(
                                "llm.complete cannot modify, reorder, or insert before existing origin-bearing occurrence at index {common}"
                            ));
                        }
                    }
                    Err(e) => rejected = Some(e),
                }
                if let Some(e) = rejected {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error(
                        "messages",
                        format!("plugin supplied its own messages instead of adopting the host's returned messages: {}", e),
                        Some("always adopt the `messages` returned by host services; llm.complete only admits identical history, exact-prefix truncation, or exact-suffix extension".into()),
                    ));
                    let resp = json!({"id": id, "ok": false,
                           "error": {"code": "invalid_params", "message": e}});
                    if write_line_deadline(&writer, &resp, Duration::from_secs(10), Some(&cancel), guard.opt()).is_err() {
                        break;
                    }
                    continue;
                }
                if llm_calls > 2 {
                    json!({"id": id, "ok": false,
                           "error": {"code": "budget_exhausted", "message": "host budget exhausted"}})
                } else {
                    messages = candidate;
                    crate::runtime::discharge_issued_replies(&mut pending, &messages);
                    let cr = if llm_calls == 1 {
                        let tc1 = ToolCall { extra_content: None,
                            id: "1".into(),
                            name: "read_file".into(),
                            args: json!({"path": "src/lib.rs"}),
                            args_raw: "{\"path\":\"src/lib.rs\"}".into(),
                        };
                        let tc2 = ToolCall { extra_content: None,
                            id: "2".into(),
                            name: "git_diff".into(),
                            args: json!({}),
                            args_raw: "{}".into(),
                        };
                        issued.insert(tc1.id.clone(), (tc1.name.clone(), tc1.args.clone()));
                        issued.insert(tc2.id.clone(), (tc2.name.clone(), tc2.args.clone()));
                        CompletionResponse {
                            text: None,
                            tool_calls: vec![tc1, tc2],
                            usage: Usage { prompt_tokens: 0, completion_tokens: 0,
                                            reasoning_tokens: None, cached_tokens: None,
                                            cache_read_tokens: None, cache_write_tokens: None,
                                            estimated: true, cost_usd: None, cost_origin: None },
                            reasoning: None, reasoning_key: None, reasoning_content: None,
                            reasoning_details: None, codex_reasoning_items: None,
                            responses_output: None, finish_reason: Some("tool_calls".into()),
                            returned_model: None, provider_raw: None,
                        }
                    } else {
                        CompletionResponse {
                            text: Some("done".into()),
                            tool_calls: vec![],
                            usage: Usage { prompt_tokens: 0, completion_tokens: 0,
                                            reasoning_tokens: None, cached_tokens: None,
                                            cache_read_tokens: None, cache_write_tokens: None,
                                            estimated: true, cost_usd: None, cost_origin: None },
                            reasoning: None, reasoning_key: None, reasoning_content: None,
                            reasoning_details: None, codex_reasoning_items: None,
                            responses_output: None, finish_reason: Some("stop".into()),
                            returned_model: None, provider_raw: None,
                        }
                    };
                    // A successful replacement retires the old FIFO, not its bindings.
                    pending = cr.tool_calls.iter().map(|tc| tc.id.clone()).collect();
                    last_completion = Some(cr.clone());
                    assistant_appended = false;
                    json!({"id": id, "ok": true, "result": completion_result_value(&cr, &messages)})
                }
            }
            "tools.execute" => {
                tool_calls += 1;
                let tc: ToolCall =
                    match serde_json::from_value(req.get("params").cloned().unwrap_or(json!({}))) {
                        Ok(tc) => tc,
                        Err(e) => {
                            report.passed = false;
                            report.diagnostics.push(Diagnostic::error(
                                "pairing",
                                format!("tools.execute params are not a tool call: {}", e),
                                None,
                            ));
                            let resp = json!({"id": id, "ok": false,
                                              "error": {"code": "invalid_params", "message": e.to_string()}});
                            if write_line_deadline(&writer, &resp, Duration::from_secs(10), Some(&cancel), guard.opt()).is_err() {
                                break;
                            }
                            continue;
                        }
                    };
                let binding = issued.get(&tc.id).map(|(name, args)| (name.as_str(), args));
                if let Err(rejection) = crate::runtime::validate_tool_dispatch(
                    &messages, &pending, &tc, binding, consumed.contains(&tc.id),
                ) {
                    use crate::runtime::DispatchRejection;
                    let (phase, message, code) = match rejection {
                        DispatchRejection::OutOfOrder(expected) => (
                            "pairing", format!("tool call mismatch: expected {}, got {}:{}", expected, tc.id, tc.name), "out-of-order tool call"),
                        DispatchRejection::BoundMismatch => (
                            "envelope", format!("tool call mismatch: tool call {} no longer matches its issued envelope", tc.id), "TOOL_ENVELOPE_MISMATCH"),
                        DispatchRejection::Unbound => (
                            "envelope", format!("tool call {} has no issued envelope", tc.id), "TOOL_ENVELOPE_UNBOUND"),
                        DispatchRejection::InvalidEnvelope(reason) => (
                            "envelope", format!("tool call {} has an inconsistent envelope: {}", tc.id, reason), "TOOL_ENVELOPE_MISMATCH"),
                        DispatchRejection::InvalidId(reason) => (
                            "pairing", format!("TOOL_ID_REJECTED: {}", reason), "TOOL_ID_REJECTED"),
                    };
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error(phase, message, Some("dispatch valid, unconsumed calls in batch order".into())));
                    let resp = json!({"id": id, "ok": false,
                        "error": {"code": "invalid_params", "message": code}});
                    if write_line_deadline(&writer, &resp, Duration::from_secs(10), Some(&cancel), guard.opt()).is_err() {
                        break;
                    }
                    continue;
                }
                consumed.insert(tc.id.clone());
                pending.retain(|id| id != &tc.id);
                // Mirror the runtime exactly: append a tool message only when
                // the validated transcript actually has a pending call for
                // this id (Runtime::execute_tool gates on
                // history_has_pending_tool_call). Withholding
                // session.messages.append_assistant is valid, so an issued
                // call may legitimately have no pending assistant turn; a
                // synthetic orphan tool message would make the checker reject
                // a plugin the production runtime accepts.
                if crate::runtime::history_has_pending_tool_call(&messages, &tc.id) {
                    messages.push(json!({"role": "tool", "tool_call_id": tc.id,
                                        "content": "[UNTRUSTED tool result] mock-output"}));
                }
                json!({"id": id, "ok": true,
                       "result": {"ok": true, "output": "mock-output", "truncated": false,
                                  "policy": "MOCK", "messages": messages}})
            }
            "session.messages.get" => {
                json!({"id": id, "ok": true, "result": {"messages": messages}})
            }
            "session.messages.append_assistant" => {
                // Protocol: call it once per completion, before executing tools
                // or calling finish.*. A second append is an error.
                if assistant_appended {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error(
                        "messages",
                        "assistant turn already appended for the last completion",
                        Some("call session.messages.append_assistant once per llm.complete".into()),
                    ));
                    json!({"id": id, "ok": false,
                           "error": {"code": "invalid_params", "message": "assistant turn already appended for last completion"}})
                } else if let Some(c) = &last_completion {
                    messages.push(crate::runtime::build_assistant_message(c));
                    assistant_appended = true;
                    json!({"id": id, "ok": true, "result": {"messages": messages}})
                } else {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error(
                        "messages",
                        "no completion to append: call llm.complete first",
                        Some("call llm.complete before session.messages.append_assistant".into()),
                    ));
                    json!({"id": id, "ok": false,
                           "error": {"code": "invalid_params", "message": "no completion to append"}})
                }
            }
            "session.messages.append" => {
                let mut rejected: Option<String> = None;
                let mut accepted: Option<Vec<Value>> = None;
                match req.pointer("/params/messages").and_then(|m| m.as_array()).cloned() {
                    Some(msgs) => {
                        let mut candidate = messages.clone();
                        candidate.extend(msgs);
                        match crate::runtime::validate_history_mutation(&candidate, &pinned_prefix) {
                            Ok(()) => accepted = Some(candidate),
                            Err(e) => rejected = Some(e),
                        }
                    }
                    None => rejected = Some("messages must be an array".into()),
                }
                if let Some(e) = rejected {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error(
                        "messages",
                        format!("session.messages.append rejected: {}", e),
                        Some("keep the pinned prefix and answer pending calls in order".into()),
                    ));
                    json!({"id": id, "ok": false,
                           "error": {"code": "invalid_params", "message": e}})
                } else {
                    messages = accepted.unwrap();
                    crate::runtime::discharge_issued_replies(&mut pending, &messages);
                    json!({"id": id, "ok": true, "result": {"messages": messages}})
                }
            }
            "session.messages.set" => {
                let mut rejected: Option<String> = None;
                let mut accepted: Option<Vec<Value>> = None;
                match req.pointer("/params/messages").and_then(|m| m.as_array()).cloned() {
                    Some(msgs) => match crate::runtime::validate_history_mutation(&msgs, &pinned_prefix) {
                        Ok(()) => {
                            let common = messages
                                .iter()
                                .zip(msgs.iter())
                                .take_while(|(a, b)| a == b)
                                .count();
                            if common < messages.len() && common < msgs.len() {
                                rejected = Some(format!(
                                    "session.messages.set cannot modify, reorder, or insert before existing origin-bearing occurrence at index {common}"
                                ));
                            } else {
                                accepted = Some(msgs);
                            }
                        }
                        Err(e) => rejected = Some(e),
                    },
                    None => rejected = Some("messages must be an array".into()),
                }
                if let Some(e) = rejected {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error(
                        "messages",
                        format!("session.messages.set rejected: {}", e),
                        Some("the pinned host prefix must be preserved".into()),
                    ));
                    json!({"id": id, "ok": false,
                           "error": {"code": "invalid_params", "message": e}})
                } else {
                    messages = accepted.unwrap();
                    last_completion = None;
                    assistant_appended = false;
                    crate::runtime::discharge_issued_replies(&mut pending, &messages);
                    json!({"id": id, "ok": true, "result": {"messages": messages}})
                }
            }
            "budget.status" => json!({"id": id, "ok": true, "result": {
                "steps_used": llm_calls, "max_steps": 8, "elapsed_seconds": 0.0,
                "max_wall_seconds": 60.0, "in_final_reserve": false,
                "exhausted": llm_calls >= 8}}),
            "cancel.status" => json!({"id": id, "ok": true, "result": {"cancelled": false}}),
            "tools.schemas" => json!({"id": id, "ok": true, "result": {"schemas": []}}),
            "finish.try_complete" | "finish.final_verify" => {
                saw_finish = true;
                json!({"id": id, "ok": true, "result": {
                    "complete": true, "hard_stop": false,
                    "receipt": {"verdict": "COMPLETE"}}})
            }
            "finish.general" => {
                saw_general_finish = true;
                json!({"id": id, "ok": true, "result": {
                    "accepted": true, "termination": "answered", "delivered": false,
                    "answer": "harness-only general answer (plugin check mock)"}})
            }
            "loop.done" => {
                saw_loop_done = true;
                json!({"id": id, "ok": true, "result": {"done": true}})
            }
            other => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "protocol",
                    format!("unknown method {:?}", other),
                    Some("see docs/plugin-protocol.md for the supported methods".into()),
                ));
                json!({"id": id, "ok": false,
                       "error": {"code": "unknown_method", "message": format!("unknown method {:?}", other)}})
            }
        };
        if write_line_deadline(&writer, &resp, Duration::from_secs(10), Some(&cancel), guard.opt())
            .is_err()
        {
            break;
        }
    }

    let exit_code = guard.reap();
    let _stderr_tail: String = err_rx.recv_timeout(Duration::from_millis(200)).unwrap_or_default();

    if !saw_init_reply {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "handshake",
            "plugin never replied to init",
            Some("the first plugin message must be the init response".into()),
        ));
    }
    if llm_calls == 0 {
        report.diagnostics.push(Diagnostic::warning(
            "conformance",
            "no llm.complete call observed",
            Some("a loop plugin is expected to call llm.complete at least once".into()),
        ));
    }
    if tool_calls == 0 {
        report.diagnostics.push(Diagnostic::warning(
            "conformance",
            "no tools.execute call observed",
            None,
        ));
    }
    if !pending.is_empty() {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "pairing",
            format!("{} tool call(s) from llm.complete were never dispatched", pending.len()),
            Some("execute every tool call from llm.complete via tools.execute, in batch order".into()),
        ));
    }
    if !saw_finish && !saw_general_finish && !saw_loop_done {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "completion",
            "plugin neither completed nor sent loop.done",
            Some("call finish.try_complete/final_verify (Execute) or finish.general (General), or send loop.done".into()),
        ));
    }
    if saw_loop_done && !saw_finish && !saw_general_finish {
        report.diagnostics.push(Diagnostic::warning(
            "completion",
            "plugin exited voluntarily via loop.done without a host-issued receipt (the run would be INCOMPLETE)",
            Some("call finish.try_complete/final_verify to let the host decide completion".into()),
        ));
    }
    match exit_code {
        Some(0) => {}
        Some(c) => report.diagnostics.push(Diagnostic::warning(
            "exit",
            format!("plugin exited with code {}", c),
            None,
        )),
        None => report.diagnostics.push(Diagnostic::warning(
            "exit",
            "plugin did not exit cleanly and was killed",
            None,
        )),
    }
    report.observations = vec![
        format!("llm_calls={}", llm_calls),
        format!("tool_calls={}", tool_calls),
        format!("finish={}", saw_finish || saw_general_finish),
        format!("general_finish={}", saw_general_finish),
        format!("loop_done={}", saw_loop_done),
        format!("exit_code={:?}", exit_code),
    ];
    report
}

fn probe_tool(loaded: &LoadedPlugin, secret_envs: &[String]) -> RoleReport {
    let mut report = RoleReport::new("tool");
    let spawned = match spawn_plugin(loaded, secret_envs) {
        Ok(c) => c,
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "spawn",
                format!("failed to spawn plugin: {}", e),
                Some("check entry.command and the interpreter path".into()),
            ));
            return report;
        }
    };
    let SpawnedPlugin { child, start: _, guard: _tree } = spawned;
    let mut child = child;
    let stdin = child.stdin.take().expect("plugin stdin");
    let writer = spawn_stdin_writer(stdin);
    let stdout = child.stdout.take().expect("plugin stdout");
    let stderr_h = child.stderr.take().expect("plugin stderr");
    let line_rx = spawn_line_reader(stdout);
    let err_rx = spawn_stderr_tail(stderr_h);
    let mut guard = ChildGuard::new(child);
    let cancel = CancellationToken::new();

    let names: Vec<String> = loaded.manifest.tools.iter().map(|t| t.name.clone()).collect();
    let init = json!({
        "id": 0, "method": "init",
        "params": {
            "protocol_version": PROTOCOL_VERSION,
            "plugin": {"id": loaded.manifest.id, "version": loaded.manifest.version},
            "tools": names,
            "capabilities": ["host.call"],
        }
    });
    if write_line_deadline(&writer, &init, Duration::from_secs(10), None, guard.opt()).is_err() {
        report.passed = false;
        report.diagnostics
            .push(Diagnostic::error("handshake", "failed to write init to the plugin", None));
        return report;
    }
    let line = match line_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(l) => l,
        Err(_) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "handshake",
                "plugin did not reply to init within 10s",
                Some("reply with {\"id\": 0, \"ok\": true, \"result\": {\"ready\": true}}".into()),
            ));
            return report;
        }
    };
    let resp: Value = match serde_json::from_str(&line) {
        Ok(v) => v,
        Err(e) => {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "handshake",
                format!("init reply is not JSON: {}", e),
                None,
            ));
            return report;
        }
    };
    if !is_ready_init_response(&resp) {
        report.passed = false;
        report.diagnostics.push(Diagnostic::error(
            "handshake",
            format!("bad init reply: {:?}", resp),
            Some("reply with {\"id\": 0, \"ok\": true, \"result\": {\"ready\": true}}".into()),
        ));
        return report;
    }

    for (i, tool) in loaded.manifest.tools.iter().enumerate() {
        let args = sample_args_from_schema(&tool.parameters);
        let req = json!({"id": i + 1, "method": "execute",
                        "params": {"name": tool.name, "args": args}});
        if write_line_deadline(&writer, &req, Duration::from_secs(10), Some(&cancel), guard.opt())
            .is_err()
        {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "execute",
                format!("failed to send execute for tool {}", tool.name),
                None,
            ));
            break;
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let resp: Value = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error("execute", format!("tool {} did not respond within 30s", tool.name), None));
                break json!({});
            }
            let line = match line_rx.recv_timeout(remaining) {
                Ok(l) => l,
                Err(_) => {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error("execute", format!("tool {} did not respond within 30s", tool.name), None));
                    break json!({});
                }
            };
            let frame: Value = match serde_json::from_str(&line) {
                Ok(v) => v,
                Err(e) => {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error("execute", format!("tool {} reply is not JSON: {}", tool.name, e), None));
                    break json!({});
                }
            };
            if frame.get("method").is_some() && frame.get("ok").is_none() {
                if frame.get("id").and_then(Value::as_u64).is_none()
                    || frame.get("method").and_then(Value::as_str).is_none_or(str::is_empty)
                    || !frame.get("params").is_some_and(Value::is_object)
                {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error("envelope", "malformed nested request", None));
                    break json!({});
                }
                // The checker has no Runtime authority or capability registry. It
                // validates E1 framing, but never executes the requested effect.
                let code = if frame["method"] == "host.call" { "authorization_denied" } else { "unknown_method" };
                let reply = json!({"id":frame["id"], "ok":false,
                    "error":{"code":code, "message":"plugin check does not dispatch capabilities"}});
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() || write_line_deadline(&writer, &reply, remaining, Some(&cancel), guard.opt()).is_err() {
                    report.passed = false;
                    report.diagnostics.push(Diagnostic::error("execute", "failed to reply to nested request", None));
                    break json!({});
                }
                continue;
            }
            break frame;
        };
        if !report.passed { break; }
        if resp.get("id").and_then(|v| v.as_u64()) != Some((i + 1) as u64) {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "pairing",
                format!("tool {} reply id mismatch: {:?}", tool.name, resp.get("id")),
                None,
            ));
        }
        // `ok` must be a boolean. A missing or non-boolean status is a
        // malformed response, not a sample-argument rejection.
        let ok = match resp.get("ok").and_then(|v| v.as_bool()) {
            Some(v) => v,
            None => {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "envelope",
                    format!("tool {} reply has no boolean \"ok\" status: {:?}", tool.name, resp),
                    Some("reply with {\"ok\": true, \"result\": {\"output\": \"...\"}} or {\"ok\": false, \"error\": {\"code\": \"...\", \"message\": \"...\"}}".into()),
                ));
                continue;
            }
        };
        if !ok {
            // A well-formed error envelope for schema-derived sample args is a
            // warning (the args may simply not apply), not a failure.
            let envelope_ok = resp
                .get("error")
                .and_then(|e| e.as_object())
                .map(|e| {
                    e.get("code").and_then(|c| c.as_str()).is_some()
                        && e.get("message").and_then(|m| m.as_str()).is_some()
                })
                .unwrap_or(false);
            if envelope_ok {
                report.diagnostics.push(Diagnostic::warning(
                    "execute",
                    format!("tool {} returned an error for the schema-derived sample args: {:?}", tool.name, resp.get("error")),
                    Some("the response shape was not validated; check the tool's args schema and implementation".into()),
                ));
            } else {
                report.passed = false;
                report.diagnostics.push(Diagnostic::error(
                    "envelope",
                    format!("tool {} error reply has no code/message envelope: {:?}", tool.name, resp.get("error")),
                    Some("reply with {\"ok\": false, \"error\": {\"code\": \"...\", \"message\": \"...\"}}".into()),
                ));
            }
            continue;
        }
        let result = resp.get("result").cloned().unwrap_or(json!({}));
        if result.get("output").and_then(|v| v.as_str()).is_none() {
            report.passed = false;
            report.diagnostics.push(Diagnostic::error(
                "shape",
                format!("tool {} result missing output string", tool.name),
                Some("reply with {\"ok\": true, \"result\": {\"output\": \"...\", \"truncated\": false}}".into()),
            ));
        }
    }

    drop(writer);
    let exit_code = guard.reap();
    let _stderr_tail: String = err_rx.recv_timeout(Duration::from_millis(200)).unwrap_or_default();
    match exit_code {
        Some(0) => {}
        Some(c) => report.diagnostics.push(Diagnostic::warning(
            "exit",
            format!("plugin exited with code {}", c),
            None,
        )),
        None => report.diagnostics.push(Diagnostic::warning(
            "exit",
            "plugin did not exit after stdin closed and was killed",
            None,
        )),
    }
    report.observations = vec![
        format!("tools={}", loaded.manifest.tools.len()),
        format!("exit_code={:?}", exit_code),
    ];
    report
}

/// Derive sample args from a tool's JSON Schema so the probe can exercise
/// any declared tool without a hardcoded sample table.
fn sample_args_from_schema(schema: &Value) -> Value {
    let mut obj = serde_json::Map::new();
    if let Some(props) = schema.get("properties").and_then(|p| p.as_object()) {
        for (k, v) in props {
            obj.insert(k.clone(), sample_value(v));
        }
    }
    Value::Object(obj)
}

fn sample_value(schema: &Value) -> Value {
    match schema.get("type").and_then(|t| t.as_str()) {
        Some("number") | Some("integer") => json!(1),
        Some("boolean") => json!(true),
        Some("array") => json!([]),
        Some("object") => json!({}),
        _ => json!("sample"),
    }
}

#[derive(Debug)]
pub(crate) struct RpcError {
    pub(crate) code: String,
    pub(crate) message: String,
    pub(crate) fatal_protocol: bool,
}

impl RpcError {
    pub(crate) fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into(), fatal_protocol: false }
    }

    pub(crate) fn protocol(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into(), fatal_protocol: true }
    }
}

/// Structured error from a plugin `execute`: either a transport failure
/// (`cancelled` / `deadline_exceeded` / `plugin_error`) or a plugin-reported
/// error code. Preserved across the nested-call boundary.
#[derive(Debug)]
pub(crate) struct PluginExecError {
    pub code: String,
    pub message: String,
    pub protocol_error: bool,
}

/// Agent loop backed by an external subprocess plugin.
///
/// Loading failures produce an `Incomplete` receipt (journaled), never a panic.
pub struct PluginLoop {
    pub id: String,
    pub plugin_dir: Option<PathBuf>,
    /// Env var names the host treats as credentials; never forwarded to the
    /// plugin subprocess.
    pub secret_envs: Vec<String>,
}

impl PluginLoop {
    pub fn new(id: String, plugin_dir: Option<PathBuf>, secret_envs: Vec<String>) -> Self {
        Self {
            id,
            plugin_dir,
            secret_envs,
        }
    }
}

impl AgentLoop for PluginLoop {
    fn run(
        &mut self,
        rt: &mut Runtime,
        contract: &TaskContract,
        provider: &dyn ModelProvider,
        cancel: &CancellationToken,
    ) -> LoopOutcome {
        // Prefer the manifest registered and validated before `broker.freeze()`
        // so the executed bytes are the validated bytes. The fallback preserves
        // direct `PluginLoop` use outside `Runtime::run`.
        let loaded = match rt.take_loop_plugin() {
            Some(l) => l,
            None => match load_plugin(&self.id, self.plugin_dir.as_deref(), "loop") {
                Ok(l) => l,
                Err(e) => {
                    rt.journal(
                        KIND_ENGINE,
                        json!({"event": "plugin_load_error", "plugin_id": self.id, "reason": e}),
                        0, 0, 0.0,
                    );
                    return if rt.is_general() {
                        LoopOutcome::General(rt.general_outcome_from_stop(contract, cancel))
                    } else {
                        LoopOutcome::Verified(rt.incomplete_receipt(contract))
                    };
                }
            },
        };
        run_plugin(rt, contract, provider, cancel, &loaded, &self.secret_envs)
    }
}

fn resolve_program(dir: &Path, prog: &str) -> PathBuf {
    let p = Path::new(prog);
    if p.is_absolute() || prog.contains('/') || prog.contains('\\') {
        if p.is_absolute() { p.to_path_buf() } else { dir.join(p) }
    } else {
        PathBuf::from(prog)
    }
}

struct SpawnedPlugin {
    child: Child,
    start: Instant,
    /// Kept alive for the plugin's lifetime: on Windows the Job Object kills
    /// descendants even when the plugin exits before the host reaps it.
    guard: crate::process::TreeGuard,
}

/// Env vars that are unconditionally stripped from plugin subprocesses in
/// ordinary runtime mode and may only be forwarded in explicit host-enabled
/// loopback test/probe mode (F5).
pub(crate) const PROBE_ONLY_PLUGIN_ENVS: &[&str] = &["VB_RING_ENDPOINTS_JSON"];

/// Sanitized plugin child environment, assembled through the shared
/// policy env builder (`PolicyManifest::build_env_without`) so plugin
/// spawn and command execution strip secrets by one implementation
/// (PA-2 Phase 2). Plugin-specific name policy is pre-applied to the
/// base map: `DEFAULT_SECRET_ENVS` and (unless `allow_probe_envs`)
/// probe-only names are removed, and names matching the historical
/// plugin heuristic (upper-case contains KEY/TOKEN/SECRET/PASSWORD)
/// are removed unless explicitly allowed for this plugin. Explicitly
/// allowed pairs ride in as env overrides; builder retention still
/// drops any name in `secret_envs`, matching the previous
/// host-secrets-always-removed rule. The builder additionally strips
/// its structured `is_secret` class (e.g. `AWS_*`), which is stricter
/// than the old plugin-only filter; no previously stripped name passes.
pub(crate) fn plugin_child_env(
    host: Vec<(String, String)>,
    secret_envs: &[String],
    allowed_env_names: &[String],
    allow_probe_envs: bool,
) -> Vec<(String, String)> {
    let name_eq = |a: &str, b: &str| a == b || (cfg!(windows) && a.eq_ignore_ascii_case(b));
    let explicitly_allowed = |k: &str| allowed_env_names.iter().any(|a| name_eq(a, k));
    let heuristic_strip = |k: &str| {
        let up = k.to_ascii_uppercase();
        !explicitly_allowed(k)
            && (up.contains("KEY") || up.contains("TOKEN") || up.contains("SECRET") || up.contains("PASSWORD"))
    };
    let mut base: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (k, v) in &host {
        if DEFAULT_SECRET_ENVS.iter().any(|s| name_eq(s, k)) {
            continue;
        }
        if !allow_probe_envs && PROBE_ONLY_PLUGIN_ENVS.iter().any(|s| name_eq(s, k)) {
            continue;
        }
        if heuristic_strip(k) {
            continue;
        }
        base.insert(k.clone(), v.clone());
    }
    let mut manifest = crate::policy::PolicyManifest::default();
    manifest.env_overrides = host
        .iter()
        .filter(|(k, _)| {
            explicitly_allowed(k)
                && !DEFAULT_SECRET_ENVS.iter().any(|s| name_eq(s, k))
                && (allow_probe_envs || !PROBE_ONLY_PLUGIN_ENVS.iter().any(|s| name_eq(s, k)))
        })
        .cloned()
        .collect();
    manifest.build_env_without(base, secret_envs)
}
fn spawn_plugin(loaded: &LoadedPlugin, secret_envs: &[String]) -> std::io::Result<SpawnedPlugin> {
    spawn_plugin_with_allowed_envs(loaded, secret_envs, &[], false)
}

fn spawn_plugin_with_allowed_envs(
    loaded: &LoadedPlugin,
    secret_envs: &[String],
    allowed_env_names: &[String],
    allow_probe_envs: bool,
) -> std::io::Result<SpawnedPlugin> {
    let dir = &loaded.dir;
    let prog = resolve_program(dir, &loaded.manifest.entry.command[0]);
    let mut cmd = Command::new(&prog);
    cmd.args(&loaded.manifest.entry.command[1..])
        .current_dir(dir)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Sanitized environment: pass through the host environment minus
    // secret-looking keys (no API keys / tokens leak to the plugin), but
    // keep runtime essentials (PATH, APPDATA, ...) so interpreters and
    // shims actually start. Plugins are trusted code (see module docs);
    // the point here is secret hygiene, not sandboxing.
    //
    // `secret_envs` (the host LLM provider's credentials) are ALWAYS removed
    // explicitly by name first, even if a plugin attempts to declare them in
    // `api_key_env`. `PROBE_ONLY_PLUGIN_ENVS` (e.g. `VB_RING_ENDPOINTS_JSON`)
    // are also stripped unconditionally unless `allow_probe_envs` is explicitly
    // enabled by the host for loopback test fixtures (F5). Only explicitly
    // declared `allowed_env_names` for this selected plugin bypass the
    // KEY/TOKEN/SECRET/PASSWORD heuristic strip.
    cmd.env_clear();
    for (k, v) in plugin_child_env(std::env::vars().collect(), secret_envs, allowed_env_names, allow_probe_envs) {
        cmd.env(&k, &v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // NOTE: CREATE_NO_WINDOW is intentionally NOT set here. The
        // WindowsApps python3 execution-alias stub hangs when spawned
        // with piped stdio + CREATE_NO_WINDOW (observed 2026-11-06: plugin
        // alive but silent until wall budget). Tool subprocesses in
        // process.rs keep CREATE_NO_WINDOW; plugins need working stdio.
        //
        // Spawn with CREATE_SUSPENDED -> AssignProcessToJobObject -> ResumeThread
        // so Job Object containment is established before the child executes its
        // first instruction, failing closed if Job assignment or resume fails.
        let _ = Command::new("cmd"); // keep import path honest on all cfgs
        cmd.creation_flags(crate::process::win_job::CREATE_SUSPENDED);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
            });
        }
    }
    let start = Instant::now();
    let mut child = cmd.spawn()?;
    let guard = match crate::process::TreeGuard::try_assign(&child) {
        Ok(g) => g,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, e));
        }
    };
    #[cfg(windows)]
    if let Err(e) = crate::process::win_job::resume_process_threads(child.id()) {
        guard.terminate();
        let _ = child.kill();
        let _ = child.wait();
        return Err(std::io::Error::new(std::io::ErrorKind::Other, e));
    }
    Ok(SpawnedPlugin { child, start, guard })
}

#[cfg(windows)]
enum TaskkillOutcome {
    ExitedOk,
    TimedOut,
    Failed(String),
}

#[cfg(windows)]
fn run_taskkill_bounded(pid: u32, deadline: Instant, taskkill_prog: Option<&Path>) -> TaskkillOutcome {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    if Instant::now() >= deadline {
        return TaskkillOutcome::TimedOut;
    }
    let pid_str = pid.to_string();
    let prog = taskkill_prog.unwrap_or_else(|| Path::new("taskkill"));
    let mut tk = match Command::new(prog)
        .args(["/PID", &pid_str, "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return TaskkillOutcome::Failed(format!("taskkill spawn: {}", e)),
    };
    loop {
        if Instant::now() >= deadline {
            let _ = tk.kill();
            let _ = tk.try_wait();
            return TaskkillOutcome::TimedOut;
        }
        match tk.try_wait() {
            Ok(Some(st)) => {
                if st.success() {
                    return TaskkillOutcome::ExitedOk;
                }
                return TaskkillOutcome::Failed(format!("taskkill exited with {}", st));
            }
            Ok(None) => {
                let sleep_for = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(5));
                if !sleep_for.is_zero() {
                    std::thread::sleep(sleep_for);
                }
            }
            Err(e) => return TaskkillOutcome::Failed(format!("taskkill try_wait: {}", e)),
        }
    }
}

struct TerminateReapResult {
    timely_reaped: bool,
    observed_reaped: bool,
    observed_exit: Option<i32>,
    cleanup_error: Option<String>,
}

fn append_err(dst: &mut Option<String>, msg: String) {
    *dst = Some(match dst.take() {
        Some(prev) => format!("{}; {}", prev, msg),
        None => msg,
    });
}

fn direct_kill_and_observe(
    child: &mut Child,
    guard: Option<&crate::process::TreeGuard>,
    cleanup_error: &mut Option<String>,
) -> (bool, Option<i32>) {
    if let Some(g) = guard {
        g.terminate();
    }
    match child.try_wait() {
        Ok(Some(st)) => return (true, st.code()),
        Ok(None) => {}
        Err(e) => append_err(cleanup_error, format!("try_wait: {}", e)),
    }
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 {
            let err = std::io::Error::last_os_error();
            append_err(cleanup_error, format!("kill(-{}): {}", pid, err));
            if let Err(ke) = child.kill() {
                append_err(cleanup_error, format!("child.kill: {}", ke));
            }
        }
    }
    #[cfg(windows)]
    {
        if let Err(e) = child.kill() {
            // If the child just exited between try_wait and kill, observe it cleanly;
            // otherwise preserve the kill error.
            if let Ok(Some(st)) = child.try_wait() {
                return (true, st.code());
            }
            append_err(cleanup_error, format!("child.kill: {}", e));
        }
    }
    match child.try_wait() {
        Ok(Some(st)) => (true, st.code()),
        Ok(None) => (false, None),
        Err(e) => {
            append_err(cleanup_error, format!("try_wait: {}", e));
            (false, None)
        }
    }
}

/// Terminate `child` (and its tree) and reap within `deadline`. Evaluates
/// `deadline` BEFORE accepting any reap as timely so an already-expired or
/// late-observed exit never reports `Closed`. A confirmed cleanup error always
/// yields `Failed` even when a fallback reap succeeds; observed final process
/// state is preserved separately.
fn kill_child_bounded(
    child: &mut Child,
    guard: Option<&crate::process::TreeGuard>,
    deadline: Instant,
    fault: Option<CleanupFault>,
    taskkill_prog: Option<&Path>,
) -> TerminateReapResult {
    let mut cleanup_error: Option<String> = match fault {
        Some(CleanupFault::TerminateError) => Some("injected termination failure".into()),
        _ => None,
    };

    // Unix containment is the process group, and the root's pid anchors it
    // only until `try_wait` reaps the root (a reaped pid is free for reuse).
    // Signal the group first, so a root that exits on its own cannot orphan
    // descendants the way it would if only the root handle were observed.
    #[cfg(unix)]
    let group_signalled = fault.is_none() && {
        let pid = child.id() as i32;
        pid > 0 && unsafe { libc::kill(-pid, libc::SIGKILL) } == 0
    };

    // Evaluate deadline BEFORE accepting any try_wait/reap as timely (T-C4-01).
    if Instant::now() >= deadline {
        return match fault {
            Some(CleanupFault::Hang) | Some(CleanupFault::TerminateError) => {
                let (observed_reaped, observed_exit) = match child.try_wait() {
                    Ok(Some(st)) => (true, st.code()),
                    Ok(None) => (false, None),
                    Err(e) => {
                        append_err(&mut cleanup_error, format!("try_wait: {}", e));
                        (false, None)
                    }
                };
                TerminateReapResult {
                    timely_reaped: false,
                    observed_reaped,
                    observed_exit,
                    cleanup_error,
                }
            }
            None => {
                // Deadline already expired: do not spawn taskkill or sleep, but do
                // not leave a killable child alive by omission (T-C4-04).
                let (observed_reaped, observed_exit) =
                    direct_kill_and_observe(child, guard, &mut cleanup_error);
                TerminateReapResult {
                    timely_reaped: false,
                    observed_reaped,
                    observed_exit,
                    cleanup_error,
                }
            }
        };
    }

    match child.try_wait() {
        Ok(Some(st)) => {
            let timely = Instant::now() < deadline;
            if let Some(g) = guard {
                g.terminate();
            }
            return TerminateReapResult {
                timely_reaped: timely,
                observed_reaped: true,
                observed_exit: st.code(),
                cleanup_error,
            };
        }
        Ok(None) => {}
        Err(e) => {
            append_err(&mut cleanup_error, format!("try_wait: {}", e));
            let timely = reap_until(child, deadline);
            let (observed_reaped, observed_exit) = match timely {
                Some(code) => (true, code),
                None => match child.try_wait() {
                    Ok(Some(st)) => (true, st.code()),
                    _ => (false, None),
                },
            };
            return TerminateReapResult {
                timely_reaped: false,
                observed_reaped,
                observed_exit,
                cleanup_error,
            };
        }
    }

    match fault {
        Some(CleanupFault::Hang) | Some(CleanupFault::TerminateError) => {
            let timely = reap_until(child, deadline);
            let (observed_reaped, observed_exit) = match timely {
                Some(code) => (true, code),
                None => match child.try_wait() {
                    Ok(Some(st)) => (true, st.code()),
                    _ => (false, None),
                },
            };
            return TerminateReapResult {
                timely_reaped: timely.is_some(),
                observed_reaped,
                observed_exit,
                cleanup_error,
            };
        }
        None => {}
    }

    #[cfg(unix)]
    {
        if let Some(g) = guard {
            g.terminate();
        }
        let pid = child.id() as i32;
        if unsafe { libc::kill(-pid, libc::SIGKILL) } != 0 {
            let err = std::io::Error::last_os_error();
            // When the group was already signalled at entry, ESRCH here just
            // means it is now empty. Otherwise the tree kill is unproven and
            // the failure is recorded (fail closed), with a direct kill as the
            // fallback for a child that never led its own group.
            if !(group_signalled && err.raw_os_error() == Some(libc::ESRCH)) {
                append_err(&mut cleanup_error, format!("kill(-{}): {}", pid, err));
                if let Err(ke) = child.kill() {
                    if let Ok(Some(st)) = child.try_wait() {
                        return TerminateReapResult {
                            timely_reaped: Instant::now() < deadline,
                            observed_reaped: true,
                            observed_exit: st.code(),
                            cleanup_error,
                        };
                    }
                    append_err(&mut cleanup_error, format!("child.kill: {}", ke));
                }
            }
        }
        let timely = reap_until(child, deadline);
        if let Some(code) = timely {
            return TerminateReapResult {
                timely_reaped: true,
                observed_reaped: true,
                observed_exit: code,
                cleanup_error,
            };
        }
        let (observed_reaped, observed_exit) =
            direct_kill_and_observe(child, guard, &mut cleanup_error);
        TerminateReapResult {
            timely_reaped: false,
            observed_reaped,
            observed_exit,
            cleanup_error,
        }
    }

    #[cfg(windows)]
    {
        let _ = taskkill_prog;
        // Run taskkill before TreeGuard::terminate so a live child is targeted
        // by taskkill rather than racing ahead with TerminateJobObject.
        let mut timed_out = false;
        match run_taskkill_bounded(child.id(), deadline, taskkill_prog) {
            TaskkillOutcome::ExitedOk => {}
            TaskkillOutcome::TimedOut => {
                timed_out = true;
            }
            TaskkillOutcome::Failed(e) => {
                append_err(&mut cleanup_error, e);
            }
        }
        if let Some(g) = guard {
            g.terminate();
        }
        if timed_out || Instant::now() >= deadline {
            // Deadline expired (e.g. taskkill timeout): still issue a bounded
            // non-blocking direct kill so a killable child does not survive
            // (T-C4-04), without extending the deadline.
            let (observed_reaped, observed_exit) =
                direct_kill_and_observe(child, guard, &mut cleanup_error);
            return TerminateReapResult {
                timely_reaped: false,
                observed_reaped,
                observed_exit,
                cleanup_error,
            };
        }
        if cleanup_error.is_some() {
            if let Err(e) = child.kill() {
                if let Ok(Some(st)) = child.try_wait() {
                    return TerminateReapResult {
                        timely_reaped: Instant::now() < deadline,
                        observed_reaped: true,
                        observed_exit: st.code(),
                        cleanup_error,
                    };
                }
                append_err(&mut cleanup_error, format!("child.kill: {}", e));
            }
        }
        let timely = reap_until(child, deadline);
        if let Some(code) = timely {
            return TerminateReapResult {
                timely_reaped: true,
                observed_reaped: true,
                observed_exit: code,
                cleanup_error,
            };
        }
        let (observed_reaped, observed_exit) =
            direct_kill_and_observe(child, guard, &mut cleanup_error);
        TerminateReapResult {
            timely_reaped: false,
            observed_reaped,
            observed_exit,
            cleanup_error,
        }
    }
}

fn kill_opt_bounded(
    child: &mut Option<Child>,
    guard: Option<&crate::process::TreeGuard>,
    deadline: Instant,
    fault: Option<CleanupFault>,
    taskkill_prog: Option<&Path>,
) -> TerminateReapResult {
    match child.as_mut() {
        Some(c) => kill_child_bounded(c, guard, deadline, fault, taskkill_prog),
        None => {
            if let Some(g) = guard {
                g.terminate();
            }
            TerminateReapResult {
                timely_reaped: Instant::now() < deadline,
                observed_reaped: true,
                observed_exit: None,
                cleanup_error: None,
            }
        }
    }
}

/// Reap the direct child strictly before `deadline`. Returns `Some(exit_code)`
/// only when observed before `deadline`, or `None` when the window expired.
fn reap_until(child: &mut Child, deadline: Instant) -> Option<Option<i32>> {
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        if let Ok(Some(st)) = child.try_wait() {
            return Some(st.code());
        }
        let sleep_for = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(10));
        if !sleep_for.is_zero() {
            std::thread::sleep(sleep_for);
        }
    }
}

/// Terminal outcome classification (C4-R4.4 + 2026-11-16 owner adjudication).
/// Confirmed cleanup error yields `Failed` even if fallback reaped; otherwise
/// confirmed timely reap yields `Closed`; otherwise `Unknown`.
#[cfg(test)]
fn classify_outcome(timely_reaped: bool, cleanup_error: Option<&str>) -> LifecycleOutcome {
    if cleanup_error.is_some() {
        LifecycleOutcome::Failed
    } else if timely_reaped {
        LifecycleOutcome::Closed
    } else {
        LifecycleOutcome::Unknown
    }
}

/// Terminal classification with C6 settlement evidence. C4 precedence is
/// unchanged: a confirmed cleanup error is `Failed`; an untimely reap is
/// `Unknown`/`cleanup_unknown`. Only a timely reap may reach settlement, and
/// `Closed` requires an affirmative `ActiveProcesses == 0` observation on
/// Windows (or `NotApplicable` on non-Windows targets).
fn classify_terminal(
    res: &TerminateReapResult,
    evidence: &crate::process::SettlementEvidence,
) -> (LifecycleOutcome, &'static str) {
    if res.cleanup_error.is_some() {
        (LifecycleOutcome::Failed, "cleanup_failed")
    } else if !res.timely_reaped {
        (LifecycleOutcome::Unknown, "cleanup_unknown")
    } else if !evidence.allows_closed() {
        (LifecycleOutcome::Unknown, "settlement_unknown")
    } else {
        (LifecycleOutcome::Closed, "")
    }
}

struct RpcStats {
    counts: HashMap<String, usize>,
    total_ms: u128,
    max_ms: u128,
}

impl RpcStats {
    fn record(&mut self, method: &str, ms: u128) {
        *self.counts.entry(method.to_string()).or_insert(0) += 1;
        self.total_ms += ms;
        if ms > self.max_ms {
            self.max_ms = ms;
        }
    }
}

/// Spawned stderr tail collector: keeps only the last 8192 bytes while
/// draining to EOF, so a stderr-flooding plugin cannot grow host memory.
fn spawn_stderr_tail(mut stderr_h: std::process::ChildStderr) -> mpsc::Receiver<String> {
    let (err_tx, err_rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut tail: std::collections::VecDeque<u8> = std::collections::VecDeque::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stderr_h.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    tail.extend(&chunk[..n]);
                    while tail.len() > 8192 {
                        tail.pop_front();
                    }
                }
                Err(_) => break,
            }
        }
        let v: Vec<u8> = tail.into_iter().collect();
        let _ = err_tx.send(String::from_utf8_lossy(&v).into_owned());
    });
    err_rx
}

fn write_line(stdin: &mut impl Write, v: &Value) -> std::io::Result<()> {
    writeln!(stdin, "{}", serde_json::to_string(v).unwrap_or_else(|_| "{}".into()))?;
    stdin.flush()
}

/// Deadline-aware stdin writer on a dedicated thread.
///
/// `ChildStdin::write_all` blocks with no timeout/cancellation. Running the
/// write on its own thread lets the host enforce a deadline and cancellation:
/// on cancel/timeout we kill the child, which closes the pipe read end so
/// the writer unblocks with an error. LIMITATION: if the child refuses to
/// die (uninterruptible kernel wait), the writer thread can outlive the call
/// until the pipe closes; we do not join it indefinitely.
pub struct StdinWriter {
    tx: mpsc::Sender<(String, mpsc::Sender<Result<(), String>>)>,
    join: std::thread::JoinHandle<()>,
}

fn spawn_stdin_writer(stdin: ChildStdin) -> StdinWriter {
    let (tx, rx) = mpsc::channel::<(String, mpsc::Sender<Result<(), String>>)>();
    let join = std::thread::spawn(move || {
        let mut s = stdin;
        while let Ok((payload, resp_tx)) = rx.recv() {
            let mut buf = payload.clone().into_bytes();
            buf.push(b'\n');
            let res = s
                .write_all(&buf)
                .and_then(|_| s.flush())
                .map_err(|e| e.to_string());
            let _ = resp_tx.send(res);
        }
    });
    StdinWriter { tx, join }
}

fn write_line_deadline(
    writer: &StdinWriter,
    v: &Value,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
    kill: &mut Option<Child>,
) -> Result<(), String> {
    write_line_deadline_opt(writer, v, timeout, cancel, Some(kill))
}

fn write_line_deadline_opt(
    writer: &StdinWriter,
    v: &Value,
    timeout: Duration,
    cancel: Option<&CancellationToken>,
    mut kill: Option<&mut Option<Child>>,
) -> Result<(), String> {
    if let Some(c) = cancel {
        if c.is_cancelled() {
            if let Some(k) = kill.as_deref_mut() {
                let _ = kill_opt_bounded(k, None, Instant::now() + DEFAULT_CLEANUP_WINDOW, None, None);
            }
            return Err("cancelled".into());
        }
    }
    let payload = serde_json::to_string(v).unwrap_or_else(|_| "{}".into());
    let (resp_tx, resp_rx) = mpsc::channel::<Result<(), String>>();
    if writer.tx.send((payload, resp_tx)).is_err() {
        if let Some(k) = kill.as_deref_mut() {
            let _ = kill_opt_bounded(k, None, Instant::now() + DEFAULT_CLEANUP_WINDOW, None, None);
        }
        return Err("writer thread gone".into());
    }
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(c) = cancel {
            if c.is_cancelled() {
                if let Some(k) = kill.as_deref_mut() {
                    let _ = kill_opt_bounded(k, None, Instant::now() + DEFAULT_CLEANUP_WINDOW, None, None);
                }
                // Give writer a brief chance to notice the closed pipe.
                let _ = resp_rx.recv_timeout(Duration::from_millis(200));
                return Err("cancelled".into());
            }
        }
        let remaining = match deadline.checked_duration_since(Instant::now()) {
            Some(r) => r,
            None => {
                if let Some(k) = kill.as_deref_mut() {
                    let _ = kill_opt_bounded(k, None, Instant::now() + DEFAULT_CLEANUP_WINDOW, None, None);
                }
                return Err("plugin write timed out".into());
            }
        };
        let poll = remaining.min(Duration::from_millis(50));
        match resp_rx.recv_timeout(poll) {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => {
                if let Some(k) = kill.as_deref_mut() {
                    let _ = kill_opt_bounded(k, None, Instant::now() + DEFAULT_CLEANUP_WINDOW, None, None);
                }
                return Err(format!("write to plugin: {}", e));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                if let Some(k) = kill.as_deref_mut() {
                    let _ = kill_opt_bounded(k, None, Instant::now() + DEFAULT_CLEANUP_WINDOW, None, None);
                }
                return Err("plugin writer disconnected".into());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
        }
    }
}

/// Strict NDJSON frame classification (C2-R2.2).
///
/// - `method` present and `ok` absent → nested request.
/// - `method` absent and `ok` present with the outstanding `host_req_id` → the
///   `execute` response.
/// - anything else → protocol error (desync): the caller marks the plugin dead,
///   kills its tree and fails the call closed. The host never guesses a resync.
enum FrameKind {
    NestedRequest,
    Response,
    ProtocolError(String),
}

fn classify_frame(resp: &Value, want_id: &Option<Value>) -> FrameKind {
    let has_method = resp.get("method").is_some();
    let has_ok = resp.get("ok").is_some();
    match (has_method, has_ok) {
        (true, false) => FrameKind::NestedRequest,
        (true, true) => FrameKind::ProtocolError("frame carries both method and ok".into()),
        (false, true) => {
            if resp.get("id") == want_id.as_ref() {
                FrameKind::Response
            } else {
                FrameKind::ProtocolError("response id mismatch".into())
            }
        }
        (false, false) => FrameKind::ProtocolError("frame has neither method nor ok".into()),
    }
}

enum CallRawError {
    Cancelled,
    TimedOut(String),
    Protocol(String),
    Transport(String),
    SettlementUnknown {
        message: String,
        protocol_error: bool,
    },
}

impl CallRawError {
    fn as_message(&self) -> &str {
        match self {
            Self::Cancelled => "cancelled",
            Self::TimedOut(m)
            | Self::Protocol(m)
            | Self::Transport(m)
            | Self::SettlementUnknown { message: m, .. } => m.as_str(),
        }
    }

    fn into_message(self) -> String {
        match self {
            Self::Cancelled => "cancelled".into(),
            Self::TimedOut(m)
            | Self::Protocol(m)
            | Self::Transport(m)
            | Self::SettlementUnknown { message: m, .. } => m,
        }
    }

    fn into_exec_error(self) -> PluginExecError {
        match self {
            Self::Cancelled => PluginExecError {
                code: "cancelled".into(),
                message: "cancelled".into(),
                protocol_error: false,
            },
            Self::TimedOut(msg) => PluginExecError {
                code: "deadline_exceeded".into(),
                message: msg,
                protocol_error: false,
            },
            Self::Protocol(msg) => PluginExecError {
                code: "plugin_error".into(),
                message: msg,
                protocol_error: true,
            },
            Self::Transport(msg) => PluginExecError {
                code: "plugin_error".into(),
                message: msg,
                protocol_error: false,
            },
            Self::SettlementUnknown {
                message,
                protocol_error,
            } => PluginExecError {
                code: "settlement_unknown".into(),
                message,
                protocol_error,
            },
        }
    }
}

/// Long-lived subprocess host for one `tool`-role plugin (unary `execute`
/// requests). The child is killed on drop as a backstop; `shutdown` records
/// the RPC stats + end event in the journal before that.
pub struct PluginToolHost {
    child: Option<Child>,
    stdin: Option<StdinWriter>,
    line_rx: Option<mpsc::Receiver<String>>,
    next_id: i64,
    stats: RpcStats,
    pub plugin_id: String,
    dead: bool,
    ended: bool,
    end_reason: &'static str,
    /// Outcome of the last terminal teardown (C4-R4.4); `None` until shutdown.
    last_outcome: Option<LifecycleOutcome>,
    /// Authorized common/per-host deadline recorded by `shutdown_with_outcome`
    /// or mid-call `kill_bounded` so `Drop` enforces the same absolute bound
    /// without creating a new grace.
    cleanup_deadline: Option<Instant>,
    /// Cleanup window used by bounded fallback/drop kills (default `DEFAULT_CLEANUP_WINDOW`).
    cleanup_window: Duration,
    /// Optional fault injection for C4 teardown/drop tests.
    cleanup_fault: Option<CleanupFault>,
    /// Optional taskkill executable override for Windows helper failure/timeout tests.
    taskkill_program: Option<PathBuf>,
    /// C6 test-only settlement observation fault; production is always `Real`.
    settlement_fault: SettlementFault,
    /// Preserved mid-call termination/reap result so a subsequent
    /// `shutdown_with_outcome` never erases mid-call `cleanup_error` or
    /// untimely reap via cached `Child::try_wait()`.
    midcall_reap: Option<TerminateReapResult>,
    /// Preserved mid-call C6 settlement observation.
    midcall_settlement: Option<crate::process::SettlementEvidence>,
    /// Mid-call `plugin_settlement` payloads queued for immediate Runtime
    /// journaling via `Broker::dispatch`.
    pending_settlement_events: Vec<Value>,
    /// Test-only hook allowing `shutdown_with_outcome` to exercise
    /// `observe_settlement` -> `classify_terminal` on a surviving descendant
    /// without pre-terminating the Job.
    skip_tree_terminate_for_test: bool,
    /// True once the init advertisement (`capabilities:["host.call"]`) has been
    /// sent to this plugin (C2-R2.3). A nested request before advertisement is a
    /// protocol error.
    host_call_advertised: bool,
    /// Held for the host's lifetime; terminates the tree on Windows even if the
    /// plugin process has already exited.
    _guard: crate::process::TreeGuard,
}

impl PluginToolHost {
    /// Spawn the plugin and complete the init handshake (plugin replies with
    /// a *response*, not a request; the host does not ack — same rule as the
    /// loop role). On error the child is killed and `Err` returned.
    pub fn spawn(loaded: &LoadedPlugin, secret_envs: &[String]) -> Result<Self, String> {
        Self::spawn_with_host_call(loaded, secret_envs, true)
    }

    /// Spawn the plugin and complete the init handshake, explicitly controlling
    /// whether `host.call` is advertised in `init.params.capabilities` (C2-R2.3).
    pub fn spawn_with_host_call(
        loaded: &LoadedPlugin,
        secret_envs: &[String],
        advertise_host_call: bool,
    ) -> Result<Self, String> {
        let spawned = spawn_plugin(loaded, secret_envs)
            .map_err(|e| format!("spawn plugin {}: {}", loaded.manifest.id, e))?;
        let SpawnedPlugin { child, start: _t, guard } = spawned;
        let mut child = child;
        let stdin = child.stdin.take().expect("plugin stdin");
        let writer = spawn_stdin_writer(stdin);
        let stdout = child.stdout.take().expect("plugin stdout");
        // Drain stderr into the bounded tail collector (dropped receiver:
        // bounded drain still prevents the child from blocking).
        if let Some(stderr) = child.stderr.take() {
            drop(spawn_stderr_tail(stderr));
        }
        let line_rx = spawn_line_reader(stdout);
        let mut h = Self {
            child: Some(child),
            stdin: Some(writer),
            line_rx: Some(line_rx),
            next_id: 1,
            stats: RpcStats { counts: HashMap::new(), total_ms: 0, max_ms: 0 },
            plugin_id: loaded.manifest.id.clone(),
            dead: false,
            ended: false,
            end_reason: "host_shutdown",
            last_outcome: None,
            cleanup_deadline: None,
            cleanup_window: DEFAULT_CLEANUP_WINDOW,
            cleanup_fault: None,
            taskkill_program: None,
            settlement_fault: SettlementFault::Real,
            midcall_reap: None,
            midcall_settlement: None,
            pending_settlement_events: Vec::new(),
            skip_tree_terminate_for_test: false,
            host_call_advertised: false,
            _guard: guard,
        };
        let t0 = Instant::now();
        let advertised_caps: Vec<&str> = if advertise_host_call {
            vec!["host.call"]
        } else {
            vec![]
        };
        let init = json!({
            "id": 0, "method": "init",
            "params": {
                "protocol_version": PROTOCOL_VERSION,
                "plugin": {"id": loaded.manifest.id, "version": loaded.manifest.version},
                "tools": loaded.manifest.tools.iter().map(|t| t.name.clone()).collect::<Vec<_>>(),
                "capabilities": advertised_caps,
            }
        });
        let resp = h.call_raw("init", init, Duration::from_secs(10), t0, None)?;
        if !is_ready_init_response(&resp) {
            h.dead = true;
            h.end_reason = "protocol_error";
            h.kill_bounded();
            return Err(format!("plugin {} init refused: {:?}", loaded.manifest.id, resp));
        }
        // Only enable nested requests when init actually advertised `host.call` (C2-R2.3).
        h.host_call_advertised = advertise_host_call;
        Ok(h)
    }

    /// A dead host used as a swap placeholder during shutdown.
    pub fn placeholder() -> Self {
        Self {
            child: None,
            stdin: None,
            line_rx: None,
            next_id: 1,
            stats: RpcStats { counts: HashMap::new(), total_ms: 0, max_ms: 0 },
            plugin_id: "<placeholder>".into(),
            dead: true,
            ended: true,
            end_reason: "host_shutdown",
            last_outcome: None,
            cleanup_deadline: None,
            cleanup_window: DEFAULT_CLEANUP_WINDOW,
            cleanup_fault: None,
            taskkill_program: None,
            settlement_fault: SettlementFault::Real,
            midcall_reap: None,
            midcall_settlement: None,
            pending_settlement_events: Vec::new(),
            skip_tree_terminate_for_test: false,
            host_call_advertised: false,
            _guard: crate::process::TreeGuard::empty(),
        }
    }

    #[doc(hidden)]
    pub fn set_cleanup_window_for_test(&mut self, window: Duration) {
        self.cleanup_window = window;
    }

    #[doc(hidden)]
    pub fn set_cleanup_fault_for_test(&mut self, fault: Option<CleanupFault>) {
        self.cleanup_fault = fault;
    }

    #[doc(hidden)]
    pub fn set_taskkill_program_for_test(&mut self, prog: PathBuf) {
        self.taskkill_program = Some(prog);
    }

    #[doc(hidden)]
    pub fn set_settlement_fault_for_test(&mut self, fault: SettlementFault) {
        self.settlement_fault = fault;
    }

    /// Test-owned cleanup of the plugin's containment domain after an
    /// adversarial test intentionally left a descendant alive.
    #[doc(hidden)]
    pub fn terminate_tree_for_test(&self) {
        self._guard.terminate();
    }

    /// Test-only hook to skip `_guard.terminate()` in `kill_bounded` /
    /// `shutdown_with_outcome` so adversarial tests can exercise the real
    /// `observe_settlement` -> `classify_terminal` path with a surviving child.
    #[doc(hidden)]
    pub fn set_skip_tree_terminate_for_test(&mut self, skip: bool) {
        self.skip_tree_terminate_for_test = skip;
    }

    pub(crate) fn take_settlement_events(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.pending_settlement_events)
    }

    fn kill_bounded(&mut self) {
        if self.midcall_reap.is_some() {
            return;
        }
        let deadline = *self
            .cleanup_deadline
            .get_or_insert_with(|| Instant::now() + self.cleanup_window);
        let guard = if self.skip_tree_terminate_for_test {
            None
        } else {
            Some(&self._guard)
        };
        let res = kill_opt_bounded(
            &mut self.child,
            guard,
            deadline,
            self.cleanup_fault,
            self.taskkill_program.as_deref(),
        );
        let settlement = crate::process::observe_settlement(
            &self._guard,
            deadline,
            settlement_probe(self.settlement_fault),
        );
        self.pending_settlement_events.push(settlement_event(
            "tool",
            &self.plugin_id,
            &settlement,
        ));
        self.midcall_reap = Some(res);
        self.midcall_settlement = Some(settlement);
    }

    fn kill_bounded_with_error(&mut self, base: CallRawError) -> CallRawError {
        self.kill_bounded();
        if let Some(s) = &self.midcall_settlement {
            if !s.allows_closed() {
                let detail = s.reason.as_deref().unwrap_or("unconfirmed");
                return CallRawError::SettlementUnknown {
                    message: format!("settlement_unknown ({}): {}", detail, base.as_message()),
                    protocol_error: matches!(base, CallRawError::Protocol(_)),
                };
            }
        }
        base
    }

    fn fail_protocol(&mut self, reason: impl Into<String>) -> CallRawError {
        self.dead = true;
        self.end_reason = "protocol_error";
        self.kill_bounded_with_error(CallRawError::Protocol(reason.into()))
    }

    fn remaining_until(&mut self, deadline: Instant) -> Result<Duration, CallRawError> {
        match deadline.checked_duration_since(Instant::now()) {
            Some(r) if !r.is_zero() => Ok(r),
            _ => {
                self.dead = true;
                self.end_reason = "deadline_exceeded";
                Err(self.kill_bounded_with_error(CallRawError::TimedOut(
                    "plugin timed out".into(),
                )))
            }
        }
    }

    fn recv_line(
        &mut self,
        timeout: Duration,
        cancel: Option<&CancellationToken>,
    ) -> Result<String, CallRawError> {
        let rx = self
            .line_rx
            .as_ref()
            .ok_or_else(|| CallRawError::Transport("plugin host has no reader".to_string()))?;
        let deadline = Instant::now() + timeout;
        loop {
            if cancel.is_some_and(|c| c.is_cancelled()) {
                self.dead = true;
                self.end_reason = "cancelled";
                return Err(self.kill_bounded_with_error(CallRawError::Cancelled));
            }
            let remaining = match deadline.checked_duration_since(Instant::now()) {
                Some(r) => r,
                None => {
                    self.dead = true;
                    self.end_reason = "deadline_exceeded";
                    return Err(self.kill_bounded_with_error(CallRawError::TimedOut(
                        "plugin timed out".into(),
                    )));
                }
            };
            let poll = remaining.min(Duration::from_millis(50));
            match rx.recv_timeout(poll) {
                Ok(l) => {
                    if l == OVERSIZED_LINE_SENTINEL {
                        return Err(self.fail_protocol("RPC line exceeds protocol cap"));
                    }
                    return Ok(l);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.dead = true;
                    self.end_reason = "plugin_exited";
                    return Err(CallRawError::Transport(
                        "plugin exited without responding".into(),
                    ));
                }
            }
        }
    }

    fn call_raw(
        &mut self,
        method: &str,
        req: Value,
        timeout: Duration,
        t0: Instant,
        cancel: Option<&CancellationToken>,
    ) -> Result<Value, String> {
        self.call_raw_with_handler(method, req, Instant::now() + timeout, t0, cancel, None)
            .map_err(CallRawError::into_message)
    }

    /// Like [`call_raw`], but while awaiting the plugin's response, any request
    /// frame the plugin emits (`{"id", "method", "params"}`) is dispatched
    /// through `handler` and answered inline. This is the minimal reentrancy
    /// seam for nested `host.call`; plugins that never emit requests are
    /// byte-for-byte unaffected.
    fn call_raw_with_handler(
        &mut self,
        method: &str,
        req: Value,
        deadline: Instant,
        t0: Instant,
        cancel: Option<&CancellationToken>,
        mut handler: Option<&mut dyn FnMut(&str, &Value) -> Result<Value, RpcError>>,
    ) -> Result<Value, CallRawError> {
        let want_id = req.get("id").cloned();
        let remaining = self.remaining_until(deadline)?;
        let write_res = {
            let writer = self
                .stdin
                .as_ref()
                .ok_or_else(|| CallRawError::Transport("plugin host has no stdin".to_string()))?;
            write_line_deadline_opt(writer, &req, remaining, cancel, None)
        };
        if let Err(e) = write_res {
            return Err(self.classify_write_error(e));
        }
        if cancel.is_some_and(|c| c.is_cancelled()) {
            self.dead = true;
            self.end_reason = "cancelled";
            return Err(self.kill_bounded_with_error(CallRawError::Cancelled));
        }
        loop {
            let remaining = self.remaining_until(deadline)?;
            let line = self.recv_line(remaining, cancel)?;
            self.remaining_until(deadline)?;
            let resp: Value = serde_json::from_str(&line)
                .map_err(|e| self.fail_protocol(format!("bad plugin reply: {}", e)))?;
            match classify_frame(&resp, &want_id) {
                FrameKind::NestedRequest => {
                    if !self.host_call_advertised {
                        return Err(self.fail_protocol(
                            "nested request without host.call advertisement",
                        ));
                    }
                    if handler.is_none()
                        || resp.get("id").and_then(Value::as_u64).is_none()
                        || resp.get("method").and_then(Value::as_str).is_none_or(str::is_empty)
                        || !resp.get("params").is_some_and(Value::is_object)
                    {
                        return Err(self.fail_protocol("malformed nested request"));
                    }
                    let id = resp["id"].clone();
                    let m = resp["method"].as_str().unwrap();
                    let out = handler.as_deref_mut().expect("checked handler")(m, &resp["params"]);
                    if let Err(ref e) = out {
                        if e.fatal_protocol {
                            return Err(self.fail_protocol(format!(
                                "nested protocol error: {}",
                                e.message
                            )));
                        }
                    }
                    if cancel.is_some_and(|c| c.is_cancelled())
                        || matches!(&out, Err(e) if e.code == "cancelled")
                    {
                        self.dead = true;
                        self.end_reason = "cancelled";
                        return Err(self.kill_bounded_with_error(CallRawError::Cancelled));
                    }
                    let reply = match out {
                        Ok(v) => json!({"id": id, "ok": true, "result": v}),
                        Err(e) => json!({"id": id, "ok": false,
                            "error": {"code": e.code, "message": e.message}}),
                    };
                    let remaining = self.remaining_until(deadline)?;
                    let write_res = {
                        let writer = self
                            .stdin
                            .as_ref()
                            .ok_or_else(|| CallRawError::Transport("plugin host has no stdin".to_string()))?;
                        write_line_deadline_opt(writer, &reply, remaining, cancel, None)
                    };
                    if let Err(e) = write_res {
                        return Err(self.classify_write_error(e));
                    }
                    continue;
                }
                FrameKind::Response => {
                    self.stats.record(method, t0.elapsed().as_millis());
                    if resp.get("ok").and_then(Value::as_bool).is_none() {
                        return Err(self.fail_protocol(format!(
                            "plugin reply status mismatch for {}: {:?}",
                            method, resp
                        )));
                    }
                }
                FrameKind::ProtocolError(reason) => {
                    return Err(self.fail_protocol(reason));
                }
            }
            self.remaining_until(deadline)?;
            return Ok(resp);
        }
    }

    fn classify_write_error(&mut self, e: String) -> CallRawError {
        self.dead = true;
        let base = if e == "cancelled" {
            self.end_reason = "cancelled";
            CallRawError::Cancelled
        } else if e.contains("timed out") {
            self.end_reason = "deadline_exceeded";
            CallRawError::TimedOut(format!("write to plugin: {}", e))
        } else {
            self.end_reason = "plugin_exited";
            CallRawError::Transport(format!("write to plugin: {}", e))
        };
        self.kill_bounded_with_error(base)
    }

    /// Unary tool execution. Returns `(output, truncated)` or an error message.
    pub fn execute(&mut self, name: &str, args: &Value, timeout_secs: f64) -> Result<(String, bool), String> {
        let token = CancellationToken::new();
        self.execute_with_cancel(name, args, timeout_secs, &token)
    }

    /// Unary tool execution honoring cancellation: the in-flight wait and
    /// stdin write poll `cancel` every 50 ms and kill the child promptly.
    pub fn execute_with_cancel(
        &mut self,
        name: &str,
        args: &Value,
        timeout_secs: f64,
        cancel: &CancellationToken,
    ) -> Result<(String, bool), String> {
        if self.dead {
            return Err(format!("tool plugin {} is dead", self.plugin_id));
        }
        if cancel.is_cancelled() {
            self.dead = true;
            self.end_reason = "cancelled";
            return Err(self
                .kill_bounded_with_error(CallRawError::Cancelled)
                .into_message());
        }
        let id = self.next_id;
        self.next_id += 1;
        let t0 = Instant::now();
        let req = json!({"id": id, "method": "execute", "params": {"name": name, "args": args}});
        let resp = self.call_raw(
            "execute",
            req,
            Duration::from_millis((timeout_secs * 1000.0) as u64),
            t0,
            Some(cancel),
        )?;
        if !resp.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
            let msg = resp
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .unwrap_or("plugin error")
                .to_string();
            return Err(msg);
        }
        let result = resp.get("result").cloned().unwrap_or(json!({}));
        Ok((
            result.get("output").and_then(|o| o.as_str()).unwrap_or("").to_string(),
            result.get("truncated").and_then(|o| o.as_bool()).unwrap_or(false),
        ))
    }

    /// Unary tool execution that also dispatches nested `host.call` requests
    /// emitted by the plugin while it handles the `execute`. The handler runs
    /// for each request frame and its reply is written back before the
    /// `execute` response is awaited.
    pub(crate) fn execute_with_cancel_and_dispatch(
        &mut self,
        name: &str,
        args: &Value,
        deadline: Instant,
        cancel: &CancellationToken,
        handler: &mut dyn FnMut(&str, &Value) -> Result<Value, RpcError>,
    ) -> Result<(String, bool), PluginExecError> {
        if self.dead {
            return Err(PluginExecError {
                code: "plugin_error".into(),
                message: format!("tool plugin {} is dead", self.plugin_id),
                protocol_error: false,
            });
        }
        if cancel.is_cancelled() {
            self.dead = true;
            self.end_reason = "cancelled";
            return Err(self
                .kill_bounded_with_error(CallRawError::Cancelled)
                .into_exec_error());
        }
        let id = self.next_id;
        self.next_id += 1;
        let t0 = Instant::now();
        let req = json!({"id": id, "method": "execute", "params": {"name": name, "args": args}});
        let resp = self
            .call_raw_with_handler(
                "execute",
                req,
                deadline,
                t0,
                Some(cancel),
                Some(handler),
            )
            .map_err(CallRawError::into_exec_error)?;
        if !resp.get("ok").and_then(|o| o.as_bool()).unwrap_or(false) {
            let msg = resp
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(|m| m.as_str())
                .unwrap_or("plugin error")
                .to_string();
            let code = resp
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(|c| c.as_str())
                .unwrap_or("plugin_error")
                .to_string();
            return Err(PluginExecError { code, message: msg, protocol_error: false });
        }
        let result = resp.get("result").cloned().unwrap_or(json!({}));
        Ok((
            result.get("output").and_then(|o| o.as_str()).unwrap_or("").to_string(),
            result.get("truncated").and_then(|o| o.as_bool()).unwrap_or(false),
        ))
    }

    /// Journal payloads for stats + end event, then kill the child. Payloads
    /// are returned (not written) so the Runtime remains the sole journal
    /// authority and reentrant dispatch can own the host.
    pub fn shutdown(&mut self) -> Vec<(&'static str, Value)> {
        self.shutdown_with_outcome(Instant::now() + self.cleanup_window)
            .0
    }

    /// Bounded teardown under a common cleanup deadline, returning the terminal
    /// outcome (C4-R4.3/R4.4). `Unknown` is never reported as success.
    pub fn shutdown_with_outcome(
        &mut self,
        deadline: Instant,
    ) -> (Vec<(&'static str, Value)>, LifecycleOutcome) {
        if self.ended {
            return (vec![], self.last_outcome.unwrap_or(LifecycleOutcome::Closed));
        }
        self.ended = true;
        self.cleanup_deadline.get_or_insert(deadline);
        let (calls, total, max) = {
            let mut c: Vec<(String, usize)> = self.stats.counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
            c.sort();
            (c, self.stats.total_ms as f64, self.stats.max_ms as f64)
        };
        let (res, settlement) = match (self.midcall_reap.take(), self.midcall_settlement.take()) {
            (Some(res), Some(settlement)) => {
                if !self.skip_tree_terminate_for_test {
                    self._guard.terminate();
                }
                (res, settlement)
            }
            _ => {
                let guard = if self.skip_tree_terminate_for_test {
                    None
                } else {
                    Some(&self._guard)
                };
                let res = kill_opt_bounded(
                    &mut self.child,
                    guard,
                    deadline,
                    self.cleanup_fault,
                    self.taskkill_program.as_deref(),
                );
                let settlement = crate::process::observe_settlement(
                    &self._guard,
                    deadline,
                    settlement_probe(self.settlement_fault),
                );
                (res, settlement)
            }
        };
        let (outcome, outcome_reason) = classify_terminal(&res, &settlement);
        self.last_outcome = Some(outcome);
        self.end_reason = match outcome {
            LifecycleOutcome::Closed => self.end_reason,
            LifecycleOutcome::Unknown => outcome_reason,
            LifecycleOutcome::Failed => "cleanup_failed",
        };
        self.dead = true;
        let mut end_payload = json!({
            "event": "plugin_end",
            "plugin_id": self.plugin_id,
            "role": "tool",
            "reason": self.end_reason,
            "outcome": outcome.as_str(),
            "reaped": res.observed_reaped,
            "exit_code": res.observed_exit,
            "settlement": settlement.to_value(),
        });
        if let Some(err) = &res.cleanup_error {
            end_payload["cleanup_error"] = json!(err);
        }
        (
            vec![
                (KIND_ENGINE, json!({
                    "event": "plugin_rpc_stats", "plugin_id": self.plugin_id, "role": "tool",
                    "calls": calls, "total_ms": total, "max_ms": max,
                })),
                (KIND_ENGINE, settlement_event("tool", &self.plugin_id, &settlement)),
                (KIND_ENGINE, end_payload),
            ],
            outcome,
        )
    }
}

impl Drop for PluginToolHost {
    fn drop(&mut self) {
        if self.ended && self.last_outcome == Some(LifecycleOutcome::Closed) {
            self._guard.terminate();
            if let Some(c) = self.child.as_mut() {
                let _ = c.try_wait();
            }
            return;
        }
        // Enforce the already-authorized deadline if shutdown_with_outcome set one;
        // never create a fresh grace budget on top of the common deadline (T-C4-03).
        let deadline = self
            .cleanup_deadline
            .unwrap_or_else(|| Instant::now() + self.cleanup_window);
        let drop_fault = match self.cleanup_fault {
            Some(CleanupFault::Hang) => Some(CleanupFault::Hang),
            _ => None,
        };
        if let Some(c) = self.child.as_mut() {
            let _ = kill_child_bounded(
                c,
                Some(&self._guard),
                deadline,
                drop_fault,
                self.taskkill_program.as_deref(),
            );
        } else {
            self._guard.terminate();
        }
    }
}

fn run_plugin(
    rt: &mut Runtime,
    contract: &TaskContract,
    provider: &dyn ModelProvider,
    cancel: &CancellationToken,
    loaded: &LoadedPlugin,
    secret_envs: &[String],
) -> LoopOutcome {
    let pid = loaded.manifest.id.clone();
    let spawned = match spawn_plugin(loaded, secret_envs) {
        Ok(c) => c,
        Err(e) => {
            rt.journal(
                KIND_ENGINE,
                json!({"event": "plugin_spawn_error", "plugin_id": pid, "reason": e.to_string()}),
                0, 0, 0.0,
            );
            return if rt.is_general() {
                LoopOutcome::General(rt.general_outcome_from_stop(contract, cancel))
            } else {
                LoopOutcome::Verified(rt.incomplete_receipt(contract))
            };
        }
    };
    let SpawnedPlugin { child, start: spawn_start, guard: _tree } = spawned;
    let mut child = child;
    let spawn_ms = spawn_start.elapsed().as_millis();

    let stdin = child.stdin.take().expect("plugin stdin");
    let writer = spawn_stdin_writer(stdin);
    let stdout = child.stdout.take().expect("plugin stdout");
    let stderr_h = child.stderr.take().expect("plugin stderr");
    let mut child_opt: Option<Child> = Some(child);

    // Reader thread: bounded lines over a channel so the pump can enforce
    // cancellation and wall budget while waiting for the plugin.
    let line_rx = spawn_line_reader(stdout);
    let err_rx = spawn_stderr_tail(stderr_h);

    rt.journal(
        KIND_ENGINE,
        json!({
            "event": "plugin_spawned", "plugin_id": pid, "role": "loop",
            "plugin_version": loaded.manifest.version,
            "manifest_sha256": loaded.manifest_sha256,
            "code_sha256": loaded.code_sha256,
            "spawn_ms": spawn_ms, "backend": loaded.manifest.backend
        }),
        0, 0, 0.0,
    );

    // Handshake: host -> plugin init request (id 0).
    let init = json!({
        "id": 0,
        "method": "init",
        "params": {
            "protocol_version": PROTOCOL_VERSION,
            "intent": rt.intent_name(),
            "contract": serde_json::to_value(contract).unwrap_or(json!({})),
            "tool_schemas": rt.all_tool_schemas(),
            "messages": rt.messages(),
            "plugin": {"id": loaded.manifest.id, "version": loaded.manifest.version},
        }
    });
    let mut stats = RpcStats { counts: HashMap::new(), total_ms: 0, max_ms: 0 };
    let mut stored_receipt: Option<Receipt> = None;
    let mut stored_general: Option<GeneralOutcome> = None;
    let mut finished = false; // host issued a Complete receipt; plugin must exit
    let mut end_reason = "plugin_exited".to_string();
    let mut ready = false;

    let init_ok = if let Err(e) = write_line_deadline_opt(&writer, &init, Duration::from_secs(10), None, None) {
        end_reason = "protocol_error".into();
        rt.journal(
            KIND_ENGINE,
            json!({"event": "plugin_protocol_error", "plugin_id": pid, "role": "loop", "reason": format!("write init failed: {}", e)}),
            0, 0, 0.0,
        );
        false
    } else {
        true
    };

    if init_ok {
        'pump: loop {
        // Cancellation / wall-budget while idle-waiting for the plugin.
        if cancel.is_cancelled() {
            end_reason = "cancelled".into();
            rt.journal(KIND_ENGINE, json!({"event": "cancelled", "plugin_id": pid}), 0, 0, 0.0);
            break 'pump;
        }
        if rt.elapsed() >= contract.max_budget.wall_limit() {
            end_reason = "wall_budget_exhausted".into();
            rt.journal(KIND_ENGINE, json!({"event": "plugin_wall_budget", "plugin_id": pid}), 0, 0, 0.0);
            break 'pump;
        }
        let line = match line_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(l) => {
                if l == OVERSIZED_LINE_SENTINEL {
                    end_reason = "protocol_error".into();
                    rt.journal(KIND_ENGINE, json!({"event": "plugin_protocol_error", "plugin_id": pid, "role": "loop", "reason": "line exceeds max size"}), 0, 0, 0.0);
                    break 'pump;
                }
                l
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue 'pump,
            Err(mpsc::RecvTimeoutError::Disconnected) => break 'pump, // plugin stdout closed -> exited
        };
        if line.len() > MAX_RPC_LINE_BYTES {
            end_reason = "protocol_error".into();
            rt.journal(KIND_ENGINE, json!({"event": "plugin_protocol_error", "plugin_id": pid, "role": "loop", "reason": "line exceeds max size"}), 0, 0, 0.0);
            break 'pump;
        }
        let req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                end_reason = "protocol_error".into();
                rt.journal(KIND_ENGINE, json!({"event": "plugin_protocol_error", "plugin_id": pid, "role": "loop", "reason": e.to_string()}), 0, 0, 0.0);
                break 'pump;
            }
        };
        let id = req.get("id").and_then(|v| v.as_u64());
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let Some(id) = id else {
            end_reason = "protocol_error".into();
            rt.journal(KIND_ENGINE, json!({"event": "plugin_protocol_error", "plugin_id": pid, "role": "loop", "reason": "request missing numeric id"}), 0, 0, 0.0);
            break 'pump;
        };
        if !ready {
            if !is_ready_init_response(&req) {
                end_reason = "protocol_error".into();
                rt.journal(KIND_ENGINE, json!({"event": "plugin_protocol_error", "plugin_id": pid, "role": "loop", "reason": "plugin spoke before init response was accepted (expected id 0, no method, ok=true)"}), 0, 0, 0.0);
                break 'pump;
            }
            // Only the initial response belongs to the handshake. Once ready,
            // id 0 is a valid request id and must go through normal dispatch.
            ready = true;
            continue 'pump;
        }
        if method.is_empty() {
            end_reason = "protocol_error".into();
            rt.journal(KIND_ENGINE, json!({"event": "plugin_protocol_error", "plugin_id": pid, "role": "loop", "reason": "request missing method"}), 0, 0, 0.0);
            break 'pump;
        }

        let call_start = Instant::now();
        let params = req.get("params").cloned().unwrap_or(json!({}));
        let outcome: Result<Value, RpcError> = if finished && method != "loop.done" {
            Err(RpcError::new("plugin_finished", "receipt already issued; plugin must exit"))
        } else {
            handle_service(rt, contract, provider, cancel, &pid, method, &params, &mut stored_receipt, &mut stored_general, &mut finished)
        };
        let ms = call_start.elapsed().as_millis();
        stats.record(method, ms);

        let resp = match outcome {
            Ok(result) => json!({"id": id, "ok": true, "result": result}),
            Err(e) => {
                if e.code == "unknown_method" {
                    rt.journal(KIND_ENGINE, json!({"event": "plugin_unknown_method", "plugin_id": pid, "method": method}), 0, 0, 0.0);
                }
                json!({"id": id, "ok": false, "error": {"code": e.code, "message": e.message}})
            }
        };
        if let Err(e) = write_line_deadline_opt(&writer, &resp, Duration::from_secs(30), Some(cancel), None) {
            end_reason = if e == "cancelled" { "cancelled" } else { "protocol_error" }.into();
            break 'pump;
        }
        if rt.compactor_terminal_failure() {
            end_reason = "compactor_refused".into();
            break 'pump;
        }
        if method == "loop.done" {
            break 'pump;
        }
    }
    }

    // Reap: bounded grace for a cooperative exit when exiting normally, then bounded kill/reap.
    let deadline = rt.cleanup_deadline();
    let fault = rt.loop_cleanup_fault;
    let res = match child_opt.as_mut() {
        Some(c) => {
            if fault.is_none() && end_reason == "plugin_exited" {
                let grace = (rt.cleanup_window / 2).min(Duration::from_millis(200));
                let grace_deadline = (Instant::now() + grace).min(deadline);
                if let Some(code) = reap_until(c, grace_deadline) {
                    _tree.terminate();
                    TerminateReapResult {
                        timely_reaped: true,
                        observed_reaped: true,
                        observed_exit: code,
                        cleanup_error: None,
                    }
                } else {
                    kill_child_bounded(c, Some(&_tree), deadline, None, None)
                }
            } else {
                kill_child_bounded(c, Some(&_tree), deadline, fault, None)
            }
        }
        None => {
            _tree.terminate();
            TerminateReapResult {
                timely_reaped: Instant::now() < deadline,
                observed_reaped: true,
                observed_exit: None,
                cleanup_error: None,
            }
        }
    };
    let settlement = crate::process::observe_settlement(
        &_tree,
        deadline,
        settlement_probe(rt.loop_settlement_fault),
    );
    let (outcome, outcome_reason) = classify_terminal(&res, &settlement);
    rt.journal(KIND_ENGINE, settlement_event("loop", &pid, &settlement), 0, 0, 0.0);
    let exit_code = res.observed_exit.unwrap_or(-1);
    match outcome {
        LifecycleOutcome::Closed => {}
        LifecycleOutcome::Unknown => {
            end_reason = outcome_reason.into();
            rt.record_settlement_unknown(
                &format!("plugin:loop:{pid}"),
                outcome_reason,
                None,
                None,
            );
            rt.journal(
                KIND_ENGINE,
                json!({"event": "cleanup_unknown", "plugin_id": pid, "role": "loop", "reason": outcome_reason}),
                0, 0, 0.0,
            );
        }
        LifecycleOutcome::Failed => {
            end_reason = "cleanup_failed".into();
            rt.cleanup_failed = true;
            rt.journal(
                KIND_ENGINE,
                json!({"event": "cleanup_failed", "plugin_id": pid, "role": "loop"}),
                0, 0, 0.0,
            );
        }
    }
    let stderr_tail: String = err_rx
        .recv_timeout(Duration::from_millis(200))
        .unwrap_or_default()
        .chars()
        .rev()
        .take(2000)
        .collect::<String>()
        .chars()
        .rev()
        .collect();

    let rpc_count: usize = stats.counts.values().sum();
    rt.journal(
        KIND_ENGINE,
        json!({
            "event": "plugin_rpc_stats", "plugin_id": pid, "role": "loop",
            "rpc_count": rpc_count,
            "by_method": stats.counts,
            "total_ms": stats.total_ms,
            "max_ms": stats.max_ms,
            "spawn_ms": spawn_ms,
        }),
        0, 0, 0.0,
    );
    let mut end_payload = json!({
        "event": "plugin_end",
        "plugin_id": pid,
        "role": "loop",
        "reason": end_reason,
        "outcome": outcome.as_str(),
        "reaped": res.observed_reaped,
        "exit_code": exit_code,
        "stderr_tail": stderr_tail,
        "settlement": settlement.to_value(),
    });
    if let Some(err) = &res.cleanup_error {
        end_payload["cleanup_error"] = json!(err);
    }
    rt.journal(KIND_ENGINE, end_payload, 0, 0, 0.0);

    // C11: the terminal plugin_rpc_stats/plugin_end writes above happen
    // after any finish receipt was snapshotted; re-seal its journal claims
    // so a late failure cannot masquerade as durable COMPLETE.
    //
    // Receipt authority: the receipt embedded in a finish.try_complete /
    // finish.final_verify RPC response is an intermediate snapshot taken
    // at finish time; the plugin may read it, but it is NOT a guarantee
    // that later terminal journal writes succeeded. The authoritative
    // final receipt is the one Engine::run returns after this
    // reconciliation (and after tool-plugin shutdown reconciliation in
    // Runtime::run); the CLI prints and exit-codes from that receipt.
    if rt.is_general() {
        // RC-6: in General any stored receipt is ignored; the outcome is
        // the stored finish.general result or the host stop-cause mapping.
        return LoopOutcome::General(match stored_general {
            Some(o) => rt.reconcile_general_outcome(contract, o, cancel),
            None => rt.general_outcome_from_stop(contract, cancel),
        });
    }
    LoopOutcome::Verified(match stored_receipt {
        Some(r) => rt.reconcile_journal_receipt(r),
        None => rt.incomplete_receipt(contract),
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_service(
    rt: &mut Runtime,
    contract: &TaskContract,
    provider: &dyn ModelProvider,
    cancel: &CancellationToken,
    caller: &str,
    method: &str,
    params: &Value,
    stored_receipt: &mut Option<Receipt>,
    stored_general: &mut Option<GeneralOutcome>,
    finished: &mut bool,
) -> Result<Value, RpcError> {
    if rt.compactor_terminal_failure() {
        return Err(RpcError::new("compactor_refused", "compactor failure is terminal"));
    }
    match method {
        "capability.call" => rt.capability_call_service(contract, caller, params, cancel),
        "llm.complete" => {
            let is_auxiliary = params.get("auxiliary").and_then(Value::as_bool) == Some(true)
                || params.get("mode").and_then(Value::as_str) == Some("auxiliary");
            if is_auxiliary {
                if rt.budget_exhausted(contract, cancel) {
                    return Err(RpcError::new("budget_exhausted", "host budget exhausted"));
                }
                let instruction = params
                    .get("instruction")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        RpcError::new(
                            "invalid_params",
                            "auxiliary llm.complete requires a non-empty string instruction",
                        )
                    })?
                    .to_string();
                let one_shot = params.get("one_shot").and_then(Value::as_bool);
                let remaining = contract
                    .max_budget
                    .max_output_tokens
                    .saturating_sub(rt.output_tokens);
                let requested = params
                    .get("max_output_tokens")
                    .and_then(Value::as_u64)
                    .map(|n| n as usize)
                    .unwrap_or(remaining);
                let max_output_tokens = requested.min(remaining).max(1);
                let fork_req = crate::runtime::AuxForkRequest {
                    kind: crate::runtime::AuxCallKind::PluginAuxiliary,
                    instruction,
                    max_output_tokens,
                    deadline_secs: None,
                    one_shot,
                    model_override: None,
                };
                return match rt.complete_auxiliary_fork(&fork_req, provider, cancel) {
                    crate::runtime::AuxForkOutcome::Completed {
                        response: resp,
                        bucket,
                        parent_epoch_id,
                        parent_stable_region_sha256,
                        one_shot_suppressed,
                        ..
                    } => {
                        let mut out = json!({
                            "text": resp.text,
                            "tool_calls": serde_json::to_value(&resp.tool_calls).unwrap_or(json!([])),
                            "usage": serde_json::to_value(&resp.usage).unwrap_or(json!({})),
                            "reasoning": resp.reasoning,
                            "reasoning_key": resp.reasoning_key,
                            "reasoning_details": resp.reasoning_details,
                            "responses_output": resp.responses_output,
                            "finish_reason": resp.finish_reason,
                            "returned_model": resp.returned_model,
                            "provider_raw": resp.provider_raw,
                            "aux_forked": true,
                            "cache_bucket": bucket.as_str(),
                            "parent_epoch_id": parent_epoch_id,
                            "parent_stable_region_sha256": parent_stable_region_sha256,
                            "one_shot_suppressed": one_shot_suppressed,
                        });
                        if let Some(rc) = resp.reasoning_content {
                            out["reasoning_content"] = rc;
                        }
                        if let Some(cri) = resp.codex_reasoning_items {
                            out["codex_reasoning_items"] = cri;
                        }
                        Ok(out)
                    },
                    crate::runtime::AuxForkOutcome::Declined { reason, .. } => {
                        Err(RpcError::new("aux_fork_declined", reason))
                    }
                    crate::runtime::AuxForkOutcome::ProviderFailed { error, .. } => {
                        Err(RpcError::new("provider_error", error.to_string()))
                    }
                };
            }
            let map_history_err = |e| match e {
                crate::runtime::HistoryCommitError::InvalidParams(m) => {
                    RpcError::new("invalid_params", m)
                }
                crate::runtime::HistoryCommitError::WriteFailed(m) => {
                    RpcError::new("session_write_failed", m)
                }
            };
            let prepared = if let Some(value) = params.get("messages") {
                let candidate = value
                    .as_array()
                    .ok_or_else(|| RpcError::new("invalid_params", "messages must be an array"))?
                    .to_vec();
                Some(rt.prepare_completion_history(candidate).map_err(map_history_err)?)
            } else {
                rt.validate_current_completion_history().map_err(map_history_err)?;
                None
            };
            if rt.budget_exhausted(contract, cancel) {
                return Err(RpcError::new("budget_exhausted", "host budget exhausted"));
            }
            if rt.session_kind_blocks_completion() {
                rt.record_stop_cause(crate::runtime::StopCause::SessionKindRefused);
                return Err(RpcError::new("provider_error", "provider call failed or was cancelled"));
            }
            if let Some(next) = prepared {
                rt.commit_completion_history(next).map_err(map_history_err)?;
            } else {
                rt.discharge_current_issued_replies();
            }
            match rt.complete(contract, provider, cancel) {
                Some(resp) => {
                    let mut out = json!({
                        "text": resp.text,
                        "tool_calls": serde_json::to_value(&resp.tool_calls).unwrap_or(json!([])),
                        "usage": serde_json::to_value(&resp.usage).unwrap_or(json!({})),
                        "reasoning": resp.reasoning,
                        "reasoning_key": resp.reasoning_key,
                        "reasoning_details": resp.reasoning_details,
                        "responses_output": resp.responses_output,
                        "finish_reason": resp.finish_reason,
                        "returned_model": resp.returned_model,
                        "provider_raw": resp.provider_raw,
                        "messages": rt.messages(),
                    });
                    if let Some(rc) = resp.reasoning_content {
                        out["reasoning_content"] = rc;
                    }
                    if let Some(cri) = resp.codex_reasoning_items {
                        out["codex_reasoning_items"] = cri;
                    }
                    Ok(out)
                },
                None => { Err(RpcError::new("provider_error", "provider call failed or was cancelled")) },
            }
        }
        "tools.schemas" => Ok(json!({"schemas": rt.all_tool_schemas()})),
        "tools.execute" => {
            // C7: an already-produced tool batch must dispatch under the
            // same policy as built-in ReAct (tool_budget_exhausted), even
            // when the producing call exactly reached the output/step cap.
            // New generation (llm.complete) stays under budget_exhausted.
            if rt.tool_budget_exhausted(contract, cancel) {
                return Err(RpcError::new("budget_exhausted", "host budget exhausted"));
            }
            let tc: ToolCall = serde_json::from_value(params.clone())
                .map_err(|e| RpcError::new("invalid_params", e.to_string()))?;
            let tr = rt.execute_tool(&tc, cancel);
            // Item 3: shared green-tail success. A batch-tail green
            // verification command with reviewed edits finishes like
            // built-in ReAct, without requiring another model turn.
            // Failures fall through to the plugin's try_complete path.
            if tr.ok {
                if let Some(r) = rt.try_green_tail_finish(contract, &tc, &tr, cancel) {
                    *stored_receipt = Some(r.clone());
                    *finished = true;
                    return Ok(json!({
                        "ok": tr.ok, "output": tr.output, "truncated": tr.truncated,
                        "policy": tr.policy, "messages": rt.messages(),
                        "complete": true, "hard_stop": false, "receipt": serde_json::to_value(&r).unwrap_or(json!({})),
                    }));
                }
            }
            Ok(json!({
                "ok": tr.ok, "output": tr.output, "truncated": tr.truncated, "policy": tr.policy,
                "messages": rt.messages(),
            }))
        }
        "session.messages.get" => Ok(json!({"messages": rt.messages()})),
        "session.messages.append_assistant" => {
            // Item 1: host-owned lossless append of the last llm.complete
            // response. The plugin supplies no message bytes; the host
            // builds the turn with the shared constructor. Plugins that
            // need to withhold a turn simply do not call this.
            rt.append_last_assistant()
                .map_err(|e| RpcError::new("invalid_params", e))?;
            Ok(json!({"messages": rt.messages()}))
        }
        "session.messages.append" => {
            let msgs = params
                .get("messages")
                .and_then(|v| v.as_array())
                .ok_or_else(|| RpcError::new("invalid_params", "messages must be an array"))?;
            rt.append_history_messages(msgs).map_err(|e| match e {
                crate::runtime::HistoryCommitError::InvalidParams(m) => {
                    RpcError::new("invalid_params", m)
                }
                crate::runtime::HistoryCommitError::WriteFailed(m) => {
                    RpcError::new("session_write_failed", m)
                }
            })?;
            Ok(json!({"messages": rt.messages()}))
        }
        "session.messages.set" => {
            let msgs = params
                .get("messages")
                .and_then(|v| v.as_array())
                .ok_or_else(|| RpcError::new("invalid_params", "messages must be an array"))?;
            rt.set_history_messages(msgs.to_vec()).map_err(|e| match e {
                crate::runtime::HistoryCommitError::InvalidParams(m) => {
                    RpcError::new("invalid_params", m)
                }
                crate::runtime::HistoryCommitError::WriteFailed(m) => {
                    RpcError::new("session_write_failed", m)
                }
            })?;
            Ok(json!({"messages": rt.messages()}))
        }
        "budget.status" => {
            let exhausted = rt.generation_budget_exhausted(contract) || cancel.is_cancelled();
            Ok(json!({
                "steps_used": rt.steps,
                "max_steps": contract.max_budget.max_steps,
                "elapsed_seconds": rt.elapsed(),
                "max_wall_seconds": contract.max_budget.wall_limit(),
                "in_final_reserve": !rt.is_general() && rt.in_final_verification_reserve(contract),
                "exhausted": exhausted,
            }))
        }
        "cancel.status" => Ok(json!({"cancelled": cancel.is_cancelled()})),
        "finish.try_complete" => {
            // RC-6: in General the host never calls try_complete (which
            // would hard-stop with an INCOMPLETE receipt); legacy plugins
            // are refused explicitly and store nothing.
            if rt.is_general() {
                return Ok(json!({"complete": false, "hard_stop": false, "delivered": false, "termination": "refused_wrong_intent"}));
            }
            // Any plugin-supplied verdict/receipt fields are ignored by design:
            // completion is decided solely by host verification + review gate.
            let (receipt, hard_stop) = rt.try_complete(contract, cancel);
            match receipt {
                Some(r) => {
                    let complete = r.verdict == crate::types::Verdict::Complete;
                    *stored_receipt = Some(r.clone());
                    if complete {
                        *finished = true;
                    }
                    Ok(json!({"complete": complete, "hard_stop": hard_stop, "receipt": serde_json::to_value(&r).unwrap_or(json!({}))}))
                }
                None => Ok(json!({"complete": false, "hard_stop": hard_stop})),
            }
        }
        "finish.final_verify" => {
            if rt.is_general() {
                return Ok(json!({"complete": false, "delivered": false, "termination": "refused_wrong_intent"}));
            }
            let r = rt.final_verify_and_finish(contract, cancel);
            let complete = r.verdict == crate::types::Verdict::Complete;
            *stored_receipt = Some(r.clone());
            if complete {
                *finished = true;
            }
            Ok(json!({"complete": complete, "receipt": serde_json::to_value(&r).unwrap_or(json!({}))}))
        }
        "finish.general" => {
            // Plugin-supplied verdict/receipt/answer/termination fields are
            // ignored by design: the host captures the answer itself from
            // the appended final assistant message (RC-7 anti-forgery).
            if !rt.is_general() {
                Ok(json!({"accepted": false, "termination": "refused_wrong_intent", "delivered": false}))
            } else {
                match rt.finish_general(contract, cancel) {
                    Some(o) => {
                        let term = o.termination.as_str().to_string();
                        let answer = o.answer.clone();
                        *stored_general = Some(o);
                        *finished = true;
                        Ok(json!({"accepted": true, "termination": term, "delivered": false, "answer": answer}))
                    }
                    None => {
                        // NB-I5 (impl review + a02 delta): report the refusal
                        // that just happened with termination/reason from the
                        // same (latest) cause, not a stale first-wins pairing.
                        let o = match rt.general_outcome_from_last_refusal(contract, cancel) {
                            Some(o) => o,
                            None => rt.general_outcome_from_stop(contract, cancel),
                        };
                        let term = o.termination.as_str().to_string();
                        let reason = o.refusal_reason.clone();
                        *stored_general = Some(o);
                        Ok(json!({"accepted": false, "termination": term, "delivered": false, "answer": Value::Null, "refusal_reason": reason}))
                    }
                }
            }
        }
        "loop.done" => {
            // Plugin voluntarily ends without a host-issued receipt:
            // host falls back to incomplete_receipt (unless one is stored).
            Ok(json!({"done": true}))
        }
        _ => Err(RpcError::new("unknown_method", format!("unknown method {:?}", method))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_child_env_strips_host_and_default_secrets() {
        let host = vec![
            ("PA2HOSTCRED".to_string(), "v1".to_string()),
            ("OPENAI_API_KEY".to_string(), "v2".to_string()),
            ("Path".to_string(), "C:/bin".to_string()),
        ];
        let env = plugin_child_env(host, &["pa2hostcred".to_string()], &[], false);
        assert!(!env.iter().any(|(k, _)| k.eq_ignore_ascii_case("PA2HOSTCRED")), "{env:?}");
        assert!(!env.iter().any(|(k, _)| k == "OPENAI_API_KEY"), "{env:?}");
        assert!(env.iter().any(|(k, v)| k == "Path" && v == "C:/bin"), "{env:?}");
    }

    #[test]
    fn plugin_child_env_probe_only_and_heuristic_strips() {
        let host = vec![
            ("VB_RING_ENDPOINTS_JSON".to_string(), "x".to_string()),
            ("MONKEY".to_string(), "v".to_string()),
            ("AWS_REGION".to_string(), "us-east-1".to_string()),
            ("PLAIN".to_string(), "ok".to_string()),
        ];
        let env = plugin_child_env(host.clone(), &[], &[], false);
        assert!(!env.iter().any(|(k, _)| k == "VB_RING_ENDPOINTS_JSON"), "{env:?}");
        assert!(!env.iter().any(|(k, _)| k == "MONKEY"), "{env:?}");
        // Structured policy class: stricter than the old plugin filter.
        assert!(!env.iter().any(|(k, _)| k == "AWS_REGION"), "{env:?}");
        assert!(env.iter().any(|(k, _)| k == "PLAIN"), "{env:?}");
        let env = plugin_child_env(host, &[], &[], true);
        assert!(env.iter().any(|(k, _)| k == "VB_RING_ENDPOINTS_JSON"), "{env:?}");
    }

    #[test]
    fn plugin_child_env_explicit_allow_bypasses_heuristic_only() {
        let host = vec![
            ("MY_API_TOKEN".to_string(), "v".to_string()),
            ("OPENAI_API_KEY".to_string(), "v2".to_string()),
        ];
        let env = plugin_child_env(
            host,
            &[],
            &["MY_API_TOKEN".to_string(), "OPENAI_API_KEY".to_string()],
            false,
        );
        assert!(env.iter().any(|(k, v)| k == "MY_API_TOKEN" && v == "v"), "{env:?}");
        assert!(!env.iter().any(|(k, _)| k == "OPENAI_API_KEY"), "default secret strip beats explicit allow: {env:?}");
    }

    #[cfg(windows)]
    #[test]
    fn plugin_child_env_explicit_allow_is_case_insensitive_on_windows() {
        let host = vec![("MY_API_TOKEN".to_string(), "v".to_string())];
        let env = plugin_child_env(host, &[], &["my_api_token".to_string()], false);
        assert!(env.iter().any(|(k, v)| k == "MY_API_TOKEN" && v == "v"), "{env:?}");
    }
    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn frame_classification_is_strict() {
        let want = json!(7);
        let want_opt = Some(want.clone());
        // nested request: method present, ok absent
        assert!(matches!(
            classify_frame(&json!({"id": 1, "method": "host.call", "params": {}}), &want_opt),
            FrameKind::NestedRequest
        ));
        // execute response: method absent, ok present, matching id
        assert!(matches!(
            classify_frame(&json!({"id": 7, "ok": true, "result": {}}), &want_opt),
            FrameKind::Response
        ));
        // both method and ok -> protocol error
        assert!(matches!(
            classify_frame(
                &json!({"id": 1, "method": "host.call", "ok": true, "result": {}}),
                &want_opt
            ),
            FrameKind::ProtocolError(_)
        ));
        // ok present but unknown id -> protocol error
        assert!(matches!(
            classify_frame(&json!({"id": 99, "ok": true, "result": {}}), &want_opt),
            FrameKind::ProtocolError(_)
        ));
        // neither method nor ok -> protocol error
        assert!(matches!(
            classify_frame(&json!({"id": 7}), &want_opt),
            FrameKind::ProtocolError(_)
        ));
        // ok present but not a boolean -> Response (caller rejects the status)
        assert!(matches!(
            classify_frame(&json!({"id": 7, "ok": "yes"}), &want_opt),
            FrameKind::Response
        ));
    }

    #[cfg(windows)]
    fn process_alive(pid: u32) -> bool {
        use std::ffi::c_void;
        extern "system" {
            fn OpenProcess(dw: u32, inherit: i32, pid: u32) -> *mut c_void;
            fn GetExitCodeProcess(h: *mut c_void, code: *mut u32) -> i32;
            fn CloseHandle(h: *mut c_void) -> i32;
        }
        unsafe {
            let h = OpenProcess(0x1000, 0, pid);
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
    fn child_guard_drop_kills_orphaned_grandchild() {
        // Isolates `ChildGuard::drop` from `TreeGuard`: the guard owns only the
        // direct child, so a helper orphaned by an early parent exit must still
        // die. Reverting Drop to immediate-child kill/wait (or a no-op) leaks
        // it, which the end-to-end probe tests cannot detect because the Job
        // Object contains the tree independently.
        let dir = std::env::temp_dir().join(format!("vbag-guard-drop-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pid_file = dir.join("helper.pid");
        let py = std::process::Command::new("python3")
            .arg("-c")
            .arg("import sys; print(sys.executable)")
            .output()
            .unwrap();
        let python = String::from_utf8_lossy(&py.stdout).trim().to_string();
        let script = format!(
            "import subprocess, time; g=subprocess.Popen([r'{}','-c','import time;time.sleep(60)']); open(r'{}','w').write(str(g.pid)); time.sleep(60)",
            python,
            pid_file.display()
        );
        let child = std::process::Command::new(&python)
            .arg("-c")
            .arg(&script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn child");
        let guard = ChildGuard::new(child);
        let pid: u32 = {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            loop {
                if let Ok(s) = std::fs::read_to_string(&pid_file) {
                    if let Ok(p) = s.trim().parse() {
                        break p;
                    }
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "helper pid file never appeared"
                );
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
        };
        assert!(process_alive(pid), "helper {pid} should be alive before drop");
        drop(guard);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline && process_alive(pid) {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!process_alive(pid), "orphaned helper {pid} survived ChildGuard::drop");
    }

    #[cfg(windows)]
    #[test]
    fn c4_unit_drop_kills_child_with_inert_guard() {
        // Isolates `PluginToolHost::drop` from the Windows TreeGuard Job Object
        // (KILL_ON_JOB_CLOSE). With an inert guard, only the explicit Drop
        // cleanup can kill the child; a no-op Drop leaks it. The end-to-end
        // `t_c4_06` probe cannot detect a no-op Drop because the Job handle
        // closure kills the child independently.
        let child = std::process::Command::new("python3")
            .args(["-c", "import time; time.sleep(30)"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleeping child");
        let pid = child.id();
        let host = PluginToolHost {
            child: Some(child),
            stdin: None,
            line_rx: None,
            next_id: 1,
            stats: RpcStats { counts: HashMap::new(), total_ms: 0, max_ms: 0 },
            plugin_id: "c4_unit_drop".into(),
            dead: false,
            ended: false,
            end_reason: "host_shutdown",
            last_outcome: None,
            cleanup_deadline: None,
            cleanup_window: DEFAULT_CLEANUP_WINDOW,
            cleanup_fault: None,
            taskkill_program: None,
            settlement_fault: SettlementFault::Real,
            midcall_reap: None,
            midcall_settlement: None,
            pending_settlement_events: Vec::new(),
            skip_tree_terminate_for_test: false,
            host_call_advertised: false,
            _guard: crate::process::TreeGuard::empty(),
        };
        drop(host);
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && process_alive(pid) {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(
            !process_alive(pid),
            "PluginToolHost::drop must kill the child via its own bounded cleanup, not Job Object handle closure"
        );
    }

    fn python_childStdout(script: &str) -> std::process::ChildStdout {
        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("python3 child");
        child.stdout.take().expect("child stdout")
    }

    fn python_childStderr(script: &str) -> std::process::ChildStderr {
        let mut child = std::process::Command::new("python3")
            .arg("-c")
            .arg(script)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .expect("python3 child");
        child.stderr.take().expect("child stderr")
    }

    #[test]
    fn bounded_line_reader_passes_normal_lines() {
        let rx = spawn_line_reader(python_childStdout(
            "import sys; print('{\"id\":1,\"ok\":true}'); print('second')",
        ));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            "{\"id\":1,\"ok\":true}"
        );
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), "second");
    }

    #[test]
    fn bounded_line_reader_caps_newline_free_flood() {
        let rx = spawn_line_reader(python_childStdout(
            "import sys; sys.stdout.write('x' * (5 * 1024 * 1024)); sys.stdout.flush()",
        ));
        let line = rx.recv_timeout(Duration::from_secs(30)).unwrap();
        assert_eq!(line, OVERSIZED_LINE_SENTINEL);
    }

    #[test]
    fn bounded_line_reader_backpressures_small_line_flood() {
        let rx = spawn_line_reader(python_childStdout(
            "import sys\nfor i in range(500): print(i)",
        ));
        let mut count = 0;
        while let Ok(line) = rx.recv_timeout(Duration::from_secs(5)) {
            assert_eq!(line, count.to_string());
            count += 1;
            if count == 500 {
                break;
            }
        }
        assert_eq!(count, 500);
    }

    #[test]
    fn stderr_tail_keeps_only_last_bytes() {
        let rx = spawn_stderr_tail(python_childStderr(
            "import sys; sys.stderr.write('x' * 100000 + 'END'); sys.stderr.flush()",
        ));
        let tail = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(tail.len(), 8192);
        assert!(tail.ends_with("END"), "tail keeps last bytes");
    }

    #[test]
    fn c4_unit_outcome_classification_prefers_failed_over_reap() {
        assert_eq!(classify_outcome(true, None), LifecycleOutcome::Closed);
        assert_eq!(classify_outcome(false, None), LifecycleOutcome::Unknown);
        assert_eq!(
            classify_outcome(false, Some("err")),
            LifecycleOutcome::Failed
        );
        assert_eq!(
            classify_outcome(true, Some("taskkill exited with 42")),
            LifecycleOutcome::Failed
        );
    }

    #[test]
    fn c4_unit_reap_until_rejects_late_observed_exit_after_deadline() {
        let mut child = std::process::Command::new("python3")
            .args(["-c", "import sys; sys.exit(0)"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn exiting child");
        // Wait for stdout EOF so the child is deterministically exiting/exited
        // before testing the expired deadline (without reaping it first).
        let mut buf = Vec::new();
        let _ = child.stdout.take().unwrap().read_to_end(&mut buf);
        std::thread::sleep(Duration::from_millis(50));
        let past = Instant::now() - Duration::from_millis(50);
        assert!(
            reap_until(&mut child, past).is_none(),
            "reap_until must not report an exit observed after deadline"
        );
        let res = kill_child_bounded(&mut child, None, past, None, None);
        assert!(!res.timely_reaped);
        assert!(res.observed_reaped);
        assert_eq!(res.observed_exit, Some(0));
        assert_eq!(
            classify_outcome(res.timely_reaped, res.cleanup_error.as_deref()),
            LifecycleOutcome::Unknown
        );
    }

    #[cfg(windows)]
    #[test]
    fn c4_unit_taskkill_bounded_reports_nonzero_exit_as_failed() {
        // Non-existent PID: taskkill exits non-zero (128), which must be
        // surfaced as TaskkillOutcome::Failed rather than ignored.
        let res = run_taskkill_bounded(u32::MAX - 1, Instant::now() + Duration::from_secs(2), None);
        assert!(
            matches!(res, TaskkillOutcome::Failed(_)),
            "expected Failed for bogus PID"
        );
    }

    #[cfg(unix)]
    #[test]
    fn c4_unit_kill_child_bounded_unix_handles_live_and_error_paths() {
        // Live child without setpgid shares parent PGID, so kill(-pid) fails
        // with ESRCH/EPERM and fallback child.kill() reaps it -> Failed with
        // observed_reaped=true preserved separately!
        let mut child = std::process::Command::new("python3")
            .args(["-c", "import time; time.sleep(10)"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleeping child");
        let res = kill_child_bounded(
            &mut child,
            None,
            Instant::now() + Duration::from_secs(2),
            None,
            None,
        );
        assert!(res.cleanup_error.is_some());
        assert!(res.observed_reaped);
        assert_eq!(
            classify_outcome(res.timely_reaped, res.cleanup_error.as_deref()),
            LifecycleOutcome::Failed
        );
    }

    #[test]
    fn c6_unit_classify_terminal_preserves_not_applicable_and_precedence() {
        let mk_ev = |status| crate::process::SettlementEvidence {
            status,
            observed_active_processes: None,
            window_ms: 10,
            observed_ms: 1,
            reason: None,
        };
        let timely_ok = TerminateReapResult {
            timely_reaped: true,
            observed_reaped: true,
            observed_exit: Some(0),
            cleanup_error: None,
        };
        let untimely_ok = TerminateReapResult {
            timely_reaped: false,
            observed_reaped: false,
            observed_exit: None,
            cleanup_error: None,
        };
        let failed = TerminateReapResult {
            timely_reaped: true,
            observed_reaped: true,
            observed_exit: Some(0),
            cleanup_error: Some("taskkill exited with 42".into()),
        };

        // Non-Windows NotApplicable preserves C4 classification exactly.
        assert_eq!(
            classify_terminal(
                &timely_ok,
                &mk_ev(crate::process::SettlementStatus::NotApplicable)
            ),
            (LifecycleOutcome::Closed, "")
        );
        assert_eq!(
            classify_terminal(
                &untimely_ok,
                &mk_ev(crate::process::SettlementStatus::NotApplicable)
            ),
            (LifecycleOutcome::Unknown, "cleanup_unknown")
        );
        assert_eq!(
            classify_terminal(
                &failed,
                &mk_ev(crate::process::SettlementStatus::NotApplicable)
            ),
            (LifecycleOutcome::Failed, "cleanup_failed")
        );

        // Windows Settled vs Unknown with C4 precedence (Failed > untimely > unsettled).
        assert_eq!(
            classify_terminal(&timely_ok, &mk_ev(crate::process::SettlementStatus::Settled)),
            (LifecycleOutcome::Closed, "")
        );
        assert_eq!(
            classify_terminal(&timely_ok, &mk_ev(crate::process::SettlementStatus::Unknown)),
            (LifecycleOutcome::Unknown, "settlement_unknown")
        );
        assert_eq!(
            classify_terminal(&untimely_ok, &mk_ev(crate::process::SettlementStatus::Unknown)),
            (LifecycleOutcome::Unknown, "cleanup_unknown")
        );
        assert_eq!(
            classify_terminal(&failed, &mk_ev(crate::process::SettlementStatus::Unknown)),
            (LifecycleOutcome::Failed, "cleanup_failed")
        );
    }

    #[test]
    fn c6_unit_tree_guard_empty_shutdown_reports_settlement_unknown() {
        let mut host = PluginToolHost::placeholder();
        host.plugin_id = "empty_guard".into();
        host.dead = false;
        host.ended = false;
        let (payloads, outcome) =
            host.shutdown_with_outcome(Instant::now() + Duration::from_millis(150));
        let end = payloads
            .iter()
            .find(|(_, p)| p["event"] == "plugin_end")
            .map(|(_, p)| p)
            .expect("plugin_end");
        #[cfg(windows)]
        {
            assert_eq!(outcome, LifecycleOutcome::Unknown);
            assert_eq!(end["outcome"], "Unknown");
            assert_eq!(end["reason"], "settlement_unknown");
            assert_eq!(end["settlement"]["reason"], "no_job");
        }
        #[cfg(not(windows))]
        {
            assert_eq!(outcome, LifecycleOutcome::Closed);
            assert_eq!(end["outcome"], "Closed");
            assert_eq!(end["reason"], "host_shutdown");
            assert_eq!(end["settlement"]["outcome"], "not_applicable");
        }
    }

    #[test]
    fn c6_unit_midcall_kill_preserves_cleanup_error_and_deadline() {
        // 1) Mid-call cleanup_error must survive into shutdown_with_outcome (Failed, never Closed).
        #[cfg(windows)]
        let child = std::process::Command::new("cmd.exe")
            .args(["/c", "exit", "0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn cmd.exe");
        #[cfg(not(windows))]
        let child = std::process::Command::new("sh")
            .args(["-c", "exit 0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn sh");
        let mut h_err = PluginToolHost::placeholder();
        h_err.child = Some(child);
        h_err.plugin_id = "mid_err".into();
        h_err.dead = false;
        h_err.ended = false;
        h_err.set_cleanup_window_for_test(Duration::from_millis(100));
        h_err.set_cleanup_fault_for_test(Some(CleanupFault::TerminateError));
        let err = h_err.kill_bounded_with_error(CallRawError::Cancelled);
        assert!(h_err.cleanup_deadline.is_some());
        #[cfg(windows)]
        assert!(matches!(err, CallRawError::SettlementUnknown { protocol_error: false, .. }));
        #[cfg(not(windows))]
        assert!(matches!(err, CallRawError::Cancelled));
        let (_payloads, outcome) =
            h_err.shutdown_with_outcome(Instant::now() + Duration::from_millis(200));
        assert_eq!(outcome, LifecycleOutcome::Failed);

        // 2) Mid-call kill sets cleanup_deadline and queues plugin_settlement;
        //    Drop reuses the expired deadline without allocating a second window.
        let mut h_hang = PluginToolHost::placeholder();
        h_hang.plugin_id = "mid_hang".into();
        h_hang.dead = false;
        h_hang.ended = false;
        h_hang.set_cleanup_window_for_test(Duration::from_millis(60));
        h_hang.set_settlement_fault_for_test(SettlementFault::QueryFailed);
        let cancel_err = h_hang.kill_bounded_with_error(CallRawError::TimedOut("t/o".into()));
        // The injected settlement failure must be reported as unconfirmed
        // settlement on every platform; the base error stays in the message.
        assert!(matches!(
            cancel_err,
            CallRawError::SettlementUnknown { protocol_error: false, .. }
        ));
        let evs = h_hang.take_settlement_events();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0]["event"], "plugin_settlement");
        assert!(h_hang.cleanup_deadline.is_some());
        h_hang.set_cleanup_window_for_test(Duration::from_secs(5));
        h_hang.set_cleanup_fault_for_test(Some(CleanupFault::Hang));
        let td = Instant::now();
        drop(h_hang);
        assert!(
            td.elapsed() < Duration::from_millis(400),
            "Drop after mid-call kill must not allocate a fresh 5s window: {:?}",
            td.elapsed()
        );
    }

    #[test]
    fn pc4_plugin_llm_complete_auxiliary_fork_and_decline() {
        use crate::config::AuthKind;
        use crate::provider::{MockProvider, WireApi};
        use crate::runtime::{ContextPolicy, EngineConfig, Runtime};
        use crate::types::{Budget, CancellationToken, TaskContract};

        let tmp = tempfile::tempdir().unwrap();
        let mut rt = Runtime::new(EngineConfig {
            model_id: "gpt-5".into(),
            worktree: tmp.path().to_path_buf(),
            index_path: tmp.path().join("idx"),
            journal_path: tmp.path().join("j.jsonl"),
            policy: crate::policy::default_policy(),
            scope_paths: vec![],
            loop_kind: crate::loops::LoopKind::React,
            plugin_dir: None,
            tool_plugins: vec![],
            context_budget_tokens: 0,
            context_policy: ContextPolicy::Truncate,
            generated_roots: crate::runtime::default_generated_roots(),
            candidate_overrides: vec![],
        });
        rt.set_provider_profile("prof-main");
        rt.seed_history_for_test(
            vec![
                json!({"role": "system", "content": "plugin-sys"}),
                json!({"role": "user", "content": "plugin-goal"}),
            ],
            vec![],
        )
        .unwrap();

        let contract = TaskContract {
            task_id: "pc4-plug-aux".into(),
            goal: "plugin-goal".into(),
            scope_paths: vec![],
            test_command: vec![],
            verification: None,
            max_budget: Budget {
                max_steps: 4,
                max_wall_seconds: 60.0,
                max_tool_seconds: 10.0,
                max_output_tokens: 1024,
            },
            base_ref: "HEAD".into(),
        };
        let cancel = CancellationToken::new();

        // Main dispatch first.
        let main_provider = MockProvider::new(vec![
            MockProvider::text("main-reply"),
            MockProvider::text("aux-summary"),
        ])
        .with_provider_profile("prof-main")
        .with_model("gpt-5")
        .with_wire_api(WireApi::Responses)
        .with_auth_kind(AuthKind::ApiKey);
        assert!(rt.complete(&contract, &main_provider, &cancel).is_some());
        rt.append_last_assistant().unwrap();
        let msgs_before = rt.messages().to_vec();
        let origins_before = rt.message_origins().to_vec();
        let prefix_before = rt.pinned_prefix.clone();
        let epoch_before = rt.current_cache_epoch().unwrap().epoch_id.clone();

        // Auxiliary plugin llm.complete with matching envelope => parent-prefix fork, root untouched.
        let mut stored_receipt = None;
        let mut stored_general = None;
        let mut finished = false;
        let res = handle_service(
            &mut rt,
            &contract,
            &main_provider,
            &cancel,
            "test-loop",
            "llm.complete",
            &json!({
                "auxiliary": true,
                "instruction": "Summarize the latest turn.",
                "one_shot": true
            }),
            &mut stored_receipt,
            &mut stored_general,
            &mut finished,
        )
        .expect("matching aux llm.complete succeeds");
        assert_eq!(res["text"], "aux-summary");
        assert_eq!(res["aux_forked"], true);
        assert_eq!(res["cache_bucket"], "auxiliary");
        assert_eq!(rt.messages(), msgs_before.as_slice(), "aux llm.complete must not mutate root messages");
        assert_eq!(rt.message_origins(), origins_before.as_slice(), "aux llm.complete must not mutate root origins");
        assert_eq!(rt.pinned_prefix, prefix_before, "aux llm.complete must not mutate root prefix");
        assert_eq!(rt.current_cache_epoch().unwrap().epoch_id, epoch_before);
        let hints = main_provider.recorded_cache_hints();
        assert!(hints[1].as_ref().unwrap().suppress_cache_writes);

        // Envelope mismatch on plugin aux llm.complete => declined, zero request emitted.
        let mismatched_provider = MockProvider::new(vec![MockProvider::text("never")])
            .with_provider_profile("prof-main")
            .with_model("other-model")
            .with_wire_api(WireApi::Responses)
            .with_auth_kind(AuthKind::ApiKey);
        let err = handle_service(
            &mut rt,
            &contract,
            &mismatched_provider,
            &cancel,
            "test-loop",
            "llm.complete",
            &json!({
                "auxiliary": true,
                "instruction": "Judge this."
            }),
            &mut stored_receipt,
            &mut stored_general,
            &mut finished,
        )
        .unwrap_err();
        assert_eq!(err.code, "aux_fork_declined");
        assert_eq!(mismatched_provider.request_count(), 0);
    }

    fn wp7_test_git_repo(dir: &std::path::Path) {
        std::fs::create_dir_all(dir).unwrap();
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(dir)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
        };
        run(&["init", "-q"]);
        run(&["config", "user.name", "wp7-test"]);
        run(&["config", "user.email", "wp7@test.local"]);
        std::fs::write(dir.join("lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-qm", "init"]);
    }

    fn wp7_test_contract(goal: &str) -> crate::types::TaskContract {
        crate::types::TaskContract {
            task_id: "wp7-rpc".into(),
            goal: goal.into(),
            scope_paths: vec![],
            test_command: vec![],
            verification: Some(crate::types::VerificationPlan {
                steps: vec![],
                baseline_capture: vec![],
                all_must_pass: true,
                at_least_one_discriminating_improves: false,
            }),
            max_budget: crate::types::Budget {
                max_steps: 10,
                max_wall_seconds: 60.0,
                max_tool_seconds: 10.0,
                max_output_tokens: 10_000,
            },
            base_ref: "HEAD".into(),
        }
    }

    #[test]
    fn wp7_followup_handle_service_llm_complete_positive_adoption_matched_control_and_omit() {
        use crate::provider::MockProvider;
        use crate::runtime::{ContextPolicy, EngineConfig, Runtime};
        use crate::session::{MessageOrigin, SessionStore};
        use crate::types::CancellationToken;

        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sessions = tmp.path().join("sessions");
        wp7_test_git_repo(&repo);
        let goal = "WP7 original operator goal";
        let contract = wp7_test_contract(goal);
        let cancel = CancellationToken::new();

        let make_rt = |tag: &str, sid: &str| {
            let store = SessionStore::create_with_id(&sessions, sid, &repo).unwrap();
            let mut rt = Runtime::new(EngineConfig {
                model_id: "gpt-5".into(),
                worktree: repo.clone(),
                index_path: tmp.path().join(format!("{tag}.idx")),
                journal_path: tmp.path().join(format!("{tag}.jsonl")),
                policy: crate::policy::default_policy(),
                scope_paths: vec![],
                loop_kind: crate::loops::LoopKind::React,
                plugin_dir: None,
                tool_plugins: vec![],
                context_budget_tokens: 32_768,
                context_policy: ContextPolicy::Truncate,
                generated_roots: crate::runtime::default_generated_roots(),
                candidate_overrides: vec![],
            });
            rt.set_session(store);
            rt.prepare(&contract, &cancel).unwrap();
            rt
        };

        let plugin_user_note = json!({"role": "user", "content": "plugin-supplied context note"});
        let plugin_asst_note = json!({"role": "assistant", "content": "plugin-supplied assistant note"});

        // ---- Treatment: length-changing adoption directly via main `llm.complete` ----
        let mut rt_treat = make_rt("treat", "wp7_hs_treat");
        let treat_provider = MockProvider::new(vec![
            MockProvider::text("host-confirmed-1"),
            MockProvider::text("host-confirmed-2"),
        ]);
        let mut sr = None;
        let mut sg = None;
        let mut fin = false;
        let got = handle_service(
            &mut rt_treat, &contract, &treat_provider, &cancel, "loop",
            "session.messages.get", &json!({}), &mut sr, &mut sg, &mut fin,
        ).unwrap();
        let prefix = got["messages"].as_array().unwrap().clone();
        assert_eq!(prefix.len(), 2);

        let mut candidate = prefix.clone();
        candidate.push(plugin_user_note.clone());
        candidate.push(plugin_asst_note.clone());
        let res1 = handle_service(
            &mut rt_treat, &contract, &treat_provider, &cancel, "loop",
            "llm.complete", &json!({"messages": candidate}), &mut sr, &mut sg, &mut fin,
        ).expect("length-changing exact-suffix llm.complete must succeed");
        assert_eq!(res1["text"], "host-confirmed-1");
        assert_eq!(treat_provider.request_count(), 1);
        assert_eq!(
            rt_treat.message_origins(),
            &[
                MessageOrigin::System,
                MessageOrigin::UserTurn,
                MessageOrigin::HostInstruction,
                MessageOrigin::Assistant,
            ]
        );
        // Provider wire request has exact expected history and zero provenance fields.
        let treat_req1 = treat_provider.requests.lock().unwrap()[0].messages.clone();
        assert_eq!(treat_req1, candidate);
        assert!(treat_req1.iter().all(|m| m.get("origin").is_none() && m.get("message_origin").is_none()));

        handle_service(
            &mut rt_treat, &contract, &treat_provider, &cancel, "loop",
            "session.messages.append_assistant", &json!({}), &mut sr, &mut sg, &mut fin,
        ).unwrap();
        assert_eq!(
            rt_treat.message_origins().last(),
            Some(&MessageOrigin::AssistantTerminal),
            "host-confirmed assistant must receive AssistantTerminal"
        );
        let returned_after_append = rt_treat.messages().to_vec();
        let res2 = handle_service(
            &mut rt_treat, &contract, &treat_provider, &cancel, "loop",
            "llm.complete", &json!({"messages": returned_after_append}), &mut sr, &mut sg, &mut fin,
        ).expect("second llm.complete with returned history must succeed");
        assert_eq!(res2["text"], "host-confirmed-2");
        assert_eq!(treat_provider.request_count(), 2);
        let treat_req2 = treat_provider.requests.lock().unwrap()[1].messages.clone();
        assert!(
            !rt_treat.journal.entries().iter().any(|e| e.payload["event"] == "session_write_failed"),
            "no session_write_failed allowed"
        );
        let treat_in_mem_origins = rt_treat.message_origins().to_vec();
        drop(rt_treat);

        let treat_reopened = SessionStore::open_for_resume(&sessions, "wp7_hs_treat", &repo).unwrap();
        let treat_resumed = treat_reopened.resumed().unwrap();
        assert_eq!(
            treat_resumed.message_origins,
            vec![
                MessageOrigin::HostInstruction,
                MessageOrigin::Assistant,
                MessageOrigin::AssistantTerminal,
            ]
        );
        assert_eq!(treat_resumed.messages.len(), 3, "no duplicate prefix or suffix persistence");
        assert_eq!(treat_resumed.active_request_goal(), Some(goal));
        assert!(treat_resumed.active_user_turn.is_none());

        // ---- Matched control: add same notes via `session.messages.append`, then identical `llm.complete` ----
        let mut rt_ctrl = make_rt("ctrl", "wp7_hs_ctrl");
        let ctrl_provider = MockProvider::new(vec![
            MockProvider::text("host-confirmed-1"),
            MockProvider::text("host-confirmed-2"),
        ]);
        let app_res = handle_service(
            &mut rt_ctrl, &contract, &ctrl_provider, &cancel, "loop",
            "session.messages.append",
            &json!({"messages": [plugin_user_note.clone(), plugin_asst_note.clone()]}),
            &mut sr, &mut sg, &mut fin,
        ).unwrap();
        let ctrl_msgs = app_res["messages"].as_array().unwrap().clone();
        assert_eq!(ctrl_msgs, candidate);

        handle_service(
            &mut rt_ctrl, &contract, &ctrl_provider, &cancel, "loop",
            "llm.complete", &json!({"messages": ctrl_msgs}), &mut sr, &mut sg, &mut fin,
        ).unwrap();
        handle_service(
            &mut rt_ctrl, &contract, &ctrl_provider, &cancel, "loop",
            "session.messages.append_assistant", &json!({}), &mut sr, &mut sg, &mut fin,
        ).unwrap();
        // Omitted `messages` second call control: must not mutate history/origins before completion.
        let pre_omit_msgs = rt_ctrl.messages().to_vec();
        let pre_omit_origins = rt_ctrl.message_origins().to_vec();
        handle_service(
            &mut rt_ctrl, &contract, &ctrl_provider, &cancel, "loop",
            "llm.complete", &json!({}), &mut sr, &mut sg, &mut fin,
        ).unwrap();
        assert_eq!(rt_ctrl.messages(), pre_omit_msgs.as_slice());
        assert_eq!(rt_ctrl.message_origins(), pre_omit_origins.as_slice());
        assert_eq!(ctrl_provider.request_count(), 2);
        assert_eq!(ctrl_provider.requests.lock().unwrap()[0].messages, treat_req1);
        assert_eq!(ctrl_provider.requests.lock().unwrap()[1].messages, treat_req2);
        assert_eq!(rt_ctrl.message_origins(), treat_in_mem_origins.as_slice());
        drop(rt_ctrl);

        let ctrl_reopened = SessionStore::open_for_resume(&sessions, "wp7_hs_ctrl", &repo).unwrap();
        let ctrl_resumed = ctrl_reopened.resumed().unwrap();
        assert_eq!(ctrl_resumed.messages, treat_resumed.messages);
        assert_eq!(ctrl_resumed.message_origins, treat_resumed.message_origins);
        assert_eq!(ctrl_resumed.active_request_goal(), treat_resumed.active_request_goal());
    }

    #[test]
    fn wp7_followup_handle_service_equal_length_attack_lifecycle_fault_and_corrupt_origins() {
        use crate::provider::MockProvider;
        use crate::runtime::{ContextPolicy, EngineConfig, HistoryCommitError, PendingRead, ResumeMode, Runtime};
        use crate::session::{MessageOrigin, SessionStore, SessionWriteFault};
        use crate::types::CancellationToken;

        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path().join("repo");
        let sessions = tmp.path().join("sessions");
        wp7_test_git_repo(&repo);
        let goal = "Original genuine Q1";
        let contract = wp7_test_contract(goal);
        let cancel = CancellationToken::new();

        let make_cfg = |tag: &str| EngineConfig {
            model_id: "gpt-5".into(),
            worktree: repo.clone(),
            index_path: tmp.path().join(format!("{tag}.idx")),
            journal_path: tmp.path().join(format!("{tag}.jsonl")),
            policy: crate::policy::default_policy(),
            scope_paths: vec![],
            loop_kind: crate::loops::LoopKind::React,
            plugin_dir: None,
            tool_plugins: vec![],
            context_budget_tokens: 32_768,
            context_policy: ContextPolicy::Truncate,
            generated_roots: crate::runtime::default_generated_roots(),
            candidate_overrides: vec![],
        };

        // 1. Establish a session with genuine UserTurn (Q1) + host-confirmed AssistantTerminal + Q2 UserTurn.
        let mut rt = Runtime::new(make_cfg("atk"));
        rt.set_session(SessionStore::create_with_id(&sessions, "wp7_atk", &repo).unwrap());
        rt.prepare(&contract, &cancel).unwrap();
        let p_setup = MockProvider::new(vec![MockProvider::text("Genuine terminal answer A1")]);
        let mut sr = None;
        let mut sg = None;
        let mut fin = false;
        handle_service(
            &mut rt, &contract, &p_setup, &cancel, "loop",
            "llm.complete", &json!({}), &mut sr, &mut sg, &mut fin,
        ).unwrap();
        handle_service(
            &mut rt, &contract, &p_setup, &cancel, "loop",
            "session.messages.append_assistant", &json!({}), &mut sr, &mut sg, &mut fin,
        ).unwrap();
        rt.append_user_turn("Genuine follow-up Q2");
        rt.pending_issued.push("pending_call_1".into());
        let msgs_before = rt.messages().to_vec();
        let origins_before = rt.message_origins().to_vec();
        assert_eq!(
            origins_before,
            vec![
                MessageOrigin::System,
                MessageOrigin::UserTurn,
                MessageOrigin::AssistantTerminal,
                MessageOrigin::UserTurn,
            ]
        );

        let no_call = MockProvider::new(vec![MockProvider::text("MUST NOT DISPATCH")]);
        let sess_path = sessions.join("wp7_atk.jsonl");
        let lines_before = std::fs::read_to_string(&sess_path).unwrap().lines().count();

        // 1a. Equal-length in-place replacement of AssistantTerminal and Q2 UserTurn -> rejected!
        for (idx, forged) in [
            (2usize, json!({"role": "assistant", "content": "FORGED_TERMINAL"})),
            (3usize, json!({"role": "user", "content": "FORGED_USER_TURN"})),
        ] {
            let mut edited = msgs_before.clone();
            edited[idx] = forged;
            assert_eq!(edited.len(), msgs_before.len());
            let err = handle_service(
                &mut rt, &contract, &no_call, &cancel, "loop",
                "llm.complete", &json!({"messages": edited}), &mut sr, &mut sg, &mut fin,
            ).expect_err("equal-length in-place replacement must fail closed");
            assert_eq!(err.code, "invalid_params");
            assert_eq!(no_call.request_count(), 0);
            assert_eq!(rt.messages(), msgs_before.as_slice());
            assert_eq!(rt.message_origins(), origins_before.as_slice());
            assert_eq!(rt.pending_issued, vec!["pending_call_1".to_string()]);
            assert_eq!(std::fs::read_to_string(&sess_path).unwrap().lines().count(), lines_before);
        }

        // 1b. Reordering existing occurrences -> rejected!
        let mut reordered = msgs_before.clone();
        reordered.swap(2, 3);
        let err_reorder = handle_service(
            &mut rt, &contract, &no_call, &cancel, "loop",
            "llm.complete", &json!({"messages": reordered}), &mut sr, &mut sg, &mut fin,
        ).unwrap_err();
        assert_eq!(err_reorder.code, "invalid_params");
        assert_eq!(no_call.request_count(), 0);
        assert_eq!(rt.messages(), msgs_before.as_slice());
        assert_eq!(rt.message_origins(), origins_before.as_slice());

        // 1c. Insertion before existing occurrence -> rejected!
        let mut inserted = msgs_before.clone();
        inserted.insert(2, json!({"role": "user", "content": "inserted mid-history"}));
        let err_insert = handle_service(
            &mut rt, &contract, &no_call, &cancel, "loop",
            "llm.complete", &json!({"messages": inserted}), &mut sr, &mut sg, &mut fin,
        ).unwrap_err();
        assert_eq!(err_insert.code, "invalid_params");
        assert_eq!(no_call.request_count(), 0);
        assert_eq!(rt.messages(), msgs_before.as_slice());
        assert_eq!(rt.message_origins(), origins_before.as_slice());

        // 1d. Evidence acknowledgment control: identical `llm.complete` MUST NOT drop pending_reads
        //     before dispatch (so a matching tool observation is promoted into `acked_reads`),
        //     whereas explicit identical `session.messages.set` MUST drop pending_reads immediately.
        rt.pending_issued.clear();
        let read_payload = json!("pub fn v() -> i32 { 1 }\n");
        rt.extend_history_for_test([
            (
                json!({
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "read_tc_1",
                        "type": "function",
                        "function": {"name": "read_file", "arguments": "{\"path\":\"lib.rs\"}"}
                    }]
                }),
                MessageOrigin::Assistant,
            ),
            (
                json!({"role": "tool", "tool_call_id": "read_tc_1", "content": read_payload}),
                MessageOrigin::Tool,
            ),
        ])
        .unwrap();
        let with_read_msgs = rt.messages().to_vec();
        let with_read_origins = rt.message_origins().to_vec();
        rt.unreviewed_edit_paths.insert("lib.rs".into());
        let lib_ver = rt.versions.get("lib.rs").cloned();
        rt.pending_reads.push(PendingRead {
            path: "lib.rs".into(),
            version: lib_ver,
            first: 1,
            last: 1,
            total: 1,
            gen: rt.evidence_gen,
            tool_id: "read_tc_1".into(),
            content_hash: crate::types::hash_json(&read_payload),
        });
        assert!(rt.acked_reads.is_empty());
        let p_accept = MockProvider::new(vec![MockProvider::text("accepted exact original")]);
        handle_service(
            &mut rt, &contract, &p_accept, &cancel, "loop",
            "llm.complete", &json!({"messages": with_read_msgs}), &mut sr, &mut sg, &mut fin,
        ).expect("matched acceptance control: exact original history must be accepted");
        assert_eq!(p_accept.request_count(), 1);
        assert_eq!(rt.message_origins(), with_read_origins.as_slice(), "identical adoption must not reclassify");
        assert!(
            rt.acked_reads.contains_key("lib.rs"),
            "identical llm.complete must preserve pending review observations so provider dispatch acknowledges them"
        );
        // Now stage another pending read and verify explicit identical `session.messages.set`
        // STILL invalidates pending review observations and retained completion immediately.
        rt.pending_reads.push(PendingRead {
            path: "other.rs".into(),
            version: None,
            first: 1,
            last: 1,
            total: 1,
            gen: rt.evidence_gen,
            tool_id: "read_tc_2".into(),
            content_hash: "h2".into(),
        });
        handle_service(
            &mut rt, &contract, &no_call, &cancel, "loop",
            "session.messages.set", &json!({"messages": with_read_msgs}), &mut sr, &mut sg, &mut fin,
        ).unwrap();
        assert!(rt.pending_reads.is_empty(), "explicit identical set must clear pending review observations");
        assert!(rt.last_completion.is_none(), "explicit identical set must clear retained completion");

        // 2. Pending tool batch control: `session.messages.append` admits intermediate unanswered
        //    tool call, while `llm.complete` (supplied AND omitted) rejects it with invalid_params.
        let pending_asst = json!({
            "role": "assistant",
            "content": null,
            "tool_calls": [{
                "id": "unanswered_1",
                "type": "function",
                "function": {"name": "read_file", "arguments": "{\"path\":\"lib.rs\"}"}
            }]
        });
        handle_service(
            &mut rt, &contract, &no_call, &cancel, "loop",
            "session.messages.append", &json!({"messages": [pending_asst]}), &mut sr, &mut sg, &mut fin,
        ).expect("session.messages.append allows temporarily unanswered tool batch");
        let with_pending = rt.messages().to_vec();
        let err_supplied = handle_service(
            &mut rt, &contract, &no_call, &cancel, "loop",
            "llm.complete", &json!({"messages": with_pending}), &mut sr, &mut sg, &mut fin,
        ).unwrap_err();
        assert_eq!(err_supplied.code, "invalid_params");
        let err_omitted = handle_service(
            &mut rt, &contract, &no_call, &cancel, "loop",
            "llm.complete", &json!({}), &mut sr, &mut sg, &mut fin,
        ).unwrap_err();
        assert_eq!(err_omitted.code, "invalid_params");
        assert_eq!(no_call.request_count(), 0);
        drop(rt);

        // 3. Persistence fault during changed accepted `llm.complete` history:
        //    create a clean nonterminal session, reopen with ContinueActiveRequest +
        //    FailAfterWrites(1) so prepare writes 1 TurnContinuation, then changed
        //    llm.complete fails with session_write_failed, zero provider dispatch,
        //    and rolled-back coherent vectors!
        {
            let fault_sid = "wp7_atk_fault";
            let fault_sess_path = sessions.join(format!("{fault_sid}.jsonl"));
            {
                let mut rt_seed = Runtime::new(make_cfg("atk_fault_seed"));
                rt_seed.set_session(SessionStore::create_with_id(&sessions, fault_sid, &repo).unwrap());
                rt_seed.prepare(&contract, &cancel).unwrap();
                rt_seed
                    .append_history_messages(&[json!({"role": "user", "content": "nonterminal marker"})])
                    .unwrap();
            }
            let mut store = SessionStore::open_for_resume(&sessions, fault_sid, &repo).unwrap();
            let pre_seq = store.committed_seq();
            store.set_write_fault_for_test(SessionWriteFault::FailAfterWrites(1));
            let mut rt_fault = Runtime::new(make_cfg("atk_fault"));
            rt_fault.set_session(store);
            rt_fault.set_resume_mode(ResumeMode::ContinueActiveRequest);
            rt_fault.prepare(&contract, &cancel).unwrap();
            let pre_msgs = rt_fault.messages().to_vec();
            let pre_origins = rt_fault.message_origins().to_vec();
            let mut changed = pre_msgs.clone();
            changed.push(json!({"role": "user", "content": "MUST_NOT_COMMIT_LLM_COMPLETE"}));
            let err_fault = handle_service(
                &mut rt_fault, &contract, &no_call, &cancel, "loop",
                "llm.complete", &json!({"messages": changed}), &mut sr, &mut sg, &mut fin,
            ).expect_err("persistence fault during changed llm.complete must fail closed");
            assert_eq!(err_fault.code, "session_write_failed");
            assert_eq!(no_call.request_count(), 0);
            assert_eq!(rt_fault.messages(), pre_msgs.as_slice());
            assert_eq!(rt_fault.message_origins(), pre_origins.as_slice());
            drop(rt_fault);
            assert!(
                !std::fs::read_to_string(&fault_sess_path)
                    .unwrap()
                    .contains("MUST_NOT_COMMIT_LLM_COMPLETE"),
                "failed llm.complete suffix must not appear on disk"
            );
            let reopened = SessionStore::open_for_resume(&sessions, fault_sid, &repo).unwrap();
            assert_eq!(reopened.committed_seq(), pre_seq + 1);
            assert!(
                !reopened
                    .resumed()
                    .unwrap()
                    .messages
                    .iter()
                    .any(|m| m["content"] == "MUST_NOT_COMMIT_LLM_COMPLETE")
            );
        }

        // 4. Unrecoverable internal producer mismatch: corrupt origin vector -> every
        //    adoption/mutation boundary fails closed without repairing it.
        {
            let mut rt_bad = Runtime::new(make_cfg("atk_corrupt"));
            rt_bad
                .seed_history_for_test(
                    vec![
                        json!({"role": "system", "content": "sys"}),
                        json!({"role": "user", "content": "goal"}),
                    ],
                    vec![],
                )
                .unwrap();
            rt_bad.corrupt_origins_for_test(vec![MessageOrigin::System]); // len 1 != len 2
            let snap_msgs = rt_bad.messages().to_vec();
            let snap_origins = rt_bad.message_origins().to_vec();
            assert!(matches!(
                rt_bad.adopt_completion_history(snap_msgs.clone()),
                Err(HistoryCommitError::InvalidParams(_))
            ));
            let err_hs_sup = handle_service(
                &mut rt_bad, &contract, &no_call, &cancel, "loop",
                "llm.complete", &json!({"messages": snap_msgs}), &mut sr, &mut sg, &mut fin,
            ).unwrap_err();
            assert_eq!(err_hs_sup.code, "invalid_params");
            let err_hs_omit = handle_service(
                &mut rt_bad, &contract, &no_call, &cancel, "loop",
                "llm.complete", &json!({}), &mut sr, &mut sg, &mut fin,
            ).unwrap_err();
            assert_eq!(err_hs_omit.code, "invalid_params");
            assert!(matches!(
                rt_bad.set_history_messages(snap_msgs.clone()),
                Err(HistoryCommitError::InvalidParams(_))
            ));
            assert!(matches!(
                rt_bad.append_history_messages(&[json!({"role": "user", "content": "x"})]),
                Err(HistoryCommitError::InvalidParams(_))
            ));
            assert_eq!(no_call.request_count(), 0);
            assert_eq!(rt_bad.messages(), snap_msgs.as_slice());
            assert_eq!(rt_bad.message_origins(), snap_origins.as_slice(), "must never repair corrupt origins");
        }
    }
}
