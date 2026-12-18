//! Core schemas: task contract, provider types, receipt, cancellation.

use std::collections::hash_map::DefaultHasher;
use std::hash::Hasher;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Schema version stamped on receipts and journal entries.
pub const SCHEMA_VERSION: &str = "1";
/// Default per-tool output cap (spec §2: 8–16k chars).
pub const MAX_TOOL_OUTPUT_BYTES: usize = 16 * 1024;

/// Deterministic hex hash used for journal binding fields.
pub fn hash_json(v: &Value) -> String {
    let mut h = DefaultHasher::new();
    h.write(v.to_string().as_bytes());
    format!("{:016x}", h.finish())
}

/// SHA-256 (FIPS 180-4) hex digest. Shared by plugin identity and
/// effective-configuration snapshots so identity hashing has one definition.
pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let bit_len = (bytes.len() as u64) * 8;
    let mut msg = bytes.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e;
            e = d.wrapping_add(t1);
            d = c; c = b; b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|x| format!("{:08x}", x)).collect()
}

/// Current wall-clock time in milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Cooperative cancellation token shared between supervisor and provider/runner.
#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Budget {
    pub max_steps: usize,
    pub max_wall_seconds: f64,
    pub max_tool_seconds: f64,
    pub max_output_tokens: usize,
}

impl Budget {
    pub const MAX_RUN_SECONDS: f64 = 1800.0;

    /// Host ceiling; retain the original contract for validation and identity.
    pub(crate) fn wall_limit(&self) -> f64 {
        if self.max_wall_seconds.is_finite() {
            self.max_wall_seconds.min(Self::MAX_RUN_SECONDS)
        } else {
            // Keep invalid inputs visible to contract validation.
            self.max_wall_seconds
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationStep {
    pub id: String,
    pub command: Vec<String>,
    pub expect: String,
    pub discriminating: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationPlan {
    pub steps: Vec<VerificationStep>,
    pub baseline_capture: Vec<String>,
    pub all_must_pass: bool,
    pub at_least_one_discriminating_improves: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskContract {
    pub task_id: String,
    pub goal: String,
    pub scope_paths: Vec<String>,
    #[serde(default)]
    pub test_command: Vec<String>,
    pub verification: Option<VerificationPlan>,
    pub max_budget: Budget,
    #[serde(default = "default_base_ref")]
    pub base_ref: String,
}

fn default_true() -> bool {
    true
}

fn default_base_ref() -> String {
    "HEAD".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Usage {
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
    #[serde(default)]
    pub reasoning_tokens: Option<usize>,
    #[serde(default)]
    pub cached_tokens: Option<usize>,
    #[serde(default)]
    pub cache_read_tokens: Option<usize>,
    #[serde(default)]
    pub cache_write_tokens: Option<usize>,
    pub estimated: bool,
    /// Priced cost of this completion in USD, or `None` when pricing for the
    /// model is unknown. Unknown is reported as unknown — never as $0.
    pub cost_usd: Option<f64>,
    /// Where cost_usd came from: "reported" | "estimated" | "unknown".
    #[serde(default)]
    pub cost_origin: Option<String>,
}

impl Usage {
    /// Compute uncached input tokens (`prompt_tokens - cache_read - cache_write`)
    /// only when cache counters are present and consistent (`read + write <= prompt`).
    /// Returns `None` when unmeasured or inconsistent (never saturating subtraction, never 0).
    pub fn uncached_input_tokens(&self) -> Option<usize> {
        let read_opt = self.cache_read_tokens.or(self.cached_tokens);
        if read_opt.is_none() && self.cache_write_tokens.is_none() {
            return None;
        }
        let read = read_opt.unwrap_or(0);
        let write = self.cache_write_tokens.unwrap_or(0);
        read.checked_add(write)
            .and_then(|cached| self.prompt_tokens.checked_sub(cached))
    }
}

/// Configurable per-model pricing in USD per 1M tokens.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ModelPricing {
    pub input_per_1m_usd: f64,
    pub output_per_1m_usd: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_per_1m_usd: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_write_per_1m_usd: Option<f64>,
}

impl ModelPricing {
    /// Cost in USD for a completion with the given token counts.
    pub fn estimate(&self, prompt_tokens: usize, completion_tokens: usize) -> f64 {
        (prompt_tokens as f64 / 1_000_000.0) * self.input_per_1m_usd
            + (completion_tokens as f64 / 1_000_000.0) * self.output_per_1m_usd
    }

    /// Cache-aware cost estimate in USD. Fails closed (`None`) when cache
    /// counters are inconsistent or require an unconfigured cache rate.
    pub fn estimate_usage(&self, usage: &Usage) -> Option<f64> {
        let read_opt = usage.cache_read_tokens.or(usage.cached_tokens);
        if read_opt.is_none() && usage.cache_write_tokens.is_none() {
            return Some(self.estimate(usage.prompt_tokens, usage.completion_tokens));
        }
        let uncached = usage.uncached_input_tokens()?;
        let read = read_opt.unwrap_or(0);
        let write = usage.cache_write_tokens.unwrap_or(0);
        let read_cost = if read > 0 {
            let rate = self.cached_input_per_1m_usd?;
            (read as f64 / 1_000_000.0) * rate
        } else {
            0.0
        };
        let write_cost = if write > 0 {
            let rate = self.cache_write_per_1m_usd?;
            (write as f64 / 1_000_000.0) * rate
        } else {
            0.0
        };
        let uncached_cost = (uncached as f64 / 1_000_000.0) * self.input_per_1m_usd;
        let output_cost = (usage.completion_tokens as f64 / 1_000_000.0) * self.output_per_1m_usd;
        Some(uncached_cost + read_cost + write_cost + output_cost)
    }
}

/// Deterministic cause-bucket vocabulary for provider prompt-cache telemetry (PC-1 C4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheBucket {
    Auxiliary,
    Resume,
    Cold,
    AfterModelSwitch,
    AfterToolChange,
    AfterEffortChange,
    AfterCompaction,
    PrefixMutated,
    Steady,
}

impl CacheBucket {
    pub fn as_str(&self) -> &'static str {
        match self {
            CacheBucket::Auxiliary => "auxiliary",
            CacheBucket::Resume => "resume",
            CacheBucket::Cold => "cold",
            CacheBucket::AfterModelSwitch => "after_model_switch",
            CacheBucket::AfterToolChange => "after_tool_change",
            CacheBucket::AfterEffortChange => "after_effort_change",
            CacheBucket::AfterCompaction => "after_compaction",
            CacheBucket::PrefixMutated => "prefix_mutated",
            CacheBucket::Steady => "steady",
        }
    }
}

/// Journaled per-call cache record used to compute PC-1 C5 companion metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheCallRecord {
    pub bucket: CacheBucket,
    pub prompt_tokens: usize,
    pub cache_read_tokens: Option<usize>,
    pub cache_write_tokens: Option<usize>,
    pub is_main_call: bool,
}

/// Companion cache-telemetry metrics computed together on one report surface (PC-1 C5).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheMetricsReport {
    /// `Σread / Σtotal_prompt` over `steady` main calls with measured counters only.
    pub steady_hit_rate: Option<f64>,
    /// Per-main-call `cache_read / previous_main_call_prompt_tokens` (`None` for the
    /// first main call, unmeasured calls, or zero prior denominator).
    pub prefix_reuse_ratios: Vec<Option<f64>>,
    /// Arithmetic mean over defined entries in `prefix_reuse_ratios`.
    pub prefix_reuse_ratio_mean: Option<f64>,
    /// `steady_main_calls / all_main_calls`.
    pub steady_call_share: Option<f64>,
    /// `Σread / Σtotal_prompt` across all measured main calls.
    pub overall_hit_rate: Option<f64>,
}

impl CacheMetricsReport {
    pub fn from_records(records: &[CacheCallRecord]) -> Self {
        let prefix_reuse_ratios = prefix_reuse_ratio_series(records);
        Self {
            steady_hit_rate: steady_hit_rate(records),
            prefix_reuse_ratio_mean: prefix_reuse_ratio_mean(records),
            prefix_reuse_ratios,
            steady_call_share: steady_call_share(records),
            overall_hit_rate: overall_hit_rate(records),
        }
    }
}

/// Steady-state cache hit rate over measured `steady` main calls only (`Σread / Σprompt`).
pub fn steady_hit_rate(records: &[CacheCallRecord]) -> Option<f64> {
    let mut total_read: u128 = 0;
    let mut total_prompt: u128 = 0;
    let mut count: usize = 0;
    for r in records {
        if !r.is_main_call || r.bucket != CacheBucket::Steady {
            continue;
        }
        if let Some(read) = r.cache_read_tokens {
            total_read += read as u128;
            total_prompt += r.prompt_tokens as u128;
            count += 1;
        }
    }
    if count == 0 || total_prompt == 0 {
        None
    } else {
        Some(total_read as f64 / total_prompt as f64)
    }
}

/// Per-main-call prefix reuse ratio (`cache_read / previous_main_call_prompt_tokens`).
/// Auxiliary calls are excluded and do not update `previous_main_call_prompt_tokens`.
pub fn prefix_reuse_ratio_series(records: &[CacheCallRecord]) -> Vec<Option<f64>> {
    let mut prev_main_prompt: Option<usize> = None;
    let mut out = Vec::new();
    for r in records {
        if !r.is_main_call {
            continue;
        }
        let ratio = match (r.cache_read_tokens, prev_main_prompt) {
            (Some(read), Some(prev)) if prev > 0 => Some(read as f64 / prev as f64),
            _ => None,
        };
        out.push(ratio);
        prev_main_prompt = Some(r.prompt_tokens);
    }
    out
}

/// Aggregate mean of defined entries in [`prefix_reuse_ratio_series`].
pub fn prefix_reuse_ratio_mean(records: &[CacheCallRecord]) -> Option<f64> {
    let mut sum = 0.0;
    let mut count = 0usize;
    for ratio in prefix_reuse_ratio_series(records).into_iter().flatten() {
        sum += ratio;
        count += 1;
    }
    if count == 0 {
        None
    } else {
        Some(sum / count as f64)
    }
}

/// Fraction of main calls classified as `steady` (`steady_main / all_main`).
pub fn steady_call_share(records: &[CacheCallRecord]) -> Option<f64> {
    let mut steady = 0usize;
    let mut total = 0usize;
    for r in records {
        if !r.is_main_call {
            continue;
        }
        total += 1;
        if r.bucket == CacheBucket::Steady {
            steady += 1;
        }
    }
    if total == 0 {
        None
    } else {
        Some(steady as f64 / total as f64)
    }
}

/// Overall cache hit rate across all measured main calls (`Σread / Σprompt`).
pub fn overall_hit_rate(records: &[CacheCallRecord]) -> Option<f64> {
    let mut total_read: u128 = 0;
    let mut total_prompt: u128 = 0;
    let mut count: usize = 0;
    for r in records {
        if !r.is_main_call {
            continue;
        }
        if let Some(read) = r.cache_read_tokens {
            total_read += read as u128;
            total_prompt += r.prompt_tokens as u128;
            count += 1;
        }
    }
    if count == 0 || total_prompt == 0 {
        None
    } else {
        Some(total_read as f64 / total_prompt as f64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub args: Value,
    /// Original provider arguments string (preserved verbatim for replay).
    #[serde(default)]
    pub args_raw: String,
    /// Opaque provider extra content (e.g. Gemini
    /// `extra_content.google.thought_signature`), preserved verbatim for
    /// Chat-wire replay. Never emitted on Responses/SIWC wires.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_content: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletionRequest {
    pub messages: Vec<Value>,
    pub model_id: String,
    pub max_output_tokens: usize,
    /// Remaining task wall seconds at request time (deadline propagation).
    #[serde(default)]
    pub deadline_secs: Option<f64>,
    /// OpenAI function-tool schemas (Phase 3). Empty = plain chat. The engine
    /// supplies `tools::tool_schemas()`; MockProvider ignores this field.
    pub tools: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletionResponse {
    pub text: Option<String>,
    pub tool_calls: Vec<ToolCall>,
    pub usage: Usage,
    /// Primary reasoning value (from `reasoning`, or from `reasoning_content`
    /// when `reasoning` is absent/empty).
    #[serde(default)]
    pub reasoning: Option<Value>,
    /// Which wire key `reasoning` arrived under (dialect for replay).
    #[serde(default)]
    pub reasoning_key: Option<String>,
    /// Populated `reasoning_content` alias preserved verbatim alongside
    /// `reasoning` so mixed-reasoning messages never drop an alias.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reasoning_content: Option<Value>,
    /// Structured/encrypted reasoning blocks, preserved intact and in order.
    /// Semantic reasoning state (truncation-protected).
    #[serde(default)]
    pub reasoning_details: Option<Value>,
    /// Opaque Codex reasoning items preserved verbatim when present on the wire.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_reasoning_items: Option<Value>,
    /// Full verbatim Responses `output` array (transport replay state,
    /// F5). Typed separately from `reasoning_details`: it carries
    /// message/function_call items too, is replayed verbatim on the
    /// Responses wire, and is NOT truncation-protected — only genuine
    /// reasoning state is.
    #[serde(default)]
    pub responses_output: Option<Value>,
    /// Provider finish_reason for this choice (e.g. tool_calls, length, stop).
    #[serde(default)]
    pub finish_reason: Option<String>,
    /// Returned model id, provider/backend identity, generation id (telemetry).
    #[serde(default)]
    pub returned_model: Option<String>,
    #[serde(default)]
    pub provider_raw: Option<Value>,
}

#[derive(Debug, Clone)]
pub enum ProviderError {
    Cancelled,
    RateLimited,
    Timeout,
    Transport(String),
    InvalidResponse(String),
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProviderError::Cancelled => write!(f, "cancelled"),
            ProviderError::RateLimited => write!(f, "rate limited"),
            ProviderError::Timeout => write!(f, "timeout"),
            ProviderError::Transport(m) => write!(f, "transport: {}", m),
            ProviderError::InvalidResponse(m) => write!(f, "invalid response: {}", m),
        }
    }
}

impl std::error::Error for ProviderError {}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Verdict {
    Complete,
    Incomplete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetUsage {
    pub steps_used: usize,
    pub wall_seconds: f64,
    pub tool_seconds: f64,
    /// Post-baseline host verification time. It is included in
    /// `tool_seconds` and therefore remains charged to the agent budget.
    #[serde(default)]
    pub verification_seconds: f64,
    /// Context preparation and baseline verification. A breakdown of inclusive
    /// wall time, not an additional allowance or a charge to agent tool time.
    #[serde(default)]
    pub setup_seconds: f64,
    pub output_tokens: usize,
    /// True when any call's output consumption was unknown (absent usage).
    #[serde(default)]
    pub output_tokens_unknown: bool,
    /// Priced USD total, or `None` when any call's pricing was unknown.
    pub estimated_cost_usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub schema_version: String,
    pub task_id: String,
    pub verdict: Verdict,
    pub used_budget: BudgetUsage,
    pub journal_path: String,
    /// True only when all journal writes in this run have succeeded.
    #[serde(default = "default_true")]
    pub journal_durable: bool,
    /// Count of journal initialization/append/sync failures.
    #[serde(default)]
    pub journal_write_failures: usize,
    /// Last persistence error, when evidence may be incomplete.
    #[serde(default)]
    pub journal_warning: Option<String>,
    pub diff_sha: String,
    /// Priced USD total, or `None` when pricing is unknown (never fake $0).
    pub cost_ledger_total_usd: Option<f64>,
    /// C4-R4.6: true when any plugin teardown outcome was `Unknown`. A run never
    /// claims a clean shutdown while this is set.
    #[serde(default)]
    pub cleanup_unknown: bool,
    /// C4-R4.4: true when any plugin teardown outcome was `Failed`.
    #[serde(default)]
    pub cleanup_failed: bool,
    /// The last visible, tool-free assistant answer, surfaced alongside the
    /// receipt (communication only - the verdict remains the authority).
    /// `None` when the run never produced one; automatic completion
    /// (green tail / reserve) carries a factual host summary instead.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_answer: Option<String>,
}

#[allow(dead_code)]
fn _unused_hash() {
    let _ = hash_json(&serde_json::json!({}));
    let _ = now_ms();
}

/// General-purpose execution termination taxonomy (design v3 §5.5). No
/// `COMPLETE` verdict is representable here by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GeneralTermination {
    Answered,
    BudgetExhausted,
    Cancelled,
    ProviderError,
    StoppedWithoutAnswer,
    Refused,
}

impl GeneralTermination {
    pub fn as_str(&self) -> &'static str {
        match self {
            GeneralTermination::Answered => "answered",
            GeneralTermination::BudgetExhausted => "budget_exhausted",
            GeneralTermination::Cancelled => "cancelled",
            GeneralTermination::ProviderError => "provider_error",
            GeneralTermination::StoppedWithoutAnswer => "stopped_without_answer",
            GeneralTermination::Refused => "refused",
        }
    }
}

/// Operator-visible outcome of a General run (design v3 §5.5), modeled on
/// `PlanOutcome`: it is not a coding receipt and carries no verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneralOutcome {
    pub schema_version: String,
    pub task_id: String,
    pub intent: String,
    pub termination: GeneralTermination,
    pub answer: Option<String>,
    pub delivered: bool,
    pub cancelled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<String>,
    #[serde(default)]
    pub changed_paths: Vec<String>,
    #[serde(default)]
    pub diff_sha: String,
    pub used_budget: BudgetUsage,
    pub journal_path: String,
    pub journal_durable: bool,
    pub journal_write_failures: usize,
    pub cleanup_unknown: bool,
    pub cleanup_failed: bool,
}

impl GeneralOutcome {
    /// CLI exit code (design §5.5.1): 0 iff answered, durably delivered, and
    /// not cancelled. Exit 0 never asserts certified task success.
    pub fn exit_code(&self) -> i32 {
        if self.termination == GeneralTermination::Answered && self.delivered && !self.cancelled {
            0
        } else {
            1
        }
    }
}

#[cfg(test)]
mod pc1_tests {
    use super::*;

    fn mk_usage(
        prompt_tokens: usize,
        completion_tokens: usize,
        cache_read_tokens: Option<usize>,
        cache_write_tokens: Option<usize>,
    ) -> Usage {
        Usage {
            prompt_tokens,
            completion_tokens,
            reasoning_tokens: None,
            cached_tokens: cache_read_tokens,
            cache_read_tokens,
            cache_write_tokens,
            estimated: false,
            cost_usd: None,
            cost_origin: Some("unknown".into()),
        }
    }

    #[test]
    fn pc1_usage_pre_pc1_serde_back_compat() {
        let legacy_json = r#"{
            "prompt_tokens": 120,
            "completion_tokens": 30,
            "reasoning_tokens": 5,
            "cached_tokens": 40,
            "estimated": false,
            "cost_usd": null,
            "cost_origin": "unknown"
        }"#;
        let u: Usage = serde_json::from_str(legacy_json).expect("pre-PC-1 Usage deserializes");
        assert_eq!(u.prompt_tokens, 120);
        assert_eq!(u.completion_tokens, 30);
        assert_eq!(u.reasoning_tokens, Some(5));
        assert_eq!(u.cached_tokens, Some(40));
        assert_eq!(u.cache_read_tokens, None);
        assert_eq!(u.cache_write_tokens, None);
    }

    #[test]
    fn pc1_usage_uncached_input_helper_rules() {
        // Absent counters => None (unknown != 0).
        let unmeasured = mk_usage(1000, 50, None, None);
        assert_eq!(unmeasured.uncached_input_tokens(), None);

        // Read-only (OpenAI / DeepSeek shape).
        let read_only = mk_usage(1000, 50, Some(800), None);
        assert_eq!(read_only.uncached_input_tokens(), Some(200));

        // Read + write consistent (Neon case: 50k read + 50k write + 0 uncached).
        let read_write = mk_usage(100_000, 50, Some(50_000), Some(50_000));
        assert_eq!(read_write.uncached_input_tokens(), Some(0));

        // Write-only consistent.
        let write_only = mk_usage(1000, 50, None, Some(400));
        assert_eq!(write_only.uncached_input_tokens(), Some(600));

        // Measured 0 read => all prompt tokens uncached.
        let zero_read = mk_usage(1000, 50, Some(0), None);
        assert_eq!(zero_read.uncached_input_tokens(), Some(1000));

        // Inconsistent (read + write > prompt) => None, never saturating subtraction or 0.
        let inconsistent = mk_usage(100, 10, Some(60), Some(50));
        assert_eq!(inconsistent.uncached_input_tokens(), None);

        let inconsistent_read = mk_usage(100, 10, Some(101), None);
        assert_eq!(inconsistent_read.uncached_input_tokens(), None);

        // Overflow guard.
        let overflow = mk_usage(100, 10, Some(usize::MAX), Some(1));
        assert_eq!(overflow.uncached_input_tokens(), None);
    }

    #[test]
    fn pc1_pricing_split_billing_and_fail_closed() {
        // Legacy ModelPricing JSON without cache rates loads.
        let legacy: ModelPricing = serde_json::from_str(
            r#"{"input_per_1m_usd": 3.0, "output_per_1m_usd": 15.0}"#,
        )
        .expect("legacy ModelPricing deserializes");
        assert_eq!(legacy.cached_input_per_1m_usd, None);
        assert_eq!(legacy.cache_write_per_1m_usd, None);

        // Unmeasured counters preserve legacy estimate behavior exactly.
        let unmeasured = mk_usage(1_000_000, 500_000, None, None);
        let legacy_cost = legacy.estimate_usage(&unmeasured).expect("unmeasured estimate");
        assert!((legacy_cost - (3.0 + 7.5)).abs() < 1e-12);

        // Full split billing: 200k uncached @ $3, 500k read @ $0.30, 300k write @ $3.75, 100k out @ $15.
        let full_pricing = ModelPricing {
            input_per_1m_usd: 3.0,
            output_per_1m_usd: 15.0,
            cached_input_per_1m_usd: Some(0.30),
            cache_write_per_1m_usd: Some(3.75),
        };
        let split_usage = mk_usage(1_000_000, 100_000, Some(500_000), Some(300_000));
        let expected = 0.2 * 3.0 + 0.5 * 0.30 + 0.3 * 3.75 + 0.1 * 15.0;
        let got = full_pricing.estimate_usage(&split_usage).expect("split billing");
        assert!((got - expected).abs() < 1e-12, "got {got} != expected {expected}");

        // Fail closed when cache-read > 0 and cached_input_per_1m_usd is missing.
        let no_read_rate = ModelPricing {
            input_per_1m_usd: 3.0,
            output_per_1m_usd: 15.0,
            cached_input_per_1m_usd: None,
            cache_write_per_1m_usd: Some(3.75),
        };
        assert_eq!(
            no_read_rate.estimate_usage(&mk_usage(1000, 100, Some(500), None)),
            None,
            "missing cached_input rate with read > 0 must fail closed to None"
        );

        // Fail closed when cache-write > 0 and cache_write_per_1m_usd is missing.
        let no_write_rate = ModelPricing {
            input_per_1m_usd: 3.0,
            output_per_1m_usd: 15.0,
            cached_input_per_1m_usd: Some(0.30),
            cache_write_per_1m_usd: None,
        };
        assert_eq!(
            no_write_rate.estimate_usage(&mk_usage(1000, 100, Some(200), Some(300))),
            None,
            "missing cache_write rate with write > 0 must fail closed to None"
        );

        // Fail closed when counters are inconsistent (read + write > prompt).
        assert_eq!(
            full_pricing.estimate_usage(&mk_usage(100, 10, Some(70), Some(50))),
            None,
            "inconsistent counters must fail closed to None"
        );

        // Explicit 0 write tokens with missing write rate does not spuriously fail.
        let zero_write = mk_usage(1_000_000, 0, Some(500_000), Some(0));
        let expected_zero_write = 0.5 * 3.0 + 0.5 * 0.30;
        let got_zw = no_write_rate.estimate_usage(&zero_write).expect("0 write ok");
        assert!((got_zw - expected_zero_write).abs() < 1e-12);
    }

    #[test]
    fn pc1_metrics_neon_cases_and_companions() {
        // Neon case 1: 50k read + 50k write + 0 uncached => 50% steady (NOT 100%).
        let neon_stream = vec![CacheCallRecord {
            bucket: CacheBucket::Steady,
            prompt_tokens: 100_000,
            cache_read_tokens: Some(50_000),
            cache_write_tokens: Some(50_000),
            is_main_call: true,
        }];
        let rep = CacheMetricsReport::from_records(&neon_stream);
        assert!((rep.steady_hit_rate.unwrap() - 0.5).abs() < 1e-12);
        assert!((rep.overall_hit_rate.unwrap() - 0.5).abs() < 1e-12);
        assert!((rep.steady_call_share.unwrap() - 1.0).abs() < 1e-12);
        assert_eq!(rep.prefix_reuse_ratios, vec![None]);
        assert_eq!(rep.prefix_reuse_ratio_mean, None);

        // Neon case 2: inclusive-count double-count guard (80k read + 20k uncached = 100k total => 80%, NOT 80/180).
        let inclusive_stream = vec![CacheCallRecord {
            bucket: CacheBucket::Steady,
            prompt_tokens: 100_000,
            cache_read_tokens: Some(80_000),
            cache_write_tokens: None,
            is_main_call: true,
        }];
        assert!((steady_hit_rate(&inclusive_stream).unwrap() - 0.8).abs() < 1e-12);
    }

    #[test]
    fn pc1_metrics_unmeasured_auxiliary_and_boundaries() {
        // Empty stream => all None / empty.
        let empty = CacheMetricsReport::from_records(&[]);
        assert_eq!(empty.steady_hit_rate, None);
        assert_eq!(empty.overall_hit_rate, None);
        assert_eq!(empty.steady_call_share, None);
        assert!(empty.prefix_reuse_ratios.is_empty());
        assert_eq!(empty.prefix_reuse_ratio_mean, None);

        // Stream with cold, auxiliary, steady measured, steady unmeasured, steady measured, zero-prompt boundary.
        let stream = vec![
            // Main 1 (cold): prompt 1000, read 0
            CacheCallRecord {
                bucket: CacheBucket::Cold,
                prompt_tokens: 1000,
                cache_read_tokens: Some(0),
                cache_write_tokens: Some(1000),
                is_main_call: true,
            },
            // Auxiliary call: must be ignored for all main metrics and must not overwrite prev_main_prompt!
            CacheCallRecord {
                bucket: CacheBucket::Auxiliary,
                prompt_tokens: 50,
                cache_read_tokens: Some(40),
                cache_write_tokens: None,
                is_main_call: false,
            },
            // Main 2 (steady, measured): prompt 1500, read 900 => reuse = 900/1000 = 0.90
            CacheCallRecord {
                bucket: CacheBucket::Steady,
                prompt_tokens: 1500,
                cache_read_tokens: Some(900),
                cache_write_tokens: None,
                is_main_call: true,
            },
            // Main 3 (steady, unmeasured): excluded from hit rates without becoming 0; reuse = None; still counts in steady_call_share and updates prev_main_prompt to 2000.
            CacheCallRecord {
                bucket: CacheBucket::Steady,
                prompt_tokens: 2000,
                cache_read_tokens: None,
                cache_write_tokens: None,
                is_main_call: true,
            },
            // Main 4 (steady, measured): prompt 2500, read 1800 => reuse = 1800/2000 = 0.90
            CacheCallRecord {
                bucket: CacheBucket::Steady,
                prompt_tokens: 2500,
                cache_read_tokens: Some(1800),
                cache_write_tokens: None,
                is_main_call: true,
            },
        ];

        let rep = CacheMetricsReport::from_records(&stream);
        // steady_hit_rate = (900 + 1800) / (1500 + 2500) = 2700 / 4000 = 0.675 (unmeasured Main 3 excluded!)
        assert!((rep.steady_hit_rate.unwrap() - 0.675).abs() < 1e-12);
        // overall_hit_rate = (0 + 900 + 1800) / (1000 + 1500 + 2500) = 2700 / 5000 = 0.54
        assert!((rep.overall_hit_rate.unwrap() - 0.54).abs() < 1e-12);
        // steady_call_share = 3 steady main calls / 4 total main calls = 0.75
        assert!((rep.steady_call_share.unwrap() - 0.75).abs() < 1e-12);
        // prefix_reuse_ratios = [None, Some(0.9), None, Some(0.9)]
        assert_eq!(rep.prefix_reuse_ratios.len(), 4);
        assert_eq!(rep.prefix_reuse_ratios[0], None);
        assert!((rep.prefix_reuse_ratios[1].unwrap() - 0.9).abs() < 1e-12);
        assert_eq!(rep.prefix_reuse_ratios[2], None);
        assert!((rep.prefix_reuse_ratios[3].unwrap() - 0.9).abs() < 1e-12);
        assert!((rep.prefix_reuse_ratio_mean.unwrap() - 0.9).abs() < 1e-12);

        // Zero previous prompt_tokens boundary => prefix_reuse_ratio is None.
        let zero_prev = vec![
            CacheCallRecord {
                bucket: CacheBucket::Cold,
                prompt_tokens: 0,
                cache_read_tokens: Some(0),
                cache_write_tokens: None,
                is_main_call: true,
            },
            CacheCallRecord {
                bucket: CacheBucket::Steady,
                prompt_tokens: 0,
                cache_read_tokens: Some(0),
                cache_write_tokens: None,
                is_main_call: true,
            },
        ];
        let zero_rep = CacheMetricsReport::from_records(&zero_prev);
        assert_eq!(zero_rep.steady_hit_rate, None);
        assert_eq!(zero_rep.overall_hit_rate, None);
        assert_eq!(zero_rep.prefix_reuse_ratios, vec![None, None]);
        assert_eq!(zero_rep.prefix_reuse_ratio_mean, None);
    }
}
