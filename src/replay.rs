//! Read-only capability-result replay and `vbag-cap-json/2` canonicalization (Phase 4 C5).
//!
//! Replays only the composition seam (`capability_call`/`capability_result`,
//! `capability_error`, `capability_authorization_denied`) from recorded journal
//! entries without invoking `Runtime::capability_call`, broker dispatch, plugin
//! `execute`, or any model provider. Everything outside the composition seam is
//! explicitly reported as out of coverage and never re-executed.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use sha2::{Digest, Sha256};

use crate::broker::{content_hash as legacy_content_hash, MAX_DEPTH};
use crate::journal::{
    JournalEntry, KIND_CHECKPOINT, KIND_ENGINE, KIND_MODEL, KIND_TOOL, KIND_VERIFIER,
};

/// Hash domain mandated by C5-R5.2.
pub const HASH_DOMAIN: &str = "vbag-cap/1";
/// Documented portable canonical JSON byte encoding name (`docs/C5-CANONICAL-JSON-V2.md`).
pub const PORTABLE_CANONICAL_ENCODING: &str = "vbag-cap-json/2";
/// Legacy non-portable canonicalization mode (`serde_json::to_string`).
pub const MODE_LEGACY_SERDE_V1: &str = "legacy-serde/1";
/// Portable canonicalization mode (`vbag-cap-json/2`).
pub const MODE_PORTABLE_CANONICAL_V2: &str = "portable-canonical/2";
/// Supported journal/capability schema version.
pub const SUPPORTED_SCHEMA_VERSION: &str = "1";
/// Maximum JSON container nesting depth enforced prior to serde deserialization.
pub const MAX_JSON_NESTING_DEPTH: usize = 128;
/// Recorded version assumption: portable `vbag-cap-json/2` is toolchain-independent;
/// legacy `legacy-serde/1` assumes `rustc 1.96.1 / serde_json 1.0.154`.
pub const RUNTIME_VERSION_ASSUMPTION: &str =
    "vbag-cap-json/2 is toolchain-independent; legacy-serde/1 uses rustc 1.96.1 / serde_json 1.0.154";

/// Canonicalization mode recorded on or assigned by rule to a capability pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanonicalizationMode {
    #[serde(rename = "legacy-serde/1")]
    LegacySerdeV1,
    #[serde(rename = "portable-canonical/2")]
    PortableCanonicalV2,
}

impl CanonicalizationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LegacySerdeV1 => MODE_LEGACY_SERDE_V1,
            Self::PortableCanonicalV2 => MODE_PORTABLE_CANONICAL_V2,
        }
    }

    pub fn encoding_version(self) -> &'static str {
        match self {
            Self::LegacySerdeV1 => MODE_LEGACY_SERDE_V1,
            Self::PortableCanonicalV2 => PORTABLE_CANONICAL_ENCODING,
        }
    }

    pub fn is_portable(self) -> bool {
        matches!(self, Self::PortableCanonicalV2)
    }
}

/// Fail-closed error returned by capability-result replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayError {
    Io(String),
    CorruptJournal(String),
    UnsupportedVersion(String),
    MalformedEvent(String),
    HashMismatch(String),
    ModeMismatch(String),
    IdentityMismatch(String),
    VersionMismatch(String),
    CallerMismatch(String),
    ContextMismatch(String),
    LineageMismatch(String),
    OutOfOrderOrDuplicateSeq(String),
    OutOfOrderNesting(String),
    DuplicateCallSeq(String),
    UnpairedResult(String),
    UnclosedCall(String),
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(m)
            | Self::CorruptJournal(m)
            | Self::UnsupportedVersion(m)
            | Self::MalformedEvent(m)
            | Self::HashMismatch(m)
            | Self::ModeMismatch(m)
            | Self::IdentityMismatch(m)
            | Self::VersionMismatch(m)
            | Self::CallerMismatch(m)
            | Self::ContextMismatch(m)
            | Self::LineageMismatch(m)
            | Self::OutOfOrderOrDuplicateSeq(m)
            | Self::OutOfOrderNesting(m)
            | Self::DuplicateCallSeq(m)
            | Self::UnpairedResult(m)
            | Self::UnclosedCall(m) => write!(f, "{}", m),
        }
    }
}

impl std::error::Error for ReplayError {}

/// Snapshot of a nested call's recorded parent context (C2-R2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentCallSnapshot {
    pub caller: String,
    pub capability: String,
    pub call_tree_id: u64,
    pub depth: u64,
}

/// One verified, read-only `capability_call` / `capability_result` pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayedCapabilityCall {
    pub call_seq: u64,
    pub result_seq: u64,
    pub capability: String,
    pub capability_version: Option<String>,
    pub provider_plugin_id: Option<String>,
    pub tool: Option<String>,
    pub caller: String,
    pub args: Value,
    pub args_hash: String,
    pub result: Value,
    pub result_hash: String,
    pub call_tree_id: Option<u64>,
    pub depth: Option<u64>,
    pub parent: Option<ParentCallSnapshot>,
    pub canonicalization: CanonicalizationMode,
    pub canonical_encoding: String,
    pub portable_conformance: bool,
}

/// One recorded `capability_error` event (dispatched or pre-dispatch), never rerun.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayedCapabilityError {
    pub seq: u64,
    pub call_seq: Option<u64>,
    pub capability: Option<String>,
    pub capability_version: Option<String>,
    pub caller: Option<String>,
    pub code: String,
    pub error: String,
    pub call_tree_id: Option<u64>,
    pub depth: Option<u64>,
    pub parent: Option<ParentCallSnapshot>,
}

/// One recorded `capability_authorization_denied` event.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayedAuthorizationDenial {
    pub seq: u64,
    pub capability: String,
    pub caller: String,
    pub call_tree_id: Option<u64>,
    pub parent: Option<ParentCallSnapshot>,
}

/// Explicit summary of a domain outside capability-result replay coverage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutOfCoverageDomain {
    pub domain: String,
    pub description: String,
    pub observed_entries: usize,
}

/// One non-capability journal entry observed and explicitly excluded from replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutOfScopeRecord {
    pub seq: u64,
    pub kind: String,
    pub event: Option<String>,
    pub domain: String,
    pub reason: String,
}

/// One recorded `Unknown` effect/settlement/teardown marker surfaced without re-execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownEffectRecord {
    pub seq: u64,
    pub kind: String,
    pub event: Option<String>,
    pub detail: String,
}

/// Structured read-only report produced by capability-result replay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReplayReport {
    pub schema_version: String,
    pub hash_domain: String,
    pub portable_encoding: String,
    pub runtime_assumption: String,
    pub total_journal_entries: usize,
    pub verified_pairs: Vec<ReplayedCapabilityCall>,
    pub capability_errors: Vec<ReplayedCapabilityError>,
    pub authorization_denials: Vec<ReplayedAuthorizationDenial>,
    pub has_legacy_non_portable: bool,
    pub has_portable_canonical: bool,
    pub has_unknown_effects: bool,
    pub unknown_effects: Vec<UnknownEffectRecord>,
    pub out_of_coverage_domains: Vec<OutOfCoverageDomain>,
    pub out_of_scope_records: Vec<OutOfScopeRecord>,
    pub re_executed_count: usize,
}

impl ReplayReport {
    /// Return the reconstructed read-only result for a given `call_seq`.
    pub fn result_for_seq(&self, call_seq: u64) -> Option<&Value> {
        self.verified_pairs
            .iter()
            .find(|p| p.call_seq == call_seq)
            .map(|p| &p.result)
    }

    /// Return all reconstructed read-only results for a given capability name.
    pub fn results_for_capability(&self, capability: &str) -> Vec<&Value> {
        self.verified_pairs
            .iter()
            .filter(|p| p.capability == capability)
            .map(|p| &p.result)
            .collect()
    }
}

#[derive(Debug, Clone)]
struct OpenCall {
    seq: u64,
    capability: String,
    capability_version: Option<String>,
    provider_plugin_id: Option<String>,
    tool: Option<String>,
    caller: String,
    args: Value,
    args_hash: String,
    call_tree_id: Option<u64>,
    depth: Option<u64>,
    parent: Option<ParentCallSnapshot>,
    mode: CanonicalizationMode,
    has_explicit_label: bool,
}

/// Encode a `serde_json::Value` using the documented `vbag-cap-json/2` portable
/// canonical byte encoding (`docs/C5-CANONICAL-JSON-V2.md`).
pub fn encode_vbag_cap_json_v2(value: &Value) -> Result<Vec<u8>, ReplayError> {
    let mut out = Vec::new();
    write_canonical_value(value, &mut out, 0)?;
    Ok(out)
}

/// Validate a raw JSON text input for depth bounds, duplicate object keys
/// (including `\uXXXX` escaped equivalents), and `vbag-cap-json/2` numeric
/// profile limits, then return its canonical UTF-8 bytes.
pub fn canonicalize_vbag_cap_json_v2_str(raw: &str) -> Result<Vec<u8>, ReplayError> {
    let value = parse_json_strict(raw).map_err(ReplayError::CorruptJournal)?;
    encode_vbag_cap_json_v2(&value)
}

/// Compute the legacy `legacy-serde/1` hash (`vbag-cap/1 || capability || caller || serde_json::to_string(value)`).
pub fn content_hash_legacy(capability: &str, caller: &str, value: &Value) -> String {
    legacy_content_hash(capability, caller, value)
}

/// Compute the portable `portable-canonical/2` hash (`vbag-cap/1 || capability || caller || vbag-cap-json/2(value)`).
pub fn content_hash_portable(
    capability: &str,
    caller: &str,
    value: &Value,
) -> Result<String, ReplayError> {
    let canonical = encode_vbag_cap_json_v2(value)?;
    let mut h = Sha256::new();
    h.update(HASH_DOMAIN.as_bytes());
    h.update(capability.as_bytes());
    h.update(caller.as_bytes());
    h.update(&canonical);
    Ok(format!("{:x}", h.finalize()))
}

/// Read-only replay of a `journal.jsonl` file on disk.
pub fn replay_journal_file(path: &Path) -> Result<ReplayReport, ReplayError> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| ReplayError::Io(format!("read journal {}: {}", path.display(), e)))?;
    replay_journal_str(&text)
}

/// Read-only replay of raw JSONL journal text, enforcing depth bounds, raw
/// duplicate-key detection, and exact IEEE-754 binary64 decimal decoding
/// before `JournalEntry` deserialization.
pub fn replay_journal_str(jsonl: &str) -> Result<ReplayReport, ReplayError> {
    let mut entries = Vec::new();
    for (idx, line) in jsonl.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            return Err(ReplayError::CorruptJournal(format!(
                "corrupt/empty journal line at line {}",
                line_no
            )));
        }
        let raw_val = parse_json_strict(line).map_err(|e| {
            ReplayError::CorruptJournal(format!("journal line {}: {}", line_no, e))
        })?;
        check_optional_schema_version(&raw_val, format!("journal line {}", line_no))?;
        let entry: JournalEntry = serde_json::from_value(raw_val).map_err(|e| {
            ReplayError::CorruptJournal(format!("invalid JournalEntry at line {}: {}", line_no, e))
        })?;
        entries.push(entry);
    }
    replay_journal_entries(&entries)
}

/// Read-only capability-result replay over an in-memory slice of `JournalEntry`.
pub fn replay_journal_entries(entries: &[JournalEntry]) -> Result<ReplayReport, ReplayError> {
    let mut expected_seq: u64 = 1;
    let mut open_calls: HashMap<u64, OpenCall> = HashMap::new();
    let mut closed_call_seqs: HashSet<u64> = HashSet::new();
    let mut seen_call_seqs: HashSet<u64> = HashSet::new();
    let mut tree_stacks: HashMap<u64, Vec<u64>> = HashMap::new();
    let mut root_trees_seen: HashSet<u64> = HashSet::new();
    let mut model_parent_snapshots: HashMap<u64, ParentCallSnapshot> = HashMap::new();

    let mut verified_pairs = Vec::new();
    let mut capability_errors = Vec::new();
    let mut authorization_denials = Vec::new();
    let mut out_of_scope_records = Vec::new();
    let mut unknown_effects = Vec::new();
    let mut domain_counts: HashMap<&'static str, usize> = HashMap::new();

    for entry in entries {
        if entry.seq != expected_seq {
            return Err(ReplayError::OutOfOrderOrDuplicateSeq(format!(
                "expected journal entry seq {}, found {}",
                expected_seq, entry.seq
            )));
        }
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| ReplayError::CorruptJournal("journal seq overflow".into()))?;

        check_optional_schema_version(&entry.payload, format!("entry seq {}", entry.seq))?;

        let event_name = entry.payload.get("event").and_then(Value::as_str);
        if matches!(
            event_name,
            Some(
                "capability_call"
                    | "capability_result"
                    | "capability_error"
                    | "capability_authorization_denied"
            )
        ) {
            if entry.kind != KIND_ENGINE {
                return Err(ReplayError::MalformedEvent(format!(
                    "entry seq {}: recognized capability event {:?} must have enclosing kind {:?}, got {:?}",
                    entry.seq,
                    event_name.unwrap(),
                    KIND_ENGINE,
                    entry.kind
                )));
            }
            match event_name.unwrap() {
                "capability_call" => {
                    let call = parse_and_verify_call(entry)?;
                    if !seen_call_seqs.insert(call.seq) {
                        return Err(ReplayError::OutOfOrderOrDuplicateSeq(format!(
                            "duplicate capability_call seq {}",
                            call.seq
                        )));
                    }
                    validate_call_context(
                        &call,
                        &open_calls,
                        &mut tree_stacks,
                        &mut root_trees_seen,
                        &mut model_parent_snapshots,
                    )?;
                    open_calls.insert(call.seq, call);
                }
                "capability_result" => {
                    let pair = parse_and_pair_result(
                        entry,
                        &mut open_calls,
                        &mut closed_call_seqs,
                        &mut tree_stacks,
                    )?;
                    verified_pairs.push(pair);
                }
                "capability_error" => {
                    let err_rec = parse_and_pair_error(
                        entry,
                        &mut open_calls,
                        &mut closed_call_seqs,
                        &mut tree_stacks,
                    )?;
                    if err_rec.code == "settlement_unknown" {
                        unknown_effects.push(UnknownEffectRecord {
                            seq: entry.seq,
                            kind: entry.kind.clone(),
                            event: Some("capability_error".into()),
                            detail: format!("settlement_unknown: {}", err_rec.error),
                        });
                        *domain_counts.entry("unknown_effects").or_insert(0) += 1;
                    }
                    capability_errors.push(err_rec);
                }
                "capability_authorization_denied" => {
                    let denial = parse_auth_denial(entry)?;
                    authorization_denials.push(denial);
                }
                _ => unreachable!(),
            }
        } else {
            let (domain, reason, unknown_detail) = classify_out_of_scope(entry);
            *domain_counts.entry(domain).or_insert(0) += 1;
            if let Some(detail) = unknown_detail {
                unknown_effects.push(UnknownEffectRecord {
                    seq: entry.seq,
                    kind: entry.kind.clone(),
                    event: event_name.map(str::to_string),
                    detail,
                });
            }
            out_of_scope_records.push(OutOfScopeRecord {
                seq: entry.seq,
                kind: entry.kind.clone(),
                event: event_name.map(str::to_string),
                domain: domain.to_string(),
                reason,
            });
        }
    }

    if !open_calls.is_empty() {
        let mut dangling: Vec<u64> = open_calls.keys().copied().collect();
        dangling.sort_unstable();
        return Err(ReplayError::UnclosedCall(format!(
            "truncated/incomplete journal: unclosed capability_call seq(s) {:?}",
            dangling
        )));
    }

    let has_legacy_non_portable = verified_pairs
        .iter()
        .any(|p| p.canonicalization == CanonicalizationMode::LegacySerdeV1);
    let has_portable_canonical = verified_pairs
        .iter()
        .any(|p| p.canonicalization == CanonicalizationMode::PortableCanonicalV2);
    let has_unknown_effects = !unknown_effects.is_empty();

    Ok(ReplayReport {
        schema_version: SUPPORTED_SCHEMA_VERSION.to_string(),
        hash_domain: HASH_DOMAIN.to_string(),
        portable_encoding: PORTABLE_CANONICAL_ENCODING.to_string(),
        runtime_assumption: RUNTIME_VERSION_ASSUMPTION.to_string(),
        total_journal_entries: entries.len(),
        verified_pairs,
        capability_errors,
        authorization_denials,
        has_legacy_non_portable,
        has_portable_canonical,
        has_unknown_effects,
        unknown_effects,
        out_of_coverage_domains: build_out_of_coverage_domains(&domain_counts),
        out_of_scope_records,
        re_executed_count: 0,
    })
}

fn build_out_of_coverage_domains(counts: &HashMap<&'static str, usize>) -> Vec<OutOfCoverageDomain> {
    let specs = [
        ("model_completions", "Model completions and provider responses"),
        ("tool_effects_and_worktree_mutations", "Tool execution effects, checkpoints, and worktree mutations"),
        ("canonical_history_and_reasoning_replay", "Canonical message history and reasoning/Responses replay state"),
        ("verifier_state_and_completion_seal", "Verifier verdicts, verification plans, and completion seal"),
        ("receipts", "Run receipts and terminal completion declarations"),
        ("provider_state", "Provider-internal state"),
        ("external_side_effects", "External filesystem, network, and subprocess side effects"),
        ("unknown_effects", "Effects, settlement, or teardown states whose completion was Unknown"),
        ("runtime_engine_lifecycle", "Runtime/plugin lifecycle, usage telemetry, and policy bookkeeping"),
    ];
    specs
        .into_iter()
        .map(|(domain, description)| OutOfCoverageDomain {
            domain: domain.to_string(),
            description: description.to_string(),
            observed_entries: *counts.get(domain).unwrap_or(&0),
        })
        .collect()
}

fn classify_out_of_scope(entry: &JournalEntry) -> (&'static str, String, Option<String>) {
    let ev = entry.payload.get("event").and_then(Value::as_str);
    let is_unknown_payload = matches!(
        ev,
        Some(
            "cleanup_unknown"
                | "settlement_unknown"
                | "trackedness_unknown"
                | "verification_blocked_unknown_trackedness"
        )
    ) || (ev == Some("plugin_end")
        && entry.payload.get("outcome").and_then(Value::as_str) == Some("Unknown"))
        || (ev == Some("plugin_settlement")
            && entry
                .payload
                .get("outcome")
                .and_then(Value::as_str)
                .map(|s| s.eq_ignore_ascii_case("unknown"))
                .unwrap_or(false))
        || (ev == Some("teardown_outcomes")
            && entry.payload.get("unknown").and_then(Value::as_bool) == Some(true))
        || entry.payload.get("policy").and_then(Value::as_str) == Some("SETTLEMENT_UNKNOWN");

    if is_unknown_payload {
        return (
            "unknown_effects",
            "Unknown effect/settlement/teardown state is never replayed or treated as success".into(),
            Some(format!("entry seq {} ({})", entry.seq, ev.unwrap_or(&entry.kind))),
        );
    }

    match entry.kind.as_str() {
        KIND_MODEL => (
            "model_completions",
            "Model completions and canonical history/reasoning replay are out of C5 capability-replay scope".into(),
            None,
        ),
        KIND_TOOL => (
            "tool_effects_and_worktree_mutations",
            "Tool execution effects and external/worktree side effects are out of C5 capability-replay scope".into(),
            None,
        ),
        KIND_CHECKPOINT => (
            "tool_effects_and_worktree_mutations",
            "Worktree checkpoints and mutations are out of C5 capability-replay scope".into(),
            None,
        ),
        KIND_VERIFIER => (
            "verifier_state_and_completion_seal",
            "Verifier state and completion seal are out of C5 capability-replay scope".into(),
            None,
        ),
        _ => {
            if matches!(ev, Some(s) if s.starts_with("completion_seal")) {
                (
                    "verifier_state_and_completion_seal",
                    "Completion seal is out of C5 capability-replay scope".into(),
                    None,
                )
            } else if matches!(ev, Some(s) if s.contains("receipt")) {
                (
                    "receipts",
                    "Run receipts are out of C5 capability-replay scope".into(),
                    None,
                )
            } else if matches!(
                ev,
                Some("worktree_mutation" | "tool_result_not_replayed" | "recovery_failed")
            ) {
                (
                    "tool_effects_and_worktree_mutations",
                    "Worktree mutation/recovery state is out of C5 capability-replay scope".into(),
                    None,
                )
            } else {
                (
                    "runtime_engine_lifecycle",
                    "Non-capability Runtime/plugin lifecycle or usage event is not replayed".into(),
                    None,
                )
            }
        }
    }
}

fn check_optional_schema_version(v: &Value, where_ctx: String) -> Result<(), ReplayError> {
    if let Some(sv) = v.get("schema_version") {
        let s = sv.as_str().ok_or_else(|| {
            ReplayError::UnsupportedVersion(format!("{}: schema_version must be a string", where_ctx))
        })?;
        if s != SUPPORTED_SCHEMA_VERSION {
            return Err(ReplayError::UnsupportedVersion(format!(
                "{}: unsupported schema_version {:?}",
                where_ctx, s
            )));
        }
    }
    Ok(())
}

fn required_non_empty_str<'a>(
    payload: &'a Value,
    field: &str,
    ctx: &str,
) -> Result<&'a str, ReplayError> {
    let s = payload
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ReplayError::MalformedEvent(format!("{}: missing/invalid string {}", ctx, field)))?;
    if s.is_empty() {
        return Err(ReplayError::MalformedEvent(format!(
            "{}: empty string {}",
            ctx, field
        )));
    }
    Ok(s)
}

fn optional_non_empty_str(
    payload: &Value,
    field: &str,
    ctx: &str,
) -> Result<Option<String>, ReplayError> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        Some(_) => Err(ReplayError::MalformedEvent(format!(
            "{}: {} must be a non-empty string",
            ctx, field
        ))),
    }
}

fn parse_optional_semver(payload: &Value, ctx: &str) -> Result<Option<String>, ReplayError> {
    let Some(v) = optional_non_empty_str(payload, "capability_version", ctx)? else {
        return Ok(None);
    };
    semver::Version::parse(&v).map_err(|e| {
        ReplayError::VersionMismatch(format!("{}: invalid capability_version {:?}: {}", ctx, v, e))
    })?;
    Ok(Some(v))
}

fn parse_optional_u64(payload: &Value, field: &str, ctx: &str) -> Result<Option<u64>, ReplayError> {
    match payload.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            ReplayError::MalformedEvent(format!("{}: {} must be an unsigned integer", ctx, field))
        }),
    }
}

fn parse_optional_parent(
    payload: &Value,
    ctx: &str,
) -> Result<Option<ParentCallSnapshot>, ReplayError> {
    match payload.get("parent") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(obj)) => {
            let caller = obj
                .get("caller")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ReplayError::MalformedEvent(format!("{}: parent.caller invalid", ctx))
                })?
                .to_string();
            let capability = obj
                .get("capability")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ReplayError::MalformedEvent(format!("{}: parent.capability invalid", ctx))
                })?
                .to_string();
            let call_tree_id = obj
                .get("call_tree_id")
                .and_then(Value::as_u64)
                .filter(|&id| id >= 1)
                .ok_or_else(|| {
                    ReplayError::MalformedEvent(format!("{}: parent.call_tree_id invalid", ctx))
                })?;
            let depth = obj.get("depth").and_then(Value::as_u64).ok_or_else(|| {
                ReplayError::MalformedEvent(format!("{}: parent.depth invalid", ctx))
            })?;
            if depth >= MAX_DEPTH as u64 {
                return Err(ReplayError::ContextMismatch(format!(
                    "{}: parent.depth {} >= MAX_DEPTH ({})",
                    ctx, depth, MAX_DEPTH
                )));
            }
            Ok(Some(ParentCallSnapshot {
                caller,
                capability,
                call_tree_id,
                depth,
            }))
        }
        Some(_) => Err(ReplayError::MalformedEvent(format!(
            "{}: parent must be null or an object",
            ctx
        ))),
    }
}

struct DeclaredLabels {
    mode: Option<CanonicalizationMode>,
    has_explicit_label: bool,
}

fn resolve_declared_mode(payload: &Value, ctx: &str) -> Result<DeclaredLabels, ReplayError> {
    let mut has_explicit_label = false;
    let canon = match payload.get("canonicalization") {
        None => None,
        Some(Value::String(s)) => {
            has_explicit_label = true;
            match s.as_str() {
                MODE_LEGACY_SERDE_V1 => Some(CanonicalizationMode::LegacySerdeV1),
                MODE_PORTABLE_CANONICAL_V2 => Some(CanonicalizationMode::PortableCanonicalV2),
                other => {
                    return Err(ReplayError::UnsupportedVersion(format!(
                        "{}: unsupported canonicalization {:?}",
                        ctx, other
                    )))
                }
            }
        }
        Some(_) => {
            return Err(ReplayError::MalformedEvent(format!(
                "{}: canonicalization must be a string",
                ctx
            )))
        }
    };
    let hash_ver_mode = match payload.get("hash_version") {
        None => None,
        Some(Value::String(s)) => {
            has_explicit_label = true;
            match s.as_str() {
                HASH_DOMAIN => None,
                MODE_LEGACY_SERDE_V1 => Some(CanonicalizationMode::LegacySerdeV1),
                MODE_PORTABLE_CANONICAL_V2 => Some(CanonicalizationMode::PortableCanonicalV2),
                other => {
                    return Err(ReplayError::UnsupportedVersion(format!(
                        "{}: unsupported hash_version {:?}",
                        ctx, other
                    )))
                }
            }
        }
        Some(_) => {
            return Err(ReplayError::MalformedEvent(format!(
                "{}: hash_version must be a string",
                ctx
            )))
        }
    };
    let enc_mode = match payload.get("canonical_encoding") {
        None => None,
        Some(Value::String(s)) => {
            // Corroborating declaration only: it never creates an explicit
            // label and never selects a mode by itself (binding F6 rule).
            match s.as_str() {
                MODE_LEGACY_SERDE_V1 => Some(CanonicalizationMode::LegacySerdeV1),
                PORTABLE_CANONICAL_ENCODING => Some(CanonicalizationMode::PortableCanonicalV2),
                other => {
                    return Err(ReplayError::UnsupportedVersion(format!(
                        "{}: unsupported canonical_encoding {:?}",
                        ctx, other
                    )))
                }
            }
        }
        Some(_) => {
            return Err(ReplayError::MalformedEvent(format!(
                "{}: canonical_encoding must be a string",
                ctx
            )))
        }
    };

    let mut resolved: Option<CanonicalizationMode> = None;
    for m in [canon, hash_ver_mode].into_iter().flatten() {
        if let Some(prev) = resolved {
            if prev != m {
                return Err(ReplayError::ModeMismatch(format!(
                    "{}: conflicting mode declarations ({} vs {})",
                    ctx,
                    prev.as_str(),
                    m.as_str()
                )));
            }
        } else {
            resolved = Some(m);
        }
    }
    match (resolved, enc_mode) {
        (Some(m), Some(e)) if m != e => {
            return Err(ReplayError::ModeMismatch(format!(
                "{}: canonical_encoding {} conflicts with declared mode {}",
                ctx,
                e.as_str(),
                m.as_str()
            )))
        }
        (None, Some(e)) => {
            return Err(ReplayError::MalformedEvent(format!(
                "{}: canonical_encoding {} requires an explicit canonicalization/hash_version label",
                ctx,
                e.as_str()
            )))
        }
        _ => {}
    }
    Ok(DeclaredLabels {
        mode: resolved,
        has_explicit_label,
    })
}

fn verify_value_hash(
    payload: &Value,
    capability: &str,
    caller: &str,
    value: &Value,
    recorded_hash: &str,
    ctx: &str,
) -> Result<(CanonicalizationMode, bool), ReplayError> {
    if recorded_hash.len() != 64
        || !recorded_hash
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ReplayError::HashMismatch(format!(
            "{}: invalid sha256 hex digest {:?}",
            ctx, recorded_hash
        )));
    }
    let labels = resolve_declared_mode(payload, ctx)?;
    match labels.mode {
        Some(CanonicalizationMode::PortableCanonicalV2) => {
            let portable = content_hash_portable(capability, caller, value)?;
            if recorded_hash == portable {
                Ok((CanonicalizationMode::PortableCanonicalV2, labels.has_explicit_label))
            } else {
                Err(ReplayError::HashMismatch(format!(
                    "{}: portable-canonical/2 hash mismatch (expected {}, got {})",
                    ctx, portable, recorded_hash
                )))
            }
        }
        // F6 binding owner adjudication: unversioned records (or records with only
        // hash_version="vbag-cap/1") are treated strictly as legacy-serde/1 and
        // non-portable, and are NEVER probed against portable mode.
        Some(CanonicalizationMode::LegacySerdeV1) | None => {
            let legacy = content_hash_legacy(capability, caller, value);
            if recorded_hash == legacy {
                Ok((CanonicalizationMode::LegacySerdeV1, labels.has_explicit_label))
            } else {
                Err(ReplayError::HashMismatch(format!(
                    "{}: legacy-serde/1 hash mismatch (expected {}, got {})",
                    ctx, legacy, recorded_hash
                )))
            }
        }
    }
}

struct EventMetadata {
    capability_version: Option<String>,
    provider_plugin_id: Option<String>,
    tool: Option<String>,
    call_tree_id: Option<u64>,
    depth: Option<u64>,
    parent: Option<ParentCallSnapshot>,
}

fn parse_event_metadata(p: &Value, ctx: &str) -> Result<EventMetadata, ReplayError> {
    let capability_version = parse_optional_semver(p, ctx)?;
    let provider_plugin_id = optional_non_empty_str(p, "provider_plugin_id", ctx)?;
    let tool = optional_non_empty_str(p, "tool", ctx)?;
    let call_tree_id = parse_optional_u64(p, "call_tree_id", ctx)?;
    if matches!(call_tree_id, Some(0)) {
        return Err(ReplayError::ContextMismatch(format!(
            "{}: call_tree_id must be >= 1",
            ctx
        )));
    }
    let depth = parse_optional_u64(p, "depth", ctx)?;
    if matches!(depth, Some(d) if d >= MAX_DEPTH as u64) {
        return Err(ReplayError::ContextMismatch(format!(
            "{}: depth {} >= MAX_DEPTH ({})",
            ctx,
            depth.unwrap(),
            MAX_DEPTH
        )));
    }
    let parent = parse_optional_parent(p, ctx)?;
    Ok(EventMetadata {
        capability_version,
        provider_plugin_id,
        tool,
        call_tree_id,
        depth,
        parent,
    })
}

fn require_labelled_call_metadata(meta: &EventMetadata, ctx: &str) -> Result<(), ReplayError> {
    if meta.capability_version.is_none() {
        return Err(ReplayError::VersionMismatch(format!(
            "{}: labelled event missing capability_version",
            ctx
        )));
    }
    if meta.provider_plugin_id.is_none() {
        return Err(ReplayError::IdentityMismatch(format!(
            "{}: labelled event missing provider_plugin_id",
            ctx
        )));
    }
    if meta.tool.is_none() {
        return Err(ReplayError::IdentityMismatch(format!(
            "{}: labelled event missing tool",
            ctx
        )));
    }
    if meta.call_tree_id.is_none() {
        return Err(ReplayError::ContextMismatch(format!(
            "{}: labelled event missing call_tree_id",
            ctx
        )));
    }
    if meta.depth.is_none() {
        return Err(ReplayError::ContextMismatch(format!(
            "{}: labelled event missing depth",
            ctx
        )));
    }
    Ok(())
}

fn parse_and_verify_call(entry: &JournalEntry) -> Result<OpenCall, ReplayError> {
    let ctx = format!("capability_call seq {}", entry.seq);
    let p = &entry.payload;
    let payload_seq = p.get("seq").and_then(Value::as_u64).ok_or_else(|| {
        ReplayError::MalformedEvent(format!("{}: missing/invalid payload.seq", ctx))
    })?;
    if payload_seq != entry.seq {
        return Err(ReplayError::LineageMismatch(format!(
            "{}: payload.seq {} != enclosing JournalEntry.seq {}",
            ctx, payload_seq, entry.seq
        )));
    }
    let capability = required_non_empty_str(p, "capability", &ctx)?.to_string();
    let caller = required_non_empty_str(p, "caller", &ctx)?.to_string();
    let args = p
        .get("args")
        .ok_or_else(|| ReplayError::MalformedEvent(format!("{}: missing args", ctx)))?
        .clone();
    let args_hash = required_non_empty_str(p, "args_hash", &ctx)?.to_string();
    let (mode, has_explicit_label) =
        verify_value_hash(p, &capability, &caller, &args, &args_hash, &ctx)?;
    let meta = parse_event_metadata(p, &ctx)?;
    if has_explicit_label {
        require_labelled_call_metadata(&meta, &ctx)?;
    }

    Ok(OpenCall {
        seq: entry.seq,
        capability,
        capability_version: meta.capability_version,
        provider_plugin_id: meta.provider_plugin_id,
        tool: meta.tool,
        caller,
        args,
        args_hash,
        call_tree_id: meta.call_tree_id,
        depth: meta.depth,
        parent: meta.parent,
        mode,
        has_explicit_label,
    })
}

fn validate_call_context(
    call: &OpenCall,
    open_calls: &HashMap<u64, OpenCall>,
    tree_stacks: &mut HashMap<u64, Vec<u64>>,
    root_trees_seen: &mut HashSet<u64>,
    model_parent_snapshots: &mut HashMap<u64, ParentCallSnapshot>,
) -> Result<(), ReplayError> {
    let ctx = format!("capability_call seq {}", call.seq);
    match (&call.parent, call.call_tree_id) {
        (None, Some(tid)) => {
            if matches!(call.depth, Some(d) if d != 0) {
                return Err(ReplayError::ContextMismatch(format!(
                    "{}: top-level call must have depth 0, got {:?}",
                    ctx, call.depth
                )));
            }
            if model_parent_snapshots.contains_key(&tid)
                || !root_trees_seen.insert(tid)
                || tree_stacks.get(&tid).is_some_and(|s| !s.is_empty())
            {
                return Err(ReplayError::ContextMismatch(format!(
                    "{}: duplicate/nested root for call_tree_id {}",
                    ctx, tid
                )));
            }
            tree_stacks.entry(tid).or_default().push(call.seq);
        }
        (None, None) => {
            if matches!(call.depth, Some(d) if d != 0) {
                return Err(ReplayError::ContextMismatch(format!(
                    "{}: top-level call must have depth 0",
                    ctx
                )));
            }
        }
        (Some(p), Some(tid)) => {
            if p.call_tree_id != tid {
                return Err(ReplayError::ContextMismatch(format!(
                    "{}: parent.call_tree_id {} != call_tree_id {}",
                    ctx, p.call_tree_id, tid
                )));
            }
            let child_depth = p.depth.checked_add(1).ok_or_else(|| {
                ReplayError::ContextMismatch(format!(
                    "{}: parent.depth {} arithmetic overflow",
                    ctx, p.depth
                ))
            })?;
            if child_depth >= MAX_DEPTH as u64 {
                return Err(ReplayError::ContextMismatch(format!(
                    "{}: nested depth {} >= MAX_DEPTH ({})",
                    ctx, child_depth, MAX_DEPTH
                )));
            }
            if let Some(d) = call.depth {
                if d != child_depth {
                    return Err(ReplayError::ContextMismatch(format!(
                        "{}: depth {} != parent.depth + 1 ({})",
                        ctx, d, child_depth
                    )));
                }
            }
            if !call
                .caller
                .strip_prefix("plugin:")
                .is_some_and(|s| !s.is_empty())
            {
                return Err(ReplayError::CallerMismatch(format!(
                    "{}: nested call caller {:?} must have form plugin:<id>",
                    ctx, call.caller
                )));
            }
            let stack = tree_stacks.entry(tid).or_default();
            if let Some(&top_seq) = stack.last() {
                let top = open_calls.get(&top_seq).ok_or_else(|| {
                    ReplayError::ContextMismatch(format!("{}: missing open parent frame", ctx))
                })?;
                if top.caller != p.caller
                    || top.capability != p.capability
                    || top.call_tree_id != Some(p.call_tree_id)
                    || matches!(top.depth, Some(td) if td != p.depth)
                {
                    return Err(ReplayError::ContextMismatch(format!(
                        "{}: parent {:?} does not match active call frame (caller={}, capability={}, tree={:?}, depth={:?})",
                        ctx, p, top.caller, top.capability, top.call_tree_id, top.depth
                    )));
                }
                // Labelled records assert a verified lineage: an active parent
                // without provider identity cannot establish that lineage, so it
                // must fail closed instead of being silently accepted. Legacy
                // unlabelled parents keep their historical conditional check.
                if call.has_explicit_label {
                    let provider = top.provider_plugin_id.as_deref().ok_or_else(|| {
                        ReplayError::IdentityMismatch(format!(
                            "{}: labelled nested call has active parent without provider_plugin_id",
                            ctx
                        ))
                    })?;
                    let expected_caller = format!("plugin:{}", provider);
                    if call.caller != expected_caller {
                        return Err(ReplayError::CallerMismatch(format!(
                            "{}: nested caller {:?} != active parent provider identity {:?}",
                            ctx, call.caller, expected_caller
                        )));
                    }
                } else if let Some(ref provider) = top.provider_plugin_id {
                    let expected_caller = format!("plugin:{}", provider);
                    if call.caller != expected_caller {
                        return Err(ReplayError::CallerMismatch(format!(
                            "{}: nested caller {:?} != active parent provider identity {:?}",
                            ctx, call.caller, expected_caller
                        )));
                    }
                }
            } else if p.caller == "model" && p.depth == 0 {
                // Model-issued `execute_host` emits no root capability_call and
                // allocates ONE call_tree_id for the whole tool execution. Several
                // sequential nested `host.call` children legitimately share that
                // parent snapshot and tree id after each previous child closes.
                // A recorded capability root instead owns a different execution.
                if root_trees_seen.contains(&tid) {
                    return Err(ReplayError::ContextMismatch(format!(
                        "{}: model parent conflicts with recorded root in tree {}",
                        ctx, tid
                    )));
                }
                match model_parent_snapshots.entry(tid) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        entry.insert(p.clone());
                    }
                    std::collections::hash_map::Entry::Occupied(entry) if entry.get() != p => {
                        return Err(ReplayError::ContextMismatch(format!(
                            "{}: model parent {:?} differs from bound snapshot {:?} for tree {}",
                            ctx, p, entry.get(), tid
                        )));
                    }
                    std::collections::hash_map::Entry::Occupied(_) => {}
                }
            } else {
                return Err(ReplayError::ContextMismatch(format!(
                    "{}: nested call has non-model parent {:?} with no active parent call in tree {}",
                    ctx, p, tid
                )));
            }
            stack.push(call.seq);
        }
        (Some(p), None) => {
            return Err(ReplayError::ContextMismatch(format!(
                "{}: parent {:?} present without call_tree_id",
                ctx, p
            )));
        }
    }
    Ok(())
}

fn verify_opt_match<T: PartialEq + fmt::Debug>(
    call_val: Option<&T>,
    res_val: Option<&T>,
    field: &str,
    ctx: &str,
    make_err: fn(String) -> ReplayError,
) -> Result<(), ReplayError> {
    match (call_val, res_val) {
        (Some(va), Some(vb)) if va != vb => Err(make_err(format!(
            "{}: {} mismatch ({:?} vs {:?})",
            ctx, field, va, vb
        ))),
        (None, Some(vb)) => Err(make_err(format!(
            "{}: {} {:?} present on completion but absent on capability_call",
            ctx, field, vb
        ))),
        _ => Ok(()),
    }
}

fn close_call_in_tree(
    call: &OpenCall,
    tree_stacks: &mut HashMap<u64, Vec<u64>>,
    ctx: &str,
) -> Result<(), ReplayError> {
    if let Some(tid) = call.call_tree_id {
        let stack = tree_stacks.get_mut(&tid).ok_or_else(|| {
            ReplayError::OutOfOrderNesting(format!(
                "{}: missing active stack for call_tree_id {}",
                ctx, tid
            ))
        })?;
        let Some(&top_seq) = stack.last() else {
            return Err(ReplayError::OutOfOrderNesting(format!(
                "{}: empty stack for call_tree_id {}",
                ctx, tid
            )));
        };
        if top_seq != call.seq {
            return Err(ReplayError::OutOfOrderNesting(format!(
                "{}: out-of-order completion for call_seq {} while call_seq {} is still open in call_tree_id {}",
                ctx, call.seq, top_seq, tid
            )));
        }
        stack.pop();
    }
    Ok(())
}

fn take_matching_open_call(
    call_seq: u64,
    entry_seq: u64,
    open_calls: &mut HashMap<u64, OpenCall>,
    closed_call_seqs: &mut HashSet<u64>,
    tree_stacks: &mut HashMap<u64, Vec<u64>>,
    ctx: &str,
) -> Result<OpenCall, ReplayError> {
    if entry_seq <= call_seq {
        return Err(ReplayError::OutOfOrderOrDuplicateSeq(format!(
            "{}: entry seq {} <= call_seq {}",
            ctx, entry_seq, call_seq
        )));
    }
    if closed_call_seqs.contains(&call_seq) {
        return Err(ReplayError::DuplicateCallSeq(format!(
            "{}: duplicate completion for call_seq {}",
            ctx, call_seq
        )));
    }
    let call = open_calls.remove(&call_seq).ok_or_else(|| {
        ReplayError::UnpairedResult(format!(
            "{}: call_seq {} has no matching open capability_call",
            ctx, call_seq
        ))
    })?;
    close_call_in_tree(&call, tree_stacks, ctx)?;
    closed_call_seqs.insert(call_seq);
    Ok(call)
}

fn check_pair_identity_and_context(
    call: &OpenCall,
    capability: &str,
    caller: &str,
    meta: &EventMetadata,
    ctx: &str,
) -> Result<(), ReplayError> {
    if capability != call.capability {
        return Err(ReplayError::IdentityMismatch(format!(
            "{}: capability {:?} != call capability {:?}",
            ctx, capability, call.capability
        )));
    }
    if caller != call.caller {
        return Err(ReplayError::CallerMismatch(format!(
            "{}: caller {:?} != call caller {:?}",
            ctx, caller, call.caller
        )));
    }
    verify_opt_match(
        call.capability_version.as_ref(),
        meta.capability_version.as_ref(),
        "capability_version",
        ctx,
        ReplayError::VersionMismatch,
    )?;
    verify_opt_match(
        call.provider_plugin_id.as_ref(),
        meta.provider_plugin_id.as_ref(),
        "provider_plugin_id",
        ctx,
        ReplayError::IdentityMismatch,
    )?;
    verify_opt_match(
        call.tool.as_ref(),
        meta.tool.as_ref(),
        "tool",
        ctx,
        ReplayError::IdentityMismatch,
    )?;
    if call.call_tree_id != meta.call_tree_id {
        return Err(ReplayError::ContextMismatch(format!(
            "{}: call_tree_id {:?} != call call_tree_id {:?}",
            ctx, meta.call_tree_id, call.call_tree_id
        )));
    }
    verify_opt_match(
        call.depth.as_ref(),
        meta.depth.as_ref(),
        "depth",
        ctx,
        ReplayError::ContextMismatch,
    )?;
    verify_opt_match(
        call.parent.as_ref(),
        meta.parent.as_ref(),
        "parent",
        ctx,
        ReplayError::ContextMismatch,
    )?;
    Ok(())
}

fn parse_and_pair_result(
    entry: &JournalEntry,
    open_calls: &mut HashMap<u64, OpenCall>,
    closed_call_seqs: &mut HashSet<u64>,
    tree_stacks: &mut HashMap<u64, Vec<u64>>,
) -> Result<ReplayedCapabilityCall, ReplayError> {
    let ctx = format!("capability_result seq {}", entry.seq);
    let p = &entry.payload;
    let call_seq = p.get("call_seq").and_then(Value::as_u64).ok_or_else(|| {
        ReplayError::MalformedEvent(format!("{}: missing/invalid call_seq", ctx))
    })?;
    let capability = required_non_empty_str(p, "capability", &ctx)?.to_string();
    let caller = required_non_empty_str(p, "caller", &ctx)?.to_string();
    let result = p
        .get("result")
        .ok_or_else(|| ReplayError::MalformedEvent(format!("{}: missing result", ctx)))?
        .clone();
    let result_hash = required_non_empty_str(p, "result_hash", &ctx)?.to_string();
    let (result_mode, res_has_explicit_label) =
        verify_value_hash(p, &capability, &caller, &result, &result_hash, &ctx)?;
    let meta = parse_event_metadata(p, &ctx)?;

    let call = take_matching_open_call(
        call_seq,
        entry.seq,
        open_calls,
        closed_call_seqs,
        tree_stacks,
        &ctx,
    )?;
    if call.has_explicit_label != res_has_explicit_label {
        return Err(ReplayError::ModeMismatch(format!(
            "{}: call label presence ({}) != result label presence ({})",
            ctx, call.has_explicit_label, res_has_explicit_label
        )));
    }
    if call.mode != result_mode {
        return Err(ReplayError::ModeMismatch(format!(
            "{}: call canonicalization ({}) != result canonicalization ({})",
            ctx,
            call.mode.as_str(),
            result_mode.as_str()
        )));
    }
    if call.has_explicit_label {
        require_labelled_call_metadata(&meta, &ctx)?;
        if call.parent.is_some() && meta.parent.is_none() {
            return Err(ReplayError::ContextMismatch(format!(
                "{}: labelled nested capability_result missing required parent",
                ctx
            )));
        }
    }
    check_pair_identity_and_context(&call, &capability, &caller, &meta, &ctx)?;

    Ok(ReplayedCapabilityCall {
        call_seq: call.seq,
        result_seq: entry.seq,
        capability: call.capability,
        capability_version: call.capability_version.or(meta.capability_version),
        provider_plugin_id: call.provider_plugin_id.or(meta.provider_plugin_id),
        tool: call.tool.or(meta.tool),
        caller: call.caller,
        args: call.args,
        args_hash: call.args_hash,
        result,
        result_hash,
        call_tree_id: call.call_tree_id,
        depth: call.depth.or(meta.depth),
        parent: call.parent.or(meta.parent),
        canonicalization: call.mode,
        canonical_encoding: call.mode.encoding_version().to_string(),
        portable_conformance: call.mode.is_portable(),
    })
}

const ERROR_SUPPORTED_FIELDS: &[&str] = &[
    "event",
    "schema_version",
    "code",
    "error",
    "call_seq",
    "capability",
    "capability_version",
    "provider_plugin_id",
    "tool",
    "caller",
    "call_tree_id",
    "depth",
    "parent",
    "canonicalization",
    "hash_version",
    "canonical_encoding",
];

const DENIAL_SUPPORTED_FIELDS: &[&str] = &[
    "event",
    "schema_version",
    "capability",
    "caller",
    "call_tree_id",
    "parent",
    "canonicalization",
    "hash_version",
    "canonical_encoding",
];

fn check_supported_fields(
    payload: &Value,
    supported: &[&str],
    ctx: &str,
) -> Result<(), ReplayError> {
    let obj = payload.as_object().ok_or_else(|| {
        ReplayError::MalformedEvent(format!("{}: payload must be a JSON object", ctx))
    })?;
    for key in obj.keys() {
        if !supported.contains(&key.as_str()) {
            return Err(ReplayError::MalformedEvent(format!(
                "{}: unsupported field {:?}",
                ctx, key
            )));
        }
    }
    Ok(())
}

fn parse_and_pair_error(
    entry: &JournalEntry,
    open_calls: &mut HashMap<u64, OpenCall>,
    closed_call_seqs: &mut HashSet<u64>,
    tree_stacks: &mut HashMap<u64, Vec<u64>>,
) -> Result<ReplayedCapabilityError, ReplayError> {
    let ctx = format!("capability_error seq {}", entry.seq);
    let p = &entry.payload;
    check_supported_fields(p, ERROR_SUPPORTED_FIELDS, &ctx)?;
    let declared = resolve_declared_mode(p, &ctx)?;
    let code = required_non_empty_str(p, "code", &ctx)?.to_string();
    let error = p
        .get("error")
        .and_then(Value::as_str)
        .ok_or_else(|| ReplayError::MalformedEvent(format!("{}: missing/invalid error", ctx)))?
        .to_string();
    let call_seq = parse_optional_u64(p, "call_seq", &ctx)?;
    let capability = optional_non_empty_str(p, "capability", &ctx)?;
    let caller = optional_non_empty_str(p, "caller", &ctx)?;
    let meta = parse_event_metadata(p, &ctx)?;

    if let Some(cs) = call_seq {
        let cap_str = capability.as_deref().ok_or_else(|| {
            ReplayError::MalformedEvent(format!("{}: dispatched error missing capability", ctx))
        })?;
        let caller_str = caller.as_deref().ok_or_else(|| {
            ReplayError::MalformedEvent(format!("{}: dispatched error missing caller", ctx))
        })?;
        let call = take_matching_open_call(
            cs,
            entry.seq,
            open_calls,
            closed_call_seqs,
            tree_stacks,
            &ctx,
        )?;
        if let Some(err_mode) = declared.mode {
            if err_mode != call.mode {
                return Err(ReplayError::ModeMismatch(format!(
                    "{}: call canonicalization ({}) != error canonicalization ({})",
                    ctx,
                    call.mode.as_str(),
                    err_mode.as_str()
                )));
            }
        }
        check_pair_identity_and_context(&call, cap_str, caller_str, &meta, &ctx)?;
    } else if let Some(par) = meta.parent.as_ref() {
        let tid = meta.call_tree_id.ok_or_else(|| {
            ReplayError::ContextMismatch(format!("{}: parent present without call_tree_id", ctx))
        })?;
        if par.call_tree_id != tid {
            return Err(ReplayError::ContextMismatch(format!(
                "{}: parent.call_tree_id {} != call_tree_id {}",
                ctx, par.call_tree_id, tid
            )));
        }
        if let Some(d) = meta.depth {
            let expected = par.depth.checked_add(1).ok_or_else(|| {
                ReplayError::ContextMismatch(format!("{}: parent.depth overflow", ctx))
            })?;
            if d != expected {
                return Err(ReplayError::ContextMismatch(format!(
                    "{}: depth {} != parent.depth + 1 ({})",
                    ctx, d, expected
                )));
            }
        }
    }

    Ok(ReplayedCapabilityError {
        seq: entry.seq,
        call_seq,
        capability,
        capability_version: meta.capability_version,
        caller,
        code,
        error,
        call_tree_id: meta.call_tree_id,
        depth: meta.depth,
        parent: meta.parent,
    })
}

fn parse_auth_denial(entry: &JournalEntry) -> Result<ReplayedAuthorizationDenial, ReplayError> {
    let ctx = format!("capability_authorization_denied seq {}", entry.seq);
    let p = &entry.payload;
    check_supported_fields(p, DENIAL_SUPPORTED_FIELDS, &ctx)?;
    let _declared = resolve_declared_mode(p, &ctx)?;
    let capability = required_non_empty_str(p, "capability", &ctx)?.to_string();
    let caller = required_non_empty_str(p, "caller", &ctx)?.to_string();
    let call_tree_id = parse_optional_u64(p, "call_tree_id", &ctx)?;
    if matches!(call_tree_id, Some(0)) {
        return Err(ReplayError::ContextMismatch(format!(
            "{}: call_tree_id must be >= 1",
            ctx
        )));
    }
    let parent = parse_optional_parent(p, &ctx)?;
    if let Some(par) = parent.as_ref() {
        let tid = call_tree_id.ok_or_else(|| {
            ReplayError::ContextMismatch(format!("{}: parent present without call_tree_id", ctx))
        })?;
        if par.call_tree_id != tid {
            return Err(ReplayError::ContextMismatch(format!(
                "{}: parent.call_tree_id {} != call_tree_id {}",
                ctx, par.call_tree_id, tid
            )));
        }
    }
    Ok(ReplayedAuthorizationDenial {
        seq: entry.seq,
        capability,
        caller,
        call_tree_id,
        parent,
    })
}

/// Write `vbag-cap-json/2` canonical UTF-8 bytes for `value` without
/// delegating numeric serialization to `serde_json::Number::Display` / `zmij`.
fn write_canonical_value(value: &Value, out: &mut Vec<u8>, depth: usize) -> Result<(), ReplayError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                write_i64_decimal(i, out);
            } else if let Some(u) = n.as_u64() {
                write_u64_decimal(u, out);
            } else if let Some(f) = n.as_f64() {
                write_f64_v2(f, out)?;
            } else {
                return Err(ReplayError::MalformedEvent(
                    "unsupported JSON number representation in vbag-cap-json/2".into(),
                ));
            }
        }
        Value::String(s) => write_canonical_string(s, out),
        Value::Array(arr) => {
            if depth >= MAX_JSON_NESTING_DEPTH {
                return Err(ReplayError::CorruptJournal(format!(
                    "JSON nesting depth exceeds maximum {}",
                    MAX_JSON_NESTING_DEPTH
                )));
            }
            out.push(b'[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical_value(item, out, depth + 1)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            if depth >= MAX_JSON_NESTING_DEPTH {
                return Err(ReplayError::CorruptJournal(format!(
                    "JSON nesting depth exceeds maximum {}",
                    MAX_JSON_NESTING_DEPTH
                )));
            }
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // Explicit raw UTF-8 byte ordering regardless of serde_json map implementation.
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical_string(k, out);
                out.push(b':');
                write_canonical_value(v, out, depth + 1)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_u64_decimal(mut u: u64, out: &mut Vec<u8>) {
    if u == 0 {
        out.push(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while u > 0 {
        i -= 1;
        buf[i] = b'0' + (u % 10) as u8;
        u /= 10;
    }
    out.extend_from_slice(&buf[i..]);
}

fn write_i64_decimal(i: i64, out: &mut Vec<u8>) {
    if i < 0 {
        out.push(b'-');
        write_u64_decimal(i.wrapping_neg() as u64, out);
    } else {
        write_u64_decimal(i as u64, out);
    }
}

/// Pure-integer Burger-Dybvig (Dragon4) formatter implementing `vbag-cap-json/2`
/// (`docs/C5-CANONICAL-JSON-V2.md` §2.2B) over IEEE-754 binary64 bits.
fn write_f64_v2(f: f64, out: &mut Vec<u8>) -> Result<(), ReplayError> {
    if !f.is_finite() {
        return Err(ReplayError::MalformedEvent(
            "non-finite JSON number is not valid in vbag-cap-json/2".into(),
        ));
    }
    let bits = f.to_bits();
    let neg = (bits >> 63) != 0;
    let be = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);

    if be == 0 && frac == 0 {
        out.extend_from_slice(if neg { b"-0.0" } else { b"0.0" });
        return Ok(());
    }

    let (m, e): (u64, i32) = if be == 0 {
        (frac, -1074)
    } else {
        ((1u64 << 52) | frac, be - 1075)
    };
    let uneven = m == (1u64 << 52) && be > 1;
    let round_even = (m & 1) == 0;

    let (mut r, mut s_den, mut mp, mut mm) = if e >= 0 {
        let eu = e as usize;
        if !uneven {
            (
                BigUint::from_u64(2 * m).shl(eu),
                BigUint::from_u64(2),
                BigUint::from_u64(1).shl(eu),
                BigUint::from_u64(1).shl(eu),
            )
        } else {
            (
                BigUint::from_u64(4 * m).shl(eu),
                BigUint::from_u64(4),
                BigUint::from_u64(2).shl(eu),
                BigUint::from_u64(1).shl(eu),
            )
        }
    } else {
        let neu = (-e) as usize;
        if !uneven {
            (
                BigUint::from_u64(2 * m),
                BigUint::from_u64(2).shl(neu),
                BigUint::from_u64(1),
                BigUint::from_u64(1),
            )
        } else {
            (
                BigUint::from_u64(4 * m),
                BigUint::from_u64(4).shl(neu),
                BigUint::from_u64(2),
                BigUint::from_u64(1),
            )
        }
    };

    let mut k: i32 = 0;
    loop {
        let sum = r.add(&mp);
        let too_large = if round_even {
            sum >= s_den
        } else {
            sum > s_den
        };
        if !too_large {
            break;
        }
        s_den.mul_u32(10);
        k += 1;
    }
    loop {
        let mut sum10 = r.add(&mp);
        sum10.mul_u32(10);
        let too_small = if round_even {
            sum10 < s_den
        } else {
            sum10 <= s_den
        };
        if !too_small {
            break;
        }
        r.mul_u32(10);
        mp.mul_u32(10);
        mm.mul_u32(10);
        k -= 1;
    }

    let mut digits: Vec<u8> = Vec::with_capacity(18);
    loop {
        r.mul_u32(10);
        mp.mul_u32(10);
        mm.mul_u32(10);
        let mut d: u8 = 0;
        while r >= s_den {
            r.sub_assign(&s_den);
            d += 1;
        }
        let low = if round_even { r <= mm } else { r < mm };
        let r_plus_mp = r.add(&mp);
        let high = if round_even {
            r_plus_mp >= s_den
        } else {
            r_plus_mp > s_den
        };
        match (low, high) {
            (false, false) => digits.push(b'0' + d),
            (true, false) => {
                digits.push(b'0' + d);
                break;
            }
            (false, true) => {
                digits.push(b'0' + d + 1);
                break;
            }
            (true, true) => {
                let r2 = r.shl(1);
                let chosen = match r2.cmp(&s_den) {
                    std::cmp::Ordering::Less => d,
                    std::cmp::Ordering::Greater => d + 1,
                    std::cmp::Ordering::Equal => {
                        if d % 2 == 0 {
                            d
                        } else {
                            d + 1
                        }
                    }
                };
                digits.push(b'0' + chosen);
                break;
            }
        }
    }

    let p = k - 1;
    let n = digits.len();
    if neg {
        out.push(b'-');
    }
    if (-4..=15).contains(&p) {
        if p >= (n as i32) - 1 {
            out.extend_from_slice(&digits);
            for _ in 0..((p - (n as i32 - 1)) as usize) {
                out.push(b'0');
            }
            out.extend_from_slice(b".0");
        } else if p >= 0 {
            let split = (p + 1) as usize;
            out.extend_from_slice(&digits[..split]);
            out.push(b'.');
            out.extend_from_slice(&digits[split..]);
        } else {
            out.extend_from_slice(b"0.");
            for _ in 0..((-p - 1) as usize) {
                out.push(b'0');
            }
            out.extend_from_slice(&digits);
        }
    } else {
        out.push(digits[0]);
        if n > 1 {
            out.push(b'.');
            out.extend_from_slice(&digits[1..]);
        }
        out.push(b'e');
        write_i64_decimal(p as i64, out);
    }
    Ok(())
}

fn write_canonical_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", c as u32).as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

/// Arbitrary-precision unsigned integer (base-2^32 little-endian limbs) used for
/// exact IEEE-754 binary64 decimal decoding and Dragon4 shortest formatting.
#[derive(Clone, Debug, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u32>,
}

impl Ord for BigUint {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.limbs.len().cmp(&other.limbs.len()).then_with(|| {
            for (a, b) in self.limbs.iter().rev().zip(other.limbs.iter().rev()) {
                let ord = a.cmp(b);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            std::cmp::Ordering::Equal
        })
    }
}

impl PartialOrd for BigUint {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u64(v: u64) -> Self {
        if v == 0 {
            return Self::zero();
        }
        let lo = v as u32;
        let hi = (v >> 32) as u32;
        if hi == 0 {
            Self { limbs: vec![lo] }
        } else {
            Self {
                limbs: vec![lo, hi],
            }
        }
    }

    fn trim(&mut self) {
        while matches!(self.limbs.last(), Some(&0)) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn bit_len(&self) -> usize {
        if let Some(&top) = self.limbs.last() {
            (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
        } else {
            0
        }
    }

    fn add(&self, other: &Self) -> Self {
        let len = self.limbs.len().max(other.limbs.len());
        let mut out = Vec::with_capacity(len + 1);
        let mut carry: u64 = 0;
        for i in 0..len {
            let a = *self.limbs.get(i).unwrap_or(&0) as u64;
            let b = *other.limbs.get(i).unwrap_or(&0) as u64;
            let s = a + b + carry;
            out.push(s as u32);
            carry = s >> 32;
        }
        if carry != 0 {
            out.push(carry as u32);
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn sub_assign(&mut self, other: &Self) {
        let mut borrow: i64 = 0;
        for i in 0..self.limbs.len() {
            let a = self.limbs[i] as i64;
            let b = *other.limbs.get(i).unwrap_or(&0) as i64;
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i64 << 32;
                borrow = 1;
            } else {
                borrow = 0;
            }
            self.limbs[i] = diff as u32;
        }
        debug_assert_eq!(borrow, 0);
        self.trim();
    }

    fn shl(&self, bits: usize) -> Self {
        if self.is_zero() || bits == 0 {
            return self.clone();
        }
        let word_shift = bits / 32;
        let bit_shift = (bits % 32) as u32;
        let mut out = vec![0u32; word_shift];
        if bit_shift == 0 {
            out.extend_from_slice(&self.limbs);
        } else {
            let mut carry = 0u32;
            for &limb in &self.limbs {
                out.push((limb << bit_shift) | carry);
                carry = limb >> (32 - bit_shift);
            }
            if carry != 0 {
                out.push(carry);
            }
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn mul_u32(&mut self, k: u32) {
        if k == 0 || self.is_zero() {
            self.limbs.clear();
            return;
        }
        let k64 = k as u64;
        let mut carry: u64 = 0;
        for limb in &mut self.limbs {
            let prod = (*limb as u64) * k64 + carry;
            *limb = prod as u32;
            carry = prod >> 32;
        }
        if carry != 0 {
            self.limbs.push(carry as u32);
        }
    }

    fn add_u32(&mut self, k: u32) {
        if k == 0 {
            return;
        }
        let mut carry = k as u64;
        let mut i = 0;
        while carry > 0 {
            if i == self.limbs.len() {
                self.limbs.push(carry as u32);
                break;
            }
            let sum = self.limbs[i] as u64 + carry;
            self.limbs[i] = sum as u32;
            carry = sum >> 32;
            i += 1;
        }
    }

    fn mul_pow10(&mut self, mut exp: usize) {
        while exp >= 9 {
            self.mul_u32(1_000_000_000);
            exp -= 9;
        }
        if exp > 0 {
            let p = 10u32.pow(exp as u32);
            self.mul_u32(p);
        }
    }

    fn from_decimal_digits(digits: &[u8]) -> Self {
        let mut res = Self::zero();
        for chunk in digits.chunks(9) {
            let mut val: u32 = 0;
            for &b in chunk {
                val = val * 10 + (b - b'0') as u32;
            }
            res.mul_u32(10u32.pow(chunk.len() as u32));
            res.add_u32(val);
        }
        res
    }
}

fn div_rem_bounded_u64(num: &BigUint, den: &BigUint, max_bits: usize) -> (u64, BigUint) {
    let mut rem = num.clone();
    let mut q = 0u64;
    for i in (0..max_bits).rev() {
        let shifted = den.shl(i);
        if rem >= shifted {
            rem.sub_assign(&shifted);
            q |= 1u64 << i;
        }
    }
    (q, rem)
}

fn cmp_pow2_ratio(num: &BigUint, den: &BigUint, exp: i32) -> std::cmp::Ordering {
    if exp >= 0 {
        num.cmp(&den.shl(exp as usize))
    } else {
        num.shl((-exp) as usize).cmp(den)
    }
}

/// Exact rational-to-IEEE-754 binary64 conversion (round-to-nearest, ties-to-even).
fn parse_decimal_to_f64(
    neg: bool,
    digits: &[u8],
    frac_len: usize,
    raw_exp: i64,
) -> Result<f64, String> {
    let sign_bit = if neg { 1u64 << 63 } else { 0 };
    let first_nz = match digits.iter().position(|&b| b != b'0') {
        Some(pos) => pos,
        None => return Ok(f64::from_bits(sign_bit)),
    };
    let last_nz = digits.iter().rposition(|&b| b != b'0').unwrap();
    let nz = &digits[first_nz..=last_nz];
    let trailing_zeros = digits.len() - 1 - last_nz;

    let mut p = raw_exp
        .saturating_sub(frac_len as i64)
        .saturating_add(trailing_zeros as i64);
    let d_len = nz.len() as i64;

    if p.saturating_add(d_len).saturating_sub(1) >= 310 {
        return Err("floating-point literal overflows IEEE-754 binary64".into());
    }
    if p.saturating_add(d_len) <= -325 {
        return Ok(f64::from_bits(sign_bit));
    }

    // Sticky-digit truncation past 780 significant digits preserves exact
    // binary64 round-to-nearest-even for all inputs in bounded memory.
    let m_val = if nz.len() > 780 {
        let sticky = nz[779..].iter().any(|&b| b != b'0');
        let mut kept = nz[..780].to_vec();
        kept[779] = if sticky { b'1' } else { b'0' };
        p = p.saturating_add((nz.len() - 780) as i64);
        BigUint::from_decimal_digits(&kept)
    } else {
        BigUint::from_decimal_digits(nz)
    };

    let (num, den) = if p >= 0 {
        let mut n = m_val;
        n.mul_pow10(p as usize);
        (n, BigUint::from_u64(1))
    } else {
        let mut d = BigUint::from_u64(1);
        d.mul_pow10((-p) as usize);
        (m_val, d)
    };

    if num.shl(1022) < den {
        let (mut q, r) = div_rem_bounded_u64(&num.shl(1074), &den, 53);
        let r2 = r.shl(1);
        if r2 > den || (r2 == den && (q & 1) == 1) {
            q += 1;
        }
        if q == (1u64 << 52) {
            return Ok(f64::from_bits(sign_bit | (1u64 << 52)));
        }
        return Ok(f64::from_bits(sign_bit | q));
    }

    let mut b: i32 = (num.bit_len() as i32) - (den.bit_len() as i32);
    while cmp_pow2_ratio(&num, &den, b) == std::cmp::Ordering::Less {
        b -= 1;
    }
    while cmp_pow2_ratio(&num, &den, b + 1) != std::cmp::Ordering::Less {
        b += 1;
    }
    if b > 1023 {
        return Err("floating-point literal overflows IEEE-754 binary64".into());
    }

    let e = b - 52;
    let divisor = if e > 0 { den.shl(e as usize) } else { den };
    let (mut q, r) = if e <= 0 {
        div_rem_bounded_u64(&num.shl((-e) as usize), &divisor, 54)
    } else {
        div_rem_bounded_u64(&num, &divisor, 54)
    };
    let r2 = r.shl(1);
    if r2 > divisor || (r2 == divisor && (q & 1) == 1) {
        q += 1;
        if q == (1u64 << 53) {
            q = 1u64 << 52;
            b += 1;
            if b > 1023 {
                return Err("floating-point literal overflows IEEE-754 binary64".into());
            }
        }
    }

    let be = (b + 1023) as u64;
    let mant = q & ((1u64 << 52) - 1);
    Ok(f64::from_bits(sign_bit | (be << 52) | mant))
}

/// Depth-bounded strict RFC 8259 JSON parser that rejects duplicate object keys
/// (including `\uXXXX` escaped equivalents) and decodes numbers via exact
/// rational-to-binary64 rounding (`vbag-cap-json/2`) prior to `serde_json`.
struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

pub(crate) fn parse_json_strict(raw: &str) -> Result<Value, String> {
    let mut parser = StrictJsonParser {
        bytes: raw.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("trailing bytes at offset {}", parser.pos));
    }
    Ok(val)
}

impl<'a> StrictJsonParser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<Value, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Value::String),
            Some(b't') => self.expect_literal(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.expect_literal(b"false").map(|()| Value::Bool(false)),
            Some(b'n') => self.expect_literal(b"null").map(|()| Value::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number().map(Value::Number),
            Some(c) => Err(format!("unexpected byte 0x{:02x} at offset {}", c, self.pos)),
            None => Err("unexpected EOF".into()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("invalid literal at offset {}", self.pos))
        }
    }

    fn parse_object(&mut self) -> Result<Value, String> {
        if self.depth >= MAX_JSON_NESTING_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeds maximum {}",
                MAX_JSON_NESTING_DEPTH
            ));
        }
        self.depth += 1;
        let res = (|| {
            self.pos += 1; // '{'
            self.skip_ws();
            let mut map = Map::new();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(Value::Object(map));
            }
            loop {
                self.skip_ws();
                if self.peek() != Some(b'"') {
                    return Err(format!("expected object key string at offset {}", self.pos));
                }
                let key = self.parse_string()?;
                if map.contains_key(&key) {
                    return Err(format!("duplicate JSON object key {:?}", key));
                }
                self.skip_ws();
                if self.next() != Some(b':') {
                    return Err(format!("expected ':' at offset {}", self.pos));
                }
                let val = self.parse_value()?;
                map.insert(key, val);
                self.skip_ws();
                match self.next() {
                    Some(b',') => continue,
                    Some(b'}') => return Ok(Value::Object(map)),
                    _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
                }
            }
        })();
        self.depth -= 1;
        res
    }

    fn parse_array(&mut self) -> Result<Value, String> {
        if self.depth >= MAX_JSON_NESTING_DEPTH {
            return Err(format!(
                "JSON nesting depth exceeds maximum {}",
                MAX_JSON_NESTING_DEPTH
            ));
        }
        self.depth += 1;
        let res = (|| {
            self.pos += 1; // '['
            self.skip_ws();
            let mut arr = Vec::new();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(Value::Array(arr));
            }
            loop {
                arr.push(self.parse_value()?);
                self.skip_ws();
                match self.next() {
                    Some(b',') => continue,
                    Some(b']') => return Ok(Value::Array(arr)),
                    _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
                }
            }
        })();
        self.depth -= 1;
        res
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while let Some(b) = self.next() {
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = self.next().ok_or("unterminated escape sequence")?;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("unpaired high UTF-16 surrogate".into());
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err("invalid low UTF-16 surrogate".into());
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp).ok_or("invalid Unicode scalar")?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err("unpaired low UTF-16 surrogate".into());
                            } else {
                                let ch = char::from_u32(code as u32).ok_or("invalid Unicode scalar")?;
                                out.push(ch);
                            }
                        }
                        other => return Err(format!("invalid escape \\{}", other as char)),
                    }
                }
                c if c < 0x20 => {
                    return Err(format!("unescaped control char 0x{:02x}", c));
                }
                c if c < 0x80 => out.push(c as char),
                first => {
                    let start = self.pos - 1;
                    let len = if first & 0b1110_0000 == 0b1100_0000 {
                        2
                    } else if first & 0b1111_0000 == 0b1110_0000 {
                        3
                    } else if first & 0b1111_1000 == 0b1111_0000 {
                        4
                    } else {
                        return Err("invalid UTF-8 lead byte".into());
                    };
                    let end = start + len;
                    let slice = self.bytes.get(start..end).ok_or("truncated UTF-8")?;
                    let s = std::str::from_utf8(slice).map_err(|_| "invalid UTF-8")?;
                    out.push_str(s);
                    self.pos = end;
                }
            }
        }
        Err("unterminated JSON string".into())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("truncated \\uXXXX escape")?;
        if !slice.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hex in \\uXXXX escape".into());
        }
        let s = std::str::from_utf8(slice).map_err(|_| "invalid \\uXXXX escape")?;
        let val = u16::from_str_radix(s, 16).map_err(|_| "invalid hex in \\uXXXX")?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Number, String> {
        let start = self.pos;
        let neg = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut digits = Vec::new();
        match self.next() {
            Some(b'0') => digits.push(b'0'),
            Some(d @ b'1'..=b'9') => {
                digits.push(d);
                while let Some(d @ b'0'..=b'9') = self.peek() {
                    digits.push(d);
                    self.pos += 1;
                }
            }
            _ => return Err(format!("invalid JSON number at offset {}", self.pos)),
        }
        let mut has_dot = false;
        let mut frac_len: usize = 0;
        if self.peek() == Some(b'.') {
            has_dot = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected digit after '.'".into());
            }
            while let Some(d @ b'0'..=b'9') = self.peek() {
                digits.push(d);
                frac_len += 1;
                self.pos += 1;
            }
        }
        let mut has_exp = false;
        let mut raw_exp: i64 = 0;
        if matches!(self.peek(), Some(b'e' | b'E')) {
            has_exp = true;
            self.pos += 1;
            let exp_neg = match self.peek() {
                Some(b'-') => {
                    self.pos += 1;
                    true
                }
                Some(b'+') => {
                    self.pos += 1;
                    false
                }
                _ => false,
            };
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("expected exponent digit".into());
            }
            let mut exp_abs: i64 = 0;
            while let Some(d @ b'0'..=b'9') = self.peek() {
                exp_abs = exp_abs
                    .checked_mul(10)
                    .and_then(|v| v.checked_add((d - b'0') as i64))
                    .ok_or_else(|| {
                        "exponent magnitude exceeds i64; token is outside vbag-cap-json/2".to_string()
                    })?;
                self.pos += 1;
            }
            raw_exp = if exp_neg { -exp_abs } else { exp_abs };
        }

        let tok_str = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "non-UTF-8 number token".to_string())?;
        if !has_dot && !has_exp {
            if tok_str == "-0" {
                return Err("-0 integer token is outside vbag-cap-json/2 profile; use -0.0".into());
            }
            if neg {
                let i = tok_str.parse::<i64>().map_err(|_| {
                    format!("integer token {:?} outside [-2^63, 2^64-1]", tok_str)
                })?;
                Ok(Number::from(i))
            } else {
                let u = tok_str.parse::<u64>().map_err(|_| {
                    format!("integer token {:?} outside [-2^63, 2^64-1]", tok_str)
                })?;
                Ok(Number::from(u))
            }
        } else {
            let f = parse_decimal_to_f64(neg, &digits, frac_len, raw_exp)?;
            Number::from_f64(f).ok_or_else(|| "non-finite float".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn vbag_cap_json_v2_escapes_and_utf8_key_order() {
        let v = json!({
            "z": "a/b\"c\\d\x08\x0c\n\r\t\x00\x1f",
            "a": [1, -42, 0.5, true, false, null],
            "\u{10000}": 1,
            "\u{e000}": 2
        });
        let bytes = encode_vbag_cap_json_v2(&v).unwrap();
        let text = std::str::from_utf8(&bytes).unwrap();
        // U+E000 encodes as EF 80 80 in UTF-8; U+10000 encodes as F0 90 80 80,
        // so raw UTF-8 byte order puts U+E000 before U+10000 (after ASCII keys).
        let pos_a = text.find("\"a\":").unwrap();
        let pos_z = text.find("\"z\":").unwrap();
        let pos_e000 = text.find("\"\u{e000}\":").unwrap();
        let pos_10000 = text.find("\"\u{10000}\":").unwrap();
        assert!(pos_a < pos_z && pos_z < pos_e000 && pos_e000 < pos_10000);
        assert!(text.contains("\"a/b\\\"c\\\\d\\b\\f\\n\\r\\t\\u0000\\u001f\""));
        assert!(text.contains("[1,-42,0.5,true,false,null]"));
    }

    #[test]
    fn duplicate_keys_and_nesting_depth_rejected() {
        assert!(canonicalize_vbag_cap_json_v2_str(r#"{"a":1,"a":2}"#).is_err());
        assert!(canonicalize_vbag_cap_json_v2_str(r#"{"a":1,"\u0061":2}"#).is_err());
        assert!(canonicalize_vbag_cap_json_v2_str(r#"{"nested":{"x":1,"x":2}}"#).is_err());
        assert!(canonicalize_vbag_cap_json_v2_str(r#"{"b":1,"a":2}"#).is_ok());

        let too_deep = "[".repeat(MAX_JSON_NESTING_DEPTH + 1) + &"]".repeat(MAX_JSON_NESTING_DEPTH + 1);
        assert!(canonicalize_vbag_cap_json_v2_str(&too_deep).is_err());
        let at_bound = "[".repeat(MAX_JSON_NESTING_DEPTH) + &"]".repeat(MAX_JSON_NESTING_DEPTH);
        assert!(canonicalize_vbag_cap_json_v2_str(&at_bound).is_ok());
    }

    #[test]
    fn vbag_cap_json_v2_numeric_profile_and_rejections() {
        // Exact bit patterns, signed zero, subnormal, integer > 2^53, exponents.
        let cases = [
            (r#"51.248178375505404"#, "51.248178375505404"),
            (r#"-0.0"#, "-0.0"),
            (r#"0.0"#, "0.0"),
            (r#"1.0"#, "1.0"),
            (r#"1e+05"#, "100000.0"),
            (r#"1.0E-005"#, "1e-5"),
            (r#"1e-4"#, "0.0001"),
            (r#"1e15"#, "1000000000000000.0"),
            (r#"1e16"#, "1e16"),
            (r#"5e-324"#, "5e-324"),
            (r#"9007199254740993"#, "9007199254740993"),
            (r#"-9223372036854775808"#, "-9223372036854775808"),
            (r#"18446744073709551615"#, "18446744073709551615"),
        ];
        for (input, expected) in cases {
            let out = canonicalize_vbag_cap_json_v2_str(input).unwrap();
            assert_eq!(std::str::from_utf8(&out).unwrap(), expected, "input={}", input);
        }

        // Rejected out-of-profile tokens.
        for bad in [
            "-0",
            "18446744073709551616",
            "-9223372036854775809",
            "1e309",
            "-1e309",
            "NaN",
            "Infinity",
            "01",
            "+1",
            ".5",
            "1.",
        ] {
            assert!(canonicalize_vbag_cap_json_v2_str(bad).is_err(), "expected err for {}", bad);
        }
    }
}
