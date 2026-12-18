//! Durable append-only JSONL session persistence (V1).
//!
//! Passive, Runtime-owned conversation storage distinct from the audit journal
//! (`src/journal.rs`) and persistent memory. Never calls providers, dispatches
//! tools, grants verifier seals, or enforces budgets.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeSeed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::prompt_context::PersistedSkill;
use crate::types::{now_ms, sha256_hex};

pub const SESSION_SCHEMA_VERSION: u32 = 1;
const CHECKLIST_SCHEMA_VERSION: u32 = 2;
const PLANNING_SCHEMA_VERSION: u32 = 3;
const TASK_MANAGER_SCHEMA_VERSION: u32 = 4;
const MANAGED_CHILD_SCHEMA_VERSION: u32 = 5;
/// Version of the durable host-owned message provenance and pinned-prefix schema.
///
/// Legacy sessions (`provenance_version: None`) without explicit per-message
/// origins default unannotated `role: "user"` records to `MessageOrigin::UserTurn`
/// (NEVER `HostInstruction`), so legacy mid-turn user records fail closed instead
/// of silently becoming host instructions. Sessions created with
/// `provenance_version: Some(PROVENANCE_SCHEMA_VERSION)` require explicit origin
/// metadata on every `Message` and `Compaction` record and reject omission as corrupt.
pub const PROVENANCE_SCHEMA_VERSION: u32 = 1;
use crate::managed_evidence::{
    AttemptAdmitted, ChildEvidence, GoalGap, ManagedBaseline, ManagedEvent, ManagedRunSettled,
};

pub(crate) fn supported_schema(version: u32) -> bool {
    matches!(
        version,
        SESSION_SCHEMA_VERSION
            | CHECKLIST_SCHEMA_VERSION
            | PLANNING_SCHEMA_VERSION
            | TASK_MANAGER_SCHEMA_VERSION
            | MANAGED_CHILD_SCHEMA_VERSION
    )
}

/// Structured engine event emitted when resuming a session repairs a
/// demonstrably incomplete trailing JSONL record after preserving its bytes.
pub const EVENT_SESSION_TORN_TAIL_REPAIRED: &str = "session_torn_tail_repaired";
/// Structured engine event emitted when a persisted `SettlementUnknown`
/// obligation is restored across process boundaries.
pub const EVENT_SESSION_SETTLEMENT_UNKNOWN_RESTORED: &str = "session_settlement_unknown_restored";
/// Structured engine event emitted when a persisted loaded skill matches or
/// drifts on session resumption.
pub const EVENT_SESSION_SKILL_RESTORED: &str = "session_skill_restored";
pub const EVENT_SESSION_SKILL_DRIFT: &str = "session_skill_drift";

static SESSION_ID_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum SessionError {
    InvalidId(String),
    Config(String),
    NotFound(PathBuf),
    NoMatchingSession {
        workspace_root: String,
        dir: PathBuf,
    },
    Locked {
        session_id: String,
        lock_path: PathBuf,
    },
    WorkspaceMismatch {
        expected: String,
        found: String,
    },
    Corrupt {
        line: usize,
        message: String,
    },
    UnsettledObligation {
        session_id: String,
        marker_path: PathBuf,
    },
    WriteBroken(String),
    Io(std::io::Error),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId(id) => write!(
                f,
                "invalid session id {:?}: expected 1..=128 ASCII letters, digits, '-' or '_'",
                id
            ),
            Self::Config(msg) => write!(f, "session configuration error: {}", msg),
            Self::NotFound(p) => write!(f, "session file not found: {}", p.display()),
            Self::NoMatchingSession {
                workspace_root,
                dir,
            } => write!(
                f,
                "no session found for workspace {} in {}",
                workspace_root,
                dir.display()
            ),
            Self::Locked {
                session_id,
                lock_path,
            } => write!(
                f,
                "session {:?} is already locked by another active process ({})",
                session_id,
                lock_path.display()
            ),
            Self::WorkspaceMismatch { expected, found } => write!(
                f,
                "session workspace mismatch: expected {}, found {}",
                expected, found
            ),
            Self::Corrupt { line, message } => {
                write!(f, "corrupt session record at line {}: {}", line, message)
            }
            Self::UnsettledObligation {
                session_id,
                marker_path,
            } => write!(
                f,
                "session {:?} has an indeterminate/unpersisted SettlementUnknown obligation ({}); ordinary resume is blocked",
                session_id,
                marker_path.display()
            ),
            Self::WriteBroken(msg) => {
                write!(f, "session store poisoned after write failure: {}", msg)
            }
            Self::Io(e) => write!(f, "session I/O error: {}", e),
        }
    }
}

impl std::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for SessionError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// Host-owned provenance for durable transcript occurrences.
/// Never inferred from message content; persisted authoritatively on durable
/// session records and mirrored in runtime's derived provenance index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageOrigin {
    /// Genuine user/operator turn boundary (pinned Q1, follow-up Q2, etc.).
    UserTurn,
    /// Host-synthesized instruction or advisory (post-edit review prompt,
    /// verifier feedback, goal continuation, restart notice, injected system note).
    /// Never starts a new logical user turn boundary.
    HostInstruction,
    /// Model-authored non-terminal assistant occurrence (tool-calling turn,
    /// `length`/`content_filter` stop, empty/whitespace-only turn, or
    /// plugin-supplied assistant message). Retained in history without closing
    /// a logical turn or admitting a follow-up user turn.
    Assistant,
    /// Host-confirmed terminal assistant occurrence: non-blank visible content,
    /// tool-free, and NOT stopped for `length` or `content_filter`. Only this
    /// origin (verified alongside non-blank, tool-free message bytes) closes a
    /// logical turn and admits a follow-up Q2 on resume.
    AssistantTerminal,
    /// Tool execution reply (including synthetic interrupted-tool recovery).
    Tool,
    /// Host-sealed progressive summary occurrence.
    SealedSummary,
    /// System prompt or host system message (`role: "system"`).
    System,
}

impl MessageOrigin {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::UserTurn => "user_turn",
            Self::HostInstruction => "host_instruction",
            Self::Assistant => "assistant",
            Self::AssistantTerminal => "assistant_terminal",
            Self::Tool => "tool",
            Self::SealedSummary => "sealed_summary",
            Self::System => "system",
        }
    }
}

/// Conservative role-based default origin for legacy records lacking explicit
/// provenance (`provenance_version: None`).
///
/// Legacy unannotated replay default (ONLY for sessions with
/// `provenance_version: None`; NEVER used for provenance-bearing writes):
/// - Unannotated `user` messages ALWAYS default to `UserTurn` and are NEVER
///   silently elevated to `HostInstruction`. This does NOT repair historical
///   F-C1 sessions (which may still fail closed in segmentation), by design.
/// - Unannotated `assistant` messages default to `AssistantTerminal` only when
///   tool-free and non-blank, otherwise `Assistant`.
pub(crate) fn legacy_default_origin_for_message(message: &Value) -> Result<MessageOrigin, String> {
    let role = message
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| "message missing string role".to_string())?;
    match role {
        "user" => Ok(MessageOrigin::UserTurn),
        "assistant" => {
            if !crate::compactor::has_nonempty_tool_calls(message)
                && !crate::compactor::assistant_visible_content_is_empty(message)
            {
                Ok(MessageOrigin::AssistantTerminal)
            } else {
                Ok(MessageOrigin::Assistant)
            }
        }
        "tool" => Ok(MessageOrigin::Tool),
        "system" => Ok(MessageOrigin::System),
        other => Err(format!("unsupported message role {other:?}")),
    }
}

/// Non-authoritative origin mapping for generic unannotated message writes
/// (`SessionStore::append_message`) and plugin-supplied additions.
///
/// NEVER mints genuine operator `UserTurn` authority, NEVER grants host-confirmed
/// `AssistantTerminal` status from visible message bytes, and NEVER mints
/// `SealedSummary`. Callers granting operator or terminal authority must call
/// `append_message_with_origin` explicitly.
fn non_authoritative_origin_for_message(message: &Value) -> Result<MessageOrigin, String> {
    let role = message
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| "message missing string role".to_string())?;
    match role {
        "user" => Ok(MessageOrigin::HostInstruction),
        "assistant" => Ok(MessageOrigin::Assistant),
        "tool" => Ok(MessageOrigin::Tool),
        "system" => Ok(MessageOrigin::System),
        other => Err(format!("unsupported message role {other:?}")),
    }
}

/// Explicit host authority policy for messages newly supplied by loop plugins
/// (`session.messages.append` and newly appended suffixes of `session.messages.set`).
///
/// Plugin content NEVER mints genuine operator `UserTurn` authority, NEVER mints
/// host-confirmed `AssistantTerminal` status, and NEVER mints `SealedSummary`.
pub fn plugin_supplied_origin_for_message(message: &Value) -> Result<MessageOrigin, String> {
    non_authoritative_origin_for_message(message)
}

/// Derive host-owned origins for a validated pinned prefix (`[system..., user(Q1)]`).
/// Accepts only `system` and `user` roles and requires the final occurrence to be
/// `UserTurn`; never consults legacy assistant heuristics.
pub(crate) fn pinned_prefix_origins(pinned_prefix: &[Value]) -> Result<Vec<MessageOrigin>, String> {
    validate_pinned_prefix_messages(pinned_prefix)?;
    let mut out = Vec::with_capacity(pinned_prefix.len());
    for (idx, msg) in pinned_prefix.iter().enumerate() {
        let role = msg
            .get("role")
            .and_then(Value::as_str)
            .ok_or_else(|| "pinned_prefix message missing string role".to_string())?;
        let orig = match role {
            "system" => MessageOrigin::System,
            "user" => MessageOrigin::UserTurn,
            other => {
                return Err(format!(
                    "unsupported pinned_prefix[{idx}] role {other:?}; only system and user are allowed"
                ));
            }
        };
        if idx + 1 == pinned_prefix.len() && orig != MessageOrigin::UserTurn {
            return Err("final pinned_prefix occurrence must be UserTurn".into());
        }
        out.push(orig);
    }
    Ok(out)
}

/// Enforce strict role-origin coherence so tampered records cannot forge an
/// origin incompatible with the message's wire role or terminal shape.
pub fn validate_message_origin(message: &Value, origin: MessageOrigin) -> Result<(), String> {
    let role = message
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| "message missing string role".to_string())?;
    let ok = match role {
        "user" => matches!(
            origin,
            MessageOrigin::UserTurn
                | MessageOrigin::HostInstruction
                | MessageOrigin::SealedSummary
        ),
        "assistant" => match origin {
            MessageOrigin::Assistant => true,
            MessageOrigin::AssistantTerminal => {
                !crate::compactor::has_nonempty_tool_calls(message)
                    && !crate::compactor::assistant_visible_content_is_empty(message)
            }
            _ => false,
        },
        "tool" => origin == MessageOrigin::Tool,
        "system" => matches!(origin, MessageOrigin::System | MessageOrigin::HostInstruction),
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(format!(
            "message role {role:?} is incompatible with origin {origin:?}"
        ))
    }
}

pub(crate) fn validate_pinned_prefix_messages(pinned_prefix: &[Value]) -> Result<(), String> {
    if pinned_prefix.is_empty() {
        return Err("pinned_prefix must not be empty".into());
    }
    for (idx, msg) in pinned_prefix.iter().enumerate() {
        validate_session_message_shape(msg)
            .map_err(|e| format!("invalid pinned_prefix[{idx}]: {e}"))?;
    }
    if pinned_prefix
        .last()
        .and_then(|m| m.get("role"))
        .and_then(Value::as_str)
        != Some("user")
    {
        return Err("final pinned_prefix occurrence must have role \"user\"".into());
    }
    Ok(())
}

/// Durably persisted initial goal (Q1) and exact rendered pinned prefix,
/// stored outside the replaceable compaction tail so resumed sessions always
/// reconstruct the identical pinned prefix.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedPinnedPrefix {
    pub goal: String,
    pub pinned_user_message: Value,
    pub pinned_prefix: Vec<Value>,
}

impl PersistedPinnedPrefix {
    pub fn validate(&self) -> Result<(), String> {
        if self.pinned_prefix.is_empty() {
            return Err("pinned_prefix must not be empty".into());
        }
        for (idx, msg) in self.pinned_prefix.iter().enumerate() {
            validate_session_message_shape(msg)
                .map_err(|e| format!("invalid pinned_prefix[{idx}]: {e}"))?;
        }
        validate_session_message_shape(&self.pinned_user_message)
            .map_err(|e| format!("invalid pinned_user_message: {e}"))?;
        if self.pinned_user_message.get("role").and_then(Value::as_str) != Some("user") {
            return Err("pinned_user_message must have role \"user\"".into());
        }
        if self.pinned_prefix.last() != Some(&self.pinned_user_message) {
            return Err("pinned_user_message must match the final pinned_prefix occurrence".into());
        }
        Ok(())
    }

    pub fn origins(&self) -> Result<Vec<MessageOrigin>, String> {
        self.validate()?;
        pinned_prefix_origins(&self.pinned_prefix)
    }
}

/// Resolve a `SessionRecord::PinnedPrefix` payload (compact `goal_span` form or
/// legacy inline `goal` + `pinned_user_message` form) into a validated
/// `PersistedPinnedPrefix`, failing closed on any missing, conflicting,
/// out-of-bounds, or mismatched field.
pub(crate) fn resolve_pinned_prefix_record(
    goal: Option<String>,
    goal_span: Option<(usize, usize)>,
    pinned_user_message: Option<Value>,
    pinned_prefix: Vec<Value>,
) -> Result<PersistedPinnedPrefix, String> {
    let last_msg = pinned_prefix
        .last()
        .cloned()
        .ok_or_else(|| "pinned_prefix must not be empty".to_string())?;
    let resolved_user_msg = match pinned_user_message {
        Some(explicit) => {
            if explicit != last_msg {
                return Err(
                    "pinned_user_message must match the final pinned_prefix occurrence".into(),
                );
            }
            explicit
        }
        None => last_msg,
    };
    let resolved_goal = match (goal, goal_span) {
        (Some(g), None) => g,
        (None, Some((start, end))) => {
            let content = resolved_user_msg
                .get("content")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    "pinned_prefix goal_span requires string content on final user message"
                        .to_string()
                })?;
            if start > end
                || end > content.len()
                || !content.is_char_boundary(start)
                || !content.is_char_boundary(end)
            {
                return Err(format!(
                    "invalid pinned_prefix goal_span ({start}..{end}) for content length {}",
                    content.len()
                ));
            }
            content[start..end].to_string()
        }
        (Some(_), Some(_)) => {
            return Err("pinned_prefix cannot specify both goal and goal_span".into());
        }
        (None, None) => {
            return Err("pinned_prefix must specify either goal or goal_span".into());
        }
    };
    let candidate = PersistedPinnedPrefix {
        goal: resolved_goal,
        pinned_user_message: resolved_user_msg,
        pinned_prefix,
    };
    candidate.validate()?;
    Ok(candidate)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionRecord {
    SessionHeader {
        schema_version: u32,
        session_id: String,
        workspace_root: String,
        created_at_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        planning_depth: Option<crate::planning::Depth>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        provenance_version: Option<u32>,
    },
    PinnedPrefix {
        seq: u64,
        timestamp_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        goal: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        goal_span: Option<(usize, usize)>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pinned_user_message: Option<Value>,
        pinned_prefix: Vec<Value>,
    },
    /// Explicit segment-level stable-region update (e.g., PC-4 skill-index
    /// boundary change). Strictly separate from the immutable initial Q1
    /// `PinnedPrefix`; binds subsequent compaction evidence to the applicable
    /// segment prefix while keeping Q1 occurrence identity immutable.
    SegmentPrefixUpdate {
        seq: u64,
        timestamp_ms: u64,
        reason: String,
        pinned_prefix: Vec<Value>,
    },
    /// Explicit durable continuation of an unfinished (nonterminal) user
    /// request during same-request crash recovery.
    TurnContinuation {
        seq: u64,
        timestamp_ms: u64,
        active_goal: String,
    },
    /// Explicit host-owned durable record establishing the authoritative active
    /// user-turn occurrence independently of replaceable context projections
    /// (used when branching a session whose active request was truncated or
    /// folded out of its visible tail).
    ActiveUserTurn {
        seq: u64,
        timestamp_ms: u64,
        message: Value,
    },
    Message {
        seq: u64,
        timestamp_ms: u64,
        message: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origin: Option<MessageOrigin>,
    },
    Compaction {
        seq: u64,
        timestamp_ms: u64,
        compactor: String,
        messages: Vec<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        origins: Option<Vec<MessageOrigin>>,
    },
    SettlementUnknown {
        seq: u64,
        timestamp_ms: u64,
        source: String,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tool_name: Option<String>,
    },
    SkillState {
        seq: u64,
        timestamp_ms: u64,
        skill: PersistedSkill,
    },
    ToolCallDispatched {
        seq: u64,
        timestamp_ms: u64,
        tool_call_id: String,
        tool_name: String,
    },
    ToolCallCompleted {
        seq: u64,
        timestamp_ms: u64,
        tool_call_id: String,
        tool_name: String,
    },
    ToolCallRecovered {
        seq: u64,
        timestamp_ms: u64,
        tool_call_id: String,
        tool_name: String,
    },
    TaskPlanCommitted {
        seq: u64,
        timestamp_ms: u64,
        contract_hash: String,
        tool_call_id: String,
        items: Vec<crate::task_plan::Item>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply: Option<Value>,
    },
    PlanRevisionCommitted {
        seq: u64,
        timestamp_ms: u64,
        tool_call_id: String,
        artifact: String,
        sha256: String,
        submit_for_review: bool,
        reply: Value,
    },
    PlanReviewDecided {
        seq: u64,
        timestamp_ms: u64,
        rev: u64,
        sha256: String,
        decision: crate::planning::Decision,
        feedback: Option<String>,
    },
    TaskChanged {
        seq: u64,
        timestamp_ms: u64,
        change: crate::managed_tasks::TaskChange,
    },
    ManagedChanged {
        seq: u64,
        timestamp_ms: u64,
        change: ManagedEvent,
    },
    ManagedChildStarted {
        seq: u64,
        timestamp_ms: u64,
        identity: AttemptAdmitted,
    },
    ManagedBaseline {
        seq: u64,
        timestamp_ms: u64,
        baseline: ManagedBaseline,
    },
    ManagedRunSettled {
        seq: u64,
        timestamp_ms: u64,
        final_record: ManagedRunSettled,
    },
    GoalContinued {
        seq: u64,
        timestamp_ms: u64,
        attempt: u64,
        ordinal: u8,
        reason: GoalGap,
        gap: String,
    },
    WorkspaceAnchor {
        seq: u64,
        timestamp_ms: u64,
        tree_sha: String,
        head_tracked: Vec<String>,
        index_tracked: Vec<String>,
    },
}

impl SessionRecord {
    pub(crate) fn seq(&self) -> Option<u64> {
        match self {
            SessionRecord::SessionHeader { .. } => None,
            SessionRecord::PinnedPrefix { seq, .. }
            | SessionRecord::SegmentPrefixUpdate { seq, .. }
            | SessionRecord::TurnContinuation { seq, .. }
            | SessionRecord::ActiveUserTurn { seq, .. }
            | SessionRecord::Message { seq, .. }
            | SessionRecord::Compaction { seq, .. }
            | SessionRecord::SettlementUnknown { seq, .. }
            | SessionRecord::SkillState { seq, .. }
            | SessionRecord::ToolCallDispatched { seq, .. }
            | SessionRecord::ToolCallCompleted { seq, .. }
            | SessionRecord::ToolCallRecovered { seq, .. }
            | SessionRecord::TaskPlanCommitted { seq, .. }
            | SessionRecord::PlanRevisionCommitted { seq, .. }
            | SessionRecord::PlanReviewDecided { seq, .. }
            | SessionRecord::TaskChanged { seq, .. }
            | SessionRecord::ManagedChanged { seq, .. }
            | SessionRecord::ManagedChildStarted { seq, .. }
            | SessionRecord::ManagedBaseline { seq, .. }
            | SessionRecord::ManagedRunSettled { seq, .. }
            | SessionRecord::GoalContinued { seq, .. }
            | SessionRecord::WorkspaceAnchor { seq, .. } => Some(*seq),
        }
    }
}

/// Persisted cache-epoch digest stored in the per-session `.cache-epoch.json` sidecar
/// for cross-resume epoch continuity without altering durable transcript JSONL bytes (PC-3 C4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistedCacheEpoch {
    pub epoch_id: String,
    pub stable_region_sha256: String,
}

fn cache_epoch_sidecar_path(dir: &Path, session_id: &str) -> PathBuf {
    dir.join(format!("{session_id}.cache-epoch.json"))
}

// Each prepared record has its own content-addressed metadata sidecar file
// (backed by durable session-log `seq` ranges rather than inline whole-history
// blobs). A torn or orphaned prepare cannot poison an earlier committed head;
// replay only opens references under a per-record byte cap, a record-count
// chain budget, and an explicit cumulative byte guard.
const SUMMARY_RECORD_BYTES: usize = crate::compactor::MAX_SUMMARY_RECORD_BYTES;
const MAX_SUMMARY_CHAIN_RECORDS: usize = crate::compactor::MAX_MESSAGES;
// Cumulative memory guard across all loaded sidecars in one chain. Matches the
// previous 64 MiB chain byte ceiling: accommodates >2,000 typical metadata
// sidecars (<=32 KiB) or 32 max-size 2 MiB sidecars while preventing a corrupt
// sidecar directory from driving load memory to MAX_MESSAGES * 2 MiB (~8 GiB).
const MAX_SUMMARY_CHAIN_BYTES: usize = 64 * 1024 * 1024;

fn summary_v2_record_path(dir: &Path, session_id: &str, head: &str) -> PathBuf {
    dir.join(format!("{session_id}.projection-v2.{head}.json"))
}

fn load_summary_v2_chain(dir: &Path, session_id: &str, head: &str) -> std::io::Result<Vec<Value>> {
    load_summary_v2_chain_with_limits(
        dir,
        session_id,
        head,
        None,
        MAX_SUMMARY_CHAIN_RECORDS,
        MAX_SUMMARY_CHAIN_BYTES,
    )
}

fn load_summary_v2_chain_with_limits(
    dir: &Path,
    session_id: &str,
    head: &str,
    reserved_head: Option<&str>,
    max_records: usize,
    mut remaining_bytes: usize,
) -> std::io::Result<Vec<Value>> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid v2 evidence chain");
    let mut next = Some(head.to_owned());
    let mut seen = HashSet::new();
    if let Some(reserved) = reserved_head {
        seen.insert(reserved.to_owned());
    }
    let mut records = Vec::new();
    while let Some(id) = next {
        if !is_valid_sha256_hex(&id)
            || !seen.insert(id.clone())
            || records.len() >= max_records
        {
            return Err(invalid());
        }
        let read_cap = remaining_bytes.min(SUMMARY_RECORD_BYTES);
        let mut bytes = Vec::new();
        File::open(summary_v2_record_path(dir, session_id, &id))?
            .take(read_cap as u64 + 1)
            .read_to_end(&mut bytes)?;
        remaining_bytes = remaining_bytes
            .checked_sub(bytes.len())
            .filter(|_| bytes.len() <= read_cap)
            .ok_or_else(invalid)?;
        let raw_str = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
        validate_no_duplicate_json_keys(raw_str).map_err(|_| invalid())?;
        let record: Value = serde_json::from_str(raw_str)?;
        if record["evidence_sha256"] != id { return Err(invalid()); }
        next = match record.get("previous_evidence_sha256") {
            Some(Value::Null) => None,
            Some(Value::String(prev)) => Some(prev.to_owned()),
            _ => return Err(invalid()),
        };
        records.push(record);
    }
    records.reverse();
    Ok(records)
}

fn serialize_session_record_line(record: &SessionRecord) -> Result<Vec<u8>, SessionError> {
    let max_line = crate::compactor::MAX_LOG_LINE_BYTES;
    let max_json = max_line.saturating_sub(1);
    let mut bytes = crate::compactor::bounded_json(record, max_json).map_err(|_| {
        SessionError::Config(format!(
            "session record exceeds maximum log line size ({max_line} bytes)"
        ))
    })?;
    bytes.push(b'\n');
    debug_assert!(bytes.len() <= max_line);
    Ok(bytes)
}

fn is_torn_prepared_sidecar(existing: &[u8], expected: &[u8]) -> bool {
    if existing == expected || existing.len() > expected.len() {
        return false;
    }
    let trimmed_nul_len = existing
        .iter()
        .rposition(|&b| b != 0)
        .map_or(0, |idx| idx + 1);
    let trimmed = &existing[..trimmed_nul_len];
    if trimmed.len() < expected.len() && expected.starts_with(trimmed) {
        return true;
    }
    existing.starts_with(b"{")
        && matches!(serde_json::from_slice::<Value>(existing), Err(err) if err.is_eof())
}

fn quarantine_torn_summary_sidecar(
    dir: &Path,
    session_id: &str,
    head: &str,
    path: &Path,
) -> Result<PathBuf, SessionError> {
    for n in 1u32..=1024 {
        let orphan = dir.join(format!("{session_id}.projection-v2.{head}.json.orphan-{n}"));
        match fs::symlink_metadata(&orphan) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match rename_with_windows_retry(path, &orphan) {
                    Ok(()) => {
                        sync_parent_dir(&orphan);
                        return Ok(orphan);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(SessionError::Io(e)),
                }
            }
            Err(e) => return Err(SessionError::Io(e)),
        }
    }
    Err(SessionError::Config(
        "too many quarantined torn prepared projection sidecars for head".into(),
    ))
}

fn write_summary_v2_record_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    sync_parent_dir(path);
    Ok(())
}

fn summary_record_log_range(record: &Value) -> Option<crate::compactor::SessionLogRangeRef> {
    serde_json::from_value(record.get("session_log_range")?.clone()).ok()
}

fn active_sources_from_log_range(
    range: &crate::compactor::SessionLogRangeRef,
) -> Vec<ActiveMessageSource> {
    let mut out = Vec::new();
    if let Some(slice) = &range.base_compaction {
        for index in slice.start_index..slice.end_index {
            out.push(ActiveMessageSource::CompactionSlot {
                seq: slice.seq,
                index,
            });
        }
    }
    for &seq in &range.message_seqs {
        out.push(ActiveMessageSource::LogRecord(seq));
    }
    out
}

fn summary_record_input_tail_origins(record: &Value) -> Option<Vec<MessageOrigin>> {
    let origins: Vec<MessageOrigin> =
        serde_json::from_value(record["boundary_evidence"]["occurrence_origins"].clone()).ok()?;
    let pinned = usize::try_from(record["pinned_len"].as_u64()?).ok()?;
    Some(origins.get(pinned..)?.to_vec())
}

fn summary_record_session_seq(record: &Value) -> Option<u64> {
    record["boundary_evidence"]["session_seq"].as_u64()
}

fn load_cache_epoch_sidecar(dir: &Path, session_id: &str) -> Option<PersistedCacheEpoch> {
    let bytes = fs::read(cache_epoch_sidecar_path(dir, session_id)).ok()?;
    let parsed: PersistedCacheEpoch = serde_json::from_slice(&bytes).ok()?;
    if is_valid_sha256_hex(&parsed.epoch_id) && is_valid_sha256_hex(&parsed.stable_region_sha256) {
        Some(parsed)
    } else {
        None
    }
}

/// Derive the provider-safe prompt-cache affinity scope for a persistent session:
/// `sha256_hex(session_id)` (64 lowercase hex chars; raw session ID never leaves the host, PC-3 C5/D5).
pub fn derive_session_affinity_scope(session_id: &str) -> String {
    crate::types::sha256_hex(session_id.as_bytes())
}

/// Derive the provider-safe prompt-cache affinity scope for an ephemeral run:
/// `sha256_hex(ephemeral_nonce)` (nonce generated once per run; journaled only as its hash, PC-3 C5).
pub fn derive_ephemeral_affinity_scope(ephemeral_nonce: &str) -> String {
    crate::types::sha256_hex(ephemeral_nonce.as_bytes())
}

/// Derive an isolated, deterministic prompt-cache affinity scope for a child or auxiliary run:
/// `sha256_hex("vb-agent-child-scope/1\0" || parent_scope || "\0" || child_identity)`.
/// Never equal to `parent_scope`; side branches never write the root prefix (PC-3 C5 / A6).
pub fn derive_child_affinity_scope(parent_scope: &str, child_identity: &str) -> String {
    let mut material = String::with_capacity(24 + parent_scope.len() + child_identity.len());
    material.push_str("vb-agent-child-scope/1\0");
    material.push_str(parent_scope);
    material.push('\0');
    material.push_str(child_identity);
    crate::types::sha256_hex(material.as_bytes())
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceAnchor {
    pub tree_sha: String,
    pub head_tracked: Vec<String>,
    pub index_tracked: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementObligation {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub source: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TornTailRepair {
    pub session_id: String,
    pub source_path: PathBuf,
    pub sidecar_path: PathBuf,
    pub byte_start: u64,
    pub byte_end: u64,
    pub byte_len: usize,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairedToolCall {
    pub tool_call_id: String,
    pub tool_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SealedSummaryRecord {
    pub summary_id: String,
    pub evidence_sha256: String,
    pub message_sha256: String,
    pub range_digest: String,
    pub start_occurrence: usize,
    pub end_occurrence: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ActiveMessageSource {
    LogRecord(u64),
    SealedSummary,
    CompactionSlot { seq: u64, index: usize },
    SyntheticRepair,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommittedSummaryV2State {
    pub descriptor: crate::compactor::CompactorDescriptor,
    pub evidence_sha256: String,
    pub session_id: String,
    pub session_seq: u64,
    pub parent_message_count: usize,
    pub parent_request_digest: String,
    pub attempt: u64,
    pub pinned_len: usize,
    pub sealed_summaries: Vec<SealedSummaryRecord>,
    pub summarized_tool_call_ids: Vec<String>,
    pub committed_tail_messages: Vec<Value>,
    pub committed_tail_origins: Vec<MessageOrigin>,
    pub input_tail_sha256: String,
    pub session_log_range: crate::compactor::SessionLogRangeRef,
}

#[derive(Debug, Clone)]
pub struct ReconstructedSession {
    pub session_id: String,
    pub workspace_root: String,
    pub provenance_version: Option<u32>,
    pub pinned_prefix: Option<PersistedPinnedPrefix>,
    pub effective_pinned_prefix: Option<Vec<Value>>,
    pub messages: Vec<Value>,
    pub message_origins: Vec<MessageOrigin>,
    /// Authoritative latest genuine `UserTurn` occurrence durably committed in
    /// the tail (Q2/Q3/...), tracked across the append-only session log so
    /// replaceable projections (e.g. `TruncatePrefix`) cannot erase the active
    /// request identity or cause silent fallback to Q1. `None` when still on Q1.
    pub active_user_turn: Option<Value>,
    pub settlement_obligations: Vec<SettlementObligation>,
    pub skills: Vec<PersistedSkill>,
    pub torn_tail_repair: Option<TornTailRepair>,
    pub repaired_tool_calls: Vec<RepairedToolCall>,
    pub dropped_orphan_tool_results: usize,
    pub consumed_tool_call_ids: Vec<String>,
    pub workspace_anchor: Option<WorkspaceAnchor>,
    pub(crate) task_plan: Option<crate::task_plan::Snapshot>,
    pub last_cache_epoch: Option<PersistedCacheEpoch>,
    pub(crate) committed_summary_v2: Option<CommittedSummaryV2State>,
}

impl ReconstructedSession {
    pub fn has_settlement_unknown(&self) -> bool {
        !self.settlement_obligations.is_empty()
    }

    /// Authoritative active request goal text: the latest genuine tail `UserTurn`
    /// if one was ever durably committed (even if later truncated from the
    /// replaceable projection), otherwise the initial pinned Q1 goal.
    pub fn active_request_goal(&self) -> Option<&str> {
        if let Some(ref active) = self.active_user_turn {
            if let Some(text) = active.get("content").and_then(Value::as_str) {
                return Some(text);
            }
        }
        self.pinned_prefix.as_ref().map(|p| p.goal.as_str())
    }

    /// True iff the durable tail currently ends at a host-confirmed terminal
    /// assistant boundary (ignoring trailing `role == "system"` barriers).
    pub fn ends_at_terminal_boundary(&self) -> bool {
        crate::compactor::history_ends_at_terminal_boundary(
            &self.messages,
            &self.message_origins,
        )
    }
}

#[derive(Debug, Clone)]
struct PendingTornTail {
    byte_start: u64,
    byte_end: u64,
    discarded: Vec<u8>,
    sha256: String,
    sidecar: Option<TornTailRepair>,
}

#[derive(Debug, Default, Clone)]
struct PendingRecoveryPlan {
    torn_tail: Option<PendingTornTail>,
    needs_trailing_newline: bool,
    tail_synthetics_to_persist: Vec<Value>,
    withheld_recoveries_to_persist: Vec<RepairedToolCall>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionWriteFault {
    None,
    /// Fail the next single append_record I/O operation (simulates transient I/O error).
    FailNextOnce,
    /// Fail only the checklist commit, after its dispatch witness succeeded.
    FailNextChecklistCommit,
    /// Test fault at the plan settlement barrier, not the preceding witness writes.
    FailNextPlanCommit,
    /// Test fault at the compaction commit boundary, after v2 evidence prepare succeeded.
    FailNextCompactionCommit,
    /// Fail every append_record I/O operation from now on.
    FailAlways,
    /// Allow `n` append_record I/O operations to succeed, then fail permanently
    /// like `FailAlways` (used to test post-prepare dispatch/completion faults
    /// without bypassing pre-dispatch Q2 / continuation durability).
    FailAfterWrites(usize),
}

pub struct SessionStore {
    schema_version: u32,
    provenance_version: Option<u32>,
    pub(crate) planning: crate::planning::PlanState,
    pub(crate) tasks: crate::managed_tasks::TaskLedger,
    pub(crate) managed: ChildEvidence,
    session_id: String,
    workspace_root: String,
    session_dir: PathBuf,
    jsonl_path: PathBuf,
    lock_path: PathBuf,
    file: File,
    _lock_file: File,
    next_seq: u64,
    active_messages: Vec<Value>,
    active_origins: Vec<MessageOrigin>,
    active_message_sources: Vec<ActiveMessageSource>,
    pinned_prefix: Option<PersistedPinnedPrefix>,
    effective_pinned_prefix: Option<Vec<Value>>,
    pinned_prefix_seq: Option<u64>,
    resumed: Option<ReconstructedSession>,
    pending_recovery: PendingRecoveryPlan,
    write_fault: SessionWriteFault,
    broken: Option<String>,
}

fn is_windows_reserved_device_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn validate_session_id(raw: &str) -> Result<&str, SessionError> {
    if raw.is_empty()
        || raw.len() > 128
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        || is_windows_reserved_device_name(raw)
    {
        return Err(SessionError::InvalidId(raw.to_string()));
    }
    Ok(raw)
}

pub fn generate_session_id() -> String {
    let pid = std::process::id();
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seq = SESSION_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "sess-{}-{:09}-p{}-{}",
        dur.as_secs(),
        dur.subsec_nanos(),
        pid,
        seq
    )
}

pub fn default_session_dir() -> Result<PathBuf, SessionError> {
    default_session_dir_with(|k| std::env::var_os(k))
}

pub fn default_session_dir_with<F: Fn(&str) -> Option<OsString>>(
    env: F,
) -> Result<PathBuf, SessionError> {
    let non_empty = |key: &str| {
        env(key)
            .filter(|v| !v.is_empty() && !v.to_string_lossy().trim().is_empty())
            .map(PathBuf::from)
    };
    #[cfg(windows)]
    {
        if let Some(local) = non_empty("LOCALAPPDATA") {
            return Ok(local.join("vb-agent").join("sessions"));
        }
        if let Some(profile) = non_empty("USERPROFILE") {
            return Ok(profile
                .join("AppData")
                .join("Local")
                .join("vb-agent")
                .join("sessions"));
        }
        Err(SessionError::Config(
            "cannot resolve default session directory: LOCALAPPDATA and USERPROFILE are unset"
                .into(),
        ))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = non_empty("XDG_DATA_HOME") {
            return Ok(xdg.join("vb-agent").join("sessions"));
        }
        if let Some(home) = non_empty("HOME") {
            return Ok(home
                .join(".local")
                .join("share")
                .join("vb-agent")
                .join("sessions"));
        }
        Err(SessionError::Config(
            "cannot resolve default session directory: XDG_DATA_HOME and HOME are unset".into(),
        ))
    }
}

fn strip_windows_verbatim(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        s.into_owned()
    }
}

pub fn canonical_workspace_root(path: &Path) -> Result<String, SessionError> {
    let canon = fs::canonicalize(path)?;
    Ok(strip_windows_verbatim(&canon))
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_path_with_existing_ancestor(path: &Path) -> Result<PathBuf, SessionError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let norm = normalize_lexical(&abs);
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = norm.as_path();
    loop {
        if cur.exists() || fs::symlink_metadata(cur).is_ok() {
            let mut resolved = fs::canonicalize(cur)?;
            for part in tail.into_iter().rev() {
                resolved.push(part);
            }
            return Ok(resolved);
        }
        match (cur.parent(), cur.file_name()) {
            (Some(parent), Some(name)) => {
                tail.push(name.to_os_string());
                cur = parent;
            }
            _ => return Ok(norm),
        }
    }
}

/// Finding 7: reject any session root that resolves at or below the target
/// worktree so Git snapshots and restores can never capture or mutate session
/// files as candidate artifacts.
pub fn reject_session_dir_inside_worktree(
    session_dir: &Path,
    worktree: &Path,
) -> Result<(), SessionError> {
    let wt = fs::canonicalize(worktree)?;
    let resolved_dir = resolve_path_with_existing_ancestor(session_dir)?;
    let wt_str = strip_windows_verbatim(&wt);
    let dir_str = strip_windows_verbatim(&resolved_dir);
    let inside = if cfg!(windows) {
        let wt_l = wt_str.to_ascii_lowercase();
        let dir_l = dir_str.to_ascii_lowercase();
        let wt_trim = wt_l.trim_end_matches(['\\', '/']);
        let dir_trim = dir_l.trim_end_matches(['\\', '/']);
        dir_trim == wt_trim
            || dir_trim
                .strip_prefix(wt_trim)
                .is_some_and(|rest| rest.starts_with('\\') || rest.starts_with('/'))
    } else {
        Path::new(&dir_str).starts_with(Path::new(&wt_str))
    };
    if inside {
        return Err(SessionError::Config(format!(
            "session directory {} must be outside worktree {}",
            session_dir.display(),
            worktree.display()
        )));
    }
    Ok(())
}

fn ensure_session_dir(dir: &Path) -> Result<(), SessionError> {
    if dir.exists() {
        let meta = fs::metadata(dir)?;
        if !meta.is_dir() {
            return Err(SessionError::Config(format!(
                "session directory {} is not a directory",
                dir.display()
            )));
        }
        return Ok(());
    }
    fs::create_dir_all(dir)?;
    Ok(())
}

fn acquire_session_lock(dir: &Path, session_id: &str) -> Result<(PathBuf, File), SessionError> {
    ensure_session_dir(dir)?;
    let lock_path = dir.join(format!("{session_id}.lock"));
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    match lock_file.try_lock() {
        Ok(()) => Ok((lock_path, lock_file)),
        Err(fs::TryLockError::WouldBlock) => Err(SessionError::Locked {
            session_id: session_id.to_string(),
            lock_path,
        }),
        Err(fs::TryLockError::Error(e)) => Err(SessionError::Io(e)),
    }
}

fn rename_with_windows_retry(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut last_err = None;
    for attempt in 0..8 {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(e) => {
                let transient = cfg!(windows)
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::WouldBlock
                    );
                if !transient || attempt + 1 >= 8 {
                    return Err(e);
                }
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(5 * (attempt as u64 + 1)));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("rename failed")))
}

fn sync_parent_dir(path: &Path) {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn preserve_torn_tail_sidecar(
    dir: &Path,
    session_id: &str,
    source_path: &Path,
    byte_start: u64,
    byte_end: u64,
    discarded: &[u8],
) -> Result<TornTailRepair, SessionError> {
    let digest = sha256_hex(discarded);
    let discarded_hex = hex_encode(discarded);
    let sha_short = &digest[..12.min(digest.len())];
    let base_path = dir.join(format!(
        "{session_id}.torn-{byte_start}-{byte_end}-{sha_short}.json"
    ));
    // Retry-idempotency: if a prior interrupted recovery already synced the exact
    // same sidecar payload before truncating the log, reuse it instead of duplicating.
    if base_path.is_file() {
        if let Ok(existing_raw) = fs::read_to_string(&base_path) {
            if let Ok(v) = serde_json::from_str::<Value>(&existing_raw) {
                if v.get("sha256").and_then(Value::as_str) == Some(digest.as_str())
                    && v.get("byte_start").and_then(Value::as_u64) == Some(byte_start)
                    && v.get("byte_end").and_then(Value::as_u64) == Some(byte_end)
                    && v.get("discarded_hex").and_then(Value::as_str)
                        == Some(discarded_hex.as_str())
                {
                    return Ok(TornTailRepair {
                        session_id: session_id.to_string(),
                        source_path: source_path.to_path_buf(),
                        sidecar_path: base_path,
                        byte_start,
                        byte_end,
                        byte_len: discarded.len(),
                        sha256: digest,
                    });
                }
            }
        }
    }
    let mut sidecar_path = base_path;
    let mut attempt = 0u32;
    let mut file = loop {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&sidecar_path)
        {
            Ok(f) => break f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 64 => {
                attempt += 1;
                sidecar_path = dir.join(format!(
                    "{session_id}.torn-{byte_start}-{byte_end}-{sha_short}-{attempt}.json"
                ));
            }
            Err(e) => return Err(SessionError::Io(e)),
        }
    };
    let payload = json!({
        "schema_version": SESSION_SCHEMA_VERSION,
        "session_id": session_id,
        "source_path": strip_windows_verbatim(source_path),
        "byte_start": byte_start,
        "byte_end": byte_end,
        "byte_len": discarded.len(),
        "sha256": digest,
        "discarded_hex": discarded_hex,
        "repaired_at_ms": now_ms(),
    });
    let bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))?;
    file.write_all(&bytes)?;
    file.flush()?;
    file.sync_all()?;
    sync_parent_dir(&sidecar_path);
    Ok(TornTailRepair {
        session_id: session_id.to_string(),
        source_path: source_path.to_path_buf(),
        sidecar_path,
        byte_start,
        byte_end,
        byte_len: discarded.len(),
        sha256: digest,
    })
}

struct NoDupKeys;

impl<'de> DeserializeSeed<'de> for NoDupKeys {
    type Value = ();

    fn deserialize<D: serde::de::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(NoDupKeysVisitor)
    }
}

struct NoDupKeysVisitor;

impl<'de> serde::de::Visitor<'de> for NoDupKeysVisitor {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("valid JSON without duplicate object keys")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(NoDupKeys)?.is_some() {}
        Ok(())
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut seen = HashSet::<String>::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom(format!(
                    "duplicate JSON object key {:?}",
                    key
                )));
            }
            map.next_value_seed(NoDupKeys)?;
        }
        Ok(())
    }
}

pub(crate) fn validate_no_duplicate_json_keys(s: &str) -> Result<(), serde_json::Error> {
    let mut de = serde_json::Deserializer::from_str(s);
    NoDupKeys.deserialize(&mut de)?;
    de.end()?;
    Ok(())
}

fn is_valid_json_truncation_prefix(prefix: &[u8]) -> bool {
    if prefix.first() != Some(&b'{') {
        return false;
    }
    let Ok(s) = std::str::from_utf8(prefix) else {
        return false;
    };
    match validate_no_duplicate_json_keys(s) {
        Err(e) => e.is_eof(),
        Ok(()) => false,
    }
}

fn validate_content_envelope(content: &Value) -> Result<(), String> {
    match content {
        Value::String(_) | Value::Null => Ok(()),
        Value::Array(parts) => {
            for part in parts {
                let obj = part
                    .as_object()
                    .ok_or_else(|| "content array contains non-object part".to_string())?;
                if let Some(kind) = obj.get("type") {
                    if kind.as_str() != Some("text") {
                        return Err("content array contains unsupported part type".into());
                    }
                }
                if obj.get("text").and_then(Value::as_str).is_none() {
                    return Err("content array contains non-text part".into());
                }
            }
            Ok(())
        }
        _ => Err("content has unsupported shape".into()),
    }
}

pub(crate) fn validate_session_message_shape(message: &Value) -> Result<(), String> {
    let obj = message
        .as_object()
        .ok_or_else(|| "session message must be a JSON object".to_string())?;
    let role = obj
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| "session message missing string role".to_string())?;
    if !matches!(role, "system" | "user" | "assistant" | "tool") {
        return Err(format!("session message has unsupported role {:?}", role));
    }
    if let Some(content) = obj.get("content") {
        validate_content_envelope(content)?;
    }
    match role {
        "tool" => {
            let id = obj
                .get("tool_call_id")
                .and_then(Value::as_str)
                .filter(|id| !id.trim().is_empty())
                .ok_or_else(|| "tool message missing non-empty string tool_call_id".to_string())?;
            let _ = id;
        }
        "assistant" => {
            if let Some(tc_val) = obj.get("tool_calls") {
                let calls = tc_val
                    .as_array()
                    .ok_or_else(|| "assistant message tool_calls must be an array".to_string())?;
                for call in calls {
                    let id = call
                        .get("id")
                        .and_then(Value::as_str)
                        .filter(|id| !id.trim().is_empty())
                        .ok_or_else(|| {
                            "assistant tool_call missing non-empty string id".to_string()
                        })?;
                    if let Some(kind) = call.get("type") {
                        if kind.as_str() != Some("function") {
                            return Err(format!("assistant tool_call {id} has unsupported type"));
                        }
                    }
                    let function =
                        call.get("function")
                            .and_then(Value::as_object)
                            .ok_or_else(|| {
                                format!("assistant tool_call {id} missing function object")
                            })?;
                    let _name = function
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|n| !n.trim().is_empty())
                        .ok_or_else(|| format!("assistant tool_call {id} missing function name"))?;
                    let args_str = function
                        .get("arguments")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            format!("assistant tool_call {id} missing string arguments")
                        })?;
                    if serde_json::from_str::<Value>(args_str)
                        .map(|v| !v.is_object())
                        .unwrap_or(true)
                    {
                        return Err(format!(
                            "assistant tool_call {id} arguments must be a JSON object"
                        ));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Active-user-turn records are authoritative request identities: their content
/// must be a present, nonblank string on both write and replay. The generic
/// message validator permits null/array content envelopes, which would silently
/// regress the active request to the initial goal.
fn validate_active_user_turn_content(message: &Value) -> Result<(), String> {
    match message.get("content").and_then(Value::as_str) {
        Some(text) if !text.trim().is_empty() => Ok(()),
        Some(_) => Err("active_user_turn requires non-empty content".to_string()),
        None => Err("active_user_turn requires string content".to_string()),
    }
}

struct LineSegment<'a> {
    line_no: usize,
    byte_start: usize,
    byte_end: usize,
    bytes: &'a [u8],
    has_newline: bool,
}

fn split_line_segments(raw: &[u8]) -> Vec<LineSegment<'_>> {
    let mut segments = Vec::new();
    let mut pos = 0usize;
    let mut line_no = 1usize;
    while pos < raw.len() {
        let start = pos;
        match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel_nl) => {
                let nl_pos = pos + rel_nl;
                let mut content_end = nl_pos;
                if content_end > start && raw[content_end - 1] == b'\r' {
                    content_end -= 1;
                }
                segments.push(LineSegment {
                    line_no,
                    byte_start: start,
                    byte_end: nl_pos + 1,
                    bytes: &raw[start..content_end],
                    has_newline: true,
                });
                pos = nl_pos + 1;
                line_no += 1;
            }
            None => {
                segments.push(LineSegment {
                    line_no,
                    byte_start: start,
                    byte_end: raw.len(),
                    bytes: &raw[start..],
                    has_newline: false,
                });
                break;
            }
        }
    }
    segments
}

fn synthetic_interrupted_tool_message(tool_call_id: &str) -> Value {
    json!({
        "role": "tool",
        "tool_call_id": tool_call_id,
        "content": format!(
            "[UNTRUSTED tool result {tool_call_id}] error Tool execution was interrupted by previous process exit; external outcome is unknown."
        ),
    })
}

fn extract_tool_calls(msg: &Value) -> Vec<(String, String)> {
    msg.get("tool_calls")
        .and_then(Value::as_array)
        .map(|calls| {
            calls
                .iter()
                .filter_map(|c| {
                    let id = c.get("id").and_then(Value::as_str)?.to_string();
                    let name = c
                        .get("function")
                        .and_then(|f| f.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("unknown")
                        .to_string();
                    Some((id, name))
                })
                .collect()
        })
        .unwrap_or_default()
}

struct ToolRepairOutcome {
    messages: Vec<Value>,
    origins: Vec<MessageOrigin>,
    sources: Vec<ActiveMessageSource>,
    tail_synthetics_to_persist: Vec<Value>,
    repaired_tool_calls: Vec<RepairedToolCall>,
    dropped_orphan_tool_results: usize,
}

fn repair_dangling_tool_calls(
    messages: Vec<Value>,
    origins: Vec<MessageOrigin>,
    sources: Vec<ActiveMessageSource>,
) -> Result<ToolRepairOutcome, SessionError> {
    if messages.len() != origins.len() || messages.len() != sources.len() {
        return Err(SessionError::Corrupt {
            line: 0,
            message: format!(
                "dangling tool repair message provenance length ({}) disagrees with message length ({})",
                origins.len(),
                messages.len()
            ),
        });
    }
    let mut repaired = Vec::with_capacity(messages.len());
    let mut repaired_origins = Vec::with_capacity(origins.len());
    let mut repaired_sources = Vec::with_capacity(sources.len());
    let mut pending: Vec<(String, String)> = Vec::new();
    let mut repaired_tool_calls = Vec::new();
    let mut dropped_orphan_tool_results = 0usize;

    for ((msg, origin), source) in messages
        .into_iter()
        .zip(origins.into_iter())
        .zip(sources.into_iter())
    {
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        if role == "tool" {
            let tool_id = msg
                .get("tool_call_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            if let Some(pos) = pending.iter().position(|(id, _)| id == tool_id) {
                pending.remove(pos);
                repaired.push(msg);
                repaired_origins.push(origin);
                repaired_sources.push(source);
            } else {
                dropped_orphan_tool_results += 1;
            }
            continue;
        }
        if !pending.is_empty() {
            for (id, name) in pending.drain(..) {
                repaired.push(synthetic_interrupted_tool_message(&id));
                repaired_origins.push(MessageOrigin::Tool);
                repaired_sources.push(ActiveMessageSource::SyntheticRepair);
                repaired_tool_calls.push(RepairedToolCall {
                    tool_call_id: id,
                    tool_name: name,
                });
            }
        }
        if role == "assistant" {
            pending = extract_tool_calls(&msg);
        }
        repaired.push(msg);
        repaired_origins.push(origin);
        repaired_sources.push(source);
    }

    let mut tail_synthetics_to_persist = Vec::new();
    if !pending.is_empty() {
        for (id, name) in pending.drain(..) {
            let synthetic = synthetic_interrupted_tool_message(&id);
            repaired.push(synthetic.clone());
            repaired_origins.push(MessageOrigin::Tool);
            repaired_sources.push(ActiveMessageSource::SyntheticRepair);
            tail_synthetics_to_persist.push(synthetic);
            repaired_tool_calls.push(RepairedToolCall {
                tool_call_id: id,
                tool_name: name,
            });
        }
    }

    Ok(ToolRepairOutcome {
        messages: repaired,
        origins: repaired_origins,
        sources: repaired_sources,
        tail_synthetics_to_persist,
        repaired_tool_calls,
        dropped_orphan_tool_results,
    })
}

fn validate_task_record_kind(schema: u32, record: &SessionRecord) -> Result<(), &'static str> {
    match record {
        SessionRecord::ManagedChanged { .. } => {
            return if schema == TASK_MANAGER_SCHEMA_VERSION {
                Ok(())
            } else {
                Err("managed changes require a task manager session")
            }
        }
        SessionRecord::ManagedChildStarted { .. }
        | SessionRecord::ManagedBaseline { .. }
        | SessionRecord::ManagedRunSettled { .. }
        | SessionRecord::GoalContinued { .. } => {
            return if schema == MANAGED_CHILD_SCHEMA_VERSION {
                Ok(())
            } else {
                Err("managed evidence requires a child session")
            };
        }
        _ => {}
    }
    match (schema == TASK_MANAGER_SCHEMA_VERSION, record) {
        (true, SessionRecord::TaskChanged { .. }) => Ok(()),
        (
            true,
            SessionRecord::Compaction {
                messages,
                compactor,
                ..
            },
        ) if messages.is_empty() && !compactor.is_empty() && compactor.len() <= 64 => Ok(()),
        (true, _) => Err("record kind not admitted in a task manager session"),
        (false, SessionRecord::TaskChanged { .. }) => {
            Err("task change requires a task manager session")
        }
        (false, _) => Ok(()),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LaneDesignation {
    workspace: String,
    directory: PathBuf,
    manager_id: String,
}

fn lock_task_lane(workspace: &str) -> Result<(File, Option<LaneDesignation>), SessionError> {
    use std::io::Read;
    let worktree = Path::new(workspace);
    let side = crate::journal::side_dir_for_worktree(worktree)?;
    reject_session_dir_inside_worktree(&side, worktree)?;
    let (_, mut file) = acquire_session_lock(&side, "managed-worktree-lane")?;
    let mut bytes = Vec::new();
    (&mut file).take(16_385).read_to_end(&mut bytes)?;
    let designated: Option<LaneDesignation> = if bytes.is_empty() {
        None
    } else {
        let invalid =
            || SessionError::Config("RECONCILE_REQUIRED: invalid lane designation".into());
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
        if bytes.len() > 16_384
            || !text.ends_with('\n')
            || validate_no_duplicate_json_keys(text).is_err()
        {
            return Err(invalid());
        }
        let record: LaneDesignation = serde_json::from_str(text).map_err(|_| invalid())?;
        if record.workspace != workspace
            || !record.directory.is_absolute()
            || validate_session_id(&record.manager_id).is_err()
        {
            return Err(invalid());
        }
        Some(record)
    };
    Ok((file, designated))
}

fn has_legacy_manager(dir: &Path, workspace: &str) -> Result<bool, SessionError> {
    use std::io::Read;
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("jsonl") {
            continue;
        }
        if !entry.file_type()?.is_file() {
            return Err(SessionError::Config(
                "cannot identify legacy manager: non-regular session entry".into(),
            ));
        }
        // A valid session header is small. Do not load transcripts while holding the lane lock.
        let mut header = Vec::new();
        BufReader::new(File::open(&path)?.take(64 * 1024)).read_until(b'\n', &mut header)?;
        if matches!(serde_json::from_slice::<SessionRecord>(&header),
            Ok(SessionRecord::SessionHeader { schema_version: TASK_MANAGER_SCHEMA_VERSION, workspace_root, .. })
                if workspace_root == workspace)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn screen_task_data<T: Serialize>(
    record: &T,
    nested_json: Option<&str>,
    secret_envs: &[String],
) -> Result<(), SessionError> {
    let data = serde_json::to_string(record)
        .map_err(|_| SessionError::Config("invalid task metadata".into()))?;
    if crate::policy::contains_credential(&data, secret_envs)
        || nested_json.is_some_and(|text| crate::policy::contains_credential(text, secret_envs))
    {
        return Err(SessionError::Config(
            "task metadata contains a configured credential".into(),
        ));
    }
    Ok(())
}

impl SessionStore {
    pub fn create_task_manager(dir: &Path, workspace_root: &Path) -> Result<Self, SessionError> {
        Self::designate_task_manager(dir, workspace_root, None)
    }

    /// Serialize designation across directories. The existing OS lock file stores
    /// only the immutable pointer; all task state stays in the session JSONL.
    pub fn designate_task_manager(
        dir: &Path,
        workspace_root: &Path,
        existing: Option<&str>,
    ) -> Result<Self, SessionError> {
        if !workspace_root.is_dir() {
            return Err(SessionError::Config(
                "task manager requires a workspace directory".into(),
            ));
        }
        reject_session_dir_inside_worktree(dir, workspace_root)?;
        let workspace = canonical_workspace_root(workspace_root)?;
        let (mut lane, binding) = lock_task_lane(&workspace)?;
        if let Some(binding) = binding {
            if dir.canonicalize().ok().as_ref() != Some(&binding.directory)
                || existing.is_some_and(|id| id != binding.manager_id)
            {
                return Err(SessionError::Config(
                    "lane already has a designated manager".into(),
                ));
            }
            let store = Self::open_for_resume(dir, &binding.manager_id, workspace_root)?;
            store.require_task_manager()?;
            return Ok(store);
        }
        let store = match existing {
            Some(id) => Self::open_for_resume(dir, id, workspace_root)?,
            None if has_legacy_manager(dir, &workspace)? => {
                return Err(SessionError::Config(
                    "existing v4 task manager in this directory; use task init --manager <id>"
                        .into(),
                ))
            }
            None => Self::create_version(dir, workspace_root, TASK_MANAGER_SCHEMA_VERSION, None)?,
        };
        store.require_task_manager()?;
        let mut bytes = serde_json::to_vec(&LaneDesignation {
            workspace,
            directory: dir.canonicalize()?,
            manager_id: store.session_id.clone(),
        })
        .map_err(|e| SessionError::Config(e.to_string()))?;
        if bytes.len() >= 16_384 {
            return Err(SessionError::Config(
                "lane designation exceeds its size limit".into(),
            ));
        }
        bytes.push(b'\n');
        lane.write_all(&bytes)?;
        lane.flush()?;
        lane.sync_data()?;
        Ok(store)
    }

    pub(crate) fn acquire_managed_lane(&self) -> Result<File, SessionError> {
        self.require_task_manager()?;
        let (lane, binding) = lock_task_lane(&self.workspace_root)?;
        let dir = self.session_dir.canonicalize()?;
        if !binding.is_some_and(|b| b.manager_id == self.session_id && b.directory == dir) {
            return Err(SessionError::Config(
                "RECONCILE_REQUIRED: not the designated lane manager".into(),
            ));
        }
        Ok(lane)
    }

    pub(crate) fn create_managed_child(&self, id: &str) -> Result<Self, SessionError> {
        Self::create_version_with_id(
            &self.session_dir,
            id,
            Path::new(&self.workspace_root),
            MANAGED_CHILD_SCHEMA_VERSION,
            None,
        )
    }

    pub(crate) fn open_managed_child(&self, id: &str) -> Result<Self, SessionError> {
        let child = Self::open_for_resume(&self.session_dir, id, Path::new(&self.workspace_root))?;
        if !child.is_managed_child() {
            return Err(SessionError::Config(
                "expected managed child session".into(),
            ));
        }
        Ok(child)
    }

    pub fn create(dir: &Path, workspace_root: &Path) -> Result<Self, SessionError> {
        Self::create_version(dir, workspace_root, SESSION_SCHEMA_VERSION, None)
    }

    /// Create a session that can durably settle checklist writes.
    pub fn create_with_checklist(dir: &Path, workspace_root: &Path) -> Result<Self, SessionError> {
        Self::create_version(dir, workspace_root, CHECKLIST_SCHEMA_VERSION, None)
    }

    pub fn create_planning(dir: &Path, workspace_root: &Path) -> Result<Self, SessionError> {
        Self::create_planning_with_depth(dir, workspace_root, crate::planning::Depth::Normal)
    }

    pub fn create_planning_with_depth(
        dir: &Path,
        workspace_root: &Path,
        depth: crate::planning::Depth,
    ) -> Result<Self, SessionError> {
        // Keep Normal headers byte-compatible with the original v3 reader.
        let depth = (depth != crate::planning::Depth::Normal).then_some(depth);
        Self::create_version(dir, workspace_root, PLANNING_SCHEMA_VERSION, depth)
    }

    fn create_version(
        dir: &Path,
        workspace_root: &Path,
        version: u32,
        planning_depth: Option<crate::planning::Depth>,
    ) -> Result<Self, SessionError> {
        for _ in 0..64 {
            let id = generate_session_id();
            match Self::create_version_with_id(dir, &id, workspace_root, version, planning_depth) {
                Ok(store) => return Ok(store),
                Err(SessionError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    continue
                }
                Err(e) => return Err(e),
            }
        }
        Err(SessionError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique session id",
        )))
    }

    pub fn create_with_id(
        dir: &Path,
        session_id: &str,
        workspace_root: &Path,
    ) -> Result<Self, SessionError> {
        Self::create_version_with_id(
            dir,
            session_id,
            workspace_root,
            SESSION_SCHEMA_VERSION,
            None,
        )
    }

    /// Create an isolated child branch session from an existing parent session (PC-4 C3).
    ///
    /// Reads the parent session without mutating a single byte of the parent's `.jsonl`
    /// or `.cache-epoch.json`, allocates a fresh child session ID (yielding a distinct
    /// hashed affinity scope), copies the parent's workspace anchor, reconstructed
    /// message tail, and skill receipts into the child log, and starts a fresh epoch
    /// lineage (`last_cache_epoch: None`).
    pub fn branch_from(
        dir: &Path,
        parent_session_id: &str,
        expected_workspace_root: &Path,
    ) -> Result<Self, SessionError> {
        let parent = Self::open_for_resume(dir, parent_session_id, expected_workspace_root)?;
        if parent.is_planning() || parent.is_task_manager() || parent.is_managed_child() {
            return Err(SessionError::Config(
                "cannot branch a planning, task-manager, or managed-child session".into(),
            ));
        }
        let parent_schema = parent.schema_version;
        let parent_resumed = parent.resumed().cloned().ok_or_else(|| {
            SessionError::Config("parent session has no reconstructed state to branch".into())
        })?;
        if parent_resumed.committed_summary_v2.is_some() {
            return Err(SessionError::Config("cannot branch a PC-5 evaluation session".into()));
        }
        // Release parent lock immediately; parent files are never written.
        drop(parent);

        let mut child = Self::create_version(dir, expected_workspace_root, parent_schema, None)?;
        if let Some(ref pinned) = parent_resumed.pinned_prefix {
            child.append_pinned_prefix(&pinned.goal, &pinned.pinned_prefix)?;
            if let Some(ref effective) = parent_resumed.effective_pinned_prefix {
                if effective != &pinned.pinned_prefix {
                    child.append_segment_prefix_update("branch_inherited", effective)?;
                }
            }
        }
        if let Some(ref anchor) = parent_resumed.workspace_anchor {
            child.append_workspace_anchor(anchor)?;
        }
        if parent_resumed.messages.len() != parent_resumed.message_origins.len() {
            return Err(SessionError::Corrupt {
                line: 0,
                message: format!(
                    "parent session message provenance length ({}) disagrees with message length ({})",
                    parent_resumed.message_origins.len(),
                    parent_resumed.messages.len()
                ),
            });
        }
        for (idx, (msg, &orig)) in parent_resumed
            .messages
            .iter()
            .zip(parent_resumed.message_origins.iter())
            .enumerate()
        {
            validate_message_origin(msg, orig).map_err(|e| SessionError::Corrupt {
                line: 0,
                message: format!("parent session message[{idx}] origin mismatch: {e}"),
            })?;
        }
        for (msg, origin) in parent_resumed
            .messages
            .iter()
            .zip(parent_resumed.message_origins.iter().copied())
        {
            child.append_message_with_origin(msg.clone(), origin)?;
        }
        // Persist inherited authoritative active-request identity into the child
        // log whenever the visible projected tail does not end its UserTurn
        // lineage at that exact occurrence (e.g., Q2 was truncated out of the
        // tail or Q3 was folded into a stub while older Q2 survived).
        let visible_last_user_turn = parent_resumed
            .messages
            .iter()
            .zip(parent_resumed.message_origins.iter())
            .rev()
            .find_map(|(m, &orig)| (orig == MessageOrigin::UserTurn).then_some(m));
        if let Some(ref active_ut) = parent_resumed.active_user_turn {
            if visible_last_user_turn != Some(active_ut) {
                child.append_active_user_turn(active_ut.clone())?;
            }
        }
        for skill in &parent_resumed.skills {
            child.append_skill_state(skill.clone())?;
        }
        child.resumed = Some(ReconstructedSession {
            session_id: child.session_id.clone(),
            workspace_root: child.workspace_root.clone(),
            provenance_version: child.provenance_version,
            pinned_prefix: parent_resumed.pinned_prefix,
            effective_pinned_prefix: parent_resumed.effective_pinned_prefix,
            messages: parent_resumed.messages,
            message_origins: parent_resumed.message_origins,
            active_user_turn: parent_resumed.active_user_turn,
            settlement_obligations: Vec::new(),
            skills: parent_resumed.skills,
            torn_tail_repair: None,
            repaired_tool_calls: Vec::new(),
            dropped_orphan_tool_results: 0,
            consumed_tool_call_ids: parent_resumed.consumed_tool_call_ids,
            workspace_anchor: parent_resumed.workspace_anchor,
            task_plan: None,
            last_cache_epoch: None,
            committed_summary_v2: None,
        });
        Ok(child)
    }

    fn create_version_with_id(
        dir: &Path,
        session_id: &str,
        workspace_root: &Path,
        schema_version: u32,
        planning_depth: Option<crate::planning::Depth>,
    ) -> Result<Self, SessionError> {
        let session_id = validate_session_id(session_id)?.to_string();
        reject_session_dir_inside_worktree(dir, workspace_root)?;
        let workspace_root = canonical_workspace_root(workspace_root)?;
        let (lock_path, lock_file) = acquire_session_lock(dir, &session_id)?;
        let jsonl_path = dir.join(format!("{session_id}.jsonl"));
        if jsonl_path.exists() {
            return Err(SessionError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("session file already exists: {}", jsonl_path.display()),
            )));
        }

        let provenance_version =
            (schema_version != TASK_MANAGER_SCHEMA_VERSION).then_some(PROVENANCE_SCHEMA_VERSION);
        let header = SessionRecord::SessionHeader {
            schema_version,
            session_id: session_id.clone(),
            workspace_root: workspace_root.clone(),
            created_at_ms: now_ms(),
            planning_depth,
            provenance_version,
        };
        let line = serialize_session_record_line(&header)?;

        let tmp_path = dir.join(format!(
            "{session_id}.jsonl.tmp.{}.{}",
            std::process::id(),
            SESSION_ID_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        {
            let mut tmp = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?;
            if let Err(e) = tmp
                .write_all(&line)
                .and_then(|()| tmp.flush())
                .and_then(|()| tmp.sync_all())
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(SessionError::Io(e));
            }
        }
        if let Err(e) = rename_with_windows_retry(&tmp_path, &jsonl_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(SessionError::Io(e));
        }
        sync_parent_dir(&jsonl_path);

        let file = OpenOptions::new().append(true).open(&jsonl_path)?;
        Ok(Self {
            schema_version,
            provenance_version,
            planning: crate::planning::PlanState::new(planning_depth.unwrap_or_default()),
            tasks: crate::managed_tasks::TaskLedger::default(),
            managed: ChildEvidence::default(),
            session_id,
            workspace_root,
            session_dir: dir.to_path_buf(),
            jsonl_path,
            lock_path,
            file,
            _lock_file: lock_file,
            next_seq: 1,
            active_messages: Vec::new(),
            active_origins: Vec::new(),
            active_message_sources: Vec::new(),
            pinned_prefix: None,
            effective_pinned_prefix: None,
            pinned_prefix_seq: None,
            resumed: None,
            pending_recovery: PendingRecoveryPlan::default(),
            write_fault: SessionWriteFault::None,
            broken: None,
        })
    }

    pub fn open_for_resume(
        dir: &Path,
        session_id: &str,
        expected_workspace_root: &Path,
    ) -> Result<Self, SessionError> {
        let session_id = validate_session_id(session_id)?.to_string();
        reject_session_dir_inside_worktree(dir, expected_workspace_root)?;
        let expected_ws = canonical_workspace_root(expected_workspace_root)?;
        if dir.exists() && !dir.is_dir() {
            return Err(SessionError::Config(format!(
                "session directory {} is not a directory",
                dir.display()
            )));
        }
        let jsonl_path = dir.join(format!("{session_id}.jsonl"));
        if !jsonl_path.exists() {
            return Err(SessionError::NotFound(jsonl_path));
        }
        // Acquire OS lock BEFORE reading the session log (closes TOCTOU).
        let (lock_path, lock_file) = acquire_session_lock(dir, &session_id)?;
        let unsettled_path = dir.join(format!("{session_id}.unsettled.json"));
        if unsettled_path.exists() {
            return Err(SessionError::UnsettledObligation {
                session_id,
                marker_path: unsettled_path,
            });
        }
        let meta = fs::symlink_metadata(&jsonl_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                SessionError::NotFound(jsonl_path.clone())
            } else {
                SessionError::Io(e)
            }
        })?;
        if !meta.is_file() {
            return Err(SessionError::Corrupt {
                line: 1,
                message: format!(
                    "session path {} is not a regular file",
                    jsonl_path.display()
                ),
            });
        }

        let raw = fs::read(&jsonl_path)?;
        if raw.is_empty() {
            return Err(SessionError::Corrupt {
                line: 1,
                message: "empty session file (missing session_header)".into(),
            });
        }
        let segments = split_line_segments(&raw);
        let first = &segments[0];
        let first_str = std::str::from_utf8(first.bytes).map_err(|e| SessionError::Corrupt {
            line: 1,
            message: format!("invalid header UTF-8: {e}"),
        })?;
        validate_no_duplicate_json_keys(first_str).map_err(|e| SessionError::Corrupt {
            line: 1,
            message: format!("invalid header JSON: {e}"),
        })?;
        let header: SessionRecord =
            serde_json::from_str(first_str).map_err(|e| SessionError::Corrupt {
                line: 1,
                message: format!("invalid header schema: {e}"),
            })?;
        let (header_schema, header_id, header_ws, planning_depth, provenance_version) = match header {
            SessionRecord::SessionHeader {
                schema_version,
                session_id,
                workspace_root,
                planning_depth,
                provenance_version,
                ..
            } => (
                schema_version,
                session_id,
                workspace_root,
                planning_depth,
                provenance_version,
            ),
            _ => {
                return Err(SessionError::Corrupt {
                    line: 1,
                    message: "line 1 must be session_header".into(),
                });
            }
        };
        if !supported_schema(header_schema) {
            return Err(SessionError::Corrupt {
                line: 1,
                message: format!(
                    "unsupported session schema_version {header_schema} (expected 1 through 5)"
                ),
            });
        }
        if let Some(pv) = provenance_version {
            if pv != PROVENANCE_SCHEMA_VERSION {
                return Err(SessionError::Corrupt {
                    line: 1,
                    message: format!(
                        "unsupported session provenance_version {pv} (expected {PROVENANCE_SCHEMA_VERSION})"
                    ),
                });
            }
        }
        if planning_depth.is_some() && header_schema != PLANNING_SCHEMA_VERSION {
            return Err(SessionError::Corrupt {
                line: 1,
                message: "planning depth requires a planning session".into(),
            });
        }
        if header_id != session_id {
            return Err(SessionError::Corrupt {
                line: 1,
                message: format!(
                    "session_id mismatch: filename {:?}, header {:?}",
                    session_id, header_id
                ),
            });
        }
        if header_ws != expected_ws {
            return Err(SessionError::WorkspaceMismatch {
                expected: expected_ws,
                found: header_ws,
            });
        }

        let mut expected_seq = 1u64;
        let mut active_messages: Vec<Value> = Vec::new();
        let mut active_origins: Vec<MessageOrigin> = Vec::new();
        let mut active_message_sources: Vec<ActiveMessageSource> = Vec::new();
        let mut latest_user_turn: Option<Value> = None;
        let mut pinned_prefix: Option<PersistedPinnedPrefix> = None;
        let mut effective_pinned_prefix: Option<Vec<Value>> = None;
        let mut pinned_prefix_seq: Option<u64> = None;
        let mut settlement_obligations: Vec<SettlementObligation> = Vec::new();
        let mut skills_map: BTreeMap<String, PersistedSkill> = BTreeMap::new();
        let mut consumed_ids: BTreeSet<String> = BTreeSet::new();
        let mut in_flight_dispatched: Vec<(String, String)> = Vec::new();
        let mut workspace_anchor: Option<WorkspaceAnchor> = None;
        let last_cache_epoch = load_cache_epoch_sidecar(dir, &session_id);
        let mut committed_summary_v2: Option<CommittedSummaryV2State> = None;
        let mut task_plan = None;
        let mut planning = crate::planning::PlanState::new(planning_depth.unwrap_or_default());
        let mut tasks = crate::managed_tasks::TaskLedger::default();
        let mut managed = ChildEvidence::default();
        let mut pending_torn_tail: Option<PendingTornTail> = None;
        let mut needs_trailing_newline = !first.has_newline && segments.len() == 1;

        let collect_msg_ids = |msg: &Value, consumed: &mut BTreeSet<String>| {
            if msg.get("role").and_then(Value::as_str) == Some("tool") {
                if let Some(id) = msg.get("tool_call_id").and_then(Value::as_str) {
                    if !id.trim().is_empty() {
                        consumed.insert(id.to_string());
                    }
                }
            } else if msg.get("role").and_then(Value::as_str) == Some("assistant") {
                for (id, _) in extract_tool_calls(msg) {
                    consumed.insert(id);
                }
            }
        };

        for (idx, seg) in segments.iter().enumerate().skip(1) {
            let is_last = idx + 1 == segments.len();
            if seg.bytes.is_empty() {
                return Err(SessionError::Corrupt {
                    line: seg.line_no,
                    message: "empty line in session log".into(),
                });
            }
            let line_str = match std::str::from_utf8(seg.bytes) {
                Ok(s) => s,
                Err(utf8_err) => {
                    // Only a demonstrably truncated multibyte UTF-8 sequence at EOF
                    // (error_len() == None) whose valid prefix is a truncated JSON object
                    // prefix is repairable; interior/invalid UTF-8 fails closed.
                    let truncated_utf8 = is_last
                        && !seg.has_newline
                        && utf8_err.error_len().is_none()
                        && utf8_err.valid_up_to() < seg.bytes.len()
                        && is_valid_json_truncation_prefix(&seg.bytes[..utf8_err.valid_up_to()]);
                    if truncated_utf8 {
                        let discarded = raw[seg.byte_start..].to_vec();
                        let sha256 = sha256_hex(&discarded);
                        pending_torn_tail = Some(PendingTornTail {
                            byte_start: seg.byte_start as u64,
                            byte_end: seg.byte_end as u64,
                            discarded,
                            sha256,
                            sidecar: None,
                        });
                        needs_trailing_newline = false;
                        break;
                    }
                    return Err(SessionError::Corrupt {
                        line: seg.line_no,
                        message: format!("invalid UTF-8 in session log: {utf8_err}"),
                    });
                }
            };
            if let Err(parse_err) = validate_no_duplicate_json_keys(line_str) {
                // Only demonstrable EOF truncation of a JSON object without trailing LF
                // qualifies as a torn tail; syntax errors, trailing junk, and duplicate keys
                // fail closed without modifying the file.
                if is_last
                    && !seg.has_newline
                    && seg.bytes.first() == Some(&b'{')
                    && parse_err.is_eof()
                {
                    let discarded = raw[seg.byte_start..].to_vec();
                    let sha256 = sha256_hex(&discarded);
                    pending_torn_tail = Some(PendingTornTail {
                        byte_start: seg.byte_start as u64,
                        byte_end: seg.byte_end as u64,
                        discarded,
                        sha256,
                        sidecar: None,
                    });
                    needs_trailing_newline = false;
                    break;
                }
                return Err(SessionError::Corrupt {
                    line: seg.line_no,
                    message: format!("invalid JSON: {parse_err}"),
                });
            }
            let record: SessionRecord =
                serde_json::from_str(line_str).map_err(|e| SessionError::Corrupt {
                    line: seg.line_no,
                    message: format!("schema-invalid session record: {e}"),
                })?;
            let seq = match &record {
                SessionRecord::SessionHeader { .. } => {
                    return Err(SessionError::Corrupt {
                        line: seg.line_no,
                        message: "unexpected duplicate session_header".into(),
                    });
                }
                SessionRecord::PinnedPrefix { seq, .. }
                | SessionRecord::SegmentPrefixUpdate { seq, .. }
                | SessionRecord::TurnContinuation { seq, .. }
                | SessionRecord::ActiveUserTurn { seq, .. }
                | SessionRecord::Message { seq, .. }
                | SessionRecord::Compaction { seq, .. }
                | SessionRecord::SettlementUnknown { seq, .. }
                | SessionRecord::SkillState { seq, .. }
                | SessionRecord::ToolCallDispatched { seq, .. }
                | SessionRecord::ToolCallCompleted { seq, .. }
                | SessionRecord::ToolCallRecovered { seq, .. }
                | SessionRecord::TaskPlanCommitted { seq, .. }
                | SessionRecord::PlanRevisionCommitted { seq, .. }
                | SessionRecord::PlanReviewDecided { seq, .. }
                | SessionRecord::TaskChanged { seq, .. }
                | SessionRecord::ManagedChanged { seq, .. }
                | SessionRecord::ManagedChildStarted { seq, .. }
                | SessionRecord::ManagedBaseline { seq, .. }
                | SessionRecord::ManagedRunSettled { seq, .. }
                | SessionRecord::GoalContinued { seq, .. }
                | SessionRecord::WorkspaceAnchor { seq, .. } => *seq,
            };
            if let Err(message) = validate_task_record_kind(header_schema, &record) {
                return Err(SessionError::Corrupt {
                    line: seg.line_no,
                    message: message.into(),
                });
            }
            if header_schema == MANAGED_CHILD_SCHEMA_VERSION {
                if matches!(record, SessionRecord::GoalContinued { .. })
                    && (!in_flight_dispatched.is_empty()
                        || crate::runtime::next_pending_tool_call_id(&active_messages).is_some()
                        || !settlement_obligations.is_empty())
                {
                    return Err(SessionError::Corrupt {
                        line: seg.line_no,
                        message: "goal continuation requires a settled child transcript".into(),
                    });
                }
                managed
                    .replay(&record, &session_id)
                    .map_err(|message| SessionError::Corrupt {
                        line: seg.line_no,
                        message: message.into(),
                    })?;
            }
            if seq != expected_seq {
                return Err(SessionError::Corrupt {
                    line: seg.line_no,
                    message: format!("expected seq {expected_seq}, found {seq}"),
                });
            }
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| SessionError::Corrupt {
                    line: seg.line_no,
                    message: "session seq overflow".into(),
                })?;
            if is_last && !seg.has_newline {
                needs_trailing_newline = true;
            }
            match record {
                SessionRecord::SessionHeader { .. } => unreachable!(),
                SessionRecord::ManagedChanged { change, .. } => {
                    tasks
                        .apply_managed(&session_id, &change)
                        .map_err(|message| SessionError::Corrupt {
                            line: seg.line_no,
                            message: message.into(),
                        })?;
                }
                SessionRecord::ManagedChildStarted { .. }
                | SessionRecord::ManagedBaseline { .. }
                | SessionRecord::ManagedRunSettled { .. }
                | SessionRecord::GoalContinued { .. } => {}
                SessionRecord::TaskChanged { change, .. } => {
                    tasks
                        .apply(&change)
                        .map_err(|message| SessionError::Corrupt {
                            line: seg.line_no,
                            message: message.into(),
                        })?;
                }
                SessionRecord::PinnedPrefix {
                    seq,
                    goal,
                    goal_span,
                    pinned_user_message,
                    pinned_prefix: rec_prefix,
                    ..
                } => {
                    let candidate = resolve_pinned_prefix_record(
                        goal,
                        goal_span,
                        pinned_user_message,
                        rec_prefix,
                    )
                    .map_err(|e| SessionError::Corrupt {
                        line: seg.line_no,
                        message: format!("invalid pinned_prefix record: {e}"),
                    })?;
                    if let Some(existing) = &pinned_prefix {
                        if existing != &candidate {
                            return Err(SessionError::Corrupt {
                                line: seg.line_no,
                                message: "pinned_prefix record attempted to alter immutable initial Q1 occurrence identity".into(),
                            });
                        }
                    } else {
                        effective_pinned_prefix = Some(candidate.pinned_prefix.clone());
                        pinned_prefix_seq = Some(seq);
                        pinned_prefix = Some(candidate);
                    }
                }
                SessionRecord::SegmentPrefixUpdate {
                    seq,
                    reason,
                    pinned_prefix: rec_prefix,
                    ..
                } => {
                    if reason.trim().is_empty() {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "segment_prefix_update requires a non-empty reason".into(),
                        });
                    }
                    let Some(initial) = &pinned_prefix else {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "segment_prefix_update cannot precede initial pinned_prefix".into(),
                        });
                    };
                    validate_pinned_prefix_messages(&rec_prefix).map_err(|e| {
                        SessionError::Corrupt {
                            line: seg.line_no,
                            message: format!("invalid segment_prefix_update: {e}"),
                        }
                    })?;
                    let user_contains_q1 = rec_prefix
                        .last()
                        .and_then(|m| m.get("content"))
                        .and_then(Value::as_str)
                        .is_some_and(|c| c.contains(initial.goal.as_str()));
                    if !user_contains_q1 {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "segment_prefix_update dropped immutable initial goal Q1".into(),
                        });
                    }
                    effective_pinned_prefix = Some(rec_prefix);
                    pinned_prefix_seq = Some(seq);
                }
                SessionRecord::TurnContinuation { active_goal, .. } => {
                    if active_goal.trim().is_empty() {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "turn_continuation requires a non-empty active_goal".into(),
                        });
                    }
                    let Some(initial) = &pinned_prefix else {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "turn_continuation cannot precede initial pinned_prefix".into(),
                        });
                    };
                    let ends_terminal = crate::compactor::history_ends_at_terminal_boundary(
                        &active_messages,
                        &active_origins,
                    );
                    if ends_terminal {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "turn_continuation is invalid after a terminal assistant response".into(),
                        });
                    }
                    let current_active_goal = latest_user_turn
                        .as_ref()
                        .and_then(|m| m.get("content").and_then(Value::as_str))
                        .unwrap_or(initial.goal.as_str());
                    if active_goal != current_active_goal {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "turn_continuation active_goal does not match active durable request".into(),
                        });
                    }
                }
                SessionRecord::ActiveUserTurn { message, .. } => {
                    if pinned_prefix.is_none() {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "active_user_turn requires an initial pinned_prefix".into(),
                        });
                    }
                    validate_session_message_shape(&message).map_err(|e| SessionError::Corrupt {
                        line: seg.line_no,
                        message: format!("invalid active_user_turn message shape: {e}"),
                    })?;
                    validate_message_origin(&message, MessageOrigin::UserTurn).map_err(|e| {
                        SessionError::Corrupt {
                            line: seg.line_no,
                            message: format!("invalid active_user_turn origin/role: {e}"),
                        }
                    })?;
                    validate_active_user_turn_content(&message).map_err(|e| {
                        SessionError::Corrupt {
                            line: seg.line_no,
                            message: e,
                        }
                    })?;
                    latest_user_turn = Some(message);
                }
                SessionRecord::Message {
                    seq: msg_seq,
                    message,
                    origin,
                    ..
                } => {
                    validate_session_message_shape(&message).map_err(|e| {
                        SessionError::Corrupt {
                            line: seg.line_no,
                            message: format!("invalid session message shape: {e}"),
                        }
                    })?;
                    let resolved_origin = match origin {
                        Some(orig) => {
                            validate_message_origin(&message, orig).map_err(|e| {
                                SessionError::Corrupt {
                                    line: seg.line_no,
                                    message: format!("invalid session message origin: {e}"),
                                }
                            })?;
                            orig
                        }
                        None => {
                            if provenance_version.is_some() {
                                return Err(SessionError::Corrupt {
                                    line: seg.line_no,
                                    message: "message record missing required host-owned origin in provenance-versioned session".into(),
                                });
                            }
                            legacy_default_origin_for_message(&message).map_err(|e| {
                                SessionError::Corrupt {
                                    line: seg.line_no,
                                    message: format!("invalid legacy session message origin: {e}"),
                                }
                            })?
                        }
                    };
                    collect_msg_ids(&message, &mut consumed_ids);
                    if message.get("role").and_then(Value::as_str) == Some("tool") {
                        if let Some(id) = message.get("tool_call_id").and_then(Value::as_str) {
                            in_flight_dispatched.retain(|(d_id, _)| d_id != id);
                        }
                    }
                    if resolved_origin == MessageOrigin::UserTurn {
                        latest_user_turn = Some(message.clone());
                    }
                    active_messages.push(message);
                    active_origins.push(resolved_origin);
                    active_message_sources.push(ActiveMessageSource::LogRecord(msg_seq));
                }
                SessionRecord::Compaction {
                    seq: compaction_seq,
                    compactor,
                    messages,
                    origins,
                    ..
                } => {
                    for (m_idx, msg) in messages.iter().enumerate() {
                        validate_session_message_shape(msg).map_err(|e| SessionError::Corrupt {
                            line: seg.line_no,
                            message: format!("invalid compaction message[{m_idx}] shape: {e}"),
                        })?;
                        collect_msg_ids(msg, &mut consumed_ids);
                    }
                    let resolved_origins: Vec<MessageOrigin> = match origins {
                        Some(origs) => {
                            if origs.len() != messages.len() {
                                return Err(SessionError::Corrupt {
                                    line: seg.line_no,
                                    message: format!(
                                        "compaction origins length ({}) does not match messages length ({})",
                                        origs.len(),
                                        messages.len()
                                    ),
                                });
                            }
                            for (m_idx, (msg, orig)) in
                                messages.iter().zip(origs.iter().copied()).enumerate()
                            {
                                validate_message_origin(msg, orig).map_err(|e| {
                                    SessionError::Corrupt {
                                        line: seg.line_no,
                                        message: format!(
                                            "invalid compaction message[{m_idx}] origin: {e}"
                                        ),
                                    }
                                })?;
                            }
                            origs
                        }
                        None => {
                            if provenance_version.is_some() {
                                return Err(SessionError::Corrupt {
                                    line: seg.line_no,
                                    message: "compaction record missing required host-owned origins in provenance-versioned session".into(),
                                });
                            }
                            let mut derived = Vec::with_capacity(messages.len());
                            for (m_idx, msg) in messages.iter().enumerate() {
                                derived.push(legacy_default_origin_for_message(msg).map_err(|e| {
                                    SessionError::Corrupt {
                                        line: seg.line_no,
                                        message: format!(
                                            "invalid legacy compaction message[{m_idx}] origin: {e}"
                                        ),
                                    }
                                })?);
                            }
                            derived
                        }
                    };
                    if let Some(head) = compactor.strip_prefix(crate::compactor::SUMMARY_V2_COMPACTOR_PREFIX) {
                        if !is_valid_sha256_hex(head) {
                            return Err(SessionError::Corrupt {
                                line: seg.line_no,
                                message: format!("malformed vbag-summary-v2 compaction digest: {head:?}"),
                            });
                        }
                        let corrupt = |message: String| SessionError::Corrupt { line: seg.line_no, message };
                        let chain = load_summary_v2_chain(dir, &session_id, head)
                            .map_err(|err| corrupt(format!("cannot load committed v2 projection evidence: {err}")))?;
                        if let Some(last_raw) = chain.last() {
                            if let Some(raw_range) = summary_record_log_range(last_raw) {
                                let raw_pinned_matches = match (&effective_pinned_prefix, pinned_prefix_seq) {
                                    (Some(expected_prefix), Some(expected_pin_seq)) => {
                                        raw_range.pinned_prefix_seq == expected_pin_seq
                                            && crate::compactor::sha256_messages(expected_prefix).ok().as_deref()
                                                == Some(raw_range.pinned_prefix_sha256.as_str())
                                    }
                                    _ => false,
                                };
                                if !raw_pinned_matches {
                                    return Err(corrupt("v2 compaction evidence pinned prefix does not match persisted session prefix".into()));
                                }
                            }
                        }
                        let binding = crate::compactor::ProjectionEvidenceBinding {
                            session_id: &session_id,
                            session_log: &jsonl_path,
                            parent: None,
                        };
                        let next = crate::compactor::extract_v2_committed_state(&chain, head, &binding)
                            .ok_or_else(|| corrupt("committed v2 projection evidence did not verify".into()))?;
                        let last = chain.last().expect("verified nonempty chain");
                        let previous = committed_summary_v2.as_ref().map(|s| &s.evidence_sha256);
                        let expected_pre_seq = compaction_seq.saturating_sub(1);
                        let pinned_matches = match (&effective_pinned_prefix, pinned_prefix_seq) {
                            (Some(expected_prefix), Some(expected_pin_seq)) => {
                                next.session_log_range.pinned_prefix_seq == expected_pin_seq
                                    && crate::compactor::sha256_messages(expected_prefix).ok().as_deref()
                                        == Some(next.session_log_range.pinned_prefix_sha256.as_str())
                            }
                            _ => false,
                        };
                        if !pinned_matches {
                            return Err(corrupt("v2 compaction evidence pinned prefix does not match persisted session prefix".into()));
                        }
                        let prior_sealed = committed_summary_v2
                            .as_ref()
                            .map_or(0, |s| s.sealed_summaries.len());
                        let expected_range_sources =
                            active_sources_from_log_range(&next.session_log_range);
                        let sources_match = active_message_sources
                            .get(..prior_sealed)
                            .is_some_and(|prefix| {
                                prefix
                                    .iter()
                                    .all(|s| *s == ActiveMessageSource::SealedSummary)
                            })
                            && active_message_sources.get(prior_sealed..)
                                == Some(expected_range_sources.as_slice());
                        let active_tail_sha =
                            crate::compactor::sha256_messages(&active_messages).ok();
                        if last["previous_evidence_sha256"] != json!(previous)
                            || summary_record_session_seq(last) != Some(expected_pre_seq)
                            || !sources_match
                            || active_tail_sha.as_deref()
                                != Some(next.input_tail_sha256.as_str())
                            || summary_record_input_tail_origins(last).as_deref()
                                != Some(&active_origins)
                            || next.committed_tail_messages != messages
                            || next.committed_tail_origins != resolved_origins
                        {
                            return Err(corrupt("v2 compaction does not match committed session lineage, sequence, origins, or bytes".into()));
                        }
                        let new_sealed = next.sealed_summaries.len();
                        let last_sealed = next
                            .sealed_summaries
                            .last()
                            .expect("verified chain has sealed summary");
                        let tail_keep_start = last_sealed
                            .end_occurrence
                            .checked_sub(next.pinned_len)
                            .ok_or_else(|| corrupt("v2 compaction end_occurrence below pinned_len".into()))?;
                        let remaining_sources = active_message_sources
                            .get(tail_keep_start..)
                            .ok_or_else(|| corrupt("v2 compaction end_occurrence out of range".into()))?;
                        let mut next_sources =
                            vec![ActiveMessageSource::SealedSummary; new_sealed];
                        next_sources.extend_from_slice(remaining_sources);
                        active_message_sources = next_sources;
                        consumed_ids.extend(next.summarized_tool_call_ids.iter().cloned());
                        committed_summary_v2 = Some(next);
                    } else if compactor == "checkpoint_restart" {
                        committed_summary_v2 = None;
                        active_message_sources = (0..messages.len())
                            .map(|index| ActiveMessageSource::CompactionSlot {
                                seq: compaction_seq,
                                index,
                            })
                            .collect();
                    } else {
                        if let Some(state) = &committed_summary_v2 {
                            let sealed_n = state.sealed_summaries.len();
                            if !messages.starts_with(&state.committed_tail_messages[..sealed_n])
                                || !resolved_origins
                                    .starts_with(&state.committed_tail_origins[..sealed_n])
                            {
                                return Err(SessionError::Corrupt { line: seg.line_no, message: "replacement changed committed summary bytes or origins".into() });
                            }
                        }
                        active_message_sources = (0..messages.len())
                            .map(|index| ActiveMessageSource::CompactionSlot {
                                seq: compaction_seq,
                                index,
                            })
                            .collect();
                    }
                    // Compaction is a replaceable projection and NEVER admits or
                    // regresses the authoritative active request (`latest_user_turn`),
                    // which is established only by genuine `Message(UserTurn)` or
                    // explicit `ActiveUserTurn` records.
                    active_messages = messages;
                    active_origins = resolved_origins;
                    if compactor == "checkpoint_restart" {
                        task_plan = None;
                    }
                }
                SessionRecord::SettlementUnknown {
                    seq,
                    timestamp_ms,
                    source,
                    reason,
                    tool_call_id,
                    tool_name,
                } => {
                    settlement_obligations.push(SettlementObligation {
                        seq,
                        timestamp_ms,
                        source,
                        reason,
                        tool_call_id,
                        tool_name,
                    });
                }
                SessionRecord::SkillState { skill, .. } => {
                    skills_map.insert(skill.id.clone(), skill);
                }
                SessionRecord::ToolCallDispatched {
                    tool_call_id,
                    tool_name,
                    ..
                } => {
                    if tool_call_id.trim().is_empty() || tool_name.trim().is_empty() {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "tool_call_dispatched requires non-empty id and name".into(),
                        });
                    }
                    consumed_ids.insert(tool_call_id.clone());
                    if !in_flight_dispatched
                        .iter()
                        .any(|(id, _)| id == &tool_call_id)
                    {
                        in_flight_dispatched.push((tool_call_id, tool_name));
                    }
                }
                SessionRecord::ToolCallCompleted {
                    tool_call_id,
                    tool_name,
                    ..
                }
                | SessionRecord::ToolCallRecovered {
                    tool_call_id,
                    tool_name,
                    ..
                } => {
                    if tool_call_id.trim().is_empty() || tool_name.trim().is_empty() {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "tool_call completion/recovery requires non-empty id and name"
                                .into(),
                        });
                    }
                    consumed_ids.insert(tool_call_id.clone());
                    in_flight_dispatched.retain(|(id, _)| id != &tool_call_id);
                }
                SessionRecord::WorkspaceAnchor {
                    tree_sha,
                    head_tracked,
                    index_tracked,
                    ..
                } => {
                    if tree_sha.is_empty() || !tree_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "workspace_anchor requires valid hex tree_sha".into(),
                        });
                    }
                    workspace_anchor.get_or_insert(WorkspaceAnchor {
                        tree_sha,
                        head_tracked,
                        index_tracked,
                    });
                }
                SessionRecord::PlanRevisionCommitted {
                    seq: plan_seq,
                    tool_call_id,
                    artifact,
                    sha256,
                    submit_for_review,
                    reply,
                    ..
                } => {
                    let reject = |message| SessionError::Corrupt {
                        line: seg.line_no,
                        message,
                    };
                    if header_schema != PLANNING_SCHEMA_VERSION {
                        return Err(reject("planning record requires a planning session".into()));
                    }
                    let pos = in_flight_dispatched
                        .iter()
                        .position(|(id, name)| id == &tool_call_id && name == crate::planning::SAVE)
                        .ok_or_else(|| {
                            reject("plan revision has no matching dispatch witness".into())
                        })?;
                    if crate::runtime::next_pending_tool_call_id(&active_messages).as_deref()
                        != Some(&tool_call_id)
                    {
                        return Err(reject("plan revision has no pending assistant call".into()));
                    }
                    let raw = active_messages
                        .iter()
                        .rev()
                        .find(|m| m["role"] == "assistant")
                        .and_then(|m| m["tool_calls"].as_array())
                        .and_then(|calls| {
                            calls.iter().find(|c| {
                                c["id"] == tool_call_id
                                    && c["function"]["name"] == crate::planning::SAVE
                            })
                        })
                        .and_then(|c| c["function"]["arguments"].as_str())
                        .ok_or_else(|| {
                            reject("plan revision has no pending save envelope".into())
                        })?;
                    let request = crate::planning::SaveRequest::parse(raw).map_err(reject)?;
                    let depth = crate::planning::artifact_depth(&artifact).map_err(reject)?;
                    if request.submit_for_review != submit_for_review
                        || planning
                            .build(&session_id, &header_ws, depth, request)
                            .map_err(reject)?
                            != artifact
                    {
                        return Err(reject(
                            "plan artifact does not match pending save envelope".into(),
                        ));
                    }
                    let output = planning
                        .apply_revision(
                            &session_id,
                            &header_ws,
                            artifact,
                            &sha256,
                            submit_for_review,
                        )
                        .map_err(reject)?;
                    if reply != crate::task_plan::reply(&tool_call_id, &output) {
                        return Err(reject("plan revision has an invalid paired reply".into()));
                    }
                    active_messages.push(reply);
                    active_origins.push(MessageOrigin::Tool);
                    active_message_sources.push(ActiveMessageSource::LogRecord(plan_seq));
                    in_flight_dispatched.remove(pos);
                    consumed_ids.insert(tool_call_id);
                }
                SessionRecord::PlanReviewDecided {
                    rev,
                    sha256,
                    decision,
                    feedback,
                    ..
                } => {
                    if header_schema != PLANNING_SCHEMA_VERSION {
                        return Err(SessionError::Corrupt {
                            line: seg.line_no,
                            message: "planning record requires a planning session".into(),
                        });
                    }
                    planning
                        .apply_decision(rev, &sha256, decision, feedback)
                        .map_err(|message| SessionError::Corrupt {
                            line: seg.line_no,
                            message,
                        })?;
                }
                SessionRecord::TaskPlanCommitted { seq, contract_hash, tool_call_id, items, reply, .. } => {
                    let reject = |message| SessionError::Corrupt { line: seg.line_no, message };
                    if header_schema != CHECKLIST_SCHEMA_VERSION
                        // Runtime::contract_hash uses types::hash_json (16 lowercase hex digits).
                        || contract_hash.len() != 16
                        || !contract_hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                        || tool_call_id.trim().is_empty()
                    {
                        return Err(reject("invalid task_plan_committed record identity/version".into()));
                    }
                    crate::task_plan::validate_items(&items).map_err(reject)?;
                    let pos = in_flight_dispatched.iter().position(|(id, name)| {
                        id == &tool_call_id && name == crate::task_plan::NAME
                    }).ok_or_else(|| reject("task_plan_committed has no matching dispatch witness".into()))?;
                    let pending = crate::runtime::next_pending_tool_call_id(&active_messages);
                    if let Some(ref msg) = reply {
                        let output = crate::task_plan::result(Some(seq), &items, false);
                        if pending.as_deref() != Some(tool_call_id.as_str())
                            || !active_messages.iter().rev().flat_map(extract_tool_calls)
                                .any(|(id, name)| id == tool_call_id && name == crate::task_plan::NAME)
                            || *msg != crate::task_plan::reply(&tool_call_id, &output)
                        {
                            return Err(reject("task_plan_committed has an invalid paired reply".into()));
                        }
                        active_messages.push(msg.clone());
                        active_origins.push(MessageOrigin::Tool);
                        active_message_sources.push(ActiveMessageSource::LogRecord(seq));
                    } else if pending.is_some() {
                        return Err(reject("withheld task_plan_committed conflicts with a pending transcript call".into()));
                    }
                    in_flight_dispatched.remove(pos);
                    consumed_ids.insert(tool_call_id);
                    task_plan = Some(crate::task_plan::Snapshot {
                        revision: seq, contract_hash, needs_recheck: !items.is_empty(), items, reply,
                    });
                }
            }
        }

        // Finding 6: open_for_resume performs ZERO disk mutations (no sidecar write,
        // no truncation, no synthetic appends). All mutations wait until Runtime::prepare
        // commits recovery after audit journal admission.
        let file = OpenOptions::new().append(true).open(&jsonl_path)?;
        let mut repair =
            repair_dangling_tool_calls(active_messages, active_origins, active_message_sources)?;
        for rec in &repair.repaired_tool_calls {
            consumed_ids.insert(rec.tool_call_id.clone());
            in_flight_dispatched.retain(|(id, _)| id != &rec.tool_call_id);
        }
        // Any remaining in-flight dispatched call came from a legal withheld-assistant
        // plugin turn (or host-directed call) with no transcript assistant turn. Record
        // it for recovery warning/journal + durable ToolCallRecovered without injecting
        // an orphan `role: "tool"` message into provider history.
        let mut withheld_recoveries_to_persist = Vec::new();
        for (id, name) in in_flight_dispatched {
            consumed_ids.insert(id.clone());
            let rec = RepairedToolCall {
                tool_call_id: id,
                tool_name: name,
            };
            repair.repaired_tool_calls.push(rec.clone());
            withheld_recoveries_to_persist.push(rec);
        }
        let repaired_id_set: HashSet<&str> = repair
            .repaired_tool_calls
            .iter()
            .map(|c| c.tool_call_id.as_str())
            .collect();
        // Finding 8: bind restored skill state to durable load-result evidence; never
        // restore a skill whose load_skill tool call was interrupted/repaired synthetically.
        let skills: Vec<PersistedSkill> = skills_map
            .into_values()
            .filter(|sk| {
                sk.tool_call_id
                    .as_deref()
                    .is_none_or(|tc_id| !repaired_id_set.contains(tc_id))
            })
            .collect();
        let persisted_origin_len = repair
            .origins
            .len()
            .saturating_sub(repair.tail_synthetics_to_persist.len());
        let store = Self {
            schema_version: header_schema,
            provenance_version,
            planning,
            tasks,
            managed,
            session_id: session_id.clone(),
            workspace_root: header_ws.clone(),
            session_dir: dir.to_path_buf(),
            jsonl_path,
            lock_path,
            file,
            _lock_file: lock_file,
            next_seq: expected_seq,
            active_messages: repair.messages[..persisted_origin_len].to_vec(),
            active_origins: repair.origins[..persisted_origin_len].to_vec(),
            active_message_sources: repair.sources[..persisted_origin_len].to_vec(),
            pinned_prefix: pinned_prefix.clone(),
            effective_pinned_prefix: effective_pinned_prefix.clone(),
            pinned_prefix_seq,
            resumed: Some(ReconstructedSession {
                session_id,
                workspace_root: header_ws,
                provenance_version,
                pinned_prefix,
                effective_pinned_prefix,
                messages: repair.messages,
                message_origins: repair.origins,
                active_user_turn: latest_user_turn,
                settlement_obligations,
                skills,
                torn_tail_repair: None,
                repaired_tool_calls: repair.repaired_tool_calls,
                dropped_orphan_tool_results: repair.dropped_orphan_tool_results,
                consumed_tool_call_ids: consumed_ids.into_iter().collect(),
                workspace_anchor,
                task_plan,
                last_cache_epoch,
                committed_summary_v2,
            }),
            pending_recovery: PendingRecoveryPlan {
                torn_tail: pending_torn_tail,
                needs_trailing_newline,
                tail_synthetics_to_persist: repair.tail_synthetics_to_persist,
                withheld_recoveries_to_persist,
            },
            write_fault: SessionWriteFault::None,
            broken: None,
        };
        Ok(store)
    }

    pub fn open_latest_for_workspace(
        dir: &Path,
        workspace_root: &Path,
    ) -> Result<Self, SessionError> {
        reject_session_dir_inside_worktree(dir, workspace_root)?;
        let expected_ws = canonical_workspace_root(workspace_root)?;
        if !dir.exists() {
            return Err(SessionError::NoMatchingSession {
                workspace_root: expected_ws,
                dir: dir.to_path_buf(),
            });
        }
        if !dir.is_dir() {
            return Err(SessionError::Config(format!(
                "session directory {} is not a directory",
                dir.display()
            )));
        }

        let mut best: Option<(SystemTime, u64, String)> = None;
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if validate_session_id(stem).is_err() {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if !meta.is_file() {
                continue;
            }
            let Ok(f) = File::open(&path) else { continue };
            let mut reader = BufReader::new(f);
            let mut first_line = String::new();
            if reader.read_line(&mut first_line).is_err() || first_line.trim().is_empty() {
                continue;
            }
            let Ok(SessionRecord::SessionHeader {
                schema_version,
                session_id,
                workspace_root,
                created_at_ms,
                planning_depth,
                ..
            }) = serde_json::from_str::<SessionRecord>(first_line.trim_end_matches(['\r', '\n']))
            else {
                continue;
            };
            if !supported_schema(schema_version)
                || schema_version == PLANNING_SCHEMA_VERSION
                || schema_version == TASK_MANAGER_SCHEMA_VERSION
                || schema_version == MANAGED_CHILD_SCHEMA_VERSION
                || planning_depth.is_some()
                || session_id != stem
                || workspace_root != expected_ws
            {
                continue;
            }
            let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
            let key = (mtime, created_at_ms, session_id);
            if best.as_ref().is_none_or(|prev| key > *prev) {
                best = Some(key);
            }
        }

        let Some((_, _, chosen_id)) = best else {
            return Err(SessionError::NoMatchingSession {
                workspace_root: expected_ws,
                dir: dir.to_path_buf(),
            });
        };
        Self::open_for_resume(dir, &chosen_id, workspace_root)
    }

    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    pub fn supports_checklist(&self) -> bool {
        self.schema_version == CHECKLIST_SCHEMA_VERSION
    }

    pub fn is_planning(&self) -> bool {
        self.schema_version == PLANNING_SCHEMA_VERSION
    }

    pub fn is_task_manager(&self) -> bool {
        self.schema_version == TASK_MANAGER_SCHEMA_VERSION
    }

    pub(crate) fn is_managed_child(&self) -> bool {
        self.schema_version == MANAGED_CHILD_SCHEMA_VERSION
    }

    pub(crate) fn commit_managed_event(
        &mut self,
        change: ManagedEvent,
        secret_envs: &[String],
    ) -> Result<(), SessionError> {
        self.require_task_manager()?;
        self.check_task_manager_writer()?;
        let config = match &change {
            ManagedEvent::Bind { spec } => Some(spec.admitted_config_binding.as_str()),
            _ => None,
        };
        screen_task_data(&change, config, secret_envs)?;
        let mut next = self.tasks.clone();
        next.apply_managed(&self.session_id, &change)
            .map_err(|e| SessionError::Config(e.into()))?;
        self.commit_record(|seq| SessionRecord::ManagedChanged {
            seq,
            timestamp_ms: now_ms(),
            change,
        })?;
        self.tasks = next;
        Ok(())
    }

    pub(crate) fn managed_recovery_pending(&self) -> bool {
        self.needs_planning_recovery()
    }

    pub(crate) fn record_goal_continuation(
        &mut self,
        attempt: u64,
        ordinal: u8,
        reason: GoalGap,
        gap: String,
    ) -> Result<(), SessionError> {
        self.commit_record(|seq| SessionRecord::GoalContinued {
            seq,
            timestamp_ms: now_ms(),
            attempt,
            ordinal,
            reason,
            gap,
        })?;
        Ok(())
    }

    pub(crate) fn has_only_managed_admission(&self, identity: &AttemptAdmitted) -> bool {
        self.is_managed_child()
            && !self.managed_recovery_pending()
            && self.next_seq == 2
            && self
                .managed
                .active
                .as_ref()
                .is_some_and(|active| active.matches(identity))
    }

    pub(crate) fn begin_managed_child(
        &mut self,
        identity: AttemptAdmitted,
        secret_envs: &[String],
    ) -> Result<(), SessionError> {
        screen_task_data(&identity, None, secret_envs)?;
        self.commit_managed_child(|seq| SessionRecord::ManagedChildStarted {
            seq,
            timestamp_ms: now_ms(),
            identity,
        })
    }

    pub(crate) fn record_managed_baseline(
        &mut self,
        baseline: ManagedBaseline,
        secret_envs: &[String],
    ) -> Result<(), SessionError> {
        screen_task_data(&baseline, None, secret_envs)?;
        self.commit_managed_child(|seq| SessionRecord::ManagedBaseline {
            seq,
            timestamp_ms: now_ms(),
            baseline,
        })
    }

    pub(crate) fn finish_managed_child(
        &mut self,
        final_record: ManagedRunSettled,
        secret_envs: &[String],
    ) -> Result<(), SessionError> {
        screen_task_data(
            &final_record,
            Some(&final_record.receipt_bytes),
            secret_envs,
        )?;
        self.commit_managed_child(|seq| SessionRecord::ManagedRunSettled {
            seq,
            timestamp_ms: now_ms(),
            final_record,
        })
    }

    fn commit_managed_child(
        &mut self,
        build: impl FnOnce(u64) -> SessionRecord,
    ) -> Result<(), SessionError> {
        if !self.is_managed_child() || self.managed_recovery_pending() {
            return Err(SessionError::Config(
                "RECONCILE_REQUIRED: child log is not ready for append".into(),
            ));
        }
        self.commit_record(build)?;
        Ok(())
    }

    pub fn execution_refusal(&self) -> Option<&'static str> {
        match self.schema_version {
            PLANNING_SCHEMA_VERSION => Some("planning session cannot be used for execution"),
            MANAGED_CHILD_SCHEMA_VERSION => Some("managed child requires fresh operator admission"),
            TASK_MANAGER_SCHEMA_VERSION => {
                Some("task manager session cannot be used for execution")
            }
            _ => None,
        }
    }

    fn require_task_manager(&self) -> Result<(), SessionError> {
        if self.is_task_manager() {
            Ok(())
        } else {
            Err(SessionError::Config("not a task manager session".into()))
        }
    }

    pub fn task_board(
        &self,
        filter: Option<&str>,
    ) -> Result<crate::managed_tasks::TaskBoard<'_>, SessionError> {
        self.require_task_manager()?;
        self.tasks
            .view(&self.session_id, &self.workspace_root, filter)
            .map_err(|e| SessionError::Config(e.into()))
    }

    pub fn commit_task_change(
        &mut self,
        change: crate::managed_tasks::TaskChange,
    ) -> Result<u64, SessionError> {
        self.require_task_manager()?;
        self.check_task_manager_writer()?;
        screen_task_data(&change, None, &[])?;
        let mut next = self.tasks.clone();
        next.apply(&change)
            .map_err(|e| SessionError::Config(e.into()))?;
        let seq = self.commit_record(|seq| SessionRecord::TaskChanged {
            seq,
            timestamp_ms: now_ms(),
            change,
        })?;
        self.tasks = next;
        Ok(seq)
    }

    fn check_task_manager_writer(&self) -> Result<(), SessionError> {
        if let Some(reason) = &self.broken {
            return Err(SessionError::WriteBroken(reason.clone()));
        }
        if self.pending_recovery.torn_tail.is_some() || self.pending_recovery.needs_trailing_newline
        {
            return Err(SessionError::Config(
                "task manager recovery required before writing".into(),
            ));
        }
        Ok(())
    }

    pub fn recover_task_manager(&mut self) -> Result<Option<TornTailRepair>, SessionError> {
        self.require_task_manager()?;
        if let Some(reason) = &self.broken {
            return Err(SessionError::WriteBroken(reason.clone()));
        }
        if self.pending_recovery.torn_tail.is_none()
            && !self.pending_recovery.needs_trailing_newline
        {
            return Ok(None);
        }
        let path = crate::journal::allocate_run_journal_path(
            Path::new(&self.workspace_root),
            &self.session_dir,
        )?;
        let mut journal = crate::journal::Journal::create_new(path)?;
        let repair = self.prepare_torn_tail_sidecar()?;
        journal.append(crate::journal::KIND_ENGINE, json!({
            "event":"task_manager_log_recovery", "manager_id": self.session_id, "torn_tail": repair,
        }), 0, "", 0, 0, false, 0.0, None, "", "");
        if !journal.is_durable() {
            return Err(SessionError::Config(
                "task manager recovery audit failed".into(),
            ));
        }
        self.commit_torn_tail_truncation()?;
        self.commit_recovery_appends()?;
        Ok(repair)
    }

    pub fn planning_depth(&self) -> Option<crate::planning::Depth> {
        self.is_planning().then(|| self.planning.depth())
    }

    fn require_plan_writer(&self) -> Result<(), SessionError> {
        if let Some(reason) = &self.broken {
            return Err(SessionError::WriteBroken(reason.clone()));
        }
        if !self.is_planning() {
            return Err(SessionError::Config("not a planning session".into()));
        }
        Ok(())
    }

    pub(crate) fn commit_plan_revision(
        &mut self,
        depth: crate::planning::Depth,
        tool_call_id: &str,
        request: crate::planning::SaveRequest,
    ) -> Result<Result<(String, Value), String>, SessionError> {
        self.require_plan_writer()?;
        let submit_for_review = request.submit_for_review;
        let artifact =
            match self
                .planning
                .build(&self.session_id, &self.workspace_root, depth, request)
            {
                Ok(artifact) => artifact,
                Err(e) => return Ok(Err(e)),
            };
        let sha256 = sha256_hex(artifact.as_bytes());
        let mut next = self.planning.clone();
        let output = next
            .apply_revision(
                &self.session_id,
                &self.workspace_root,
                artifact.clone(),
                &sha256,
                submit_for_review,
            )
            .map_err(SessionError::Config)?;
        let reply = crate::task_plan::reply(tool_call_id, &output);
        let plan_seq = self.commit_record(|seq| SessionRecord::PlanRevisionCommitted {
            seq,
            timestamp_ms: now_ms(),
            tool_call_id: tool_call_id.into(),
            artifact,
            sha256,
            submit_for_review,
            reply: reply.clone(),
        })?;
        self.active_messages.push(reply.clone());
        self.active_origins.push(MessageOrigin::Tool);
        self.active_message_sources
            .push(ActiveMessageSource::LogRecord(plan_seq));
        self.planning = next;
        Ok(Ok((output, reply)))
    }

    pub(crate) fn commit_plan_decision(
        &mut self,
        rev: u64,
        sha256: &str,
        decision: crate::planning::Decision,
        feedback: Option<String>,
    ) -> Result<(), SessionError> {
        self.require_plan_writer()?;
        let mut next = self.planning.clone();
        next.apply_decision(rev, sha256, decision, feedback.clone())
            .map_err(SessionError::Config)?;
        // Never append on top of unresolved recovery; explicit resume can
        // admit repairs to the audit journal without a provider call.
        if self.needs_planning_recovery() {
            return Err(SessionError::Config(
                "planning log requires recovery before review".into(),
            ));
        }
        self.commit_record(|seq| SessionRecord::PlanReviewDecided {
            seq,
            timestamp_ms: now_ms(),
            rev,
            sha256: sha256.into(),
            decision,
            feedback,
        })?;
        self.planning = next;
        Ok(())
    }

    pub fn workspace_root(&self) -> &str {
        &self.workspace_root
    }

    pub fn jsonl_path(&self) -> &Path {
        &self.jsonl_path
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }

    pub fn resumed(&self) -> Option<&ReconstructedSession> {
        self.resumed.as_ref()
    }

    pub fn has_pending_torn_tail(&self) -> bool {
        self.pending_recovery.torn_tail.is_some()
    }

    pub(crate) fn needs_planning_recovery(&self) -> bool {
        let pending = &self.pending_recovery;
        pending.torn_tail.is_some()
            || pending.needs_trailing_newline
            || !pending.tail_synthetics_to_persist.is_empty()
            || !pending.withheld_recoveries_to_persist.is_empty()
    }

    /// Stage 1 of write-ahead torn-tail recovery: persist and fsync the sidecar
    /// preserving discarded bytes WITHOUT mutating the session `.jsonl` yet.
    pub fn prepare_torn_tail_sidecar(&mut self) -> Result<Option<TornTailRepair>, SessionError> {
        let Some(pending) = self.pending_recovery.torn_tail.as_mut() else {
            return Ok(None);
        };
        if let Some(existing) = &pending.sidecar {
            return Ok(Some(existing.clone()));
        }
        let repair = preserve_torn_tail_sidecar(
            &self.session_dir,
            &self.session_id,
            &self.jsonl_path,
            pending.byte_start,
            pending.byte_end,
            &pending.discarded,
        )?;
        debug_assert_eq!(repair.sha256, pending.sha256);
        pending.sidecar = Some(repair.clone());
        if let Some(resumed) = &mut self.resumed {
            resumed.torn_tail_repair = Some(repair.clone());
        }
        Ok(Some(repair))
    }

    /// Stage 2 of write-ahead torn-tail recovery: truncate `.jsonl` after the
    /// sidecar is synced AND the audit journal has durably recorded the repair.
    pub fn commit_torn_tail_truncation(&mut self) -> Result<(), SessionError> {
        let Some(pending) = self.pending_recovery.torn_tail.as_ref() else {
            return Ok(());
        };
        if pending.sidecar.is_none() {
            return Err(SessionError::Config(
                "cannot truncate torn tail before preserving sidecar".into(),
            ));
        }
        let byte_start = pending.byte_start;
        let rw = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&self.jsonl_path)?;
        rw.set_len(byte_start)?;
        rw.sync_all()?;
        drop(rw);
        self.file = OpenOptions::new().append(true).open(&self.jsonl_path)?;
        self.pending_recovery.torn_tail = None;
        Ok(())
    }

    /// Stage 3 of write-ahead recovery: normalize trailing newline if needed and
    /// durably append planned synthetic tool results AFTER the recovery event has
    /// been admitted to the audit journal.
    pub fn commit_recovery_appends(&mut self) -> Result<(), SessionError> {
        if self.pending_recovery.torn_tail.is_some() {
            return Err(SessionError::Config(
                "cannot commit recovery appends while torn tail truncation is pending".into(),
            ));
        }
        if self.pending_recovery.needs_trailing_newline {
            self.file.write_all(b"\n")?;
            self.file.flush()?;
            self.file.sync_data()?;
            self.pending_recovery.needs_trailing_newline = false;
        }
        let synthetics = std::mem::take(&mut self.pending_recovery.tail_synthetics_to_persist);
        for (idx, synthetic) in synthetics.iter().enumerate() {
            if let Err(e) = self.append_message_with_origin(synthetic.clone(), MessageOrigin::Tool)
            {
                self.pending_recovery.tail_synthetics_to_persist = synthetics[idx..].to_vec();
                return Err(e);
            }
        }
        let withheld = std::mem::take(&mut self.pending_recovery.withheld_recoveries_to_persist);
        for (idx, rec) in withheld.iter().enumerate() {
            if let Err(e) = self.append_tool_call_recovered(&rec.tool_call_id, &rec.tool_name) {
                self.pending_recovery.withheld_recoveries_to_persist = withheld[idx..].to_vec();
                return Err(e);
            }
        }
        Ok(())
    }

    /// Convenience helper for direct `SessionStore` callers (tests) to commit all
    /// planned recovery mutations in order. Production `Runtime::prepare` calls the
    /// staged methods interleaved with durable audit-journal writes.
    pub fn commit_pending_recovery(&mut self) -> Result<Option<TornTailRepair>, SessionError> {
        let repair = self.prepare_torn_tail_sidecar()?;
        self.commit_torn_tail_truncation()?;
        self.commit_recovery_appends()?;
        Ok(repair)
    }

    pub fn set_write_fault_for_test(&mut self, fault: SessionWriteFault) {
        self.write_fault = fault;
    }

    fn append_record(&mut self, record: &SessionRecord) -> Result<(), SessionError> {
        if let Some(reason) = &self.broken {
            return Err(SessionError::WriteBroken(reason.clone()));
        }
        validate_task_record_kind(self.schema_version, record)
            .map_err(|message| SessionError::Config(message.into()))?;
        if self.is_task_manager() {
            self.check_task_manager_writer()?;
        }
        if self.pending_recovery.torn_tail.is_some() {
            return Err(SessionError::Config(
                "cannot append records while torn tail truncation is pending".into(),
            ));
        }
        match self.write_fault {
            SessionWriteFault::None => {}
            SessionWriteFault::FailNextChecklistCommit
                if !matches!(record, SessionRecord::TaskPlanCommitted { .. }) => {}
            SessionWriteFault::FailNextPlanCommit
                if !matches!(record, SessionRecord::PlanRevisionCommitted { .. }) => {}
            SessionWriteFault::FailNextCompactionCommit
                if !matches!(record, SessionRecord::Compaction { .. }) => {}
            SessionWriteFault::FailNextOnce
            | SessionWriteFault::FailNextChecklistCommit
            | SessionWriteFault::FailNextPlanCommit
            | SessionWriteFault::FailNextCompactionCommit => {
                self.write_fault = SessionWriteFault::None;
                let msg = "injected session write fault (once)".to_string();
                self.broken = Some(msg.clone());
                return Err(SessionError::Io(std::io::Error::other(msg)));
            }
            SessionWriteFault::FailAlways => {
                let msg = "injected session write fault (always)".to_string();
                self.broken = Some(msg.clone());
                return Err(SessionError::Io(std::io::Error::other(msg)));
            }
            SessionWriteFault::FailAfterWrites(remaining) => {
                if remaining == 0 {
                    self.write_fault = SessionWriteFault::FailAlways;
                    let msg = "injected session write fault (after writes)".to_string();
                    self.broken = Some(msg.clone());
                    return Err(SessionError::Io(std::io::Error::other(msg)));
                }
                self.write_fault = SessionWriteFault::FailAfterWrites(remaining - 1);
            }
        }
        let bytes = serialize_session_record_line(record)?;
        let pre_len = match self.file.metadata() {
            Ok(m) => m.len(),
            Err(e) => {
                self.broken = Some(e.to_string());
                return Err(SessionError::Io(e));
            }
        };
        let res = self
            .file
            .write_all(&bytes)
            .and_then(|()| self.file.flush())
            .and_then(|()| self.file.sync_data());
        if let Err(e) = res {
            let _ = self
                .file
                .set_len(pre_len)
                .and_then(|()| self.file.sync_data());
            self.broken = Some(e.to_string());
            return Err(SessionError::Io(e));
        }
        Ok(())
    }

    /// Finding 1: allocate and advance `next_seq` ONLY after `append_record`
    /// commits durably, preventing seq gaps on failed/indeterminate writes.
    fn commit_record(
        &mut self,
        build: impl FnOnce(u64) -> SessionRecord,
    ) -> Result<u64, SessionError> {
        let seq = self.next_seq;
        let next_seq = seq
            .checked_add(1)
            .ok_or_else(|| SessionError::Config("session seq overflow".into()))?;
        let record = build(seq);
        let managed = if self.is_managed_child() {
            let mut next = self.managed.clone();
            if self.managed_recovery_pending() {
                return Err(SessionError::Config(
                    "RECONCILE_REQUIRED: incomplete child log".into(),
                ));
            }
            next.replay(&record, &self.session_id)
                .map_err(|e| SessionError::Config(e.into()))?;
            Some(next)
        } else {
            None
        };
        self.append_record(&record)?;
        if let Some(next) = managed {
            self.managed = next;
        }
        self.next_seq = next_seq;
        Ok(seq)
    }

    pub(crate) fn append_task_plan(
        &mut self,
        contract_hash: &str,
        tool_call_id: &str,
        items: Vec<crate::task_plan::Item>,
        delivered: bool,
    ) -> Result<crate::task_plan::Snapshot, SessionError> {
        if !self.supports_checklist() {
            return Err(SessionError::Config("checklist requires a v2 session".into()));
        }
        let revision = self.next_seq;
        let reply = delivered.then(|| crate::task_plan::reply(tool_call_id,
            &crate::task_plan::result(Some(revision), &items, false)));
        let snapshot = crate::task_plan::Snapshot {
            revision, contract_hash: contract_hash.to_string(), items, reply, needs_recheck: false,
        };
        self.commit_record(|seq| SessionRecord::TaskPlanCommitted {
            seq,
            timestamp_ms: now_ms(),
            contract_hash: snapshot.contract_hash.clone(),
            tool_call_id: tool_call_id.to_string(),
            items: snapshot.items.clone(),
            reply: snapshot.reply.clone(),
        })?;
        if let Some(ref reply_msg) = snapshot.reply {
            self.active_messages.push(reply_msg.clone());
            self.active_origins.push(MessageOrigin::Tool);
            self.active_message_sources
                .push(ActiveMessageSource::LogRecord(revision));
        }
        Ok(snapshot)
    }

    /// Last durably committed session sequence number (`0` when only the header exists).
    pub fn committed_seq(&self) -> u64 {
        self.next_seq.saturating_sub(1)
    }

    pub fn active_origins(&self) -> &[MessageOrigin] {
        &self.active_origins
    }

    pub fn persisted_pinned_prefix(&self) -> Option<&PersistedPinnedPrefix> {
        self.pinned_prefix.as_ref()
    }

    pub fn effective_pinned_prefix(&self) -> Option<&[Value]> {
        self.effective_pinned_prefix
            .as_deref()
            .or_else(|| self.pinned_prefix.as_ref().map(|p| p.pinned_prefix.as_slice()))
    }

    /// Durably persist Q1 and its exact rendered pinned prefix outside the
    /// replaceable compaction tail. The full rendered Q1 occurrence identity
    /// (`goal`, `pinned_user_message`, `pinned_prefix`) is immutable once set:
    /// any attempt to replace it with different bytes (even for the same goal)
    /// is rejected fail-closed.
    pub fn append_pinned_prefix(
        &mut self,
        goal: &str,
        pinned_prefix: &[Value],
    ) -> Result<u64, SessionError> {
        let pinned_user_message = pinned_prefix
            .last()
            .cloned()
            .ok_or_else(|| SessionError::Config("pinned_prefix must not be empty".into()))?;
        let candidate = PersistedPinnedPrefix {
            goal: goal.to_string(),
            pinned_user_message: pinned_user_message.clone(),
            pinned_prefix: pinned_prefix.to_vec(),
        };
        candidate.validate().map_err(SessionError::Config)?;
        if let Some(existing) = &self.pinned_prefix {
            if existing == &candidate {
                return Ok(self.committed_seq());
            }
            return Err(SessionError::Config(
                "cannot replace immutable initial pinned Q1 prefix with different bytes or goal".into(),
            ));
        }
        let (stored_goal, stored_goal_span) = match pinned_user_message
            .get("content")
            .and_then(Value::as_str)
            .and_then(|content| content.rfind(candidate.goal.as_str()))
        {
            Some(start) => (None, Some((start, start + candidate.goal.len()))),
            None => (Some(candidate.goal.clone()), None),
        };
        let seq = self.commit_record(|seq| SessionRecord::PinnedPrefix {
            seq,
            timestamp_ms: now_ms(),
            goal: stored_goal,
            goal_span: stored_goal_span,
            pinned_user_message: None,
            pinned_prefix: candidate.pinned_prefix.clone(),
        })?;
        self.effective_pinned_prefix = Some(candidate.pinned_prefix.clone());
        self.pinned_prefix_seq = Some(seq);
        self.pinned_prefix = Some(candidate);
        Ok(seq)
    }

    /// Record an explicit segment-level stable-region update (e.g., PC-4 skill
    /// index install/uninstall) without mutating the immutable initial Q1 pin.
    pub fn append_segment_prefix_update(
        &mut self,
        reason: &str,
        pinned_prefix: &[Value],
    ) -> Result<u64, SessionError> {
        if reason.trim().is_empty() {
            return Err(SessionError::Config(
                "segment_prefix_update requires a non-empty reason".into(),
            ));
        }
        let Some(initial) = &self.pinned_prefix else {
            return Err(SessionError::Config(
                "segment_prefix_update requires an immutable initial pinned_prefix first".into(),
            ));
        };
        validate_pinned_prefix_messages(pinned_prefix).map_err(SessionError::Config)?;
        let user_contains_q1 = pinned_prefix
            .last()
            .and_then(|m| m.get("content"))
            .and_then(Value::as_str)
            .is_some_and(|c| c.contains(initial.goal.as_str()));
        if !user_contains_q1 {
            return Err(SessionError::Config(
                "segment_prefix_update must preserve immutable initial goal Q1".into(),
            ));
        }
        let seq = self.commit_record(|seq| SessionRecord::SegmentPrefixUpdate {
            seq,
            timestamp_ms: now_ms(),
            reason: reason.to_string(),
            pinned_prefix: pinned_prefix.to_vec(),
        })?;
        self.effective_pinned_prefix = Some(pinned_prefix.to_vec());
        self.pinned_prefix_seq = Some(seq);
        Ok(seq)
    }

    /// Record an explicit host-authorized continuation of an unfinished
    /// durable request during crash recovery.
    pub fn append_turn_continuation(&mut self, active_goal: &str) -> Result<u64, SessionError> {
        if active_goal.trim().is_empty() {
            return Err(SessionError::Config(
                "turn_continuation requires a non-empty active_goal".into(),
            ));
        }
        if self.pinned_prefix.is_none() {
            return Err(SessionError::Config(
                "turn_continuation requires an initial pinned_prefix".into(),
            ));
        }
        self.commit_record(|seq| SessionRecord::TurnContinuation {
            seq,
            timestamp_ms: now_ms(),
            active_goal: active_goal.to_string(),
        })
    }

    /// Persist the authoritative inherited active user-turn occurrence into a
    /// branched child log without mutating its visible projected tail.
    fn append_active_user_turn(&mut self, message: Value) -> Result<u64, SessionError> {
        if self.pinned_prefix.is_none() {
            return Err(SessionError::Config(
                "active_user_turn requires an initial pinned_prefix".into(),
            ));
        }
        validate_session_message_shape(&message).map_err(SessionError::Config)?;
        validate_message_origin(&message, MessageOrigin::UserTurn).map_err(SessionError::Config)?;
        validate_active_user_turn_content(&message).map_err(SessionError::Config)?;
        self.commit_record(|seq| SessionRecord::ActiveUserTurn {
            seq,
            timestamp_ms: now_ms(),
            message,
        })
    }

    pub fn append_message_with_origin(
        &mut self,
        message: Value,
        origin: MessageOrigin,
    ) -> Result<u64, SessionError> {
        validate_session_message_shape(&message).map_err(SessionError::Config)?;
        validate_message_origin(&message, origin).map_err(SessionError::Config)?;
        let msg_for_index = message.clone();
        let seq = self.commit_record(|seq| SessionRecord::Message {
            seq,
            timestamp_ms: now_ms(),
            message,
            origin: Some(origin),
        })?;
        self.active_messages.push(msg_for_index);
        self.active_origins.push(origin);
        self.active_message_sources
            .push(ActiveMessageSource::LogRecord(seq));
        Ok(seq)
    }

    /// Generic unannotated message append.
    ///
    /// On provenance-versioned sessions, assigns strictly non-authoritative
    /// origins (`HostInstruction` for `user`, non-terminal `Assistant` for
    /// `assistant`, `Tool` for `tool`, `System` for `system`) and NEVER mints
    /// `UserTurn` or `AssistantTerminal` from visible message bytes. Callers
    /// granting operator or terminal authority must call
    /// [`SessionStore::append_message_with_origin`].
    pub fn append_message(&mut self, message: Value) -> Result<u64, SessionError> {
        if self.provenance_version.is_none() {
            validate_session_message_shape(&message).map_err(SessionError::Config)?;
            let derived = legacy_default_origin_for_message(&message).map_err(SessionError::Config)?;
            let msg_for_index = message.clone();
            let seq = self.commit_record(|seq| SessionRecord::Message {
                seq,
                timestamp_ms: now_ms(),
                message,
                origin: None,
            })?;
            self.active_messages.push(msg_for_index);
            self.active_origins.push(derived);
            self.active_message_sources
                .push(ActiveMessageSource::LogRecord(seq));
            return Ok(seq);
        }
        let origin = non_authoritative_origin_for_message(&message).map_err(SessionError::Config)?;
        self.append_message_with_origin(message, origin)
    }

    pub(crate) fn supports_summary_commit(&self) -> bool {
        matches!(self.schema_version, SESSION_SCHEMA_VERSION | CHECKLIST_SCHEMA_VERSION)
            && self.broken.is_none()
    }

    /// Build the durable `SessionLogRangeRef` backing a progressive summary
    /// staging snapshot against the currently committed session log state.
    pub(crate) fn build_summary_log_range(
        &self,
        pinned_prefix: &[Value],
        tail_messages: &[Value],
        tail_origins: &[MessageOrigin],
        prior_sealed_count: usize,
        start_occurrence: usize,
        end_occurrence: usize,
    ) -> Result<crate::compactor::SessionLogRangeRef, String> {
        let pinned_prefix_seq = self
            .pinned_prefix_seq
            .ok_or_else(|| "session has no durable pinned_prefix seq".to_string())?;
        if self.effective_pinned_prefix() != Some(pinned_prefix) {
            return Err("runtime pinned_prefix disagrees with durable session pinned_prefix".into());
        }
        if self.active_messages != tail_messages
            || self.active_origins != tail_origins
            || self.active_message_sources.len() != self.active_messages.len()
        {
            return Err(
                "runtime message history is not durably synced to the session log".into(),
            );
        }
        if prior_sealed_count > self.active_message_sources.len()
            || !self.active_message_sources[..prior_sealed_count]
                .iter()
                .all(|s| *s == ActiveMessageSource::SealedSummary)
        {
            return Err("session active sources disagree with prior sealed summary prefix".into());
        }
        let pinned_len = pinned_prefix.len();
        if start_occurrence != pinned_len.saturating_add(prior_sealed_count)
            || end_occurrence <= start_occurrence
            || end_occurrence > pinned_len.saturating_add(self.active_messages.len())
        {
            return Err("summary occurrence range is out of bounds for durable session tail".into());
        }

        let mut base_compaction: Option<crate::compactor::BaseCompactionSlice> = None;
        let mut base_entries: Vec<(&Value, MessageOrigin)> = Vec::new();
        let mut message_seqs: Vec<u64> = Vec::new();
        let mut message_entries: Vec<(u64, &Value, MessageOrigin)> = Vec::new();
        for idx in prior_sealed_count..self.active_message_sources.len() {
            match self.active_message_sources[idx] {
                ActiveMessageSource::CompactionSlot { seq, index } => {
                    if !message_seqs.is_empty() {
                        return Err(
                            "unexpected compaction slot after durable message records".into(),
                        );
                    }
                    match &mut base_compaction {
                        None => {
                            base_compaction = Some(crate::compactor::BaseCompactionSlice {
                                seq,
                                start_index: index,
                                end_index: index + 1,
                            });
                        }
                        Some(slice) => {
                            if slice.seq != seq || slice.end_index != index {
                                return Err(
                                    "non-contiguous compaction base slice in durable session".into(),
                                );
                            }
                            slice.end_index = index + 1;
                        }
                    }
                    base_entries.push((&self.active_messages[idx], self.active_origins[idx]));
                }
                ActiveMessageSource::LogRecord(seq) => {
                    if message_seqs.last().is_some_and(|&prev| seq <= prev) {
                        return Err("non-ascending durable message seqs in session".into());
                    }
                    if let Some(slice) = &base_compaction {
                        if seq <= slice.seq {
                            return Err(
                                "durable message seq precedes base compaction seq".into(),
                            );
                        }
                    }
                    message_seqs.push(seq);
                    message_entries.push((
                        seq,
                        &self.active_messages[idx],
                        self.active_origins[idx],
                    ));
                }
                ActiveMessageSource::SealedSummary | ActiveMessageSource::SyntheticRepair => {
                    return Err(
                        "unsummarized tail contains non-log-backed message source".into(),
                    );
                }
            }
        }

        let sum_count = end_occurrence - start_occurrence;
        let base_count = base_entries.len();
        let sum_log_count = sum_count.saturating_sub(base_count);
        let summarized_seqs = message_seqs
            .get(..sum_log_count)
            .ok_or_else(|| "summarized seq count exceeds durable message seqs".to_string())?
            .to_vec();
        let (start_seq, end_seq) = match (message_seqs.first(), message_seqs.last()) {
            (Some(&first), Some(&last)) => (first, last),
            _ => (0, 0),
        };
        let (summarized_start_seq, summarized_end_seq) =
            match (summarized_seqs.first(), summarized_seqs.last()) {
                (Some(&first), Some(&last)) => (first, last),
                _ => (0, 0),
            };
        let pinned_prefix_sha256 = crate::compactor::sha256_messages(pinned_prefix)
            .map_err(|e| format!("failed to hash pinned prefix: {e}"))?;
        let log_range_sha256 = crate::compactor::session_log_range_digest(
            &self.session_id,
            pinned_prefix_seq,
            pinned_prefix,
            base_compaction.as_ref(),
            &base_entries,
            &message_entries,
        )
        .map_err(|e| format!("failed to hash session log range: {e}"))?;

        Ok(crate::compactor::SessionLogRangeRef {
            session_id: self.session_id.clone(),
            pinned_prefix_seq,
            pinned_prefix_sha256,
            base_compaction,
            start_seq,
            end_seq,
            message_seqs,
            summarized_start_seq,
            summarized_end_seq,
            summarized_seqs,
            log_range_sha256,
        })
    }

    pub(crate) fn commit_progressive_summary_bound(
        &mut self,
        evidence: &Value,
        messages: Vec<Value>,
        expected_parent: &crate::compactor::ParentDispatchBinding,
        may_commit: impl FnOnce() -> bool,
    ) -> Result<CommittedSummaryV2State, SessionError> {
        self.commit_progressive_summary_inner(evidence, messages, Some(expected_parent), may_commit)
    }

    #[cfg(test)]
    pub(crate) fn commit_progressive_summary(
        &mut self,
        evidence: &Value,
        messages: Vec<Value>,
        may_commit: impl FnOnce() -> bool,
    ) -> Result<CommittedSummaryV2State, SessionError> {
        self.commit_progressive_summary_inner(evidence, messages, None, may_commit)
    }

    fn verify_candidate_summary_v2_chain(
        &self,
        evidence: &Value,
        head: &str,
        expected_bytes_len: usize,
        messages: &[Value],
        expected_parent: Option<&crate::compactor::ParentDispatchBinding>,
    ) -> Result<(), SessionError> {
        let prev_head = match evidence.get("previous_evidence_sha256") {
            Some(Value::Null) => None,
            Some(Value::String(prev)) if is_valid_sha256_hex(prev) && prev != head => {
                Some(prev.as_str())
            }
            _ => {
                return Err(SessionError::Config(
                    "prepared v2 evidence has invalid previous_evidence_sha256".into(),
                ));
            }
        };
        let mut candidate_chain = if let Some(prev) = prev_head {
            let max_prev = MAX_SUMMARY_CHAIN_RECORDS.checked_sub(1).ok_or_else(|| {
                SessionError::Config("prepared v2 evidence exceeds chain record budget".into())
            })?;
            let remaining_bytes = MAX_SUMMARY_CHAIN_BYTES
                .checked_sub(expected_bytes_len)
                .ok_or_else(|| {
                    SessionError::Config("prepared v2 evidence exceeds chain byte guard".into())
                })?;
            let prev_chain = load_summary_v2_chain_with_limits(
                &self.session_dir,
                &self.session_id,
                prev,
                Some(head),
                max_prev,
                remaining_bytes,
            )
            .map_err(|err| {
                SessionError::Config(format!(
                    "cannot quarantine torn prepared sidecar: previous head {prev} failed to load: {err}"
                ))
            })?;
            let prev_binding = crate::compactor::ProjectionEvidenceBinding {
                session_id: &self.session_id,
                session_log: &self.jsonl_path,
                parent: None,
            };
            if crate::compactor::extract_v2_committed_state(&prev_chain, prev, &prev_binding)
                .is_none()
            {
                return Err(SessionError::Config(format!(
                    "cannot quarantine torn prepared sidecar: previous head {prev} failed chain verification"
                )));
            }
            prev_chain
        } else {
            Vec::new()
        };
        candidate_chain.push(evidence.clone());
        let binding = crate::compactor::ProjectionEvidenceBinding {
            session_id: &self.session_id,
            session_log: &self.jsonl_path,
            parent: expected_parent,
        };
        if crate::compactor::extract_v2_committed_state(&candidate_chain, head, &binding)
            .filter(|state| state.committed_tail_messages == messages)
            .is_none()
        {
            return Err(SessionError::Config(
                "cannot quarantine torn prepared sidecar: candidate v2 chain did not verify"
                    .into(),
            ));
        }
        Ok(())
    }

    fn commit_progressive_summary_inner(
        &mut self,
        evidence: &Value,
        messages: Vec<Value>,
        expected_parent: Option<&crate::compactor::ParentDispatchBinding>,
        may_commit: impl FnOnce() -> bool,
    ) -> Result<CommittedSummaryV2State, SessionError> {
        if !self.supports_summary_commit() {
            return Err(SessionError::Config("session is not a healthy PC-5 commit boundary".into()));
        }
        let head = evidence["evidence_sha256"].as_str().filter(|id| is_valid_sha256_hex(id))
            .ok_or_else(|| SessionError::Config("invalid prepared v2 digest".into()))?;
        if evidence["session_id"].as_str() != Some(self.session_id.as_str()) {
            return Err(SessionError::Config("prepared projection evidence session_id does not match session".into()));
        }
        if summary_record_session_seq(evidence) != Some(self.committed_seq()) {
            return Err(SessionError::Config("prepared projection boundary_evidence session_seq does not match durable session sequence".into()));
        }
        let log_range = summary_record_log_range(evidence)
            .ok_or_else(|| SessionError::Config("prepared projection evidence missing or invalid session_log_range".into()))?;
        if log_range.session_id != self.session_id {
            return Err(SessionError::Config("prepared projection session_log_range session_id does not match session".into()));
        }
        let pinned_matches = match (self.effective_pinned_prefix(), self.pinned_prefix_seq) {
            (Some(expected_prefix), Some(expected_pin_seq)) => {
                log_range.pinned_prefix_seq == expected_pin_seq
                    && crate::compactor::sha256_messages(expected_prefix).ok().as_deref()
                        == Some(log_range.pinned_prefix_sha256.as_str())
            }
            _ => false,
        };
        if !pinned_matches {
            return Err(SessionError::Config("prepared projection evidence pinned prefix does not match persisted session prefix".into()));
        }
        let prior_sealed = evidence["prior_sealed_count"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .ok_or_else(|| SessionError::Config("prepared projection evidence missing prior_sealed_count".into()))?;
        let expected_range_sources = active_sources_from_log_range(&log_range);
        let sources_match = self
            .active_message_sources
            .get(..prior_sealed)
            .is_some_and(|prefix| {
                prefix
                    .iter()
                    .all(|s| *s == ActiveMessageSource::SealedSummary)
            })
            && self.active_message_sources.get(prior_sealed..)
                == Some(expected_range_sources.as_slice());
        if !sources_match {
            return Err(SessionError::Config("prepared projection session_log_range does not match durable session message sources".into()));
        }
        if summary_record_input_tail_origins(evidence).as_deref() != Some(self.active_origins.as_slice()) {
            return Err(SessionError::Config("prepared projection boundary_evidence occurrence_origins do not match durable session origins".into()));
        }
        if let Some(parent) = expected_parent {
            if evidence["parent_epoch"].as_str() != Some(parent.parent_epoch.as_str())
                || evidence["parent_message_count"].as_u64() != Some(parent.parent_message_count as u64)
                || evidence["parent_request_digest"].as_str() != Some(parent.parent_request_digest.as_str())
            {
                return Err(SessionError::Config("prepared projection evidence parent dispatch binding does not match".into()));
            }
        }
        let bytes = crate::compactor::bounded_json(evidence, SUMMARY_RECORD_BYTES)
            .map_err(|err| SessionError::Config(err.to_string()))?;
        let path = summary_v2_record_path(&self.session_dir, &self.session_id, head);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut file) => {
                file.write_all(&bytes)?;
                file.flush()?;
                file.sync_all()?;
                sync_parent_dir(&path);
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let meta = fs::symlink_metadata(&path)?;
                if !meta.file_type().is_file() {
                    return Err(SessionError::Config(
                        "prepared v2 projection sidecar path is not a regular file".into(),
                    ));
                }
                if meta.len() > bytes.len() as u64 {
                    return Err(SessionError::Config(
                        "conflicting prepared v2 projection sidecar already exists at head path"
                            .into(),
                    ));
                }
                let existing = {
                    let mut buf = Vec::new();
                    File::open(&path)?
                        .take(bytes.len() as u64 + 1)
                        .read_to_end(&mut buf)?;
                    buf
                };
                if existing == bytes {
                    // A prior prepared-only attempt already wrote these exact bytes.
                    File::options().write(true).open(&path)?.sync_all()?;
                } else if is_torn_prepared_sidecar(&existing, &bytes) {
                    // Quarantine the torn orphan only after the previous head (if any)
                    // and full candidate chain verify, then write and verify from disk.
                    self.verify_candidate_summary_v2_chain(
                        evidence,
                        head,
                        bytes.len(),
                        &messages,
                        expected_parent,
                    )?;
                    let _orphan = quarantine_torn_summary_sidecar(
                        &self.session_dir,
                        &self.session_id,
                        head,
                        &path,
                    )?;
                    write_summary_v2_record_new(&path, &bytes)?;
                } else {
                    return Err(SessionError::Config(
                        "conflicting prepared v2 projection sidecar already exists at head path"
                            .into(),
                    ));
                }
            }
            Err(err) => return Err(SessionError::Io(err)),
        }
        let chain = load_summary_v2_chain(&self.session_dir, &self.session_id, head)?;
        let binding = crate::compactor::ProjectionEvidenceBinding {
            session_id: &self.session_id,
            session_log: &self.jsonl_path,
            parent: expected_parent,
        };
        let state = crate::compactor::extract_v2_committed_state(&chain, head, &binding)
            .filter(|state| state.committed_tail_messages == messages)
            .ok_or_else(|| SessionError::Config("prepared v2 chain did not verify against replacement bytes".into()))?;
        if !may_commit() {
            return Err(SessionError::Config("summary publication cancelled or deadline expired".into()));
        }
        let committed_origins = state.committed_tail_origins.clone();
        let messages_for_index = messages.clone();
        let new_sealed = state.sealed_summaries.len();
        let last_sealed = state
            .sealed_summaries
            .last()
            .expect("verified v2 chain has sealed summary");
        let tail_keep_start = last_sealed
            .end_occurrence
            .checked_sub(state.pinned_len)
            .ok_or_else(|| SessionError::Config("v2 summary end_occurrence below pinned_len".into()))?;
        let mut next_sources = vec![ActiveMessageSource::SealedSummary; new_sealed];
        next_sources.extend_from_slice(
            self.active_message_sources
                .get(tail_keep_start..)
                .ok_or_else(|| SessionError::Config("v2 summary end_occurrence out of range".into()))?,
        );
        self.commit_record(|seq| SessionRecord::Compaction {
            seq, timestamp_ms: now_ms(),
            compactor: format!("{}{head}", crate::compactor::SUMMARY_V2_COMPACTOR_PREFIX),
            messages,
            origins: Some(committed_origins.clone()),
        })?;
        self.active_messages = messages_for_index;
        self.active_origins = committed_origins;
        self.active_message_sources = next_sources;
        Ok(state)
    }

    pub fn append_compaction_with_origins(
        &mut self,
        compactor: &str,
        messages: Vec<Value>,
        origins: Vec<MessageOrigin>,
    ) -> Result<u64, SessionError> {
        if compactor.starts_with(crate::compactor::SUMMARY_V2_COMPACTOR_PREFIX) {
            return Err(SessionError::Config("reserved v2 summary commit label".into()));
        }
        if origins.len() != messages.len() {
            return Err(SessionError::Config(
                "compaction origins length does not match messages length".into(),
            ));
        }
        for (msg, origin) in messages.iter().zip(origins.iter().copied()) {
            validate_session_message_shape(msg).map_err(SessionError::Config)?;
            validate_message_origin(msg, origin).map_err(SessionError::Config)?;
        }
        if self.is_task_manager() {
            screen_task_data(&compactor, None, &[])?;
        }
        let origins_out = origins.clone();
        let messages_for_index = messages.clone();
        let seq = self.commit_record(|seq| SessionRecord::Compaction {
            seq,
            timestamp_ms: now_ms(),
            compactor: compactor.to_string(),
            messages,
            origins: Some(origins_out),
        })?;
        let source_len = messages_for_index.len();
        self.active_messages = messages_for_index;
        self.active_origins = origins;
        self.active_message_sources = (0..source_len)
            .map(|index| ActiveMessageSource::CompactionSlot { seq, index })
            .collect();
        Ok(seq)
    }

    /// Convenience compaction append without explicit origins.
    ///
    /// On provenance-versioned sessions, NEVER reconstructs origins from wire
    /// role or visible message bytes:
    /// - Empty replacement (`messages.is_empty()`) commits empty origins.
    /// - Exact prefix of current durable active history preserves every
    ///   existing host-owned origin verbatim (including non-terminal
    ///   `Assistant` and `HostInstruction`).
    /// - Any replacement whose correspondence to the current prefix cannot be
    ///   established fails closed and requires [`SessionStore::append_compaction_with_origins`].
    pub fn append_compaction(
        &mut self,
        compactor: &str,
        messages: Vec<Value>,
    ) -> Result<u64, SessionError> {
        if self.provenance_version.is_none() {
            if compactor.starts_with(crate::compactor::SUMMARY_V2_COMPACTOR_PREFIX) {
                return Err(SessionError::Config("reserved v2 summary commit label".into()));
            }
            let mut derived = Vec::with_capacity(messages.len());
            for msg in &messages {
                validate_session_message_shape(msg).map_err(SessionError::Config)?;
                derived.push(legacy_default_origin_for_message(msg).map_err(SessionError::Config)?);
            }
            if self.is_task_manager() {
                screen_task_data(&compactor, None, &[])?;
            }
            let messages_for_index = messages.clone();
            let seq = self.commit_record(|seq| SessionRecord::Compaction {
                seq,
                timestamp_ms: now_ms(),
                compactor: compactor.to_string(),
                messages,
                origins: None,
            })?;
            let source_len = messages_for_index.len();
            self.active_messages = messages_for_index;
            self.active_origins = derived;
            self.active_message_sources = (0..source_len)
                .map(|index| ActiveMessageSource::CompactionSlot { seq, index })
                .collect();
            return Ok(seq);
        }
        if messages.is_empty() {
            return self.append_compaction_with_origins(compactor, messages, Vec::new());
        }
        if self.active_messages.len() == self.active_origins.len()
            && messages.len() <= self.active_messages.len()
            && self.active_messages[..messages.len()] == messages[..]
        {
            let preserved = self.active_origins[..messages.len()].to_vec();
            return self.append_compaction_with_origins(compactor, messages, preserved);
        }
        Err(SessionError::Config(
            "append_compaction on a provenance-versioned session requires explicit origins via append_compaction_with_origins when replacement messages do not match an existing active prefix".into(),
        ))
    }

    pub fn append_settlement_unknown(
        &mut self,
        source: &str,
        reason: &str,
        tool_call_id: Option<&str>,
        tool_name: Option<&str>,
    ) -> Result<u64, SessionError> {
        if self.is_task_manager() {
            // No execution means no obligation and no fallback execution marker.
            return Err(SessionError::Config(
                "task manager does not accept settlement records".into(),
            ));
        }
        let res = self.commit_record(|seq| SessionRecord::SettlementUnknown {
            seq,
            timestamp_ms: now_ms(),
            source: source.to_string(),
            reason: reason.to_string(),
            tool_call_id: tool_call_id.map(str::to_string),
            tool_name: tool_name.map(str::to_string),
        });
        if let Err(ref err) = res {
            // Finding 3: an indeterminate SettlementUnknown write MUST NOT disappear
            // behind a clean prefix on the next resume. Write a durable companion marker
            // blocking ordinary resume until an operator inspects the workspace.
            let marker = self
                .session_dir
                .join(format!("{}.unsettled.json", self.session_id));
            let payload = json!({
                "schema_version": SESSION_SCHEMA_VERSION,
                "session_id": self.session_id,
                "source": source,
                "reason": reason,
                "tool_call_id": tool_call_id,
                "tool_name": tool_name,
                "write_error": err.to_string(),
                "timestamp_ms": now_ms(),
            });
            if let Ok(bytes) = serde_json::to_vec_pretty(&payload) {
                if let Ok(mut f) = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&marker)
                {
                    let _ = f
                        .write_all(&bytes)
                        .and_then(|()| f.flush())
                        .and_then(|()| f.sync_all());
                    sync_parent_dir(&marker);
                }
            }
        }
        res
    }

    pub fn append_skill_state(&mut self, skill: PersistedSkill) -> Result<u64, SessionError> {
        self.commit_record(|seq| SessionRecord::SkillState {
            seq,
            timestamp_ms: now_ms(),
            skill,
        })
    }

    pub fn append_tool_call_dispatched(
        &mut self,
        tool_call_id: &str,
        tool_name: &str,
    ) -> Result<u64, SessionError> {
        self.commit_record(|seq| SessionRecord::ToolCallDispatched {
            seq,
            timestamp_ms: now_ms(),
            tool_call_id: tool_call_id.to_string(),
            tool_name: tool_name.to_string(),
        })
    }

    pub fn append_tool_call_completed(
        &mut self,
        tool_call_id: &str,
        tool_name: &str,
    ) -> Result<u64, SessionError> {
        self.commit_record(|seq| SessionRecord::ToolCallCompleted {
            seq,
            timestamp_ms: now_ms(),
            tool_call_id: tool_call_id.to_string(),
            tool_name: tool_name.to_string(),
        })
    }

    pub fn append_tool_call_recovered(
        &mut self,
        tool_call_id: &str,
        tool_name: &str,
    ) -> Result<u64, SessionError> {
        self.commit_record(|seq| SessionRecord::ToolCallRecovered {
            seq,
            timestamp_ms: now_ms(),
            tool_call_id: tool_call_id.to_string(),
            tool_name: tool_name.to_string(),
        })
    }

    pub fn append_workspace_anchor(
        &mut self,
        anchor: &WorkspaceAnchor,
    ) -> Result<u64, SessionError> {
        self.commit_record(|seq| SessionRecord::WorkspaceAnchor {
            seq,
            timestamp_ms: now_ms(),
            tree_sha: anchor.tree_sha.clone(),
            head_tracked: anchor.head_tracked.clone(),
            index_tracked: anchor.index_tracked.clone(),
        })
    }

    /// Provider-safe hashed affinity scope for this persistent session (PC-3 C5).
    pub fn affinity_scope(&self) -> String {
        derive_session_affinity_scope(&self.session_id)
    }

    /// Persist the active cache-epoch and stable-region SHA-256 digests in the per-session
    /// `.cache-epoch.json` sidecar (under the exclusive session lock, leaving the durable
    /// `.jsonl` transcript byte-untouched, PC-3 C4).
    pub fn save_cache_epoch(
        &mut self,
        epoch_id: &str,
        stable_region_sha256: &str,
    ) -> Result<(), SessionError> {
        if !is_valid_sha256_hex(epoch_id) || !is_valid_sha256_hex(stable_region_sha256) {
            return Err(SessionError::Config(
                "cache_epoch digests must be 64 lowercase hex characters".into(),
            ));
        }
        let payload = serde_json::to_vec(&PersistedCacheEpoch {
            epoch_id: epoch_id.to_string(),
            stable_region_sha256: stable_region_sha256.to_string(),
        })
        .map_err(|e| SessionError::Config(e.to_string()))?;
        let path = cache_epoch_sidecar_path(&self.session_dir, &self.session_id);
        let tmp = self
            .session_dir
            .join(format!("{}.cache-epoch.tmp", self.session_id));
        fs::write(&tmp, &payload)?;
        if fs::rename(&tmp, &path).is_err() {
            let _ = fs::remove_file(&path);
            fs::rename(&tmp, &path)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checklist_replay_rejects_wrong_witness_and_recovers_only_complete_commit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("work");
        let dir = tmp.path().join("sessions");
        fs::create_dir(&root).unwrap();
        let mut store = SessionStore::create_with_checklist(&dir, &root).unwrap();
        let id = store.session_id().to_owned();
        let path = store.jsonl_path().to_owned();
        let hash = "0123456789abcdef";
        let items = |text: &str| crate::task_plan::parse(
            &serde_json::json!({"items":[{"text":text,"status":"pending"}]}), ""
        ).unwrap().unwrap();
        store.append_tool_call_dispatched("first", "task_plan").unwrap();
        let first = store.append_task_plan(hash, "first", items("old"), false).unwrap();
        store.append_tool_call_dispatched("second", "task_plan").unwrap();
        let prefix = fs::read(&path).unwrap();
        let second = store.append_task_plan(hash, "second", items("new"), false).unwrap();
        drop(store);

        let complete = fs::read_to_string(&path).unwrap();
        let reopened = SessionStore::open_for_resume(&dir, &id, &root).unwrap();
        let state = reopened.resumed().unwrap();
        assert_eq!(state.task_plan.as_ref().unwrap().revision, second.revision);
        assert!(state.repaired_tool_calls.is_empty());
        assert!(state.messages.is_empty(), "withheld commits never become orphan replies");
        drop(reopened);

        // Wrong name with valid sequence and intact JSON is not a tear and
        // must not authenticate an otherwise well-formed state transition.
        let mut records: Vec<Value> = complete.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
        records[second.revision as usize - 1]["tool_name"] = serde_json::json!("write_file");
        let wrong = records.iter().map(|r| format!("{r}\n")).collect::<String>();
        fs::write(&path, &wrong).unwrap();
        let error = SessionStore::open_for_resume(&dir, &id, &root).err().unwrap();
        assert!(error.to_string().contains("no matching dispatch witness"), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), wrong);

        let torn = &complete.as_bytes()[..complete.len() - 3];
        assert!(torn.starts_with(&prefix));
        fs::write(&path, torn).unwrap();
        let reopened = SessionStore::open_for_resume(&dir, &id, &root).unwrap();
        let state = reopened.resumed().unwrap();
        assert_eq!(state.task_plan.as_ref().unwrap().revision, first.revision);
        assert!(state.task_plan.as_ref().unwrap().needs_recheck);
        assert_eq!(state.repaired_tool_calls[0].tool_call_id, "second");
        assert!(state.consumed_tool_call_ids.contains(&"second".to_string()));
        assert!(reopened.has_pending_torn_tail());
        assert_eq!(fs::read(&path).unwrap(), torn, "open must be nonmutating");
        drop(reopened);

        fs::write(&path, complete).unwrap();
        let mut reopened = SessionStore::open_for_resume(&dir, &id, &root).unwrap();
        reopened.append_compaction("checkpoint_restart", vec![]).unwrap();
        drop(reopened);
        let reopened = SessionStore::open_for_resume(&dir, &id, &root).unwrap();
        let state = reopened.resumed().unwrap();
        assert!(state.task_plan.is_none(), "committed restart clears the active view");
        assert!(state.consumed_tool_call_ids.contains(&"second".to_string()));
    }
    use serde_json::json;
    use std::fs::{self, OpenOptions};
    use std::io::Write;

    #[test]
    fn checklist_replay_rejects_only_the_changed_paired_commit_fields() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("work");
        let dir = tmp.path().join("sessions");
        fs::create_dir(&root).unwrap();
        let mut store = SessionStore::create_with_checklist(&dir, &root).unwrap();
        let id = store.session_id().to_owned();
        let path = store.jsonl_path().to_owned();
        let args = json!({"items":[{"text":"inspect","status":"pending"}]});
        let items = crate::task_plan::parse(&args, "").unwrap().unwrap();
        store
            .append_message(json!({"role":"assistant", "tool_calls":[{
                "id":"plan", "type":"function", "function":{"name":"task_plan", "arguments":args.to_string()}
            }]}))
            .unwrap();
        store
            .append_tool_call_dispatched("plan", "task_plan")
            .unwrap();
        let committed = store
            .append_task_plan("0123456789abcdef", "plan", items, true)
            .unwrap();
        drop(store);

        let reopened = SessionStore::open_for_resume(&dir, &id, &root).unwrap();
        let state = reopened.resumed().unwrap();
        assert_eq!(state.messages.last(), committed.reply.as_ref());
        assert_eq!(
            state.task_plan.as_ref().unwrap().revision,
            committed.revision
        );
        assert!(state.repaired_tool_calls.is_empty());
        drop(reopened);

        let raw = fs::read_to_string(&path).unwrap();
        let records: Vec<Value> = raw
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        let commit = records.len() - 1;
        assert_eq!(records[commit]["kind"], "task_plan_committed");
        let cases = [
            (
                "reply contents",
                "task_plan_committed has an invalid paired reply",
            ),
            (
                "withheld",
                "withheld task_plan_committed conflicts with a pending transcript call",
            ),
            (
                "v1 header",
                "invalid task_plan_committed record identity/version",
            ),
        ];
        for (case, expected) in cases {
            let mut changed = records.clone();
            match case {
                "reply contents" => changed[commit]["reply"]["content"] = json!("altered reply"),
                "withheld" => changed[commit]["reply"] = Value::Null,
                "v1 header" => changed[0]["schema_version"] = json!(1),
                _ => unreachable!(),
            }
            let changed = changed.iter().map(|r| format!("{r}\n")).collect::<String>();
            fs::write(&path, &changed).unwrap();
            match SessionStore::open_for_resume(&dir, &id, &root) {
                Err(SessionError::Corrupt { line, message }) => {
                    assert_eq!(line, commit + 1, "{case}");
                    assert_eq!(message, expected, "{case}");
                }
                Err(other) => panic!("{case}: wrong rejection: {other}"),
                Ok(_) => panic!("{case}: corrupt commit admitted"),
            }
            assert_eq!(fs::read_to_string(&path).unwrap(), changed);
        }
    }

    #[test]
    fn req01_default_session_dir_uses_user_profile_and_fails_closed() {
        #[cfg(windows)]
        {
            let dir = default_session_dir_with(|k| match k {
                "LOCALAPPDATA" => Some(OsString::from(r"C:\Users\Alice\AppData\Local")),
                _ => None,
            })
            .unwrap();
            assert_eq!(
                dir,
                PathBuf::from(r"C:\Users\Alice\AppData\Local")
                    .join("vb-agent")
                    .join("sessions")
            );
            assert!(matches!(
                default_session_dir_with(|_| None),
                Err(SessionError::Config(_))
            ));
        }
        #[cfg(not(windows))]
        {
            let dir = default_session_dir_with(|k| match k {
                "XDG_DATA_HOME" => Some(OsString::from("/tmp/xdg")),
                _ => None,
            })
            .unwrap();
            assert_eq!(dir, PathBuf::from("/tmp/xdg/vb-agent/sessions"));
            let home_dir = default_session_dir_with(|k| match k {
                "HOME" => Some(OsString::from("/home/alice")),
                _ => None,
            })
            .unwrap();
            assert_eq!(
                home_dir,
                PathBuf::from("/home/alice/.local/share/vb-agent/sessions")
            );
            assert!(matches!(
                default_session_dir_with(|_| None),
                Err(SessionError::Config(_))
            ));
        }
    }

    #[test]
    fn req04_create_append_resume_and_reject_invalid_ids_and_workspace_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws_a = tmp.path().join("ws_a");
        let ws_b = tmp.path().join("ws_b");
        fs::create_dir_all(&ws_a).unwrap();
        fs::create_dir_all(&ws_b).unwrap();

        for bad in ["", "../escape", "a/b", r"a\b", "bad id", "a.b", "CON"] {
            assert!(matches!(
                validate_session_id(bad),
                Err(SessionError::InvalidId(_))
            ));
        }

        let mut store = SessionStore::create_with_id(&sessions, "sess_roundtrip_1", &ws_a).unwrap();
        let seq1 = store
            .append_message(json!({"role": "assistant", "content": "hello"}))
            .unwrap();
        assert_eq!(seq1, 1);
        let lock_path = store.lock_path().to_path_buf();
        let jsonl_path = store.jsonl_path().to_path_buf();
        drop(store);
        assert!(lock_path.exists(), "lock sidecar must never be unlinked");

        let mismatch = SessionStore::open_for_resume(&sessions, "sess_roundtrip_1", &ws_b);
        assert!(matches!(
            mismatch,
            Err(SessionError::WorkspaceMismatch { .. })
        ));

        let mut resumed =
            SessionStore::open_for_resume(&sessions, "sess_roundtrip_1", &ws_a).unwrap();
        assert_eq!(resumed.resumed().unwrap().messages.len(), 1);
        let seq2 = resumed
            .append_message(json!({"role": "user", "content": "next"}))
            .unwrap();
        assert_eq!(seq2, 2);
        drop(resumed);

        let lines: Vec<String> = fs::read_to_string(&jsonl_path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn req05_continue_selects_latest_for_workspace_and_fails_closed_when_absent() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws_a = tmp.path().join("ws_a");
        let ws_b = tmp.path().join("ws_b");
        let ws_c = tmp.path().join("ws_c");
        for d in [&ws_a, &ws_b, &ws_c] {
            fs::create_dir_all(d).unwrap();
        }

        {
            let mut s1 = SessionStore::create_with_id(&sessions, "a_old", &ws_a).unwrap();
            s1.append_message(json!({"role": "assistant", "content": "old"}))
                .unwrap();
        }
        std::thread::sleep(Duration::from_millis(25));
        {
            let mut s2 = SessionStore::create_with_id(&sessions, "a_new", &ws_a).unwrap();
            s2.append_message(json!({"role": "assistant", "content": "new"}))
                .unwrap();
        }
        std::thread::sleep(Duration::from_millis(25));
        {
            let mut s3 = SessionStore::create_with_id(&sessions, "b_newest", &ws_b).unwrap();
            s3.append_message(json!({"role": "assistant", "content": "other"}))
                .unwrap();
        }

        let continued = SessionStore::open_latest_for_workspace(&sessions, &ws_a).unwrap();
        assert_eq!(continued.session_id(), "a_new");
        drop(continued);

        let absent = SessionStore::open_latest_for_workspace(&sessions, &ws_c);
        assert!(matches!(
            absent,
            Err(SessionError::NoMatchingSession { .. })
        ));
    }

    #[test]
    fn req06_active_os_lock_rejects_second_writer() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let store = SessionStore::create_with_id(&sessions, "locked_sess", &ws).unwrap();
        let second = SessionStore::open_for_resume(&sessions, "locked_sess", &ws);
        assert!(matches!(second, Err(SessionError::Locked { .. })));
        drop(store);

        let third = SessionStore::open_for_resume(&sessions, "locked_sess", &ws).unwrap();
        assert_eq!(third.session_id(), "locked_sess");
    }

    #[test]
    fn req07_torn_tail_repaired_with_sidecar_and_interior_corruption_fails_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let jsonl_path = {
            let mut s = SessionStore::create_with_id(&sessions, "torn_ok", &ws).unwrap();
            s.append_message(json!({"role": "assistant", "content": "good"}))
                .unwrap();
            s.jsonl_path().to_path_buf()
        };
        let valid_len = fs::metadata(&jsonl_path).unwrap().len();
        let partial = br#"{"kind":"message","seq":2,"timestamp_ms":123,"message":{"role":"ass"#;
        {
            let mut f = OpenOptions::new().append(true).open(&jsonl_path).unwrap();
            f.write_all(partial).unwrap();
            f.sync_all().unwrap();
        }
        let expected_sha = sha256_hex(partial);

        let mut resumed = SessionStore::open_for_resume(&sessions, "torn_ok", &ws).unwrap();
        // Finding 6: open_for_resume must NOT mutate disk before recovery commit!
        assert!(resumed.has_pending_torn_tail());
        assert_eq!(
            fs::metadata(&jsonl_path).unwrap().len(),
            valid_len + partial.len() as u64
        );
        let report = resumed
            .commit_pending_recovery()
            .unwrap()
            .expect("torn tail must be reported");
        assert_eq!(report.byte_start, valid_len);
        assert_eq!(report.byte_end, valid_len + partial.len() as u64);
        assert_eq!(report.byte_len, partial.len());
        assert_eq!(report.sha256, expected_sha);
        assert!(report.sidecar_path.is_file());
        let sidecar: Value =
            serde_json::from_str(&fs::read_to_string(&report.sidecar_path).unwrap()).unwrap();
        assert_eq!(sidecar["sha256"], expected_sha);
        assert_eq!(sidecar["byte_start"], valid_len);
        assert_eq!(sidecar["byte_end"], valid_len + partial.len() as u64);
        assert_eq!(sidecar["discarded_hex"], hex_encode(partial));
        assert!(sidecar.get("discarded_utf8_lossy").is_none());
        assert_eq!(fs::metadata(&jsonl_path).unwrap().len(), valid_len);
        let seq2 = resumed
            .append_message(json!({"role": "user", "content": "after_repair"}))
            .unwrap();
        assert_eq!(seq2, 2);
        drop(resumed);

        // Negative cases: complete syntax-invalid trailing line (ends with \n),
        // schema-invalid complete record, broken seq.
        for (id, corrupt_tail) in [
            (
                "complete_bad_json",
                b"{\"kind\":\"message\",broken}\n".as_slice(),
            ),
            (
                "schema_invalid",
                b"{\"kind\":\"unknown_variant\",\"seq\":2}\n".as_slice(),
            ),
            (
                "schema_invalid_no_nl",
                b"{\"kind\":\"unknown_variant\",\"seq\":2}".as_slice(),
            ),
            (
                "broken_seq",
                b"{\"kind\":\"message\",\"seq\":9,\"timestamp_ms\":1,\"message\":{\"role\":\"user\",\"content\":\"x\"}}\n"
                    .as_slice(),
            ),
        ] {
            let path = {
                let mut s = SessionStore::create_with_id(&sessions, id, &ws).unwrap();
                s.append_message(json!({"role": "assistant", "content": "ok"}))
                    .unwrap();
                s.jsonl_path().to_path_buf()
            };
            {
                let mut f = OpenOptions::new().append(true).open(&path).unwrap();
                f.write_all(corrupt_tail).unwrap();
                f.sync_all().unwrap();
            }
            let before = fs::read(&path).unwrap();
            let res = SessionStore::open_for_resume(&sessions, id, &ws);
            assert!(
                matches!(res, Err(SessionError::Corrupt { .. })),
                "case {id} must fail closed"
            );
            assert_eq!(
                fs::read(&path).unwrap(),
                before,
                "case {id} must not mutate file"
            );
        }

        // Interior syntax error (corrupt line followed by valid line).
        let interior_path = {
            let mut s = SessionStore::create_with_id(&sessions, "interior_bad", &ws).unwrap();
            s.append_message(json!({"role": "assistant", "content": "ok"}))
                .unwrap();
            s.jsonl_path().to_path_buf()
        };
        {
            let mut f = OpenOptions::new()
                .append(true)
                .open(&interior_path)
                .unwrap();
            f.write_all(b"{\"broken\n").unwrap();
            f.write_all(
                b"{\"kind\":\"message\",\"seq\":3,\"timestamp_ms\":1,\"message\":{\"role\":\"user\",\"content\":\"tail\"}}\n",
            )
            .unwrap();
        }
        let before = fs::read(&interior_path).unwrap();
        assert!(matches!(
            SessionStore::open_for_resume(&sessions, "interior_bad", &ws),
            Err(SessionError::Corrupt { line: 3, .. })
        ));
        assert_eq!(fs::read(&interior_path).unwrap(), before);
    }

    #[test]
    fn req08_and_req09_dangling_tool_repair_preserves_settlement_unknown() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let jsonl_path = {
            let mut s = SessionStore::create_with_id(&sessions, "unsettled_sess", &ws).unwrap();
            s.append_message(json!({
                "role": "assistant",
                "content": null,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "run_command", "arguments": "{\"argv\":[\"echo\",\"hi\"]}"}
                }]
            }))
            .unwrap();
            s.append_settlement_unknown(
                "execute_tool",
                "command settlement unknown",
                Some("call_1"),
                Some("run_command"),
            )
            .unwrap();
            s.jsonl_path().to_path_buf()
        };

        let mut resumed = SessionStore::open_for_resume(&sessions, "unsettled_sess", &ws).unwrap();
        resumed.commit_pending_recovery().unwrap();
        let r = resumed.resumed().unwrap();
        assert_eq!(r.repaired_tool_calls.len(), 1);
        assert_eq!(r.repaired_tool_calls[0].tool_call_id, "call_1");
        assert_eq!(r.repaired_tool_calls[0].tool_name, "run_command");
        assert_eq!(r.messages.len(), 2);
        assert_eq!(r.messages[1]["role"], "tool");
        assert_eq!(r.messages[1]["tool_call_id"], "call_1");
        assert!(
            r.has_settlement_unknown(),
            "SettlementUnknown must be preserved"
        );
        assert_eq!(r.settlement_obligations.len(), 1);
        drop(resumed);

        // Second reopen: synthetic tool result was persisted durably (no re-repair),
        // AND SettlementUnknown obligation is STILL preserved!
        let resumed2 = SessionStore::open_for_resume(&sessions, "unsettled_sess", &ws).unwrap();
        let r2 = resumed2.resumed().unwrap();
        assert!(r2.repaired_tool_calls.is_empty());
        assert_eq!(r2.messages.len(), 2);
        assert!(r2.has_settlement_unknown());
        let raw = fs::read_to_string(&jsonl_path).unwrap();
        assert!(raw.contains("\"kind\":\"settlement_unknown\""));
    }

    #[test]
    fn req10_replacement_compaction_restores_latest_and_suffix() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        {
            let mut s = SessionStore::create_with_id(&sessions, "compact_sess", &ws).unwrap();
            s.append_message(json!({"role": "assistant", "content": "old-1"}))
                .unwrap();
            s.append_message(json!({"role": "user", "content": "old-2"}))
                .unwrap();
            s.append_compaction_with_origins(
                "trace-fold",
                vec![json!({"role": "user", "content": "[trace-fold: 2 message(s) compacted]"})],
                vec![MessageOrigin::HostInstruction],
            )
            .unwrap();
            s.append_message(json!({"role": "assistant", "content": "after-compact"}))
                .unwrap();
        }

        let resumed = SessionStore::open_for_resume(&sessions, "compact_sess", &ws).unwrap();
        let msgs = &resumed.resumed().unwrap().messages;
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0]["content"], "[trace-fold: 2 message(s) compacted]");
        assert_eq!(msgs[1]["content"], "after-compact");
    }

    #[test]
    fn req11_skill_state_persists_latest_per_qualified_id() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        {
            let mut s = SessionStore::create_with_id(&sessions, "skill_sess", &ws).unwrap();
            s.append_skill_state(PersistedSkill {
                id: "project:guide".into(),
                frontmatter_sha256: "aaa".into(),
                body_sha256: "bbb".into(),
                file_sha256: "ccc".into(),
                tool_call_id: Some("sk1".into()),
            })
            .unwrap();
            s.append_skill_state(PersistedSkill {
                id: "project:guide".into(),
                frontmatter_sha256: "aaa2".into(),
                body_sha256: "bbb2".into(),
                file_sha256: "ccc2".into(),
                tool_call_id: Some("sk2".into()),
            })
            .unwrap();
        }

        let resumed = SessionStore::open_for_resume(&sessions, "skill_sess", &ws).unwrap();
        let skills = &resumed.resumed().unwrap().skills;
        assert_eq!(skills.len(), 1);
        assert_eq!(skills[0].id, "project:guide");
        assert_eq!(skills[0].tool_call_id.as_deref(), Some("sk2"));
        assert_eq!(skills[0].file_sha256, "ccc2");
    }

    #[test]
    fn pc3_affinity_scope_derivation_matrix_and_privacy() {
        let is_64_lower_hex = |s: &str| {
            s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };

        let raw_a = "sess-secret-alpha-12345";
        let raw_b = "sess-secret-beta-67890";
        let scope_a1 = derive_session_affinity_scope(raw_a);
        let scope_a2 = derive_session_affinity_scope(raw_a);
        let scope_b = derive_session_affinity_scope(raw_b);
        assert_eq!(scope_a1, scope_a2, "same session => same scope");
        assert_ne!(scope_a1, scope_b, "different sessions => different scopes");
        assert!(is_64_lower_hex(&scope_a1));
        assert!(is_64_lower_hex(&scope_b));
        assert!(!scope_a1.contains(raw_a));

        // Child scope is deterministic, 64-char hex, and never equals parent scope.
        let child1 = derive_child_affinity_scope(&scope_a1, "approval_reviewer:m1");
        let child2 = derive_child_affinity_scope(&scope_a1, "approval_reviewer:m1");
        let child_other = derive_child_affinity_scope(&scope_a1, "worker:sub1");
        assert_eq!(child1, child2);
        assert_ne!(child1, scope_a1);
        assert_ne!(child1, child_other);
        assert!(is_64_lower_hex(&child1));
        assert!(!child1.contains("approval_reviewer"));

        // Ephemeral nonces hash cleanly and differ per nonce.
        let eph1 = derive_ephemeral_affinity_scope("nonce-run-1");
        let eph2 = derive_ephemeral_affinity_scope("nonce-run-2");
        assert_ne!(eph1, eph2);
        assert!(is_64_lower_hex(&eph1));
        assert!(!eph1.contains("nonce-run-1"));

        // Persistent SessionStore: affinity_scope survives compaction & resume; CacheEpoch persists.
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        let epoch_a = "a".repeat(64);
        let stable_a = "b".repeat(64);
        let scope_before = {
            let mut s = SessionStore::create_with_id(&sessions, raw_a, &ws).unwrap();
            let sc = s.affinity_scope();
            assert_eq!(sc, scope_a1);
            s.save_cache_epoch(&epoch_a, &stable_a).unwrap();
            s.append_compaction_with_origins(
                "truncate",
                vec![json!({"role": "user", "content": "c"})],
                vec![MessageOrigin::HostInstruction],
            )
            .unwrap();
            assert_eq!(s.affinity_scope(), sc, "compaction must not change session affinity scope");
            sc
        };
        let reopened = SessionStore::open_for_resume(&sessions, raw_a, &ws).unwrap();
        assert_eq!(reopened.affinity_scope(), scope_before);
        let persisted = reopened
            .resumed()
            .unwrap()
            .last_cache_epoch
            .as_ref()
            .expect("persisted cache epoch must survive resume");
        assert_eq!(persisted.epoch_id, epoch_a);
        assert_eq!(persisted.stable_region_sha256, stable_a);
    }

    #[test]
    fn pc4_session_new_branch_resume_scope_and_parent_immutability() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let epoch_parent = "1".repeat(64);
        let stable_parent = "2".repeat(64);

        let (parent_id, parent_scope, parent_jsonl_path, parent_epoch_path) = {
            let mut parent = SessionStore::create(&sessions, &ws).unwrap();
            let pid = parent.session_id().to_string();
            let pscope = parent.affinity_scope();
            parent
                .append_message(json!({"role": "assistant", "content": "parent-turn-1"}))
                .unwrap();
            parent
                .append_message(json!({"role": "user", "content": "parent-followup"}))
                .unwrap();
            parent.save_cache_epoch(&epoch_parent, &stable_parent).unwrap();
            let jpath = parent.jsonl_path().to_path_buf();
            let epath = cache_epoch_sidecar_path(&sessions, &pid);
            (pid, pscope, jpath, epath)
        };

        let parent_jsonl_before = fs::read(&parent_jsonl_path).unwrap();
        let parent_epoch_before = fs::read(&parent_epoch_path).unwrap();

        // 1. /new => distinct session id, distinct affinity scope, no resumed history/epoch.
        let new_store = SessionStore::create(&sessions, &ws).unwrap();
        assert_ne!(new_store.session_id(), parent_id);
        assert_ne!(new_store.affinity_scope(), parent_scope);
        assert!(new_store.resumed().is_none());
        drop(new_store);

        // 2. branch => new scope, copies parent history, fresh epoch (no parent cache_epoch sidecar),
        //    and leaves parent files 100% byte-untouched even after branch writes.
        let mut branched = SessionStore::branch_from(&sessions, &parent_id, &ws).unwrap();
        let branch_id = branched.session_id().to_string();
        let branch_scope = branched.affinity_scope();
        assert_ne!(branch_id, parent_id);
        assert_ne!(branch_scope, parent_scope);
        let resumed_branch = branched.resumed().expect("branched session carries parent tail");
        assert_eq!(resumed_branch.messages.len(), 2);
        assert_eq!(resumed_branch.messages[0]["content"], "parent-turn-1");
        assert_eq!(resumed_branch.messages[1]["content"], "parent-followup");
        assert!(
            resumed_branch.last_cache_epoch.is_none(),
            "branch must start its own epoch rather than mutating or claiming parent epoch sidecar"
        );
        branched
            .append_message(json!({"role": "assistant", "content": "branch-only-turn"}))
            .unwrap();
        branched
            .save_cache_epoch(&"3".repeat(64), &stable_parent)
            .unwrap();
        drop(branched);

        assert_eq!(
            fs::read(&parent_jsonl_path).unwrap(),
            parent_jsonl_before,
            "branching and writing to branch must leave parent jsonl byte-untouched"
        );
        assert_eq!(
            fs::read(&parent_epoch_path).unwrap(),
            parent_epoch_before,
            "branching must leave parent cache_epoch sidecar byte-untouched"
        );

        // 3. resume of parent => identical scope and preserved epoch sidecar.
        let resumed_parent = SessionStore::open_for_resume(&sessions, &parent_id, &ws).unwrap();
        assert_eq!(resumed_parent.affinity_scope(), parent_scope);
        let persisted = resumed_parent
            .resumed()
            .unwrap()
            .last_cache_epoch
            .as_ref()
            .expect("parent epoch preserved");
        assert_eq!(persisted.epoch_id, epoch_parent);
        assert_eq!(persisted.stable_region_sha256, stable_parent);
        assert_eq!(resumed_parent.resumed().unwrap().messages.len(), 2);
    }

    #[test]
    fn f_c2_torn_prepared_sidecar_classification_and_quarantine_helpers() {
        let expected = br#"{"attempt":1,"evidence_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","schema":"vbag-projection-evidence/3"}"#;

        // Torn cases: empty, strict prefix, NUL-padded prefix, truncated JSON object.
        assert!(is_torn_prepared_sidecar(b"", expected));
        assert!(is_torn_prepared_sidecar(&expected[..1], expected));
        assert!(is_torn_prepared_sidecar(&expected[..expected.len() / 2], expected));
        assert!(is_torn_prepared_sidecar(&expected[..expected.len() - 1], expected));
        let mut nul_padded = expected[..24].to_vec();
        nul_padded.resize(40, 0u8);
        assert!(is_torn_prepared_sidecar(&nul_padded, expected));
        assert!(is_torn_prepared_sidecar(b"{\"partial\":true", expected));

        // Non-torn cases: exact match, complete valid JSON, conflicting non-JSON, syntax garbage, oversized.
        assert!(!is_torn_prepared_sidecar(expected, expected));
        assert!(!is_torn_prepared_sidecar(b"{}", expected));
        assert!(!is_torn_prepared_sidecar(b"{\"different\":true}", expected));
        assert!(!is_torn_prepared_sidecar(b"conflicting orphan", expected));
        assert!(!is_torn_prepared_sidecar(b"{broken}", expected));
        let mut oversized = expected.to_vec();
        oversized.push(b' ');
        assert!(!is_torn_prepared_sidecar(&oversized, expected));

        // Quarantine helper increments .orphan-1, .orphan-2 without clobbering.
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let sid = "sess_quarantine";
        let head = "a".repeat(64);
        let path = summary_v2_record_path(dir, sid, &head);

        fs::write(&path, b"{\"first_tear\":1").unwrap();
        let orphan1 = quarantine_torn_summary_sidecar(dir, sid, &head, &path).unwrap();
        assert_eq!(
            orphan1,
            dir.join(format!("{sid}.projection-v2.{head}.json.orphan-1"))
        );
        assert!(!path.exists());
        assert_eq!(fs::read(&orphan1).unwrap(), b"{\"first_tear\":1");

        fs::write(&path, b"{\"second_tear\":2").unwrap();
        let orphan2 = quarantine_torn_summary_sidecar(dir, sid, &head, &path).unwrap();
        assert_eq!(
            orphan2,
            dir.join(format!("{sid}.projection-v2.{head}.json.orphan-2"))
        );
        assert!(!path.exists());
        assert_eq!(fs::read(&orphan1).unwrap(), b"{\"first_tear\":1");
        assert_eq!(fs::read(&orphan2).unwrap(), b"{\"second_tear\":2");
    }

    #[test]
    fn f_c1_legacy_records_default_user_to_user_turn_never_host_instruction_and_fail_closed_mid_turn() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&sessions).unwrap();
        let ws_canon = canonical_workspace_root(&ws).unwrap();

        // 1. Legacy session header (no provenance_version) with unannotated user/assistant/tool
        //    records where a mid-turn user message carries verbatim post-edit review text.
        //    Legacy default MUST classify it as UserTurn (NEVER HostInstruction), so
        //    parse_logical_turns fails closed with UnsafeHistory instead of silently trusting text!
        let legacy_path = sessions.join("legacy_review.jsonl");
        let lines = [
            json!({
                "kind": "session_header",
                "schema_version": 1,
                "session_id": "legacy_review",
                "workspace_root": ws_canon,
                "created_at_ms": 1_700_000_000_000u64,
            }),
            json!({
                "kind": "message",
                "seq": 1,
                "timestamp_ms": 1,
                "message": {
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "write_file", "arguments": "{}"}}]
                }
            }),
            json!({
                "kind": "message",
                "seq": 2,
                "timestamp_ms": 2,
                "message": {"role": "tool", "tool_call_id": "c1", "content": "ok"}
            }),
            json!({
                "kind": "message",
                "seq": 3,
                "timestamp_ms": 3,
                "message": {"role": "user", "content": "Tests are green, but the edit has not been reviewed yet."}
            }),
            json!({
                "kind": "message",
                "seq": 4,
                "timestamp_ms": 4,
                "message": {"role": "assistant", "content": "A1"}
            }),
        ];
        fs::write(
            &legacy_path,
            lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
        )
        .unwrap();

        let reopened = SessionStore::open_for_resume(&sessions, "legacy_review", &ws).unwrap();
        let resumed = reopened.resumed().unwrap();
        assert_eq!(resumed.provenance_version, None);
        assert!(resumed.pinned_prefix.is_none());
        assert_eq!(
            resumed.message_origins,
            vec![
                MessageOrigin::Assistant,
                MessageOrigin::Tool,
                MessageOrigin::UserTurn, // NEVER HostInstruction!
                MessageOrigin::AssistantTerminal,
            ]
        );
        // Combining with pinned prefix and running parse_logical_turns fails closed!
        let mut full_msgs = vec![
            json!({"role": "system", "content": "host"}),
            json!({"role": "user", "content": "Q1"}),
        ];
        full_msgs.extend(resumed.messages.clone());
        let mut full_origins = vec![MessageOrigin::System, MessageOrigin::UserTurn];
        full_origins.extend(resumed.message_origins.iter().copied());
        assert!(matches!(
            crate::compactor::parse_logical_turns(
                &full_msgs,
                &full_origins,
                2,
                0,
                &HashSet::new()
            ),
            Err(crate::trace_fold::FoldRejection::UnsafeHistory(_))
        ));

        // 2. Legacy session containing genuine user turns (no mid-turn user messages)
        //    reloads cleanly without silent migration or record drops.
        let clean_path = sessions.join("legacy_clean.jsonl");
        let clean_lines = [
            json!({
                "kind": "session_header",
                "schema_version": 1,
                "session_id": "legacy_clean",
                "workspace_root": ws_canon,
                "created_at_ms": 1_700_000_000_000u64,
            }),
            json!({"kind": "message", "seq": 1, "timestamp_ms": 1, "message": {"role": "assistant", "content": "A1"}}),
            json!({"kind": "message", "seq": 2, "timestamp_ms": 2, "message": {"role": "user", "content": "Q2"}}),
            json!({"kind": "message", "seq": 3, "timestamp_ms": 3, "message": {"role": "assistant", "content": "A2"}}),
        ];
        fs::write(
            &clean_path,
            clean_lines.iter().map(|l| format!("{l}\n")).collect::<String>(),
        )
        .unwrap();
        let clean = SessionStore::open_for_resume(&sessions, "legacy_clean", &ws).unwrap();
        let clean_resumed = clean.resumed().unwrap();
        assert_eq!(
            clean_resumed.message_origins,
            vec![
                MessageOrigin::AssistantTerminal,
                MessageOrigin::UserTurn,
                MessageOrigin::AssistantTerminal,
            ]
        );
        let mut msgs = vec![
            json!({"role": "system", "content": "host"}),
            json!({"role": "user", "content": "Q1"}),
        ];
        msgs.extend(clean_resumed.messages.clone());
        let mut origs = vec![MessageOrigin::System, MessageOrigin::UserTurn];
        origs.extend(clean_resumed.message_origins.iter().copied());
        let seg = crate::compactor::parse_logical_turns(&msgs, &origs, 2, 0, &HashSet::new()).unwrap();
        assert_eq!(seg.turns.len(), 2);
        assert_eq!(seg.boundary_indices, vec![2, 3]);

        // 3. Unknown provenance_version fails closed as Corrupt.
        let bad_ver_path = sessions.join("bad_prov_ver.jsonl");
        fs::write(
            &bad_ver_path,
            format!(
                "{}\n",
                json!({
                    "kind": "session_header",
                    "schema_version": 1,
                    "provenance_version": 99,
                    "session_id": "bad_prov_ver",
                    "workspace_root": ws_canon,
                    "created_at_ms": 1_700_000_000_000u64,
                })
            ),
        )
        .unwrap();
        assert!(matches!(
            SessionStore::open_for_resume(&sessions, "bad_prov_ver", &ws),
            Err(SessionError::Corrupt { line: 1, .. })
        ));
    }

    #[test]
    fn f_c1_provenance_versioned_session_rejects_missing_or_tampered_origins_and_pinned_prefix() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let (sid, path) = {
            let mut s = SessionStore::create_with_id(&sessions, "prov_tamper", &ws).unwrap();
            let pin = vec![
                json!({"role": "system", "content": "sys"}),
                json!({"role": "user", "content": "Q1"}),
            ];
            s.append_pinned_prefix("Q1", &pin).unwrap();
            assert!(
                s.append_pinned_prefix("Q2-mutated", &pin).is_err(),
                "store must refuse mutating Q1 goal"
            );
            let same_goal_diff_bytes = vec![
                json!({"role": "system", "content": "sys-tampered"}),
                json!({"role": "user", "content": "Q1"}),
            ];
            assert!(
                s.append_pinned_prefix("Q1", &same_goal_diff_bytes).is_err(),
                "store must refuse replacing immutable Q1 pin with same goal and different bytes"
            );
            s.append_message_with_origin(
                json!({"role": "user", "content": "review prompt"}),
                MessageOrigin::HostInstruction,
            )
            .unwrap();
            (s.session_id().to_owned(), s.jsonl_path().to_path_buf())
        };
        let baseline = fs::read_to_string(&path).unwrap();
        assert!(SessionStore::open_for_resume(&sessions, &sid, &ws).is_ok());

        // (1) Stripping origin from a Message in a provenance_version=1 session fails closed.
        let mut recs: Vec<Value> = baseline
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        recs[2].as_object_mut().unwrap().remove("origin");
        fs::write(&path, recs.iter().map(|r| format!("{r}\n")).collect::<String>()).unwrap();
        assert!(matches!(
            SessionStore::open_for_resume(&sessions, &sid, &ws),
            Err(SessionError::Corrupt { .. })
        ));

        // (2) Role-origin mismatch (claiming role=user message has origin=tool) fails closed.
        let mut recs2: Vec<Value> = baseline
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        recs2[2]["origin"] = json!("tool");
        fs::write(&path, recs2.iter().map(|r| format!("{r}\n")).collect::<String>()).unwrap();
        assert!(matches!(
            SessionStore::open_for_resume(&sessions, &sid, &ws),
            Err(SessionError::Corrupt { .. })
        ));

        // (3) Tampering PinnedPrefix to mutate Q1 on a second record fails closed.
        let mut recs3: Vec<Value> = baseline
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        recs3.push(json!({
            "kind": "pinned_prefix",
            "seq": 3,
            "timestamp_ms": 99,
            "goal": "FORGED-Q1",
            "pinned_user_message": {"role": "user", "content": "FORGED-Q1"},
            "pinned_prefix": [{"role": "system", "content": "sys"}, {"role": "user", "content": "FORGED-Q1"}],
        }));
        fs::write(&path, recs3.iter().map(|r| format!("{r}\n")).collect::<String>()).unwrap();
        assert!(matches!(
            SessionStore::open_for_resume(&sessions, &sid, &ws),
            Err(SessionError::Corrupt { .. })
        ));

        // (4) Tampering PinnedPrefix on replay with SAME goal but DIFFERENT rendered bytes fails closed.
        let mut recs4: Vec<Value> = baseline
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        recs4.push(json!({
            "kind": "pinned_prefix",
            "seq": 3,
            "timestamp_ms": 100,
            "goal": "Q1",
            "pinned_user_message": {"role": "user", "content": "Injected guidance\n\nQ1"},
            "pinned_prefix": [
                {"role": "system", "content": "sys"},
                {"role": "user", "content": "Injected guidance\n\nQ1"}
            ],
        }));
        fs::write(&path, recs4.iter().map(|r| format!("{r}\n")).collect::<String>()).unwrap();
        assert!(matches!(
            SessionStore::open_for_resume(&sessions, &sid, &ws),
            Err(SessionError::Corrupt { .. })
        ));
    }

    #[test]
    fn f_c1_active_user_turn_requires_present_nonblank_string_content() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let (sid, path) = {
            let mut s = SessionStore::create_with_id(&sessions, "prov_active_turn", &ws).unwrap();
            let pin = vec![
                json!({"role": "system", "content": "sys"}),
                json!({"role": "user", "content": "Q1"}),
            ];
            s.append_pinned_prefix("Q1", &pin).unwrap();
            // Write path must reject missing/null/array/blank content, not only blank strings.
            for bad in [
                json!({"role": "user"}),
                json!({"role": "user", "content": null}),
                json!({"role": "user", "content": [{"type": "text", "text": "Q2"}]}),
                json!({"role": "user", "content": "   "}),
            ] {
                assert!(
                    s.append_active_user_turn(bad.clone()).is_err(),
                    "write path must reject active_user_turn content {bad}"
                );
            }
            s.append_active_user_turn(json!({"role": "user", "content": "Q2"}))
                .unwrap();
            (s.session_id().to_owned(), s.jsonl_path().to_path_buf())
        };
        assert_eq!(
            SessionStore::open_for_resume(&sessions, &sid, &ws)
                .unwrap()
                .resumed()
                .and_then(|r| r.active_request_goal()),
            Some("Q2")
        );

        // Replay path must reject tampered non-string/blank content instead of
        // silently regressing the active request to the initial goal.
        let baseline = fs::read_to_string(&path).unwrap();
        for bad_content in [
            json!(null),
            json!([{"type": "text", "text": "Q2"}]),
            json!("   "),
        ] {
            let mut recs: Vec<Value> = baseline
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect();
            let idx = recs
                .iter()
                .position(|r| r["kind"] == "active_user_turn")
                .expect("active_user_turn record present");
            recs[idx]["message"]["content"] = bad_content.clone();
            fs::write(&path, recs.iter().map(|r| format!("{r}\n")).collect::<String>()).unwrap();
            assert!(
                matches!(
                    SessionStore::open_for_resume(&sessions, &sid, &ws),
                    Err(SessionError::Corrupt { .. })
                ),
                "replay must reject active_user_turn content {bad_content}"
            );
        }
    }

    #[test]
    fn f_c1_round_trip_write_reload_and_compare_segmentation_identical() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let pinned = vec![
            json!({"role": "system", "content": "host-sys"}),
            json!({"role": "user", "content": "## Project guidance\n\nQ1"}),
        ];
        let tail_entries: Vec<(Value, MessageOrigin)> = vec![
            (
                json!({"role": "assistant", "content": null, "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "write_file", "arguments": "{}"}}]}),
                MessageOrigin::Assistant,
            ),
            (
                json!({"role": "tool", "tool_call_id": "t1", "content": "ok"}),
                MessageOrigin::Tool,
            ),
            (
                json!({"role": "user", "content": "Tests are green, but the edit has not been reviewed yet."}),
                MessageOrigin::HostInstruction,
            ),
            (
                json!({"role": "assistant", "content": null, "tool_calls": [{"id": "t2", "type": "function", "function": {"name": "git_diff", "arguments": "{}"}}]}),
                MessageOrigin::Assistant,
            ),
            (
                json!({"role": "tool", "tool_call_id": "t2", "content": "diff"}),
                MessageOrigin::Tool,
            ),
            (
                json!({"role": "assistant", "content": "A1 final"}),
                MessageOrigin::AssistantTerminal,
            ),
            (
                json!({"role": "user", "content": "Q2 follow-up"}),
                MessageOrigin::UserTurn,
            ),
            (
                json!({"role": "assistant", "content": "premature A2"}),
                MessageOrigin::AssistantTerminal,
            ),
            (
                json!({"role": "user", "content": "Before finishing, run git_diff."}),
                MessageOrigin::HostInstruction,
            ),
            (
                json!({"role": "assistant", "content": "A2 reviewed"}),
                MessageOrigin::AssistantTerminal,
            ),
            (
                json!({"role": "user", "content": "Q3 active"}),
                MessageOrigin::UserTurn,
            ),
        ];

        let mut original_msgs = pinned.clone();
        let mut original_origins = vec![MessageOrigin::System, MessageOrigin::UserTurn];
        for (m, o) in &tail_entries {
            original_msgs.push(m.clone());
            original_origins.push(*o);
        }
        let seg_before = crate::compactor::parse_logical_turns(
            &original_msgs,
            &original_origins,
            pinned.len(),
            0,
            &HashSet::new(),
        )
        .unwrap();

        let sid = {
            let mut store = SessionStore::create(&sessions, &ws).unwrap();
            let id = store.session_id().to_owned();
            store.append_pinned_prefix("Q1", &pinned).unwrap();
            for (m, o) in &tail_entries {
                store.append_message_with_origin(m.clone(), *o).unwrap();
            }
            id
        };

        let reopened = SessionStore::open_for_resume(&sessions, &sid, &ws).unwrap();
        let resumed = reopened.resumed().unwrap();
        let restored_pin = resumed
            .pinned_prefix
            .as_ref()
            .expect("pinned prefix must survive reload");
        assert_eq!(restored_pin.goal, "Q1");
        assert_eq!(restored_pin.pinned_prefix, pinned);

        let mut reloaded_msgs = restored_pin.pinned_prefix.clone();
        reloaded_msgs.extend(resumed.messages.clone());
        let mut reloaded_origins = restored_pin.origins().unwrap();
        reloaded_origins.extend(resumed.message_origins.iter().copied());

        assert_eq!(reloaded_msgs, original_msgs);
        assert_eq!(reloaded_origins, original_origins);

        let seg_after = crate::compactor::parse_logical_turns(
            &reloaded_msgs,
            &reloaded_origins,
            restored_pin.pinned_prefix.len(),
            0,
            &HashSet::new(),
        )
        .unwrap();
        assert_eq!(
            seg_after, seg_before,
            "write -> reload -> segment round-trip must produce identical segmentation"
        );
        assert_eq!(seg_after.turns.len(), 3);
        assert_eq!(seg_after.boundary_indices, vec![2, 8, 12]);
        assert_eq!(seg_after.protected_tail_start, 8);
    }

    #[test]
    fn f_c1_provenance_writes_never_manufacture_terminal_or_user_turn_on_append_or_same_bytes_compaction() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&ws).unwrap();

        let pinned = vec![
            json!({"role": "system", "content": "host"}),
            json!({"role": "user", "content": "Q1"}),
        ];
        let host_note = json!({"role": "user", "content": "Before finishing, review your edit."});
        let length_stopped = json!({"role": "assistant", "content": "partial answer truncated by length"});

        // (1) Generic `append_message` on a provenance-versioned session MUST NOT grant
        //     `UserTurn` or `AssistantTerminal` from visible wire bytes.
        let sid_generic = {
            let mut s = SessionStore::create(&sessions, &ws).unwrap();
            let id = s.session_id().to_owned();
            s.append_pinned_prefix("Q1", &pinned).unwrap();
            s.append_message(host_note.clone()).unwrap();
            s.append_message(length_stopped.clone()).unwrap();
            id
        };
        let reopened_generic = SessionStore::open_for_resume(&sessions, &sid_generic, &ws).unwrap();
        let resumed_generic = reopened_generic.resumed().unwrap();
        assert_eq!(
            resumed_generic.message_origins,
            vec![MessageOrigin::HostInstruction, MessageOrigin::Assistant],
            "generic append_message must never manufacture UserTurn or AssistantTerminal"
        );
        assert!(
            !resumed_generic.ends_at_terminal_boundary(),
            "generic assistant append must not satisfy terminal boundary"
        );
        drop(reopened_generic);

        // (2) Same-bytes `append_compaction` on a provenance-versioned session with explicitly
        //     nonterminal `Assistant` and `HostInstruction` occurrences MUST preserve those exact
        //     origins on reload (never upgrading Assistant -> AssistantTerminal or HostInstruction -> UserTurn),
        //     and a non-prefix replacement without explicit origins MUST fail closed.
        let sid_compact = {
            let mut s = SessionStore::create(&sessions, &ws).unwrap();
            let id = s.session_id().to_owned();
            s.append_pinned_prefix("Q1", &pinned).unwrap();
            s.append_message_with_origin(host_note.clone(), MessageOrigin::HostInstruction)
                .unwrap();
            s.append_message_with_origin(length_stopped.clone(), MessageOrigin::Assistant)
                .unwrap();

            // Non-prefix replacement without explicit origins fails closed.
            let err = s
                .append_compaction(
                    "trace-fold",
                    vec![json!({"role": "assistant", "content": "synthesized replacement"})],
                )
                .unwrap_err();
            assert!(
                matches!(err, SessionError::Config(ref msg) if msg.contains("append_compaction_with_origins")),
                "non-prefix append_compaction must fail closed without explicit origins: {err:?}"
            );

            // Same-bytes compaction preserves existing exact origins verbatim.
            s.append_compaction("trace-fold", vec![host_note.clone(), length_stopped.clone()])
                .unwrap();
            id
        };
        let reopened_compact = SessionStore::open_for_resume(&sessions, &sid_compact, &ws).unwrap();
        let resumed_compact = reopened_compact.resumed().unwrap();
        assert_eq!(resumed_compact.messages, vec![host_note.clone(), length_stopped.clone()]);
        assert_eq!(
            resumed_compact.message_origins,
            vec![MessageOrigin::HostInstruction, MessageOrigin::Assistant],
            "same-bytes compaction must preserve HostInstruction and non-terminal Assistant on reload"
        );
        assert!(
            !resumed_compact.ends_at_terminal_boundary(),
            "length-stopped assistant must remain nonterminal after same-bytes compaction and reload"
        );

        // (3) Matched control: explicit `append_compaction_with_origins` + `AssistantTerminal`
        //     succeeds and round-trips authoritative origins cleanly.
        let mut s_ctrl = reopened_compact;
        let accepted = json!({"role": "assistant", "content": "final confirmed answer"});
        s_ctrl
            .append_compaction_with_origins(
                "trace-fold",
                vec![host_note.clone(), accepted.clone()],
                vec![MessageOrigin::HostInstruction, MessageOrigin::AssistantTerminal],
            )
            .unwrap();
        drop(s_ctrl);
        let reopened_ctrl = SessionStore::open_for_resume(&sessions, &sid_compact, &ws).unwrap();
        let resumed_ctrl = reopened_ctrl.resumed().unwrap();
        assert_eq!(
            resumed_ctrl.message_origins,
            vec![MessageOrigin::HostInstruction, MessageOrigin::AssistantTerminal]
        );
        assert!(resumed_ctrl.ends_at_terminal_boundary());
    }

    #[test]
    fn pc5_phase2_append_record_enforces_max_log_line_bytes_boundary() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&sessions).unwrap();
        fs::create_dir_all(&ws).unwrap();

        let mut store = SessionStore::create(&sessions, &ws).unwrap();
        let sid = store.session_id().to_owned();
        let log_path = store.jsonl_path().to_path_buf();
        let max_line = crate::compactor::MAX_LOG_LINE_BYTES;

        // Measure the exact serialized line overhead for seq 1 (single-digit seq,
        // 13-digit unix-ms timestamp) so we can hit the exact byte boundary.
        let probe_record = SessionRecord::Message {
            seq: 1,
            timestamp_ms: now_ms(),
            message: json!({"role": "user", "content": ""}),
            origin: Some(MessageOrigin::HostInstruction),
        };
        let base_line_len = serialize_session_record_line(&probe_record).unwrap().len();
        let exact_payload_len = max_line - base_line_len;

        // (1) Record serialized at the exact MAX_LOG_LINE_BYTES boundary is accepted.
        let before_at_cap_len = fs::metadata(&log_path).unwrap().len();
        let at_cap_msg = json!({"role": "user", "content": "a".repeat(exact_payload_len)});
        let seq1 = store
            .append_message_with_origin(at_cap_msg, MessageOrigin::HostInstruction)
            .expect("record at exact MAX_LOG_LINE_BYTES boundary must succeed");
        assert_eq!(seq1, 1);
        let after_at_cap_len = fs::metadata(&log_path).unwrap().len();
        assert_eq!(
            after_at_cap_len - before_at_cap_len,
            max_line as u64,
            "committed line must be exactly MAX_LOG_LINE_BYTES bytes"
        );

        // (2) Record 1 byte over MAX_LOG_LINE_BYTES is refused and leaves the log unchanged.
        let over_cap_msg = json!({"role": "user", "content": "b".repeat(exact_payload_len + 1)});
        let err = store
            .append_message_with_origin(over_cap_msg, MessageOrigin::HostInstruction)
            .expect_err("record exceeding MAX_LOG_LINE_BYTES must be refused");
        assert!(
            matches!(err, SessionError::Config(ref msg) if msg.contains("maximum log line size")),
            "expected Config size refusal, got: {err:?}"
        );
        assert_eq!(
            store.committed_seq(),
            1,
            "refused oversized write must not advance seq"
        );
        assert_eq!(
            fs::metadata(&log_path).unwrap().len(),
            after_at_cap_len,
            "refused oversized write must leave log file size unchanged"
        );

        // (3) Subsequent small write succeeds and session reopens cleanly.
        let seq2 = store
            .append_message_with_origin(
                json!({"role": "assistant", "content": "after refusal"}),
                MessageOrigin::AssistantTerminal,
            )
            .expect("session remains usable after oversized write refusal");
        assert_eq!(seq2, 2);
        drop(store);

        let reopened = SessionStore::open_for_resume(&sessions, &sid, &ws)
            .expect("session with exact-boundary record must reopen cleanly");
        assert_eq!(reopened.resumed().unwrap().messages.len(), 2);
    }

    #[test]
    fn pc5_phase2_load_summary_v2_chain_enforces_cumulative_byte_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let sid = "sess_chain_byte_guard";

        // Build 33 linked valid-JSON sidecars, each strictly <= SUMMARY_RECORD_BYTES
        // (~2 MiB) and count 33 << MAX_SUMMARY_CHAIN_RECORDS (4096), whose cumulative
        // byte size exceeds MAX_SUMMARY_CHAIN_BYTES (64 MiB).
        let payload_len = SUMMARY_RECORD_BYTES - 512;
        let pad = "p".repeat(payload_len);
        let mut prev: Option<String> = None;
        let mut heads = Vec::new();
        let mut cumulative = 0usize;
        for i in 0..33usize {
            let mut body = json!({
                "index": i,
                "previous_evidence_sha256": prev,
                "pad": pad,
            });
            let head = crate::compactor::sha256_json(&body);
            body["evidence_sha256"] = json!(head);
            let bytes = serde_json::to_vec(&body).unwrap();
            assert!(bytes.len() <= SUMMARY_RECORD_BYTES);
            fs::write(summary_v2_record_path(dir, sid, &head), &bytes).unwrap();
            cumulative += bytes.len();
            heads.push((head.clone(), cumulative));
            prev = Some(head);
        }

        // First 32 links stay within MAX_SUMMARY_CHAIN_BYTES (64 MiB) and load cleanly.
        let (ok_head, ok_bytes) = &heads[31];
        assert!(*ok_bytes <= MAX_SUMMARY_CHAIN_BYTES);
        let ok_chain = load_summary_v2_chain(dir, sid, ok_head)
            .expect("32-record chain within MAX_SUMMARY_CHAIN_BYTES must load");
        assert_eq!(ok_chain.len(), 32);

        // Exact 1-byte guard check via load_summary_v2_chain_with_limits.
        assert!(load_summary_v2_chain_with_limits(
            dir,
            sid,
            ok_head,
            None,
            MAX_SUMMARY_CHAIN_RECORDS,
            *ok_bytes,
        )
        .is_ok());
        let under_err = load_summary_v2_chain_with_limits(
            dir,
            sid,
            ok_head,
            None,
            MAX_SUMMARY_CHAIN_RECORDS,
            ok_bytes - 1,
        )
        .expect_err("cumulative bytes 1 byte over limit must fail closed");
        assert_eq!(under_err.kind(), std::io::ErrorKind::InvalidData);

        // 33rd link pushes cumulative bytes over MAX_SUMMARY_CHAIN_BYTES and fails with InvalidData.
        let (over_head, over_bytes) = &heads[32];
        assert!(*over_bytes > MAX_SUMMARY_CHAIN_BYTES);
        let err = load_summary_v2_chain(dir, sid, over_head)
            .expect_err("chain exceeding MAX_SUMMARY_CHAIN_BYTES must fail closed");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn pc5_phase2_v2_sidecar_rejects_duplicate_json_keys() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        let sid = "sess_dup_sidecar";
        let head = "a".repeat(64);
        let path = summary_v2_record_path(dir, sid, &head);

        // Positive control: unique keys load cleanly.
        let clean = format!(
            r#"{{"evidence_sha256":"{head}","previous_evidence_sha256":null,"boundary_evidence":{{"schema":"vbag-turn-boundary-evidence/2"}}}}"#
        );
        fs::write(&path, clean.as_bytes()).unwrap();
        assert_eq!(load_summary_v2_chain(dir, sid, &head).unwrap().len(), 1);

        // Top-level duplicate key must fail closed with InvalidData.
        let dup_top = format!(
            r#"{{"evidence_sha256":"{head}","previous_evidence_sha256":null,"previous_evidence_sha256":null}}"#
        );
        fs::write(&path, dup_top.as_bytes()).unwrap();
        let err_top = load_summary_v2_chain(dir, sid, &head)
            .expect_err("sidecar with top-level duplicate JSON key must fail closed");
        assert_eq!(err_top.kind(), std::io::ErrorKind::InvalidData);

        // Nested duplicate key must also fail closed with InvalidData.
        let dup_nested = format!(
            r#"{{"evidence_sha256":"{head}","previous_evidence_sha256":null,"boundary_evidence":{{"schema":"vbag-turn-boundary-evidence/1","schema":"vbag-turn-boundary-evidence/2"}}}}"#
        );
        fs::write(&path, dup_nested.as_bytes()).unwrap();
        let err_nested = load_summary_v2_chain(dir, sid, &head)
            .expect_err("sidecar with nested duplicate JSON key must fail closed");
        assert_eq!(err_nested.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn pc5_pinned_prefix_goal_span_deduplicates_and_rejects_malformed_variants() {
        let tmp = tempfile::tempdir().unwrap();
        let sessions = tmp.path().join("sessions");
        let ws = tmp.path().join("ws");
        fs::create_dir_all(&sessions).unwrap();
        fs::create_dir_all(&ws).unwrap();

        // Compact write stores goal_span instead of duplicating goal + pinned_user_message.
        let goal = "Large goal payload: ".to_string() + &"G".repeat(50_000);
        let wrapped = format!("Project guidance (AGENTS.md)\n\n{goal}");
        let pin = vec![
            json!({"role": "system", "content": "host"}),
            json!({"role": "user", "content": wrapped}),
        ];
        let (sid, log_path) = {
            let mut s = SessionStore::create(&sessions, &ws).unwrap();
            s.append_pinned_prefix(&goal, &pin).unwrap();
            (s.session_id().to_owned(), s.jsonl_path().to_path_buf())
        };
        let raw_lines: Vec<String> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        let pin_json: Value = serde_json::from_str(&raw_lines[1]).unwrap();
        assert!(pin_json.get("goal").is_none(), "goal must not be duplicated inline");
        assert!(
            pin_json.get("pinned_user_message").is_none(),
            "pinned_user_message must not be duplicated inline"
        );
        assert!(pin_json.get("goal_span").is_some(), "goal_span must be recorded");
        assert!(
            raw_lines[1].len() < goal.len() + 1024,
            "pinned_prefix line must store prompt once, got {} bytes for {} byte goal",
            raw_lines[1].len(),
            goal.len()
        );

        let reopened = SessionStore::open_for_resume(&sessions, &sid, &ws).unwrap();
        let restored = reopened.resumed().unwrap().pinned_prefix.as_ref().unwrap();
        assert_eq!(restored.goal, goal);
        assert_eq!(restored.pinned_prefix, pin);
        assert_eq!(restored.pinned_user_message, pin[1]);
        drop(reopened);

        // Fail-closed matrix on malformed PinnedPrefix records.
        let bad_records = vec![
            (
                "both_goal_and_goal_span",
                json!({
                    "kind": "pinned_prefix",
                    "seq": 1,
                    "timestamp_ms": 1,
                    "goal": "Q1",
                    "goal_span": [0, 2],
                    "pinned_prefix": [{"role": "system", "content": "s"}, {"role": "user", "content": "Q1"}],
                }),
            ),
            (
                "neither_goal_nor_goal_span",
                json!({
                    "kind": "pinned_prefix",
                    "seq": 1,
                    "timestamp_ms": 1,
                    "pinned_prefix": [{"role": "system", "content": "s"}, {"role": "user", "content": "Q1"}],
                }),
            ),
            (
                "out_of_bounds_goal_span",
                json!({
                    "kind": "pinned_prefix",
                    "seq": 1,
                    "timestamp_ms": 1,
                    "goal_span": [0, 99],
                    "pinned_prefix": [{"role": "system", "content": "s"}, {"role": "user", "content": "Q1"}],
                }),
            ),
            (
                "inverted_goal_span",
                json!({
                    "kind": "pinned_prefix",
                    "seq": 1,
                    "timestamp_ms": 1,
                    "goal_span": [2, 1],
                    "pinned_prefix": [{"role": "system", "content": "s"}, {"role": "user", "content": "Q1"}],
                }),
            ),
            (
                "non_char_boundary_goal_span",
                json!({
                    "kind": "pinned_prefix",
                    "seq": 1,
                    "timestamp_ms": 1,
                    "goal_span": [0, 1],
                    "pinned_prefix": [{"role": "system", "content": "s"}, {"role": "user", "content": "é"}],
                }),
            ),
            (
                "mismatched_legacy_pinned_user_message",
                json!({
                    "kind": "pinned_prefix",
                    "seq": 1,
                    "timestamp_ms": 1,
                    "goal": "Q1",
                    "pinned_user_message": {"role": "user", "content": "OTHER"},
                    "pinned_prefix": [{"role": "system", "content": "s"}, {"role": "user", "content": "Q1"}],
                }),
            ),
        ];
        for (label, bad_rec) in bad_records {
            let bad_sid = format!("bad_{label}");
            let bad_path = sessions.join(format!("{bad_sid}.jsonl"));
            let header = raw_lines[0].replace(&sid, &bad_sid);
            fs::write(&bad_path, format!("{header}\n{bad_rec}\n")).unwrap();
            assert!(
                matches!(
                    SessionStore::open_for_resume(&sessions, &bad_sid, &ws),
                    Err(SessionError::Corrupt { .. })
                ),
                "{label} must fail closed as Corrupt"
            );
        }
    }
}
