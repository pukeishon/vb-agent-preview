//! Native Manual / Explicit-Recall Memory subsystem (Increment M1).
//!
//! Architecture invariants (REV2 & Roadmap M1):
//! - Host-governed [`MemoryPort`] with one selected native local backend
//!   ([`native::NativeMemoryStore`]), zero credentials, zero weights, zero
//!   external service, zero network, and zero memory-specific inference.
//! - Runtime-owned authority: model-facing explicit read-only tools only
//!   (`memory_search`, `memory_open`). No `memory_save` (M2), no automatic
//!   recall (M3), no alternate plugin role (M4), no physical purge.
//! - Portable record shape (`vb-agent-memory-record/1`) storing one bounded
//!   note body OR one typed pointer to an owning local source file (never a
//!   transcript mirror or second verifier/state ledger).
//! - Exact conditional mutation, durable fencing on ambiguous outcomes,
//!   reconciliation by operation ID, and independent committed read-back at
//!   the host boundary (never trusting a backend's echoed result as proof).
//! - Memory reads NEVER discharge code-review debt or verification debt
//!   (`coverage_complete: false`), and memory-off runs remain identical to
//!   the accepted base.

pub mod native;
pub mod smart;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::tools::ToolResult;
use crate::types::{hash_json, sha256_hex, ToolCall};

pub const MEMORY_SEARCH_TOOL: &str = "memory_search";
pub const MEMORY_OPEN_TOOL: &str = "memory_open";
pub use smart::MEMORY_SAVE_TOOL;
pub const RECORD_SCHEMA: &str = "vb-agent-memory-record/1";
pub const BUNDLE_SCHEMA: &str = "vb-agent-memory-bundle/1";
pub const MAX_NOTE_BODY_BYTES: usize = 4 * 1024;
pub const MAX_SUMMARY_BYTES: usize = 512;
pub const DEFAULT_SEARCH_LIMIT: usize = 5;
pub const MAX_SEARCH_LIMIT: usize = 20;

// ---------------------------------------------------------------------------
// Policy, Config, and Snapshot types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryBackendKind {
    #[default]
    Native,
}

impl MemoryBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "native" => Ok(Self::Native),
            other => Err(format!(
                "unsupported memory backend {:?} in M1; only \"native\" is implemented (no silent fallback)",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryMode {
    #[default]
    Manual,
    Smart,
}

impl MemoryMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Smart => "smart",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "manual" => Ok(Self::Manual),
            "smart" => Ok(Self::Smart),
            other => Err(format!(
                "unsupported memory mode {:?}; supported modes are \"manual\" and \"smart\"",
                other
            )),
        }
    }
}

/// Effective host-validated memory policy attached to `PolicyManifest` only
/// when memory is explicitly configured. When `None`, behavior is byte-for-byte
/// identical to memory-off base.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryPolicy {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub backend: MemoryBackendKind,
    #[serde(default)]
    pub mode: MemoryMode,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub store_dir: String,
    #[serde(default = "default_search_limit")]
    pub max_search_results: usize,
}

fn default_search_limit() -> usize {
    DEFAULT_SEARCH_LIMIT
}

impl Default for MemoryPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            backend: MemoryBackendKind::Native,
            mode: MemoryMode::Manual,
            scope: String::new(),
            store_dir: String::new(),
            max_search_results: DEFAULT_SEARCH_LIMIT,
        }
    }
}

impl MemoryPolicy {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_search_results == 0 || self.max_search_results > MAX_SEARCH_LIMIT {
            return Err(format!(
                "memory.max_search_results {} out of range 1..={}",
                self.max_search_results, MAX_SEARCH_LIMIT
            ));
        }
        if !self.enabled {
            return Ok(());
        }
        validate_scope(&self.scope).map_err(|e| format!("memory.scope: {}", e))?;
        if self.store_dir.trim().is_empty() {
            return Err("memory.store_dir is required when memory.enabled=true".into());
        }
        let p = Path::new(&self.store_dir);
        if p.exists() && !p.is_dir() {
            return Err(format!(
                "memory.store_dir {:?} exists and is not a directory",
                self.store_dir
            ));
        }
        Ok(())
    }

    pub fn validate_against_worktree(&self, worktree: &Path) -> Result<(), String> {
        self.validate()?;
        if !self.enabled {
            return Ok(());
        }
        reject_store_dir_inside_worktree(Path::new(&self.store_dir), worktree)
    }
}

/// Reject any memory store root that resolves inside the target Git worktree
/// (so durable memory files never pollute the candidate tree).
pub fn reject_store_dir_inside_worktree(store_dir: &Path, worktree: &Path) -> Result<(), String> {
    let canon_wt = fs::canonicalize(worktree).unwrap_or_else(|_| worktree.to_path_buf());
    let canon_store = canonicalize_best_effort(store_dir);
    let inside = if cfg!(windows) {
        let wt_s = canon_wt.to_string_lossy().to_ascii_lowercase();
        let st_s = canon_store.to_string_lossy().to_ascii_lowercase();
        st_s == wt_s
            || st_s.starts_with(&format!("{}\\", wt_s.trim_end_matches(['\\', '/'])))
            || st_s.starts_with(&format!("{}/", wt_s.trim_end_matches(['\\', '/'])))
    } else {
        canon_store == canon_wt || canon_store.starts_with(&canon_wt)
    };
    if inside {
        return Err(format!(
            "memory.store_dir {:?} must live outside target worktree {:?}",
            store_dir, worktree
        ));
    }
    Ok(())
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(c) = fs::canonicalize(path) {
        return c;
    }
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(c) = fs::canonicalize(cur) {
            let mut out = c;
            for part in missing.into_iter().rev() {
                out.push(part);
            }
            return out;
        }
        if let Some(name) = cur.file_name() {
            missing.push(name.to_os_string());
        }
        match cur.parent() {
            Some(p) if p != cur => cur = p,
            _ => return path.to_path_buf(),
        }
    }
}

/// Optional YAML profile configuration section (`memory:`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MemoryConfigInput {
    pub enabled: Option<bool>,
    pub backend: Option<String>,
    pub mode: Option<String>,
    pub scope: Option<String>,
    pub store_dir: Option<String>,
    pub max_search_results: Option<usize>,
}

impl MemoryConfigInput {
    pub fn merge(base: &Self, over: &Self) -> Self {
        Self {
            enabled: over.enabled.or(base.enabled),
            backend: over.backend.clone().or_else(|| base.backend.clone()),
            mode: over.mode.clone().or_else(|| base.mode.clone()),
            scope: over.scope.clone().or_else(|| base.scope.clone()),
            store_dir: over.store_dir.clone().or_else(|| base.store_dir.clone()),
            max_search_results: over.max_search_results.or(base.max_search_results),
        }
    }
}

/// Secret-free snapshot published in `effective-config-<sha>.json` when memory
/// is configured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemorySnapshot {
    pub enabled: bool,
    pub backend: String,
    pub mode: String,
    pub scope: String,
    pub store_dir: String,
    pub max_search_results: usize,
}

impl From<&MemoryPolicy> for MemorySnapshot {
    fn from(p: &MemoryPolicy) -> Self {
        Self {
            enabled: p.enabled,
            backend: p.backend.as_str().to_string(),
            mode: p.mode.as_str().to_string(),
            scope: p.scope.clone(),
            store_dir: p.store_dir.clone(),
            max_search_results: p.max_search_results,
        }
    }
}

// ---------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------

pub fn validate_scope(scope: &str) -> Result<(), MemoryError> {
    let s = scope.trim();
    if s.is_empty() || s != scope || s.len() > 128 || s.contains("..") {
        return Err(MemoryError::InvalidInput(format!(
            "invalid scope {:?}: must be 1..=128 chars [a-z0-9:_./-] without '..'",
            scope
        )));
    }
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => {
            return Err(MemoryError::InvalidInput(format!(
                "invalid scope {:?}: must start with lowercase alphanumeric",
                scope
            )))
        }
    }
    if !chars.all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, ':' | '_' | '.' | '/' | '-')
    }) {
        return Err(MemoryError::InvalidInput(format!(
            "invalid scope {:?}: disallowed character",
            scope
        )));
    }
    Ok(())
}

pub fn validate_key(key: &str) -> Result<(), MemoryError> {
    let k = key.trim();
    if k.is_empty() || k != key || k.len() > 128 || k.contains("..") {
        return Err(MemoryError::InvalidInput(format!(
            "invalid key {:?}: must be 1..=128 chars [a-z0-9_.:/-] without '..'",
            key
        )));
    }
    let mut chars = k.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => {
            return Err(MemoryError::InvalidInput(format!(
                "invalid key {:?}: must start with lowercase alphanumeric",
                key
            )))
        }
    }
    if !chars.all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | ':' | '/' | '-')
    }) {
        return Err(MemoryError::InvalidInput(format!(
            "invalid key {:?}: disallowed character",
            key
        )));
    }
    Ok(())
}

pub fn validate_id(id: &str) -> Result<(), MemoryError> {
    let s = id.trim();
    if s.is_empty() || s != id || s.len() > 64 || s.contains("..") {
        return Err(MemoryError::InvalidInput(format!(
            "invalid record id {:?}",
            id
        )));
    }
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit() => {}
        _ => {
            return Err(MemoryError::InvalidInput(format!(
                "invalid record id {:?}",
                id
            )))
        }
    }
    if !chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-')) {
        return Err(MemoryError::InvalidInput(format!(
            "invalid record id {:?}",
            id
        )));
    }
    Ok(())
}

pub fn validate_op_id(op_id: &str) -> Result<(), MemoryError> {
    let s = op_id.trim();
    if s.is_empty()
        || s != op_id
        || s.len() > 128
        || s.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(MemoryError::InvalidInput(format!(
            "invalid operation_id {:?}: must be 1..=128 non-whitespace ASCII chars",
            op_id
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Portable Record & Bundle Schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Preference,
    Convention,
    Lesson,
    Note,
    EpisodePointer,
}

impl RecordKind {
    pub fn parse(raw: &str) -> Result<Self, MemoryError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "preference" => Ok(Self::Preference),
            "convention" => Ok(Self::Convention),
            "lesson" => Ok(Self::Lesson),
            "note" => Ok(Self::Note),
            "episode_pointer" => Ok(Self::EpisodePointer),
            other => Err(MemoryError::InvalidInput(format!(
                "unknown record kind {:?}; expected preference, convention, lesson, note, or episode_pointer",
                other
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    OwnerConfirmed,
    Provisional,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordStatus {
    Active,
    NeedsReview,
    Superseded,
    Archived,
    Suppressed,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum EvidenceBinding {
    LiveUser {
        source_sha256: String,
        occurrence_id: String,
    },
    RepoFile {
        path: String,
        file_sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        section: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        field: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        value: Option<String>,
    },
    DiagnosticObservation {
        tool_kind: String,
        local_context: String,
        source_sha256: String,
        occurrence_id: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceRelationKind {
    ContradictsSubject,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRelation {
    pub id: String,
    pub scope: String,
    pub kind: EvidenceRelationKind,
    pub source_record_id: String,
    pub target_record_id: String,
    pub target_revision: u64,
    pub subject_path: String,
    pub subject_field: String,
    pub observed_value: String,
    pub source_file_sha256: String,
    pub operation_id: String,
    pub created_at_ms: u64,
}

/// Exactly one note body OR one typed pointer to an owning source file.
/// Never a mirrored transcript or second verifier/state ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContentPayload {
    InlineNote {
        body: String,
        body_sha256: String,
    },
    SourcePointer {
        path: String,
        source_sha256: String,
        occurrence_id: String,
        summary: String,
    },
}

impl ContentPayload {
    pub fn inline_note(body: impl Into<String>) -> Result<Self, MemoryError> {
        let body = body.into();
        if body.trim().is_empty() {
            return Err(MemoryError::InvalidInput("note body must not be empty".into()));
        }
        if body.len() > MAX_NOTE_BODY_BYTES {
            return Err(MemoryError::InvalidInput(format!(
                "note body {} bytes exceeds {} byte cap",
                body.len(),
                MAX_NOTE_BODY_BYTES
            )));
        }
        let body_sha256 = sha256_hex(body.as_bytes());
        Ok(Self::InlineNote { body, body_sha256 })
    }

    pub fn source_pointer(
        path: impl Into<String>,
        source_sha256: impl Into<String>,
        occurrence_id: impl Into<String>,
        summary: impl Into<String>,
    ) -> Result<Self, MemoryError> {
        let path = path.into();
        let source_sha256 = source_sha256.into();
        let occurrence_id = occurrence_id.into();
        let summary = summary.into();
        if path.trim().is_empty() || occurrence_id.trim().is_empty() {
            return Err(MemoryError::InvalidInput(
                "source pointer requires non-empty path and occurrence_id".into(),
            ));
        }
        if summary.len() > MAX_SUMMARY_BYTES {
            return Err(MemoryError::InvalidInput(format!(
                "source pointer summary {} bytes exceeds {} byte cap",
                summary.len(),
                MAX_SUMMARY_BYTES
            )));
        }
        if source_sha256.len() != 64 || !source_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(MemoryError::InvalidInput(
                "source pointer requires 64-char hex source_sha256".into(),
            ));
        }
        Ok(Self::SourcePointer {
            path,
            source_sha256: source_sha256.to_ascii_lowercase(),
            occurrence_id,
            summary,
        })
    }

    pub fn content_sha256(&self) -> &str {
        match self {
            Self::InlineNote { body_sha256, .. } => body_sha256,
            Self::SourcePointer { source_sha256, .. } => source_sha256,
        }
    }

    pub fn searchable_text(&self) -> &str {
        match self {
            Self::InlineNote { body, .. } => body,
            Self::SourcePointer { summary, .. } => summary,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub origin: String,
    pub source_locator: String,
    pub source_sha256: String,
    pub occurrence_id: String,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRecord {
    pub schema: String,
    pub id: String,
    pub scope: String,
    pub key: String,
    pub revision: u64,
    pub kind: RecordKind,
    pub trust: TrustLevel,
    pub status: RecordStatus,
    pub payload: ContentPayload,
    pub provenance: Provenance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    pub last_operation_id: String,
    pub record_sha256: String,
}

impl MemoryRecord {
    pub fn compute_record_sha256(&self) -> String {
        hash_json(&json!({
            "schema": self.schema,
            "id": self.id,
            "scope": self.scope,
            "key": self.key,
            "revision": self.revision,
            "kind": self.kind,
            "trust": self.trust,
            "status": self.status,
            "payload": self.payload,
            "provenance": self.provenance,
            "superseded_by": self.superseded_by,
            "last_operation_id": self.last_operation_id,
        }))
    }

    pub fn verify_integrity(&self) -> Result<(), MemoryError> {
        if self.schema != RECORD_SCHEMA {
            return Err(MemoryError::CorruptStore(format!(
                "unsupported record schema {:?}",
                self.schema
            )));
        }
        validate_id(&self.id)?;
        validate_scope(&self.scope)?;
        validate_key(&self.key)?;
        if self.revision == 0 {
            return Err(MemoryError::CorruptStore("record revision must be >= 1".into()));
        }
        if let ContentPayload::InlineNote { body, body_sha256 } = &self.payload {
            let actual = sha256_hex(body.as_bytes());
            if &actual != body_sha256 {
                return Err(MemoryError::CorruptStore(format!(
                    "record {} inline body_sha256 mismatch",
                    self.id
                )));
            }
        }
        let expected = self.compute_record_sha256();
        if self.record_sha256 != expected {
            return Err(MemoryError::CorruptStore(format!(
                "record {} record_sha256 mismatch: expected {}, stored {}",
                self.id, expected, self.record_sha256
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableBundle {
    pub schema: String,
    pub scope: String,
    pub store_epoch: u64,
    pub records: Vec<MemoryRecord>,
    pub revocations: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub evidence_bindings: BTreeMap<String, EvidenceBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_relations: Vec<EvidenceRelation>,
    pub bundle_sha256: String,
}

impl PortableBundle {
    pub fn compute_bundle_sha256(&self) -> String {
        let mut obj = json!({
            "schema": self.schema,
            "scope": self.scope,
            "store_epoch": self.store_epoch,
            "records": self.records,
            "revocations": self.revocations,
        });
        if !self.evidence_bindings.is_empty() {
            obj["evidence_bindings"] = json!(self.evidence_bindings);
        }
        if !self.evidence_relations.is_empty() {
            obj["evidence_relations"] = json!(self.evidence_relations);
        }
        hash_json(&obj)
    }

    pub fn verify_integrity(&self) -> Result<(), MemoryError> {
        if self.schema != BUNDLE_SCHEMA {
            return Err(MemoryError::CorruptStore(format!(
                "unsupported bundle schema {:?}",
                self.schema
            )));
        }
        validate_scope(&self.scope)?;
        for r in &self.records {
            r.verify_integrity()?;
            if r.scope != self.scope {
                return Err(MemoryError::ScopeDenied(format!(
                    "bundle record {} scope {:?} != bundle scope {:?}",
                    r.id, r.scope, self.scope
                )));
            }
        }
        let expected = self.compute_bundle_sha256();
        if self.bundle_sha256 != expected {
            return Err(MemoryError::CorruptStore(format!(
                "bundle_sha256 mismatch: expected {}, stored {}",
                expected, self.bundle_sha256
            )));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryError {
    InvalidInput(String),
    ScopeDenied(String),
    NotFound(String),
    Unavailable(String),
    Fenced { operation_id: String, reason: String },
    OutcomeUnknown { operation_id: String, reason: String },
    RevisionMismatch { expected: u64, actual: u64 },
    InvalidTransition(String),
    OperationConflict { operation_id: String, reason: String },
    Revoked(String),
    Disputed(String),
    SourceChanged { path: String, expected_sha256: String, actual_sha256: String },
    ReadbackMismatch(String),
    StaleStore(String),
    CorruptStore(String),
}

impl MemoryError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput(_) => "MEMORY_INVALID_INPUT",
            Self::ScopeDenied(_) => "MEMORY_SCOPE_DENIED",
            Self::NotFound(_) => "MEMORY_NOT_FOUND",
            Self::Unavailable(_) => "MEMORY_UNAVAILABLE",
            Self::Fenced { .. } => "MEMORY_FENCED",
            Self::OutcomeUnknown { .. } => "MEMORY_OUTCOME_UNKNOWN",
            Self::RevisionMismatch { .. } => "MEMORY_REVISION_MISMATCH",
            Self::InvalidTransition(_) => "MEMORY_INVALID_TRANSITION",
            Self::OperationConflict { .. } => "MEMORY_OPERATION_CONFLICT",
            Self::Revoked(_) => "MEMORY_REVOKED",
            Self::Disputed(_) => "MEMORY_DISPUTED",
            Self::SourceChanged { .. } => "MEMORY_SOURCE_CHANGED",
            Self::ReadbackMismatch(_) => "MEMORY_READBACK_MISMATCH",
            Self::StaleStore(_) => "MEMORY_STALE_STORE",
            Self::CorruptStore(_) => "MEMORY_CORRUPT_STORE",
        }
    }
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "{}: {}", self.code(), m),
            Self::ScopeDenied(m) => write!(f, "{}: {}", self.code(), m),
            Self::NotFound(m) => write!(f, "{}: {}", self.code(), m),
            Self::Unavailable(m) => write!(f, "{}: {}", self.code(), m),
            Self::Fenced { operation_id, reason } => write!(
                f,
                "{}: unresolved fence for operation {:?}: {}",
                self.code(),
                operation_id,
                reason
            ),
            Self::OutcomeUnknown { operation_id, reason } => write!(
                f,
                "{}: ambiguous write outcome for operation {:?}: {}",
                self.code(),
                operation_id,
                reason
            ),
            Self::RevisionMismatch { expected, actual } => write!(
                f,
                "{}: expected revision {}, actual revision {}",
                self.code(),
                expected,
                actual
            ),
            Self::InvalidTransition(m) => write!(f, "{}: {}", self.code(), m),
            Self::OperationConflict { operation_id, reason } => write!(
                f,
                "{}: operation {:?} conflict: {}",
                self.code(),
                operation_id,
                reason
            ),
            Self::Revoked(m) => write!(f, "{}: {}", self.code(), m),
            Self::Disputed(m) => write!(f, "{}: {}", self.code(), m),
            Self::SourceChanged {
                path,
                expected_sha256,
                actual_sha256,
            } => write!(
                f,
                "{}: source {:?} changed (expected sha256 {}, actual {})",
                self.code(),
                path,
                expected_sha256,
                actual_sha256
            ),
            Self::ReadbackMismatch(m) => write!(f, "{}: {}", self.code(), m),
            Self::StaleStore(m) => write!(f, "{}: {}", self.code(), m),
            Self::CorruptStore(m) => write!(f, "{}: {}", self.code(), m),
        }
    }
}

impl std::error::Error for MemoryError {}

// ---------------------------------------------------------------------------
// Requests, Receipts, Fault Injection, and MemoryPort trait
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationFault {
    #[default]
    None,
    BeforeMutation,
    BetweenStoreAndSeal,
    AfterCommitBeforeResponse,
    AtHostAuditReadback,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    pub operation_id: String,
    pub scope: String,
    pub key: String,
    pub kind: RecordKind,
    pub payload: ContentPayload,
    pub source_locator: String,
    pub occurrence_id: String,
    pub origin: String,
}

impl EnrollRequest {
    pub fn fingerprint(&self) -> String {
        hash_json(&json!({
            "op": "enroll",
            "scope": self.scope,
            "key": self.key,
            "kind": self.kind,
            "payload": self.payload,
            "source_locator": self.source_locator,
            "occurrence_id": self.occurrence_id,
            "origin": self.origin,
        }))
    }

    pub fn deterministic_id(&self) -> String {
        let h = hash_json(&json!({
            "scope": self.scope,
            "key": self.key,
            "source_locator": self.source_locator,
            "occurrence_id": self.occurrence_id,
            "payload_sha256": self.payload.content_sha256(),
        }));
        format!("mem_{}", &h[..16])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitionKind {
    Correct { new_payload: ContentPayload },
    Confirm,
    Archive,
    Suppress,
    Restore,
    Retire,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSaveRequest {
    pub operation_id: String,
    pub scope: String,
    pub key: String,
    pub kind: RecordKind,
    pub payload: ContentPayload,
    pub source_locator: String,
    pub source_sha256: String,
    pub occurrence_id: String,
    pub origin: String,
    pub supported: bool,
    pub initial_status: RecordStatus,
    pub evidence_binding: EvidenceBinding,
}

impl SmartSaveRequest {
    pub fn fingerprint(&self) -> String {
        hash_json(&json!({
            "op": "smart_save",
            "scope": self.scope,
            "key": self.key,
            "kind": self.kind,
            "payload": self.payload,
            "source_locator": self.source_locator,
            "source_sha256": self.source_sha256,
            "occurrence_id": self.occurrence_id,
            "origin": self.origin,
            "supported": self.supported,
            "initial_status": self.initial_status,
            "evidence_binding": self.evidence_binding,
        }))
    }

    /// Smart-domain deterministic record ID. Distinct from M1 `mem_*` IDs and
    /// includes `kind`, `scope`, `key`, note bytes, verified source locator,
    /// occurrence, and source digest (independent of provider call_id).
    pub fn deterministic_id(&self) -> String {
        let h = hash_json(&json!({
            "domain": "smart/1",
            "scope": self.scope,
            "kind": self.kind,
            "key": self.key,
            "payload_sha256": self.payload.content_sha256(),
            "source_locator": self.source_locator,
            "occurrence_id": self.occurrence_id,
            "source_sha256": self.source_sha256,
        }));
        format!("ms_{}", &h[..16])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartSaveOutcome {
    Committed(MemoryRecord),
    Unchanged(MemoryRecord),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionRequest {
    pub operation_id: String,
    pub scope: String,
    pub id: String,
    pub expected_revision: u64,
    pub expected_digest: Option<String>,
    pub kind: TransitionKind,
}

impl TransitionRequest {
    pub fn fingerprint(&self) -> String {
        hash_json(&json!({
            "op": "transition",
            "scope": self.scope,
            "id": self.id,
            "expected_revision": self.expected_revision,
            "expected_digest": self.expected_digest,
            "kind": self.kind,
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupersedeRequest {
    pub operation_id: String,
    pub scope: String,
    pub old_id: String,
    pub expected_revision: u64,
    pub new_key: String,
    pub new_kind: RecordKind,
    pub new_payload: ContentPayload,
    pub source_locator: String,
    pub occurrence_id: String,
    pub origin: String,
}

impl SupersedeRequest {
    pub fn fingerprint(&self) -> String {
        hash_json(&json!({
            "op": "supersede",
            "scope": self.scope,
            "old_id": self.old_id,
            "expected_revision": self.expected_revision,
            "new_key": self.new_key,
            "new_kind": self.new_kind,
            "new_payload": self.new_payload,
            "source_locator": self.source_locator,
            "occurrence_id": self.occurrence_id,
            "origin": self.origin,
        }))
    }

    pub fn successor_id(&self) -> String {
        let h = hash_json(&json!({
            "scope": self.scope,
            "key": self.new_key,
            "source_locator": self.source_locator,
            "occurrence_id": self.occurrence_id,
            "payload_sha256": self.new_payload.content_sha256(),
        }));
        format!("mem_{}", &h[..16])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupersedeResult {
    pub superseded: MemoryRecord,
    pub successor: MemoryRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenSelector {
    Id(String),
    Key(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchQuery {
    pub scope: String,
    pub query: String,
    pub key: Option<String>,
    pub limit: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    pub id: String,
    pub scope: String,
    pub key: String,
    pub revision: u64,
    pub kind: RecordKind,
    pub trust: TrustLevel,
    pub status: RecordStatus,
    pub source_locator: String,
    pub occurrence_id: String,
    pub record_sha256: String,
    pub preview: String,
    pub score: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedRecord {
    pub record: MemoryRecord,
    pub content: String,
    pub content_sha256: String,
    pub verified_local_source: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FenceState {
    pub operation_id: String,
    pub scope: String,
    pub target_id: String,
    pub expected_revision: Option<u64>,
    pub request_fingerprint: String,
    pub reason: String,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub imported: usize,
    pub skipped_revoked: usize,
    pub skipped_existing: usize,
    pub revocations_applied: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReconcileOutcome {
    Committed { record: MemoryRecord },
    CommittedBundle { operation_id: String },
    NotCommitted { operation_id: String },
    NoFence,
}

/// Selected backend contract (`MemoryPort`). One selected backend per host run;
/// no hidden fallback.
pub trait MemoryPort: Send + Sync {
    fn backend_id(&self) -> &'static str;
    fn enroll(&mut self, req: &EnrollRequest, fault: MutationFault) -> Result<MemoryRecord, MemoryError>;
    fn transition(
        &mut self,
        req: &TransitionRequest,
        fault: MutationFault,
    ) -> Result<MemoryRecord, MemoryError>;
    fn supersede(
        &mut self,
        req: &SupersedeRequest,
        fault: MutationFault,
    ) -> Result<SupersedeResult, MemoryError>;
    fn inspect_exact(&self, scope: &str, id: &str) -> Result<MemoryRecord, MemoryError>;
    fn open_exact(&self, scope: &str, selector: &OpenSelector) -> Result<MemoryRecord, MemoryError>;
    fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, MemoryError>;
    fn export_bundle(&self, scope: &str) -> Result<PortableBundle, MemoryError>;
    fn import_bundle(
        &mut self,
        bundle: &PortableBundle,
        op_id: &str,
    ) -> Result<ImportReport, MemoryError>;
    fn reconcile(
        &mut self,
        scope: &str,
        operation_id: &str,
        expected_fingerprint: &str,
    ) -> Result<ReconcileOutcome, MemoryError>;
    fn active_fence(&self) -> Result<Option<FenceState>, MemoryError>;
    fn confirm_host_audit(
        &mut self,
        operation_id: &str,
        record_sha256: &str,
        fault: MutationFault,
    ) -> Result<(), MemoryError>;
    fn smart_save(&mut self, _req: &SmartSaveRequest) -> Result<SmartSaveOutcome, MemoryError> {
        Err(MemoryError::Unavailable(
            "selected backend does not implement Smart provisional learning".into(),
        ))
    }
    fn evidence_binding(
        &self,
        _scope: &str,
        _id: &str,
    ) -> Result<Option<EvidenceBinding>, MemoryError> {
        Ok(None)
    }
    fn is_disputed(&self, _scope: &str, _id: &str) -> Result<bool, MemoryError> {
        Ok(false)
    }
    /// Return matching active, non-revoked, non-disputed hits in score order
    /// WITHOUT top-k truncation so the host boundary can filter by worktree
    /// applicability BEFORE applying top-k.
    fn search_candidates(
        &self,
        query: &SearchQuery,
    ) -> Result<Vec<(SearchHit, ContentPayload, Option<EvidenceBinding>)>, MemoryError> {
        let hits = self.search(query)?;
        let mut out = Vec::with_capacity(hits.len());
        for h in hits {
            let rec = self.inspect_exact(&query.scope, &h.id)?;
            let binding = self.evidence_binding(&query.scope, &h.id)?;
            out.push((h, rec.payload, binding));
        }
        Ok(out)
    }
    /// Return active, non-revoked, non-disputed records matching `key` in
    /// deterministic priority order so the host boundary can verify worktree
    /// applicability before selecting a winner.
    fn open_key_candidates(
        &self,
        scope: &str,
        key: &str,
    ) -> Result<Vec<(MemoryRecord, Option<EvidenceBinding>)>, MemoryError> {
        let rec = self.open_exact(scope, &OpenSelector::Key(key.to_string()))?;
        let binding = self.evidence_binding(scope, &rec.id)?;
        Ok(vec![(rec, binding)])
    }
}

// ---------------------------------------------------------------------------
// Local-file scope & reparse-point check (NOT an OS confinement claim!)
// ---------------------------------------------------------------------------

/// Safely read a relative local file inside `worktree_root`, rejecting path
/// traversal (`..`), absolute paths, symlinks, and Windows reparse points
/// (junctions/symlinks). Application-layer check only — makes NO OS confinement
/// claim.
pub fn read_scoped_local_file(
    worktree_root: &Path,
    rel_path: &str,
) -> Result<(String, Vec<u8>, String), MemoryError> {
    if rel_path.trim().is_empty() || rel_path.contains('\0') {
        return Err(MemoryError::ScopeDenied("empty or NUL local source path".into()));
    }
    let normalized = rel_path.replace('\\', "/");
    let rel = Path::new(&normalized);
    if rel.is_absolute() || normalized.starts_with('/') || normalized.contains(':') {
        return Err(MemoryError::ScopeDenied(format!(
            "local source path {:?} must be worktree-relative",
            rel_path
        )));
    }
    let canon_root = fs::canonicalize(worktree_root).map_err(|e| {
        MemoryError::Unavailable(format!(
            "cannot resolve worktree root {:?}: {}",
            worktree_root, e
        ))
    })?;
    let mut cur = canon_root.clone();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                let meta = fs::symlink_metadata(&cur).map_err(|e| {
                    MemoryError::ScopeDenied(format!(
                        "local source {:?} inaccessible at {:?}: {}",
                        rel_path, cur, e
                    ))
                })?;
                if is_symlink_or_reparse(&meta) {
                    return Err(MemoryError::ScopeDenied(format!(
                        "local source {:?} traverses a symlink or reparse point at {:?}",
                        rel_path, cur
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(MemoryError::ScopeDenied(format!(
                    "local source path {:?} escapes worktree root",
                    rel_path
                )));
            }
        }
    }
    let canon_file = fs::canonicalize(&cur).map_err(|e| {
        MemoryError::ScopeDenied(format!("cannot resolve local source {:?}: {}", rel_path, e))
    })?;
    if !path_within_root(&canon_file, &canon_root) {
        return Err(MemoryError::ScopeDenied(format!(
            "local source {:?} resolved outside worktree root",
            rel_path
        )));
    }
    let bytes = fs::read(&canon_file).map_err(|e| {
        MemoryError::Unavailable(format!("cannot read local source {:?}: {}", rel_path, e))
    })?;
    let digest = sha256_hex(&bytes);
    Ok((normalized, bytes, digest))
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

fn path_within_root(candidate: &Path, root: &Path) -> bool {
    if cfg!(windows) {
        let r = root.to_string_lossy().to_ascii_lowercase();
        let c = candidate.to_string_lossy().to_ascii_lowercase();
        let r_trim = r.trim_end_matches(['\\', '/']);
        c == r_trim || c.starts_with(&format!("{}\\", r_trim))
    } else {
        candidate == root || candidate.starts_with(root)
    }
}

// ---------------------------------------------------------------------------
// Host-Governed Wrapper (`GovernedMemoryPort`)
// ---------------------------------------------------------------------------

/// Host-owned authority boundary wrapping a selected [`MemoryPort`].
///
/// Binds scope, source bytes/digests, and expected revision at the host
/// boundary and verifies every mutation via independent committed read-back
/// rather than trusting the backend's echoed return value.
pub struct GovernedMemoryPort {
    backend: Box<dyn MemoryPort>,
    admitted_scope: String,
    worktree_root: Option<PathBuf>,
}

impl GovernedMemoryPort {
    pub fn new(
        backend: Box<dyn MemoryPort>,
        admitted_scope: impl Into<String>,
        worktree_root: Option<PathBuf>,
    ) -> Result<Self, MemoryError> {
        let admitted_scope = admitted_scope.into();
        validate_scope(&admitted_scope)?;
        Ok(Self {
            backend,
            admitted_scope,
            worktree_root,
        })
    }

    pub fn backend_id(&self) -> &'static str {
        self.backend.backend_id()
    }

    pub fn admitted_scope(&self) -> &str {
        &self.admitted_scope
    }

    pub fn active_fence(&self) -> Result<Option<FenceState>, MemoryError> {
        self.backend.active_fence()
    }

    /// Bind a local source pointer from the admitted worktree (host hashes bytes).
    pub fn build_source_pointer_payload(
        &self,
        rel_path: &str,
        occurrence_id: &str,
        summary: &str,
    ) -> Result<ContentPayload, MemoryError> {
        let wt = self.worktree_root.as_deref().ok_or_else(|| {
            MemoryError::InvalidInput(
                "worktree root is required to bind a local source pointer".into(),
            )
        })?;
        let (norm_path, _bytes, digest) = read_scoped_local_file(wt, rel_path)?;
        ContentPayload::source_pointer(norm_path, digest, occurrence_id, summary)
    }

    /// Enroll a new owner-confirmed record with host-side validation,
    /// independent committed read-back, and host audit confirmation.
    pub fn enroll(
        &mut self,
        req: &EnrollRequest,
        fault: MutationFault,
    ) -> Result<MemoryRecord, MemoryError> {
        self.enroll_with_audit_fault(req, fault, MutationFault::None)
    }

    pub fn enroll_with_audit_fault(
        &mut self,
        req: &EnrollRequest,
        backend_fault: MutationFault,
        audit_fault: MutationFault,
    ) -> Result<MemoryRecord, MemoryError> {
        validate_op_id(&req.operation_id)?;
        validate_scope(&req.scope)?;
        validate_key(&req.key)?;
        if req.scope != self.admitted_scope {
            return Err(MemoryError::ScopeDenied(format!(
                "request scope {:?} != admitted scope {:?}",
                req.scope, self.admitted_scope
            )));
        }
        if req.source_locator.trim().is_empty() || req.occurrence_id.trim().is_empty() {
            return Err(MemoryError::InvalidInput(
                "source_locator and occurrence_id are required".into(),
            ));
        }
        // If SourcePointer and worktree is bound, verify real local file bytes & hash before mutation.
        if let ContentPayload::SourcePointer {
            path,
            source_sha256,
            ..
        } = &req.payload
        {
            if let Some(wt) = self.worktree_root.as_deref() {
                let (_, _, actual_sha) = read_scoped_local_file(wt, path)?;
                if &actual_sha != source_sha256 {
                    return Err(MemoryError::SourceChanged {
                        path: path.clone(),
                        expected_sha256: source_sha256.clone(),
                        actual_sha256: actual_sha,
                    });
                }
            }
        }

        let expected_id = req.deterministic_id();
        // Do NOT trust the backend's echoed return value as proof of commit!
        let _echoed = self.backend.enroll(req, backend_fault)?;

        // Mandatory independent committed read-back verification at host boundary.
        let readback = self
            .backend
            .inspect_exact(&self.admitted_scope, &expected_id)?;
        readback.verify_integrity()?;
        if readback.scope != self.admitted_scope
            || readback.key != req.key
            || readback.revision != 1
            || readback.status != RecordStatus::Active
            || readback.trust != TrustLevel::OwnerConfirmed
            || readback.payload != req.payload
            || readback.provenance.source_locator != req.source_locator
            || readback.provenance.occurrence_id != req.occurrence_id
        {
            return Err(MemoryError::ReadbackMismatch(format!(
                "committed read-back for {} did not match host-bound enroll request",
                expected_id
            )));
        }

        self.backend
            .confirm_host_audit(&req.operation_id, &readback.record_sha256, audit_fault)?;
        Ok(readback)
    }

    pub fn smart_save(&mut self, req: &SmartSaveRequest) -> Result<SmartSaveOutcome, MemoryError> {
        self.smart_save_inner(req, MutationFault::None)
    }

    #[cfg(test)]
    pub(crate) fn smart_save_with_audit_fault_for_test(
        &mut self,
        req: &SmartSaveRequest,
        audit_fault: MutationFault,
    ) -> Result<SmartSaveOutcome, MemoryError> {
        self.smart_save_inner(req, audit_fault)
    }

    fn smart_save_inner(
        &mut self,
        req: &SmartSaveRequest,
        audit_fault: MutationFault,
    ) -> Result<SmartSaveOutcome, MemoryError> {
        validate_op_id(&req.operation_id)?;
        validate_scope(&req.scope)?;
        validate_key(&req.key)?;
        if req.scope != self.admitted_scope {
            return Err(MemoryError::ScopeDenied(format!(
                "request scope {:?} != admitted scope {:?}",
                req.scope, self.admitted_scope
            )));
        }
        if req.source_locator.trim().is_empty() || req.occurrence_id.trim().is_empty() {
            return Err(MemoryError::InvalidInput(
                "source_locator and occurrence_id are required".into(),
            ));
        }
        if !matches!(
            req.initial_status,
            RecordStatus::Active | RecordStatus::NeedsReview
        ) {
            return Err(MemoryError::InvalidInput(
                "smart_save initial_status must be Active or NeedsReview".into(),
            ));
        }
        if let EvidenceBinding::RepoFile {
            path, file_sha256, ..
        } = &req.evidence_binding
        {
            let wt = self.worktree_root.as_deref().ok_or_else(|| {
                MemoryError::ScopeDenied("worktree root is required for repo-file evidence".into())
            })?;
            let (_, _, actual_sha) = read_scoped_local_file(wt, path)?;
            if &actual_sha != file_sha256 {
                return Err(MemoryError::SourceChanged {
                    path: path.clone(),
                    expected_sha256: file_sha256.clone(),
                    actual_sha256: actual_sha,
                });
            }
        }

        let expected_id = req.deterministic_id();
        let outcome = self.backend.smart_save(req)?;

        // Mandatory independent committed read-back verification at host boundary.
        let readback = self.backend.inspect_exact(&self.admitted_scope, &expected_id)?;
        readback.verify_integrity()?;
        if readback.scope != self.admitted_scope
            || readback.key != req.key
            || readback.kind != req.kind
            || readback.payload != req.payload
            || readback.provenance.source_locator != req.source_locator
            || readback.provenance.occurrence_id != req.occurrence_id
            || readback.provenance.source_sha256 != req.source_sha256
        {
            return Err(MemoryError::ReadbackMismatch(format!(
                "committed read-back for {} did not match host-bound smart_save request",
                expected_id
            )));
        }

        match outcome {
            SmartSaveOutcome::Unchanged(_) => Ok(SmartSaveOutcome::Unchanged(readback)),
            SmartSaveOutcome::Committed(_) => {
                if readback.revision != 1
                    || readback.trust != TrustLevel::Provisional
                    || !matches!(
                        readback.status,
                        RecordStatus::Active | RecordStatus::NeedsReview
                    )
                {
                    return Err(MemoryError::ReadbackMismatch(format!(
                        "committed smart_save read-back for {} has unexpected trust/status/revision",
                        expected_id
                    )));
                }
                self.backend.confirm_host_audit(
                    &req.operation_id,
                    &readback.record_sha256,
                    audit_fault,
                )?;
                Ok(SmartSaveOutcome::Committed(readback))
            }
        }
    }

    fn check_worktree_applicability(
        &self,
        payload: &ContentPayload,
        binding: Option<&EvidenceBinding>,
        require_worktree: bool,
    ) -> Result<(), MemoryError> {
        if let ContentPayload::SourcePointer {
            path,
            source_sha256,
            ..
        } = payload
        {
            match self.worktree_root.as_deref() {
                Some(wt) => {
                    let (_, _, actual_sha) = read_scoped_local_file(wt, path)?;
                    if &actual_sha != source_sha256 {
                        return Err(MemoryError::SourceChanged {
                            path: path.clone(),
                            expected_sha256: source_sha256.clone(),
                            actual_sha256: actual_sha,
                        });
                    }
                }
                None if require_worktree => {
                    return Err(MemoryError::InvalidInput(format!(
                        "worktree root (--worktree) is required to verify worktree-bound source {:?}",
                        path
                    )));
                }
                None => {}
            }
        }
        if let Some(EvidenceBinding::RepoFile {
            path, file_sha256, ..
        }) = binding
        {
            match self.worktree_root.as_deref() {
                Some(wt) => {
                    let (_, _, actual_sha) = read_scoped_local_file(wt, path)?;
                    if &actual_sha != file_sha256 {
                        return Err(MemoryError::SourceChanged {
                            path: path.clone(),
                            expected_sha256: file_sha256.clone(),
                            actual_sha256: actual_sha,
                        });
                    }
                }
                None if require_worktree => {
                    return Err(MemoryError::InvalidInput(format!(
                        "worktree root (--worktree) is required to verify worktree-bound evidence {:?}",
                        path
                    )));
                }
                None => {}
            }
        }
        Ok(())
    }

    pub fn transition(
        &mut self,
        req: &TransitionRequest,
        fault: MutationFault,
    ) -> Result<MemoryRecord, MemoryError> {
        self.transition_with_audit_fault(req, fault, MutationFault::None)
    }

    pub fn transition_with_audit_fault(
        &mut self,
        req: &TransitionRequest,
        backend_fault: MutationFault,
        audit_fault: MutationFault,
    ) -> Result<MemoryRecord, MemoryError> {
        validate_op_id(&req.operation_id)?;
        validate_scope(&req.scope)?;
        validate_id(&req.id)?;
        if req.scope != self.admitted_scope {
            return Err(MemoryError::ScopeDenied(format!(
                "request scope {:?} != admitted scope {:?}",
                req.scope, self.admitted_scope
            )));
        }
        if req.expected_revision == 0 {
            return Err(MemoryError::InvalidInput(
                "expected_revision must be >= 1".into(),
            ));
        }

        if matches!(req.kind, TransitionKind::Confirm) && self.backend.active_fence()?.is_none() {
            if let Ok(cur) = self.backend.inspect_exact(&self.admitted_scope, &req.id) {
                let is_idempotent_replay = cur.revision == req.expected_revision + 1
                    && cur.last_operation_id == req.operation_id
                    && cur.trust == TrustLevel::OwnerConfirmed;
                if !is_idempotent_replay {
                    let binding = self
                        .backend
                        .evidence_binding(&self.admitted_scope, &req.id)?;
                    // For worktree-bound evidence, require and verify `--worktree` (no default substitution).
                    self.check_worktree_applicability(&cur.payload, binding.as_ref(), true)?;
                    if self.backend.is_disputed(&self.admitted_scope, &req.id)? {
                        return Err(MemoryError::Disputed(format!(
                            "cannot confirm record {} while an unresolved dispute exists",
                            req.id
                        )));
                    }
                }
            }
        }

        let _echoed = self.backend.transition(req, backend_fault)?;

        // Independent committed read-back verification at host boundary.
        let readback = self.backend.inspect_exact(&self.admitted_scope, &req.id)?;
        readback.verify_integrity()?;
        let expected_status = match &req.kind {
            TransitionKind::Correct { .. } | TransitionKind::Confirm | TransitionKind::Restore => {
                RecordStatus::Active
            }
            TransitionKind::Archive => RecordStatus::Archived,
            TransitionKind::Suppress => RecordStatus::Suppressed,
            TransitionKind::Retire => RecordStatus::Retired,
        };
        if readback.scope != self.admitted_scope
            || readback.id != req.id
            || readback.revision != req.expected_revision + 1
            || readback.status != expected_status
        {
            return Err(MemoryError::ReadbackMismatch(format!(
                "committed read-back for {} did not match host-bound transition (expected rev {}, status {:?})",
                req.id,
                req.expected_revision + 1,
                expected_status
            )));
        }
        if matches!(req.kind, TransitionKind::Confirm)
            && readback.trust != TrustLevel::OwnerConfirmed
        {
            return Err(MemoryError::ReadbackMismatch(format!(
                "committed confirm read-back for {} did not reach owner_confirmed trust",
                req.id
            )));
        }
        if let TransitionKind::Correct { new_payload } = &req.kind {
            if &readback.payload != new_payload {
                return Err(MemoryError::ReadbackMismatch(format!(
                    "committed payload read-back for {} did not match corrected payload",
                    req.id
                )));
            }
        }

        self.backend
            .confirm_host_audit(&req.operation_id, &readback.record_sha256, audit_fault)?;
        Ok(readback)
    }

    pub fn supersede(
        &mut self,
        req: &SupersedeRequest,
        fault: MutationFault,
    ) -> Result<SupersedeResult, MemoryError> {
        validate_op_id(&req.operation_id)?;
        validate_scope(&req.scope)?;
        validate_id(&req.old_id)?;
        validate_key(&req.new_key)?;
        if req.scope != self.admitted_scope {
            return Err(MemoryError::ScopeDenied(format!(
                "request scope {:?} != admitted scope {:?}",
                req.scope, self.admitted_scope
            )));
        }
        let expected_succ_id = req.successor_id();
        let _echoed = self.backend.supersede(req, fault)?;

        let old_rb = self.backend.inspect_exact(&self.admitted_scope, &req.old_id)?;
        let new_rb = self
            .backend
            .inspect_exact(&self.admitted_scope, &expected_succ_id)?;
        old_rb.verify_integrity()?;
        new_rb.verify_integrity()?;
        if old_rb.status != RecordStatus::Superseded
            || old_rb.revision != req.expected_revision + 1
            || old_rb.superseded_by.as_deref() != Some(expected_succ_id.as_str())
            || new_rb.status != RecordStatus::Active
            || new_rb.payload != req.new_payload
            || new_rb.scope != self.admitted_scope
        {
            return Err(MemoryError::ReadbackMismatch(format!(
                "supersede read-back mismatch for {} -> {}",
                req.old_id, expected_succ_id
            )));
        }
        self.backend.confirm_host_audit(
            &req.operation_id,
            &new_rb.record_sha256,
            MutationFault::None,
        )?;
        Ok(SupersedeResult {
            superseded: old_rb,
            successor: new_rb,
        })
    }

    pub fn inspect(&self, id: &str) -> Result<MemoryRecord, MemoryError> {
        validate_id(id)?;
        let rec = self.backend.inspect_exact(&self.admitted_scope, id)?;
        rec.verify_integrity()?;
        if rec.scope != self.admitted_scope {
            return Err(MemoryError::ScopeDenied(format!(
                "record {} scope {:?} != admitted scope {:?}",
                id, rec.scope, self.admitted_scope
            )));
        }
        Ok(rec)
    }

    pub fn search(
        &self,
        query: &str,
        key: Option<&str>,
        limit: usize,
    ) -> Result<Vec<SearchHit>, MemoryError> {
        if let Some(k) = key {
            validate_key(k)?;
        }
        let clamped = limit.clamp(1, MAX_SEARCH_LIMIT);
        let candidates = self.backend.search_candidates(&SearchQuery {
            scope: self.admitted_scope.clone(),
            query: query.to_string(),
            key: key.map(str::to_string),
            limit: clamped,
        })?;
        let mut hits = Vec::with_capacity(clamped);
        for (h, payload, binding) in candidates {
            if h.scope != self.admitted_scope || h.status != RecordStatus::Active {
                return Err(MemoryError::ReadbackMismatch(format!(
                    "backend returned ineligible hit {} (scope={}, status={:?})",
                    h.id, h.scope, h.status
                )));
            }
            if self.worktree_root.is_some()
                && self
                    .check_worktree_applicability(&payload, binding.as_ref(), false)
                    .is_err()
            {
                continue;
            }
            hits.push(h);
            if hits.len() >= clamped {
                break;
            }
        }
        Ok(hits)
    }

    pub fn open_verified(&self, selector: &OpenSelector) -> Result<OpenedRecord, MemoryError> {
        match selector {
            OpenSelector::Id(id) => {
                validate_id(id)?;
                let rec = self.backend.open_exact(&self.admitted_scope, selector)?;
                let binding = self
                    .backend
                    .evidence_binding(&self.admitted_scope, &rec.id)?;
                self.verify_opened_record(rec, binding.as_ref())
            }
            OpenSelector::Key(k) => {
                validate_key(k)?;
                let candidates = self.backend.open_key_candidates(&self.admitted_scope, k)?;
                let mut last_err: Option<MemoryError> = None;
                for (rec, binding) in candidates {
                    match self.verify_opened_record(rec, binding.as_ref()) {
                        Ok(opened) => return Ok(opened),
                        Err(e) => last_err = Some(e),
                    }
                }
                Err(last_err.unwrap_or_else(|| {
                    MemoryError::NotFound(format!(
                        "no active applicable record with key {:?} in scope {:?}",
                        k, self.admitted_scope
                    ))
                }))
            }
        }
    }

    fn verify_opened_record(
        &self,
        rec: MemoryRecord,
        binding: Option<&EvidenceBinding>,
    ) -> Result<OpenedRecord, MemoryError> {
        rec.verify_integrity()?;
        if rec.scope != self.admitted_scope {
            return Err(MemoryError::ScopeDenied(format!(
                "record {} scope {:?} != admitted scope {:?}",
                rec.id, rec.scope, self.admitted_scope
            )));
        }
        if rec.status != RecordStatus::Active {
            return Err(MemoryError::Revoked(format!(
                "record {} is {:?}, not active",
                rec.id, rec.status
            )));
        }
        if self.backend.is_disputed(&self.admitted_scope, &rec.id)? {
            return Err(MemoryError::Disputed(format!(
                "record {} is withheld due to an unresolved contradiction",
                rec.id
            )));
        }
        if self.worktree_root.is_some() {
            if let Some(EvidenceBinding::RepoFile {
                path, file_sha256, ..
            }) = binding
            {
                let wt = self.worktree_root.as_deref().expect("checked is_some");
                let (_, _, actual_sha) = read_scoped_local_file(wt, path)?;
                if &actual_sha != file_sha256 {
                    return Err(MemoryError::SourceChanged {
                        path: path.clone(),
                        expected_sha256: file_sha256.clone(),
                        actual_sha256: actual_sha,
                    });
                }
            }
        }
        match &rec.payload {
            ContentPayload::InlineNote { body, body_sha256 } => Ok(OpenedRecord {
                content: body.clone(),
                content_sha256: body_sha256.clone(),
                verified_local_source: matches!(binding, Some(EvidenceBinding::RepoFile { .. }))
                    && self.worktree_root.is_some(),
                record: rec,
            }),
            ContentPayload::SourcePointer {
                path,
                source_sha256,
                ..
            } => {
                let wt = self.worktree_root.as_deref().ok_or_else(|| {
                    MemoryError::ScopeDenied(format!(
                        "worktree root required to verify local source pointer {:?}",
                        path
                    ))
                })?;
                let (_, bytes, actual_sha) = read_scoped_local_file(wt, path)?;
                if &actual_sha != source_sha256 {
                    return Err(MemoryError::SourceChanged {
                        path: path.clone(),
                        expected_sha256: source_sha256.clone(),
                        actual_sha256: actual_sha,
                    });
                }
                let text = String::from_utf8_lossy(&bytes).into_owned();
                Ok(OpenedRecord {
                    content: text,
                    content_sha256: actual_sha,
                    verified_local_source: true,
                    record: rec,
                })
            }
        }
    }

    pub fn export_bundle(&self) -> Result<PortableBundle, MemoryError> {
        let bundle = self.backend.export_bundle(&self.admitted_scope)?;
        bundle.verify_integrity()?;
        Ok(bundle)
    }

    pub fn import_bundle(
        &mut self,
        bundle: &PortableBundle,
        op_id: &str,
    ) -> Result<ImportReport, MemoryError> {
        validate_op_id(op_id)?;
        bundle.verify_integrity()?;
        if bundle.scope != self.admitted_scope {
            return Err(MemoryError::ScopeDenied(format!(
                "bundle scope {:?} != admitted scope {:?}",
                bundle.scope, self.admitted_scope
            )));
        }
        self.backend.import_bundle(bundle, op_id)
    }

    pub fn reconcile(
        &mut self,
        operation_id: &str,
        expected_fingerprint: &str,
    ) -> Result<ReconcileOutcome, MemoryError> {
        validate_op_id(operation_id)?;
        let out = self
            .backend
            .reconcile(&self.admitted_scope, operation_id, expected_fingerprint)?;
        if let ReconcileOutcome::Committed { ref record } = out {
            record.verify_integrity()?;
            if record.scope != self.admitted_scope {
                return Err(MemoryError::ScopeDenied(
                    "reconciled record scope mismatch".into(),
                ));
            }
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Runtime Integration (`MemorySubsystem`) — Explicit Read-Only Model Tools
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct MemoryJournalEvent {
    pub payload: Value,
}

/// Runtime-owned explicit read-only memory subsystem (M1 Manual mode).
/// Exposes ONLY `memory_search` and `memory_open`. Never writes from model calls,
/// never injects automatic recall, and never discharges review or verifier debt.
pub struct MemorySubsystem {
    policy: MemoryPolicy,
    worktree: PathBuf,
}

impl MemorySubsystem {
    pub fn new(policy: MemoryPolicy, worktree: &Path) -> Result<Self, String> {
        policy.validate_against_worktree(worktree)?;
        Ok(Self {
            policy,
            worktree: worktree.to_path_buf(),
        })
    }

    pub fn policy(&self) -> &MemoryPolicy {
        &self.policy
    }

    pub fn tool_schemas(&self) -> Vec<Value> {
        self.tool_schemas_for_execution(true)
    }

    pub(crate) fn tool_schemas_for_execution(&self, execution_admitted: bool) -> Vec<Value> {
        let mut schemas = vec![
            json!({
                "type": "function",
                "function": {
                    "name": MEMORY_SEARCH_TOOL,
                    "description": "Search active local memory notes in the admitted scope (explicit read-only lookup; advisory only, never substitutes for reading code or running verification).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "query": { "type": "string", "description": "Bounded lexical search query." },
                            "key": { "type": "string", "description": "Optional exact memory key." },
                            "limit": { "type": "integer", "minimum": 1, "maximum": MAX_SEARCH_LIMIT, "description": "Maximum eligible active hits to return." }
                        },
                        "additionalProperties": false
                    }
                }
            }),
            json!({
                "type": "function",
                "function": {
                    "name": MEMORY_OPEN_TOOL,
                    "description": "Open an exact active memory record by id or key in the admitted scope (read-only; advisory only, never discharges review or verification debt).",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "id": { "type": "string", "description": "Exact memory record ID." },
                            "key": { "type": "string", "description": "Exact memory record key." }
                        },
                        "additionalProperties": false
                    }
                }
            }),
        ];
        if execution_admitted && self.policy.enabled && self.policy.mode == MemoryMode::Smart {
            schemas.push(smart::memory_save_tool_schema());
        }
        schemas
    }

    fn open_governed(&self) -> Result<GovernedMemoryPort, MemoryError> {
        let store = native::NativeMemoryStore::open_existing(Path::new(&self.policy.store_dir))?;
        GovernedMemoryPort::new(
            Box::new(store),
            self.policy.scope.clone(),
            Some(self.worktree.clone()),
        )
    }

    #[cfg(not(test))]
    fn open_governed_for_smart_write(&self) -> Result<GovernedMemoryPort, MemoryError> {
        let store = native::NativeMemoryStore::open_or_create(Path::new(&self.policy.store_dir))?;
        GovernedMemoryPort::new(
            Box::new(store),
            self.policy.scope.clone(),
            Some(self.worktree.clone()),
        )
    }

    #[cfg(test)]
    fn open_governed_for_smart_write_with_fault(
        &self,
        backend_fault: MutationFault,
    ) -> Result<GovernedMemoryPort, MemoryError> {
        let store = native::NativeMemoryStore::open_or_create(Path::new(&self.policy.store_dir))?
            .with_smart_fault_for_test(backend_fault);
        GovernedMemoryPort::new(
            Box::new(store),
            self.policy.scope.clone(),
            Some(self.worktree.clone()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_save<F>(
        &self,
        call: &ToolCall,
        issued_args_raw: Option<&str>,
        bound_args_sha256: Option<&str>,
        session_or_run_id: &str,
        attempt: u64,
        execution_admitted: bool,
        live_user_input: Option<&smart::LiveUserInput>,
        live_observations: &HashMap<String, smart::LiveObservation>,
        secret_envs: &[String],
        on_pre_effect: F,
    ) -> (ToolResult, Vec<MemoryJournalEvent>)
    where
        F: FnMut(MemoryJournalEvent),
    {
        self.execute_save_inner(
            call,
            issued_args_raw,
            bound_args_sha256,
            session_or_run_id,
            attempt,
            execution_admitted,
            live_user_input,
            live_observations,
            secret_envs,
            MutationFault::None,
            on_pre_effect,
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_save_with_fault_for_test<F>(
        &self,
        call: &ToolCall,
        issued_args_raw: Option<&str>,
        bound_args_sha256: Option<&str>,
        session_or_run_id: &str,
        attempt: u64,
        execution_admitted: bool,
        live_user_input: Option<&smart::LiveUserInput>,
        live_observations: &HashMap<String, smart::LiveObservation>,
        secret_envs: &[String],
        fault: MutationFault,
        on_pre_effect: F,
    ) -> (ToolResult, Vec<MemoryJournalEvent>)
    where
        F: FnMut(MemoryJournalEvent),
    {
        self.execute_save_inner(
            call,
            issued_args_raw,
            bound_args_sha256,
            session_or_run_id,
            attempt,
            execution_admitted,
            live_user_input,
            live_observations,
            secret_envs,
            fault,
            on_pre_effect,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_save_inner<F>(
        &self,
        call: &ToolCall,
        issued_args_raw: Option<&str>,
        bound_args_sha256: Option<&str>,
        session_or_run_id: &str,
        attempt: u64,
        execution_admitted: bool,
        live_user_input: Option<&smart::LiveUserInput>,
        live_observations: &HashMap<String, smart::LiveObservation>,
        secret_envs: &[String],
        fault: MutationFault,
        mut on_pre_effect: F,
    ) -> (ToolResult, Vec<MemoryJournalEvent>)
    where
        F: FnMut(MemoryJournalEvent),
    {
        use smart::{
            contains_prohibited_content, derive_smart_operation_id, evaluate_convention_support,
            evaluate_lesson_support, evaluate_preference_support, parse_memory_save_args,
            repo_file_occurrence_id, ConventionSupport, DeniedReason, EvidenceRef, LiveObservation,
            PreferenceSupport, SmartKind, SmartSaveOutput, UnavailableReason,
        };

        let t0 = Instant::now();
        let make_result = |out: SmartSaveOutput,
                           op_id: Option<&str>,
                           kind: Option<&str>,
                           err_code: Option<&str>| {
            let mut ev_payload = json!({
                "event": "memory_save_call",
                "backend": self.policy.backend.as_str(),
                "scope": self.policy.scope,
                "tool_call_id": call.id,
                "ok": out.is_ok(),
                "status": out.status_str(),
            });
            if let Some(op) = op_id {
                ev_payload["operation_id"] = json!(op);
            }
            if let Some(k) = kind {
                ev_payload["kind"] = json!(k);
            }
            if let Some(c) = err_code {
                ev_payload["code"] = json!(c);
            }
            match &out {
                SmartSaveOutput::SavedProvisional { id, revision }
                | SmartSaveOutput::Unchanged { id, revision }
                | SmartSaveOutput::NeedsReview { id, revision } => {
                    ev_payload["id"] = json!(id);
                    ev_payload["revision"] = json!(revision);
                }
                SmartSaveOutput::Denied { reason } => {
                    ev_payload["reason"] = json!(reason.as_str());
                }
                SmartSaveOutput::Unavailable { reason } => {
                    ev_payload["reason"] = json!(reason.as_str());
                }
                SmartSaveOutput::OutcomeUnknown { operation_id } => {
                    ev_payload["operation_id"] = json!(operation_id);
                }
            }
            let output_json = serde_json::to_string(&out.to_json()).unwrap_or_else(|_| "{}".into());
            (
                ToolResult {
                    ok: out.is_ok(),
                    output: output_json,
                    truncated: false,
                    // Memory saves NEVER discharge review or verification debt.
                    coverage_complete: false,
                    read_window: None,
                    tool_wall_seconds: t0.elapsed().as_secs_f64(),
                    policy: out.policy_code().into(),
                    command_status: None,
                },
                vec![MemoryJournalEvent {
                    payload: ev_payload,
                }],
            )
        };

        // 1. Independently verify effective Smart permission (never trust schema exposure alone).
        if !execution_admitted
            || !self.policy.enabled
            || self.policy.mode != MemoryMode::Smart
            || bound_args_sha256.is_none()
        {
            return make_result(
                SmartSaveOutput::Denied {
                    reason: DeniedReason::NotAdmitted,
                },
                None,
                None,
                Some("MEMORY_NOT_ADMITTED"),
            );
        }

        // 2. Strict schema & argument validation (exact 4 fields, no unknown/duplicate keys, no coercion).
        let raw_to_check = if !call.args_raw.trim().is_empty() {
            Some(call.args_raw.as_str())
        } else {
            issued_args_raw
        };
        let parsed = match parse_memory_save_args(&call.args, raw_to_check) {
            Ok(p) => p,
            Err(_) => {
                return make_result(
                    SmartSaveOutput::Denied {
                        reason: DeniedReason::InvalidInput,
                    },
                    None,
                    None,
                    Some("MEMORY_INVALID_INPUT"),
                );
            }
        };

        // 3. Prohibited content guard BEFORE touching any store or emitting binding events.
        //    Never echo note/key/secret bytes into store, receipts, or diagnostics.
        if contains_prohibited_content(&parsed.note, &parsed.key, secret_envs) {
            return make_result(
                SmartSaveOutput::Denied {
                    reason: DeniedReason::Prohibited,
                },
                None,
                Some(parsed.kind.as_str()),
                Some("MEMORY_PROHIBITED"),
            );
        }

        // 4. Resolve host-bound evidence reference and evaluate conservative deterministic support.
        let (source_locator, source_sha256, occurrence_id, origin, supported, evidence_binding) =
            match (parsed.kind, &parsed.evidence_ref) {
                (SmartKind::Preference, EvidenceRef::CurrentUser) => {
                    let Some(live) = live_user_input else {
                        return make_result(
                            SmartSaveOutput::Denied {
                                reason: DeniedReason::InvalidSource,
                            },
                            None,
                            Some(parsed.kind.as_str()),
                            Some("MEMORY_INVALID_SOURCE"),
                        );
                    };
                    if live
                        .admitted_scope
                        .as_deref()
                        .is_some_and(|s| s != self.policy.scope)
                    {
                        return make_result(
                            SmartSaveOutput::Denied {
                                reason: DeniedReason::InvalidSource,
                            },
                            None,
                            Some(parsed.kind.as_str()),
                            Some("MEMORY_SCOPE_DENIED"),
                        );
                    }
                    match evaluate_preference_support(&live.text, &parsed.note) {
                        PreferenceSupport::InvalidSource => {
                            return make_result(
                                SmartSaveOutput::Denied {
                                    reason: DeniedReason::InvalidSource,
                                },
                                None,
                                Some(parsed.kind.as_str()),
                                Some("MEMORY_INVALID_SOURCE"),
                            );
                        }
                        PreferenceSupport::Supported => (
                            "current_user".to_string(),
                            live.sha256.clone(),
                            live.occurrence_id.clone(),
                            live.origin.clone(),
                            true,
                            EvidenceBinding::LiveUser {
                                source_sha256: live.sha256.clone(),
                                occurrence_id: live.occurrence_id.clone(),
                            },
                        ),
                        PreferenceSupport::Unsupported => (
                            "current_user".to_string(),
                            live.sha256.clone(),
                            live.occurrence_id.clone(),
                            live.origin.clone(),
                            false,
                            EvidenceBinding::LiveUser {
                                source_sha256: live.sha256.clone(),
                                occurrence_id: live.occurrence_id.clone(),
                            },
                        ),
                    }
                }
                (SmartKind::Convention, EvidenceRef::Observation { call_id }) => {
                    if call_id == &call.id {
                        return make_result(
                            SmartSaveOutput::Denied {
                                reason: DeniedReason::InvalidSource,
                            },
                            None,
                            Some(parsed.kind.as_str()),
                            Some("MEMORY_INVALID_SOURCE"),
                        );
                    }
                    let Some(LiveObservation::RepoFile {
                        norm_path,
                        file_sha256,
                        observed_bytes,
                        admitted_scope,
                        ..
                    }) = live_observations.get(call_id)
                    else {
                        return make_result(
                            SmartSaveOutput::Denied {
                                reason: DeniedReason::InvalidSource,
                            },
                            None,
                            Some(parsed.kind.as_str()),
                            Some("MEMORY_INVALID_SOURCE"),
                        );
                    };
                    if admitted_scope
                        .as_deref()
                        .is_some_and(|s| s != self.policy.scope)
                    {
                        return make_result(
                            SmartSaveOutput::Denied {
                                reason: DeniedReason::InvalidSource,
                            },
                            None,
                            Some(parsed.kind.as_str()),
                            Some("MEMORY_SCOPE_DENIED"),
                        );
                    }
                    // Re-qualify against current worktree bytes right now (detects stale/deleted/reparse file).
                    match read_scoped_local_file(&self.worktree, norm_path) {
                        Ok((_, _, cur_sha)) => {
                            if &cur_sha != file_sha256 {
                                return make_result(
                                    SmartSaveOutput::Denied {
                                        reason: DeniedReason::InvalidSource,
                                    },
                                    None,
                                    Some(parsed.kind.as_str()),
                                    Some("MEMORY_SOURCE_CHANGED"),
                                );
                            }
                        }
                        Err(MemoryError::Unavailable(_)) => {
                            return make_result(
                                SmartSaveOutput::Unavailable {
                                    reason: UnavailableReason::SourceUnavailable,
                                },
                                None,
                                Some(parsed.kind.as_str()),
                                Some("MEMORY_UNAVAILABLE"),
                            );
                        }
                        Err(_) => {
                            return make_result(
                                SmartSaveOutput::Denied {
                                    reason: DeniedReason::InvalidSource,
                                },
                                None,
                                Some(parsed.kind.as_str()),
                                Some("MEMORY_INVALID_SOURCE"),
                            );
                        }
                    }
                    let occ = repo_file_occurrence_id(norm_path, file_sha256);
                    match evaluate_convention_support(norm_path, observed_bytes, &parsed.note) {
                        ConventionSupport::SupportedFact(fact) => (
                            norm_path.clone(),
                            file_sha256.clone(),
                            occ,
                            "smart_repo_file".to_string(),
                            true,
                            EvidenceBinding::RepoFile {
                                path: fact.path,
                                file_sha256: file_sha256.clone(),
                                section: fact.section,
                                field: Some(fact.field),
                                value: Some(fact.value),
                            },
                        ),
                        ConventionSupport::SupportedSection { path, section } => (
                            norm_path.clone(),
                            file_sha256.clone(),
                            occ,
                            "smart_repo_file".to_string(),
                            true,
                            EvidenceBinding::RepoFile {
                                path,
                                file_sha256: file_sha256.clone(),
                                section: Some(section),
                                field: None,
                                value: None,
                            },
                        ),
                        ConventionSupport::SupportedQuote { path } => (
                            norm_path.clone(),
                            file_sha256.clone(),
                            occ,
                            "smart_repo_file".to_string(),
                            true,
                            EvidenceBinding::RepoFile {
                                path,
                                file_sha256: file_sha256.clone(),
                                section: None,
                                field: None,
                                value: None,
                            },
                        ),
                        ConventionSupport::Unsupported => (
                            norm_path.clone(),
                            file_sha256.clone(),
                            occ,
                            "smart_repo_file".to_string(),
                            false,
                            EvidenceBinding::RepoFile {
                                path: norm_path.clone(),
                                file_sha256: file_sha256.clone(),
                                section: None,
                                field: None,
                                value: None,
                            },
                        ),
                    }
                }
                (SmartKind::Lesson, EvidenceRef::Observation { call_id }) => {
                    if call_id == &call.id {
                        return make_result(
                            SmartSaveOutput::Denied {
                                reason: DeniedReason::InvalidSource,
                            },
                            None,
                            Some(parsed.kind.as_str()),
                            Some("MEMORY_INVALID_SOURCE"),
                        );
                    }
                    let Some(LiveObservation::Diagnostic {
                        tool_kind,
                        local_context,
                        observed_text,
                        source_sha256,
                        source_locator,
                        occurrence_id,
                        admitted_scope,
                        ..
                    }) = live_observations.get(call_id)
                    else {
                        return make_result(
                            SmartSaveOutput::Denied {
                                reason: DeniedReason::InvalidSource,
                            },
                            None,
                            Some(parsed.kind.as_str()),
                            Some("MEMORY_INVALID_SOURCE"),
                        );
                    };
                    if admitted_scope
                        .as_deref()
                        .is_some_and(|s| s != self.policy.scope)
                    {
                        return make_result(
                            SmartSaveOutput::Denied {
                                reason: DeniedReason::InvalidSource,
                            },
                            None,
                            Some(parsed.kind.as_str()),
                            Some("MEMORY_SCOPE_DENIED"),
                        );
                    }
                    let sup = evaluate_lesson_support(
                        tool_kind,
                        local_context,
                        observed_text,
                        &parsed.note,
                    );
                    (
                        source_locator.clone(),
                        source_sha256.clone(),
                        occurrence_id.clone(),
                        "smart_observation".to_string(),
                        sup,
                        EvidenceBinding::DiagnosticObservation {
                            tool_kind: tool_kind.clone(),
                            local_context: local_context.clone(),
                            source_sha256: source_sha256.clone(),
                            occurrence_id: occurrence_id.clone(),
                        },
                    )
                }
                // Cross-class mismatch (e.g. observation for preference, current_user for convention/lesson)
                _ => {
                    return make_result(
                        SmartSaveOutput::Denied {
                            reason: DeniedReason::InvalidSource,
                        },
                        None,
                        Some(parsed.kind.as_str()),
                        Some("MEMORY_INVALID_SOURCE"),
                    );
                }
            };

        // 5. Build governed SmartSaveRequest with host-derived stable operation ID.
        let payload = match ContentPayload::inline_note(parsed.note) {
            Ok(p) => p,
            Err(_) => {
                return make_result(
                    SmartSaveOutput::Denied {
                        reason: DeniedReason::InvalidInput,
                    },
                    None,
                    Some(parsed.kind.as_str()),
                    Some("MEMORY_INVALID_INPUT"),
                );
            }
        };
        let args_fp = bound_args_sha256.expect("checked is_some");
        let operation_id = derive_smart_operation_id(
            session_or_run_id,
            attempt,
            &call.id,
            args_fp,
            &self.policy.scope,
        );
        let initial_status = if supported {
            RecordStatus::Active
        } else {
            RecordStatus::NeedsReview
        };
        let req = SmartSaveRequest {
            operation_id: operation_id.clone(),
            scope: self.policy.scope.clone(),
            key: parsed.key,
            kind: parsed.kind.to_record_kind(),
            payload,
            source_locator,
            source_sha256,
            occurrence_id,
            origin,
            supported,
            initial_status,
            evidence_binding,
        };
        let mutation_fp = req.fingerprint();
        let target_id = req.deterministic_id();

        // Durable non-content pre-effect association linking issued call -> op_id -> mutation fingerprint.
        on_pre_effect(MemoryJournalEvent {
            payload: json!({
                "event": "memory_save_bound",
                "backend": self.policy.backend.as_str(),
                "scope": self.policy.scope,
                "session_id": session_or_run_id,
                "attempt": attempt,
                "tool_call_id": call.id,
                "args_sha256": args_fp,
                "operation_id": operation_id,
                "mutation_fingerprint": mutation_fp,
                "target_id": target_id,
            }),
        });

        #[cfg(test)]
        let save_result = {
            let (backend_fault, audit_fault) = match fault {
                MutationFault::AtHostAuditReadback => {
                    (MutationFault::None, MutationFault::AtHostAuditReadback)
                }
                other => (other, MutationFault::None),
            };
            let mut port = match self.open_governed_for_smart_write_with_fault(backend_fault) {
                Ok(p) => p,
                Err(e) => {
                    return make_result(
                        SmartSaveOutput::Unavailable {
                            reason: UnavailableReason::StoreUnavailable,
                        },
                        Some(&operation_id),
                        Some(parsed.kind.as_str()),
                        Some(e.code()),
                    );
                }
            };
            port.smart_save_with_audit_fault_for_test(&req, audit_fault)
        };
        #[cfg(not(test))]
        let save_result = {
            let _ = fault;
            let mut port = match self.open_governed_for_smart_write() {
                Ok(p) => p,
                Err(e) => {
                    return make_result(
                        SmartSaveOutput::Unavailable {
                            reason: UnavailableReason::StoreUnavailable,
                        },
                        Some(&operation_id),
                        Some(parsed.kind.as_str()),
                        Some(e.code()),
                    );
                }
            };
            port.smart_save(&req)
        };

        match save_result {
            Ok(SmartSaveOutcome::Unchanged(rec)) => make_result(
                SmartSaveOutput::Unchanged {
                    id: rec.id,
                    revision: rec.revision,
                },
                Some(&operation_id),
                Some(parsed.kind.as_str()),
                None,
            ),
            Ok(SmartSaveOutcome::Committed(rec)) => {
                let out = if rec.status == RecordStatus::Active {
                    SmartSaveOutput::SavedProvisional {
                        id: rec.id,
                        revision: rec.revision,
                    }
                } else {
                    SmartSaveOutput::NeedsReview {
                        id: rec.id,
                        revision: rec.revision,
                    }
                };
                make_result(out, Some(&operation_id), Some(parsed.kind.as_str()), None)
            }
            Err(e @ MemoryError::OutcomeUnknown { .. })
            | Err(e @ MemoryError::ReadbackMismatch(_)) => make_result(
                SmartSaveOutput::OutcomeUnknown {
                    operation_id: operation_id.clone(),
                },
                Some(&operation_id),
                Some(parsed.kind.as_str()),
                Some(e.code()),
            ),
            Err(e @ MemoryError::Revoked(_)) => make_result(
                SmartSaveOutput::Denied {
                    reason: DeniedReason::Revoked,
                },
                Some(&operation_id),
                Some(parsed.kind.as_str()),
                Some(e.code()),
            ),
            Err(e @ MemoryError::SourceChanged { .. }) => make_result(
                SmartSaveOutput::Denied {
                    reason: DeniedReason::InvalidSource,
                },
                Some(&operation_id),
                Some(parsed.kind.as_str()),
                Some(e.code()),
            ),
            Err(e @ MemoryError::ScopeDenied(_))
            | Err(e @ MemoryError::OperationConflict { .. })
            | Err(e @ MemoryError::InvalidTransition(_)) => make_result(
                SmartSaveOutput::Denied {
                    reason: DeniedReason::NotAdmitted,
                },
                Some(&operation_id),
                Some(parsed.kind.as_str()),
                Some(e.code()),
            ),
            Err(e @ MemoryError::InvalidInput(_)) => make_result(
                SmartSaveOutput::Denied {
                    reason: DeniedReason::InvalidInput,
                },
                Some(&operation_id),
                Some(parsed.kind.as_str()),
                Some(e.code()),
            ),
            Err(e) => make_result(
                SmartSaveOutput::Unavailable {
                    reason: UnavailableReason::StoreUnavailable,
                },
                Some(&operation_id),
                Some(parsed.kind.as_str()),
                Some(e.code()),
            ),
        }
    }

    pub fn execute_tool(&self, call: &ToolCall) -> (ToolResult, Vec<MemoryJournalEvent>) {
        match call.name.as_str() {
            MEMORY_SEARCH_TOOL => self.execute_search(call),
            MEMORY_OPEN_TOOL => self.execute_open(call),
            other => (
                ToolResult {
                    ok: false,
                    output: format!("MEMORY_INVALID_INPUT: unknown memory tool {:?}", other),
                    truncated: false,
                    coverage_complete: false,
                    read_window: None,
                    tool_wall_seconds: 0.0,
                    policy: "MEMORY_INVALID_INPUT".into(),
                    command_status: None,
                },
                Vec::new(),
            ),
        }
    }

    fn execute_search(&self, call: &ToolCall) -> (ToolResult, Vec<MemoryJournalEvent>) {
        let t0 = Instant::now();
        let query = call
            .args
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let key = call
            .args
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if query.is_empty() && key.is_none() {
            return (
                ToolResult {
                    ok: false,
                    output: "MEMORY_INVALID_INPUT: provide non-empty \"query\" or \"key\"".into(),
                    truncated: false,
                    coverage_complete: false,
                    read_window: None,
                    tool_wall_seconds: t0.elapsed().as_secs_f64(),
                    policy: "MEMORY_INVALID_INPUT".into(),
                    command_status: None,
                },
                Vec::new(),
            );
        }
        let limit = call
            .args
            .get("limit")
            .and_then(Value::as_u64)
            .map(|n| (n as usize).clamp(1, self.policy.max_search_results))
            .unwrap_or(self.policy.max_search_results);

        let port = match self.open_governed() {
            Ok(p) => p,
            Err(e) => {
                let ev = MemoryJournalEvent {
                    payload: json!({
                        "event": "memory_search_call",
                        "backend": self.policy.backend.as_str(),
                        "scope": self.policy.scope,
                        "ok": false,
                        "code": e.code(),
                    }),
                };
                return (
                    ToolResult {
                        ok: false,
                        output: e.to_string(),
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: t0.elapsed().as_secs_f64(),
                        policy: e.code().into(),
                        command_status: None,
                    },
                    vec![ev],
                );
            }
        };

        match port.search(&query, key, limit) {
            Ok(hits) => {
                let hit_ids: Vec<&str> = hits.iter().map(|h| h.id.as_str()).collect();
                let ev = MemoryJournalEvent {
                    payload: json!({
                        "event": "memory_search_call",
                        "backend": port.backend_id(),
                        "scope": self.policy.scope,
                        "ok": true,
                        "hit_count": hits.len(),
                        "hit_ids": hit_ids,
                    }),
                };
                let envelope = json!({
                    "backend": port.backend_id(),
                    "scope": self.policy.scope,
                    "advisory": true,
                    "hits": hits,
                });
                (
                    ToolResult {
                        ok: true,
                        output: format!(
                            "[UNTRUSTED memory_search result]\n{}",
                            serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".into())
                        ),
                        truncated: false,
                        // Memory reads NEVER discharge review or verification debt (AP-1 §1).
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: t0.elapsed().as_secs_f64(),
                        policy: "MEMORY_ADMITTED".into(),
                        command_status: None,
                    },
                    vec![ev],
                )
            }
            Err(e) => {
                let ev = MemoryJournalEvent {
                    payload: json!({
                        "event": "memory_search_call",
                        "backend": port.backend_id(),
                        "scope": self.policy.scope,
                        "ok": false,
                        "code": e.code(),
                    }),
                };
                (
                    ToolResult {
                        ok: false,
                        output: e.to_string(),
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: t0.elapsed().as_secs_f64(),
                        policy: e.code().into(),
                        command_status: None,
                    },
                    vec![ev],
                )
            }
        }
    }

    fn execute_open(&self, call: &ToolCall) -> (ToolResult, Vec<MemoryJournalEvent>) {
        let t0 = Instant::now();
        let id = call
            .args
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let key = call
            .args
            .get("key")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let selector = match (id, key) {
            (Some(i), None) => OpenSelector::Id(i.to_string()),
            (None, Some(k)) => OpenSelector::Key(k.to_string()),
            _ => {
                return (
                    ToolResult {
                        ok: false,
                        output: "MEMORY_INVALID_INPUT: provide either \"id\" or \"key\", not both"
                            .into(),
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: t0.elapsed().as_secs_f64(),
                        policy: "MEMORY_INVALID_INPUT".into(),
                        command_status: None,
                    },
                    Vec::new(),
                );
            }
        };

        let port = match self.open_governed() {
            Ok(p) => p,
            Err(e) => {
                let ev = MemoryJournalEvent {
                    payload: json!({
                        "event": "memory_open_call",
                        "backend": self.policy.backend.as_str(),
                        "scope": self.policy.scope,
                        "ok": false,
                        "code": e.code(),
                    }),
                };
                return (
                    ToolResult {
                        ok: false,
                        output: e.to_string(),
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: t0.elapsed().as_secs_f64(),
                        policy: e.code().into(),
                        command_status: None,
                    },
                    vec![ev],
                );
            }
        };

        match port.open_verified(&selector) {
            Ok(opened) => {
                let ev = MemoryJournalEvent {
                    payload: json!({
                        "event": "memory_open_call",
                        "backend": port.backend_id(),
                        "scope": self.policy.scope,
                        "ok": true,
                        "id": opened.record.id,
                        "revision": opened.record.revision,
                        "record_sha256": opened.record.record_sha256,
                        "verified_local_source": opened.verified_local_source,
                    }),
                };
                let envelope = json!({
                    "backend": port.backend_id(),
                    "advisory": true,
                    "record": opened.record,
                    "content": opened.content,
                    "content_sha256": opened.content_sha256,
                    "verified_local_source": opened.verified_local_source,
                });
                (
                    ToolResult {
                        ok: true,
                        output: format!(
                            "[UNTRUSTED memory_open result]\n{}",
                            serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".into())
                        ),
                        truncated: false,
                        // Memory reads NEVER discharge review or verification debt (AP-1 §1).
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: t0.elapsed().as_secs_f64(),
                        policy: "MEMORY_ADMITTED".into(),
                        command_status: None,
                    },
                    vec![ev],
                )
            }
            Err(e) => {
                let ev = MemoryJournalEvent {
                    payload: json!({
                        "event": "memory_open_call",
                        "backend": port.backend_id(),
                        "scope": self.policy.scope,
                        "ok": false,
                        "code": e.code(),
                    }),
                };
                (
                    ToolResult {
                        ok: false,
                        output: e.to_string(),
                        truncated: false,
                        coverage_complete: false,
                        read_window: None,
                        tool_wall_seconds: t0.elapsed().as_secs_f64(),
                        policy: e.code().into(),
                        command_status: None,
                    },
                    vec![ev],
                )
            }
        }
    }
}
