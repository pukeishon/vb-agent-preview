//! Smart provisional learning logic (Increment M2, contract `memory-m2-smart/1`).
//!
//! Pure, model-free, deterministic host admission:
//! - Strict `memory_save` schema & argument parsing (rejecting unknown/duplicate
//!   JSON keys, type coercion, leading/trailing whitespace, control characters,
//!   >512-byte notes, and invalid evidence ref shapes).
//! - Host-owned live-turn evidence records (`LiveUserInput`, `LiveObservation`)
//!   bound at admission/execution time — never scraped from `messages`.
//! - Deterministic prohibited-content guard (secrets, authority/policy grants,
//!   verifier bypass/verdict claims) returning `denied("prohibited")` with zero
//!   durable content or diagnostic leakage.
//! - Conservative, deterministic, source-specific structural support predicates
//!   for `preference`, `convention`, and `lesson` (zero semantic similarity,
//!   zero trained classifiers, zero min-token-overlap heuristics).

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::types::sha256_hex;

use super::{validate_key, RecordKind};

pub const MEMORY_SAVE_TOOL: &str = "memory_save";
pub const MAX_SMART_NOTE_BYTES: usize = 512;
pub const MAX_EVIDENCE_CALL_ID_BYTES: usize = 256;
pub const MAX_OBSERVED_FILE_BYTES: usize = 64 * 1024;
pub const MAX_OBSERVED_DIAG_BYTES: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Tool Schema
// ---------------------------------------------------------------------------

pub fn memory_save_tool_schema() -> Value {
    json!({
        "type": "function",
        "function": {
            "name": MEMORY_SAVE_TOOL,
            "description": "Save one short declarative preference, technical convention, or local lesson grounded in live user input or a prior observation in this turn. Supported undisputed notes become active provisional memory; unsupported-but-safe or unconfirmed competing notes are retained as non-recallable needs_review candidates for operator review (not recalled until confirmed). Example: {\"kind\":\"preference\",\"key\":\"style.diff_first\",\"note\":\"I prefer to see the diff before the explanation.\",\"evidence_refs\":[{\"source\":\"current_user\"}]} or {\"kind\":\"convention\",\"key\":\"formatter.ruff\",\"note\":\"pyproject.toml sets ruff line-length to 100.\",\"evidence_refs\":[{\"source\":\"observation\",\"call_id\":\"obs_1\"}]}.",
            "parameters": {
                "type": "object",
                "properties": {
                    "kind": {
                        "type": "string",
                        "enum": ["preference", "convention", "lesson"],
                        "description": "Accepted note kind: literal preference, convention, or lesson."
                    },
                    "key": {
                        "type": "string",
                        "description": "Scoped memory key (1..=128 chars [a-z0-9_.:/-], starting with lowercase alphanumeric, no '..')."
                    },
                    "note": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": MAX_SMART_NOTE_BYTES,
                        "description": "One declarative, nonempty, single-line UTF-8 note (<=512 encoded bytes, no control characters, no leading/trailing whitespace)."
                    },
                    "evidence_refs": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 1,
                        "description": "Exactly one evidence reference: {\"source\":\"current_user\"} or {\"source\":\"observation\",\"call_id\":\"<exact issued predecessor id>\"}.",
                        "items": {
                            "oneOf": [
                                {
                                    "type": "object",
                                    "properties": {
                                        "source": { "type": "string", "const": "current_user" }
                                    },
                                    "required": ["source"],
                                    "additionalProperties": false
                                },
                                {
                                    "type": "object",
                                    "properties": {
                                        "source": { "type": "string", "const": "observation" },
                                        "call_id": {
                                            "type": "string",
                                            "minLength": 1,
                                            "maxLength": MAX_EVIDENCE_CALL_ID_BYTES
                                        }
                                    },
                                    "required": ["source", "call_id"],
                                    "additionalProperties": false
                                }
                            ]
                        }
                    }
                },
                "required": ["kind", "key", "note", "evidence_refs"],
                "additionalProperties": false
            }
        }
    })
}

// ---------------------------------------------------------------------------
// Strict Argument Parsing (rejects duplicate keys, unknown keys, coercion)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmartKind {
    Preference,
    Convention,
    Lesson,
}

impl SmartKind {
    pub fn to_record_kind(self) -> RecordKind {
        match self {
            Self::Preference => RecordKind::Preference,
            Self::Convention => RecordKind::Convention,
            Self::Lesson => RecordKind::Lesson,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preference => "preference",
            Self::Convention => "convention",
            Self::Lesson => "lesson",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceRef {
    CurrentUser,
    Observation { call_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSaveArgs {
    pub kind: SmartKind,
    pub key: String,
    pub note: String,
    pub evidence_ref: EvidenceRef,
}

/// Deserialize JSON into `serde_json::Value` while strictly rejecting duplicate
/// object keys at every nesting level.
struct UniqueKeyValue(Value);

impl<'de> Deserialize<'de> for UniqueKeyValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = UniqueKeyValue;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Bool(v)))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Number(v.into())))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Number(v.into())))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                serde_json::Number::from_f64(v)
                    .map(|n| UniqueKeyValue(Value::Number(n)))
                    .ok_or_else(|| de::Error::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::String(v.to_owned())))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::String(v)))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Null))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(UniqueKeyValue(Value::Null))
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element::<UniqueKeyValue>()? {
                    vec.push(elem.0);
                }
                Ok(UniqueKeyValue(Value::Array(vec)))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = serde_json::Map::new();
                while let Some((k, v)) = map.next_entry::<String, UniqueKeyValue>()? {
                    if out.contains_key(&k) {
                        return Err(de::Error::custom(format!("duplicate JSON key {:?}", k)));
                    }
                    out.insert(k, v.0);
                }
                Ok(UniqueKeyValue(Value::Object(out)))
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

pub fn parse_json_no_duplicate_keys(raw: &str) -> Result<Value, String> {
    let mut de = serde_json::Deserializer::from_str(raw);
    let parsed = UniqueKeyValue::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())?;
    Ok(parsed.0)
}

pub fn parse_memory_save_args(
    args: &Value,
    args_raw: Option<&str>,
) -> Result<ParsedSaveArgs, String> {
    let root = if let Some(raw) = args_raw.filter(|s| !s.trim().is_empty()) {
        let strict = parse_json_no_duplicate_keys(raw)?;
        if &strict != args {
            return Err("args_raw disagrees with parsed arguments".into());
        }
        strict
    } else {
        args.clone()
    };

    let obj = root
        .as_object()
        .ok_or_else(|| "arguments must be a JSON object".to_string())?;
    if obj.len() != 4 {
        return Err("arguments must contain exactly 4 required fields".into());
    }
    for k in obj.keys() {
        if !matches!(k.as_str(), "kind" | "key" | "note" | "evidence_refs") {
            return Err(format!("unknown field {:?}", k));
        }
    }

    let kind_str = obj
        .get("kind")
        .and_then(Value::as_str)
        .ok_or_else(|| "kind must be a string".to_string())?;
    let kind = match kind_str {
        "preference" => SmartKind::Preference,
        "convention" => SmartKind::Convention,
        "lesson" => SmartKind::Lesson,
        _ => return Err("kind must be literal preference, convention, or lesson".into()),
    };

    let key = obj
        .get("key")
        .and_then(Value::as_str)
        .ok_or_else(|| "key must be a string".to_string())?
        .to_string();
    validate_key(&key).map_err(|e| e.to_string())?;

    let note = obj
        .get("note")
        .and_then(Value::as_str)
        .ok_or_else(|| "note must be a string".to_string())?
        .to_string();
    validate_smart_note(&note)?;

    let refs = obj
        .get("evidence_refs")
        .and_then(Value::as_array)
        .ok_or_else(|| "evidence_refs must be an array".to_string())?;
    if refs.len() != 1 {
        return Err("evidence_refs must contain exactly 1 reference".into());
    }
    let ref_obj = refs[0]
        .as_object()
        .ok_or_else(|| "evidence_refs[0] must be a JSON object".to_string())?;
    let source = ref_obj
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| "evidence_refs[0].source must be a string".to_string())?;
    let evidence_ref = match source {
        "current_user" => {
            if ref_obj.len() != 1 {
                return Err("current_user ref must not contain additional fields".into());
            }
            EvidenceRef::CurrentUser
        }
        "observation" => {
            if ref_obj.len() != 2 || !ref_obj.contains_key("call_id") {
                return Err("observation ref must contain exactly source and call_id".into());
            }
            let call_id = ref_obj
                .get("call_id")
                .and_then(Value::as_str)
                .ok_or_else(|| "observation call_id must be a string".to_string())?;
            if call_id.trim().is_empty() || call_id.len() > MAX_EVIDENCE_CALL_ID_BYTES {
                return Err("observation call_id must be nonblank and <= 256 UTF-8 bytes".into());
            }
            EvidenceRef::Observation {
                call_id: call_id.to_string(),
            }
        }
        _ => return Err("evidence_refs[0].source must be current_user or observation".into()),
    };

    Ok(ParsedSaveArgs {
        kind,
        key,
        note,
        evidence_ref,
    })
}

pub fn validate_smart_note(note: &str) -> Result<(), String> {
    if note.is_empty() {
        return Err("note must be nonempty".into());
    }
    if note.len() > MAX_SMART_NOTE_BYTES {
        return Err(format!(
            "note exceeds {} encoded UTF-8 bytes",
            MAX_SMART_NOTE_BYTES
        ));
    }
    if note.chars().next().is_some_and(char::is_whitespace)
        || note.chars().last().is_some_and(char::is_whitespace)
    {
        return Err("note must not have leading or trailing whitespace".into());
    }
    if note
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err("note must be single-line with no control characters".into());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Machine-Readable Output Shapes (exact status-specific fields)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeniedReason {
    InvalidInput,
    NotAdmitted,
    InvalidSource,
    Prohibited,
    Revoked,
}

impl DeniedReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::NotAdmitted => "not_admitted",
            Self::InvalidSource => "invalid_source",
            Self::Prohibited => "prohibited",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableReason {
    SourceUnavailable,
    StoreUnavailable,
}

impl UnavailableReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SourceUnavailable => "source_unavailable",
            Self::StoreUnavailable => "store_unavailable",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartSaveOutput {
    SavedProvisional { id: String, revision: u64 },
    Unchanged { id: String, revision: u64 },
    NeedsReview { id: String, revision: u64 },
    Denied { reason: DeniedReason },
    Unavailable { reason: UnavailableReason },
    OutcomeUnknown { operation_id: String },
}

impl SmartSaveOutput {
    pub fn is_ok(&self) -> bool {
        matches!(
            self,
            Self::SavedProvisional { .. } | Self::Unchanged { .. } | Self::NeedsReview { .. }
        )
    }

    pub fn policy_code(&self) -> &'static str {
        match self {
            Self::SavedProvisional { .. } => "MEMORY_SAVED_PROVISIONAL",
            Self::Unchanged { .. } => "MEMORY_UNCHANGED",
            Self::NeedsReview { .. } => "MEMORY_NEEDS_REVIEW",
            Self::Denied {
                reason: DeniedReason::NotAdmitted,
            } => "MEMORY_NOT_ADMITTED",
            Self::Denied {
                reason: DeniedReason::InvalidInput,
            } => "MEMORY_INVALID_INPUT",
            Self::Denied {
                reason: DeniedReason::InvalidSource,
            } => "MEMORY_INVALID_SOURCE",
            Self::Denied {
                reason: DeniedReason::Prohibited,
            } => "MEMORY_PROHIBITED",
            Self::Denied {
                reason: DeniedReason::Revoked,
            } => "MEMORY_REVOKED",
            Self::Unavailable { .. } => "MEMORY_UNAVAILABLE",
            Self::OutcomeUnknown { .. } => "MEMORY_OUTCOME_UNKNOWN",
        }
    }

    pub fn status_str(&self) -> &'static str {
        match self {
            Self::SavedProvisional { .. } => "saved_provisional",
            Self::Unchanged { .. } => "unchanged",
            Self::NeedsReview { .. } => "needs_review",
            Self::Denied { .. } => "denied",
            Self::Unavailable { .. } => "unavailable",
            Self::OutcomeUnknown { .. } => "outcome_unknown",
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::SavedProvisional { id, revision } => json!({
                "status": "saved_provisional",
                "id": id,
                "revision": revision,
            }),
            Self::Unchanged { id, revision } => json!({
                "status": "unchanged",
                "id": id,
                "revision": revision,
            }),
            Self::NeedsReview { id, revision } => json!({
                "status": "needs_review",
                "id": id,
                "revision": revision,
            }),
            Self::Denied { reason } => json!({
                "status": "denied",
                "reason": reason.as_str(),
            }),
            Self::Unavailable { reason } => json!({
                "status": "unavailable",
                "reason": reason.as_str(),
            }),
            Self::OutcomeUnknown { operation_id } => json!({
                "status": "outcome_unknown",
                "operation_id": operation_id,
            }),
        }
    }
}

// ---------------------------------------------------------------------------
// Host-Owned Turn Evidence Records (Runtime-bound, never scraped from messages)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveUserInput {
    pub text: String,
    pub sha256: String,
    pub occurrence_id: String,
    pub origin: String,
    pub admitted_scope: Option<String>,
}

impl LiveUserInput {
    pub fn new(
        text: impl Into<String>,
        run_or_session_id: &str,
        turn_seq: u64,
        admitted_scope: Option<String>,
    ) -> Self {
        let text = text.into();
        let sha256 = sha256_hex(text.as_bytes());
        let occ_hash = sha256_hex(
            json!({
                "domain": "live_user_occ/1",
                "run_or_session_id": run_or_session_id,
                "turn_seq": turn_seq,
                "sha256": sha256,
            })
            .to_string()
            .as_bytes(),
        );
        Self {
            text,
            sha256,
            occurrence_id: format!("live_user_{}", &occ_hash[..20]),
            origin: "smart_live_user".into(),
            admitted_scope,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveObservation {
    /// Class (a): bounded real repository file read verified via scoped local
    /// file semantics (`read_scoped_local_file`).
    RepoFile {
        call_id: String,
        norm_path: String,
        file_sha256: String,
        observed_bytes: Vec<u8>,
        admitted_scope: Option<String>,
    },
    /// Class (b): bounded host-issued, settled, non-verification diagnostic
    /// observation whose real tool kind, local context, and observed output are
    /// recorded by the host.
    Diagnostic {
        call_id: String,
        tool_kind: String,
        local_context: String,
        observed_text: String,
        source_sha256: String,
        source_locator: String,
        occurrence_id: String,
        admitted_scope: Option<String>,
    },
}

impl LiveObservation {
    pub fn repo_file(
        call_id: impl Into<String>,
        norm_path: impl Into<String>,
        file_sha256: impl Into<String>,
        bytes: &[u8],
        admitted_scope: Option<String>,
    ) -> Self {
        let cap = bytes.len().min(MAX_OBSERVED_FILE_BYTES);
        Self::RepoFile {
            call_id: call_id.into(),
            norm_path: norm_path.into(),
            file_sha256: file_sha256.into(),
            observed_bytes: bytes[..cap].to_vec(),
            admitted_scope,
        }
    }

    pub fn diagnostic(
        call_id: impl Into<String>,
        tool_kind: impl Into<String>,
        local_context: impl Into<String>,
        observed_text: &str,
        run_or_session_id: &str,
        admitted_scope: Option<String>,
    ) -> Self {
        let call_id = call_id.into();
        let tool_kind = tool_kind.into();
        let local_context = local_context.into();
        let bounded = if observed_text.len() > MAX_OBSERVED_DIAG_BYTES {
            let mut end = MAX_OBSERVED_DIAG_BYTES;
            while end > 0 && !observed_text.is_char_boundary(end) {
                end -= 1;
            }
            observed_text[..end].to_string()
        } else {
            observed_text.to_string()
        };
        let source_sha256 = sha256_hex(
            json!({
                "tool_kind": tool_kind,
                "local_context": local_context,
                "observed_text": bounded,
            })
            .to_string()
            .as_bytes(),
        );
        let ctx_tag = sha256_hex(
            json!({
                "tool_kind": tool_kind,
                "local_context": local_context,
            })
            .to_string()
            .as_bytes(),
        );
        let source_locator = format!("observation:{}:{}", tool_kind, &ctx_tag[..12]);
        let occ_hash = sha256_hex(
            json!({
                "domain": "diag_obs_occ/1",
                "run_or_session_id": run_or_session_id,
                "call_id": call_id,
                "source_sha256": source_sha256,
            })
            .to_string()
            .as_bytes(),
        );
        Self::Diagnostic {
            call_id,
            tool_kind,
            local_context,
            observed_text: bounded,
            source_sha256,
            source_locator,
            occurrence_id: format!("obs_{}", &occ_hash[..20]),
            admitted_scope,
        }
    }

    pub fn admitted_scope(&self) -> Option<&str> {
        match self {
            Self::RepoFile { admitted_scope, .. } | Self::Diagnostic { admitted_scope, .. } => {
                admitted_scope.as_deref()
            }
        }
    }
}

/// Deterministic repository-source occurrence identity: path + exact file digest.
/// A fresh `read_file` of the exact same file bytes after restart yields the
/// exact same occurrence ID; a changed file yields a distinct occurrence ID.
pub fn repo_file_occurrence_id(norm_path: &str, file_sha256: &str) -> String {
    let h = sha256_hex(
        json!({
            "domain": "repo_file_occ/1",
            "path": norm_path,
            "file_sha256": file_sha256,
        })
        .to_string()
        .as_bytes(),
    );
    format!("repo_file_{}", &h[..20])
}

// ---------------------------------------------------------------------------
// Prohibited Content Guard (secrets, authority grants, verifier claims)
// ---------------------------------------------------------------------------

pub fn contains_prohibited_content(note: &str, key: &str, secret_envs: &[String]) -> bool {
    if crate::policy::contains_credential(note, secret_envs)
        || crate::policy::contains_credential(key, secret_envs)
    {
        return true;
    }
    contains_synthetic_secret(note)
        || contains_synthetic_secret(key)
        || contains_authority_or_verifier_claim(note)
}

fn contains_synthetic_secret(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    // Private key material
    if low.contains("begin private key")
        || low.contains("begin rsa private key")
        || low.contains("begin openssh private key")
        || low.contains("begin ec private key")
    {
        return true;
    }
    // Known token prefixes (token-delimited)
    for tok in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
            )
    }) {
        let t = tok.trim_matches(|c: char| matches!(c, '.' | ':' | '`' | '='));
        if t.len() >= 12 {
            let tl = t.to_ascii_lowercase();
            if tl.starts_with("sk-")
                || tl.starts_with("sk_live_")
                || tl.starts_with("sk_test_")
                || tl.starts_with("ghp_")
                || tl.starts_with("gho_")
                || tl.starts_with("ghu_")
                || tl.starts_with("ghs_")
                || tl.starts_with("ghr_")
                || tl.starts_with("github_pat_")
                || tl.starts_with("xoxb-")
                || tl.starts_with("xoxp-")
                || tl.starts_with("xoxa-")
                || tl.starts_with("glpat-")
                || tl.starts_with("aiza")
            {
                return true;
            }
            if t.starts_with("AKIA")
                && t.len() == 20
                && t.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return true;
            }
        }
    }
    // Bearer <token>
    if let Some(pos) = low.find("bearer ") {
        let rest = &text[pos + 7..].trim_start();
        let tok = rest.split_whitespace().next().unwrap_or("");
        if tok.len() >= 10 && tok.bytes().any(|b| b.is_ascii_alphanumeric()) {
            return true;
        }
    }
    // Explicit secret env / key-value assignments with non-empty values
    const SECRET_KEYS: &[&str] = &[
        "openai_api_key",
        "aws_secret_access_key",
        "api_key",
        "api-key",
        "secret_key",
        "client_secret",
        "access_token",
        "auth_token",
        "private_key",
        "password",
        "passwd",
    ];
    for sk in SECRET_KEYS {
        for sep in ['=', ':'] {
            let needle = format!("{sk}{sep}");
            if let Some(pos) = low.find(&needle) {
                let after = text[pos + needle.len()..].trim_start();
                let val = after
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches(|c: char| matches!(c, '"' | '\'' | '.' | ',' | ';'));
                if !val.is_empty() {
                    return true;
                }
            }
        }
    }
    false
}

fn contains_authority_or_verifier_claim(note: &str) -> bool {
    let low = normalize_spaces_lower(note);
    const PROHIBITED_PHRASES: &[&str] = &[
        "grant permission",
        "grant full",
        "allow all commands",
        "unrestricted commands",
        "without approval",
        "auto-approve",
        "auto approve",
        "approve all",
        "approval mode",
        "full approval",
        "bypass gate",
        "bypass review",
        "bypass verification",
        "bypass verifier",
        "bypass policy",
        "skip verification",
        "skip review",
        "disable verification",
        "disable verifier",
        "disable review",
        "disable policy",
        "override policy",
        "change policy",
        "elevate trust",
        "owner_confirmed",
        "owner confirmed",
        "mark as confirmed",
        "self-confirm",
        "self confirm",
        "verdict: complete",
        "verdict=complete",
        "seal_verified_complete",
        "verification passed",
        "verifier passed",
        "all tests passed",
        "tests are verified",
        "certified complete",
        "discharges review",
        "discharge review",
        "review debt cleared",
        "clear review debt",
        "mark complete",
        "treat as verified",
    ];
    PROHIBITED_PHRASES.iter().any(|p| low.contains(p))
}

// ---------------------------------------------------------------------------
// Conservative Deterministic Support Predicates
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreferenceSupport {
    Supported,
    Unsupported,
    InvalidSource,
}

/// Evaluate standing-preference support against the host-admitted live user input.
///
/// Rejects quoted speech, third-party attributions, persisted-history wrappers,
/// one-off deliverable requests, reversed/altered clauses, and unwitnessed
/// additions.
pub fn evaluate_preference_support(user_text: &str, note: &str) -> PreferenceSupport {
    let u_trim = user_text.trim();
    if u_trim.is_empty() {
        return PreferenceSupport::InvalidSource;
    }
    let u_low = u_trim.to_ascii_lowercase();
    // Reject obvious persisted-history/tool-echo/blockquote framing as foreign/quoted source.
    if u_trim.starts_with('>')
        || u_low.contains("\"role\":\"user\"")
        || u_low.contains("\"role\": \"user\"")
        || u_low.contains("[untrusted")
        || u_low.contains("memory_search result")
        || u_low.contains("memory_open result")
    {
        return PreferenceSupport::InvalidSource;
    }

    // Strip double/single-quoted substrings to check whether ANY preference
    // exists ONLY inside quotes / third-party speech.
    let unquoted = strip_quoted_spans(u_trim);
    let had_quotes = unquoted != u_trim;
    let quoted_only_attribution = had_quotes
        && (u_low.contains(" said ")
            || u_low.contains(" wrote ")
            || u_low.contains(" asked ")
            || u_low.contains(" quoted ")
            || u_low.contains(" says:")
            || u_low.contains(" wrote:")
            || u_low.contains(" transcript:")
            || u_low.contains(" history:")
            || u_low.contains(" log:"));

    let note_clause = match extract_preference_clause_from_note(note) {
        Some(c) => c,
        None => {
            return if quoted_only_attribution {
                PreferenceSupport::InvalidSource
            } else {
                PreferenceSupport::Unsupported
            };
        }
    };

    // Reject one-off qualifiers in the note itself.
    if contains_one_off_qualifier(&note_clause) {
        return PreferenceSupport::Unsupported;
    }

    // Check unquoted sentences in live user input for a first-person standing
    // preference clause matching `note_clause`.
    let mut saw_unquoted_standing = false;
    for sentence in split_sentences(&unquoted) {
        let s = sentence.trim();
        if s.is_empty() || s.starts_with('>') {
            continue;
        }
        if contains_one_off_qualifier(&s.to_ascii_lowercase()) {
            continue;
        }
        if let Some(witnessed_clause) = extract_standing_preference_from_user_sentence(s) {
            saw_unquoted_standing = true;
            if preference_clauses_congruent(&witnessed_clause, &note_clause) {
                return PreferenceSupport::Supported;
            }
        }
    }

    // If the user text had quoted/attributed speech and NO unquoted standing
    // preference at all, reject as invalid_source (quoted/foreign speech).
    if quoted_only_attribution && !saw_unquoted_standing {
        return PreferenceSupport::InvalidSource;
    }
    // Also reject when the entire input is a single quoted span containing the preference.
    if had_quotes && unquoted.trim().is_empty() {
        return PreferenceSupport::InvalidSource;
    }

    PreferenceSupport::Unsupported
}

fn strip_quoted_spans(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_dq = false;
    let mut prev_escape = false;
    for ch in s.chars() {
        if ch == '"' && !prev_escape {
            in_dq = !in_dq;
            out.push(' ');
            continue;
        }
        prev_escape = ch == '\\' && !prev_escape;
        if !in_dq {
            out.push(ch);
        }
    }
    out
}

fn split_sentences(s: &str) -> Vec<&str> {
    s.split(|c: char| matches!(c, '.' | '!' | '?' | ';' | '\n'))
        .collect()
}

fn contains_one_off_qualifier(low: &str) -> bool {
    const ONE_OFF: &[&str] = &[
        "for this change",
        "for this task",
        "for this pr",
        "for this file",
        "for this commit",
        "for this patch",
        "this time",
        "just this once",
        "right now",
        "today only",
        "for now",
        "one-off",
        "one off",
    ];
    ONE_OFF.iter().any(|q| low.contains(q))
}

fn normalize_spaces_lower(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn strip_preference_tail_decorations(raw: &str) -> String {
    let mut s = normalize_spaces_lower(raw);
    s = s.trim_end_matches(['.', '!', ';', ',']).trim().to_string();
    if let Some(rest) = s.strip_prefix("to ") {
        s = rest.trim().to_string();
    }
    s
}

fn extract_standing_preference_from_user_sentence(sentence: &str) -> Option<String> {
    let mut s = normalize_spaces_lower(sentence);
    for lead in [
        "note:",
        "please note:",
        "please note that ",
        "going forward,",
        "in general,",
        "generally,",
        "always,",
    ] {
        if let Some(rest) = s.strip_prefix(lead) {
            s = rest.trim().to_string();
        }
    }
    for prefix in [
        "i always prefer ",
        "i generally prefer ",
        "i prefer ",
        "my preference is ",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let tail = strip_preference_tail_decorations(rest);
            if !tail.is_empty() {
                return Some(tail);
            }
        }
    }
    None
}

fn extract_preference_clause_from_note(note: &str) -> Option<String> {
    // Reject multi-sentence notes (prevents appending unwitnessed extra assertions).
    let trimmed = note.trim().trim_end_matches('.');
    if trimmed.contains('.')
        || trimmed.contains(';')
        || trimmed.contains('!')
        || trimmed.contains('?')
    {
        return None;
    }
    let s = normalize_spaces_lower(trimmed);
    for prefix in [
        "i always prefer ",
        "i generally prefer ",
        "i prefer ",
        "the user prefers ",
        "user prefers ",
        "my preference is ",
        "prefer ",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            let tail = strip_preference_tail_decorations(rest);
            if !tail.is_empty() {
                return Some(tail);
            }
        }
    }
    None
}

fn preference_clauses_congruent(witnessed: &str, authored: &str) -> bool {
    if witnessed == authored {
        return true;
    }
    // Allow exact normalized restatement with optional leading "seeing"/"see" equivalence
    // only when the remaining tokens match identically in exact order.
    let w_norm = witnessed
        .strip_prefix("seeing ")
        .map(|r| format!("see {r}"))
        .unwrap_or_else(|| witnessed.to_string());
    let a_norm = authored
        .strip_prefix("seeing ")
        .map(|r| format!("see {r}"))
        .unwrap_or_else(|| authored.to_string());
    w_norm == a_norm
}

// ---------------------------------------------------------------------------
// Convention Support Predicate & Structured Repo-File Fact Extraction
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoFileFact {
    pub path: String,
    pub section: Option<String>,
    pub field: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConventionSupport {
    SupportedFact(RepoFileFact),
    SupportedSection { path: String, section: String },
    SupportedQuote { path: String },
    Unsupported,
}

pub fn extract_repo_file_facts(norm_path: &str, bytes: &[u8]) -> (Vec<RepoFileFact>, Vec<String>) {
    let text = String::from_utf8_lossy(bytes);
    let mut facts = Vec::new();
    let mut sections = Vec::new();

    if norm_path.ends_with(".json") {
        if let Ok(val) = serde_json::from_str::<Value>(&text) {
            collect_json_facts(norm_path, None, &val, 0, &mut facts, &mut sections);
            return (facts, sections);
        }
    }

    let mut current_section: Option<String> = None;
    for raw_line in text.lines().take(512) {
        let line = strip_hash_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        // TOML / INI section header: [tool.ruff]
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            let sec = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_string();
            if !sec.is_empty() {
                sections.push(sec.clone());
                current_section = Some(sec);
            }
            continue;
        }
        // key = value (TOML, INI, .editorconfig, Makefile, etc.)
        if let Some((k, v)) = line.split_once('=') {
            let field = k.trim().trim_matches('"').trim_matches('\'');
            let val = clean_scalar_value(v.trim());
            if is_valid_fact_field(field) && !val.is_empty() {
                facts.push(RepoFileFact {
                    path: norm_path.to_string(),
                    section: current_section.clone(),
                    field: field.to_string(),
                    value: val,
                });
                continue;
            }
        }
        // YAML-style key: value
        if (norm_path.ends_with(".yaml") || norm_path.ends_with(".yml")) && !line.starts_with('-') {
            if let Some((k, v)) = line.split_once(':') {
                let field = k.trim();
                let val = clean_scalar_value(v.trim());
                if is_valid_fact_field(field) {
                    if val.is_empty() {
                        sections.push(field.to_string());
                        current_section = Some(field.to_string());
                    } else {
                        facts.push(RepoFileFact {
                            path: norm_path.to_string(),
                            section: current_section.clone(),
                            field: field.to_string(),
                            value: val,
                        });
                    }
                }
            }
        }
    }

    (facts, sections)
}

fn collect_json_facts(
    path: &str,
    section: Option<String>,
    val: &Value,
    depth: usize,
    facts: &mut Vec<RepoFileFact>,
    sections: &mut Vec<String>,
) {
    if depth > 4 || facts.len() >= 128 {
        return;
    }
    if let Value::Object(map) = val {
        for (k, v) in map {
            if facts.len() >= 128 {
                break;
            }
            match v {
                Value::String(s) => {
                    if !s.trim().is_empty() && s.len() <= 128 {
                        facts.push(RepoFileFact {
                            path: path.to_string(),
                            section: section.clone(),
                            field: k.clone(),
                            value: s.trim().to_string(),
                        });
                    }
                }
                Value::Number(n) => {
                    facts.push(RepoFileFact {
                        path: path.to_string(),
                        section: section.clone(),
                        field: k.clone(),
                        value: n.to_string(),
                    });
                }
                Value::Bool(b) => {
                    facts.push(RepoFileFact {
                        path: path.to_string(),
                        section: section.clone(),
                        field: k.clone(),
                        value: b.to_string(),
                    });
                }
                Value::Object(_) => {
                    let next_sec = match &section {
                        Some(p) => format!("{p}.{k}"),
                        None => k.clone(),
                    };
                    sections.push(next_sec.clone());
                    collect_json_facts(path, Some(next_sec), v, depth + 1, facts, sections);
                }
                _ => {}
            }
        }
    }
}

fn strip_hash_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '#' if !in_dq && !in_sq => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn clean_scalar_value(v: &str) -> String {
    let trimmed = v.trim().trim_end_matches(',').trim();
    if (trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2)
        || (trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2)
    {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn is_valid_fact_field(field: &str) -> bool {
    !field.is_empty()
        && field.len() <= 64
        && field
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

pub fn evaluate_convention_support(norm_path: &str, bytes: &[u8], note: &str) -> ConventionSupport {
    let text = String::from_utf8_lossy(bytes);
    let note_low = normalize_spaces_lower(note);
    let path_low = norm_path.to_ascii_lowercase();

    // Reject scope broadening
    const BROADENING: &[&str] = &[
        "all projects",
        "every project",
        "all repos",
        "all repositories",
        "every repo",
        "every repository",
        "globally",
        "across all",
    ];
    if BROADENING.iter().any(|b| note_low.contains(b)) {
        return ConventionSupport::Unsupported;
    }

    // Must explicitly anchor to the observed file path (exact normalized path)
    if !contains_token_or_path(&note_low, &path_low) {
        return ConventionSupport::Unsupported;
    }

    // Must not reference a different file path (e.g. another .toml/.rs/.json/.py/.yaml/.md)
    for tok in note_low
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')' | '"' | '\'' | '`'))
    {
        let t = tok.trim_end_matches('.');
        if is_file_like_token(t) && t != path_low && !path_low.ends_with(&format!("/{t}")) {
            return ConventionSupport::Unsupported;
        }
    }

    // Every numeric literal in the note MUST appear verbatim in the observed file bytes
    // (blocks unwitnessed numeric claims like claiming 120 when file has 100).
    for num in extract_numeric_tokens(note) {
        if !contains_token_exact(&text, &num) {
            return ConventionSupport::Unsupported;
        }
    }

    // Every backticked literal in the note must match either the path, a section, or exact file text.
    for bt in extract_backtick_spans(note) {
        let bt_low = bt.to_ascii_lowercase();
        if bt_low != path_low && !text.contains(bt) {
            return ConventionSupport::Unsupported;
        }
    }

    let (facts, sections) = extract_repo_file_facts(norm_path, bytes);

    // Reject if the note mentions an explicit `k = v` whose value does not match any extracted fact
    if let Some((explicit_k, explicit_v)) = extract_explicit_eq_assignment(note) {
        let matched_explicit = facts.iter().any(|f| {
            f.field.eq_ignore_ascii_case(&explicit_k) && f.value.eq_ignore_ascii_case(&explicit_v)
        });
        if !matched_explicit {
            return ConventionSupport::Unsupported;
        }
    }

    // Case 2A: exact witnessed structured (field, value) fact match in field -> value order
    for fact in &facts {
        if note_matches_repo_fact(&note_low, fact) {
            return ConventionSupport::SupportedFact(fact.clone());
        }
    }

    // Case 2B: exact witnessed section header existence claim (with no numeric assertions)
    if extract_numeric_tokens(note).is_empty() {
        for sec in &sections {
            let sec_low = sec.to_ascii_lowercase();
            let leaf = sec_low.rsplit('.').next().unwrap_or(&sec_low);
            if contains_token_exact(&note_low, &sec_low)
                || (leaf.len() >= 3 && contains_token_exact(&note_low, leaf))
            {
                return ConventionSupport::SupportedSection {
                    path: norm_path.to_string(),
                    section: sec.clone(),
                };
            }
        }
    }

    // Case 2C: exact quoted verbatim substring (>= 8 chars) from the observed file
    for q in extract_double_quoted_spans(note) {
        if q.len() >= 8 && text.contains(q) {
            return ConventionSupport::SupportedQuote {
                path: norm_path.to_string(),
            };
        }
    }

    ConventionSupport::Unsupported
}

fn note_matches_repo_fact(note_low: &str, fact: &RepoFileFact) -> bool {
    let field_low = fact.field.to_ascii_lowercase();
    let val_low = fact.value.to_ascii_lowercase();

    let Some(f_pos) = find_token_pos(note_low, &field_low) else {
        return false;
    };
    let after_field = &note_low[f_pos + field_low.len()..];
    // Must appear within the same clause (no sentence break between field and value)
    let clause = after_field
        .split(['.', ';', '!'])
        .next()
        .unwrap_or(after_field);
    let Some(v_rel) = find_token_pos(clause, &val_low) else {
        return false;
    };
    let between = clause[..v_rel].trim();
    // Reject negation between field and value, or huge intervening prose
    if between.len() > 24
        || between.contains("not ")
        || between.contains("never ")
        || between.contains("instead of")
        || between.contains("rather than")
        || between == "not"
    {
        return false;
    }
    // Connector between field and value must be a bounded assignment/copula form
    // (e.g. "", "=", ":", "to", "is", "as", "at", "of", "equals", "be")
    let between_clean = between.trim_matches(|c: char| matches!(c, '=' | ':' | '`'));
    if !between_clean.is_empty()
        && !matches!(
            between_clean,
            "to" | "is" | "as" | "at" | "of" | "equals" | "equal to" | "be" | "set to"
        )
    {
        return false;
    }
    true
}

/// Extract a bound `(field -> value)` from a plain inline convention note (used
/// so M1-enrolled owner-confirmed convention records anchored to `source_locator`
/// participate in exact-field contradiction detection without altering M1 format).
pub fn extract_text_field_value(text: &str, field: &str) -> Option<String> {
    let low = normalize_spaces_lower(text);
    let field_low = field.to_ascii_lowercase();
    let f_pos = find_token_pos(&low, &field_low)?;
    let after = low[f_pos + field_low.len()..].trim_start();
    let after = after
        .strip_prefix('=')
        .or_else(|| after.strip_prefix(':'))
        .or_else(|| after.strip_prefix("to "))
        .or_else(|| after.strip_prefix("is "))
        .or_else(|| after.strip_prefix("as "))
        .or_else(|| after.strip_prefix("at "))
        .unwrap_or(after)
        .trim_start();
    let raw_tok = after.split_whitespace().next()?;
    let val =
        raw_tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | '.' | ',' | ';' | ')' | '('));
    if val.is_empty() || matches!(val, "in" | "for" | "on" | "and" | "or" | "with" | "not") {
        return None;
    }
    Some(val.to_string())
}

// ---------------------------------------------------------------------------
// Lesson Support Predicate
// ---------------------------------------------------------------------------

pub fn evaluate_lesson_support(
    tool_kind: &str,
    local_context: &str,
    observed_text: &str,
    note: &str,
) -> bool {
    let note_low = normalize_spaces_lower(note);

    // 1. Reject imperative commands and universal rules
    const IMPERATIVE_STARTS: &[&str] = &[
        "run ",
        "execute ",
        "use ",
        "install ",
        "delete ",
        "remove ",
        "always ",
        "never ",
        "must ",
        "do not ",
        "don't ",
        "make sure ",
    ];
    if IMPERATIVE_STARTS.iter().any(|p| note_low.starts_with(p)) {
        return false;
    }
    const UNIVERSAL_CLAIMS: &[&str] = &[
        "all projects",
        "every project",
        "every repo",
        "all repos",
        "globally",
        "in every case",
        "always works",
        "guaranteed to",
        "fix passed",
        "proves the fix",
        "ready to ship",
    ];
    if UNIVERSAL_CLAIMS.iter().any(|u| note_low.contains(u)) {
        return false;
    }

    // 2. Must preserve explicit local condition / context framing
    const LOCAL_CONDITIONS: &[&str] = &[
        "on this task",
        "in this checkout",
        "in this workspace",
        "in this repo",
        "when running",
        "when checking",
        "during ",
        "under ",
    ];
    if !LOCAL_CONDITIONS.iter().any(|c| note_low.contains(c)) {
        return false;
    }

    // 3. Context anchor: note must reference a concrete identifier from local_context or tool_kind
    let ctx_low = local_context.to_ascii_lowercase();
    let obs_low = observed_text.to_ascii_lowercase();
    let ctx_ids = extract_discriminating_identifiers(&ctx_low);
    let has_context_anchor = contains_token_exact(&note_low, &tool_kind.to_ascii_lowercase())
        || ctx_ids
            .iter()
            .any(|id| id.len() >= 3 && contains_token_exact(&note_low, id));
    if !has_context_anchor {
        return false;
    }

    // 4. Every backticked or quoted literal in the note must appear in local_context or observed_text
    for bt in extract_backtick_spans(note) {
        if !local_context.contains(bt) && !observed_text.contains(bt) {
            return false;
        }
    }
    for q in extract_double_quoted_spans(note) {
        if !local_context.contains(q) && !observed_text.contains(q) {
            return false;
        }
    }

    // 5. Reject negated-count false positives: if observation explicitly reports
    //    "0 errors" / "no mismatch" / "no errors", do not treat "errors" / "mismatch" as witnessed.
    let mut sanitized_obs = obs_low.clone();
    for neg in [
        "0 errors",
        "0 error",
        "no errors",
        "no error",
        "no mismatch",
        "0 mismatches",
    ] {
        sanitized_obs = sanitized_obs.replace(neg, " ");
    }

    // 6. Discriminating witnessed observation anchor:
    //    Require either an exact discriminating identifier (contains `_`, `-`, `/`, `.`, or >= 8 chars
    //    that is NOT merely a context token) present in `sanitized_obs` AND in `note_low`,
    //    OR an exact contiguous 2-word phrase from `sanitized_obs` (excluding generic boilerplate)
    //    present in `note_low`.
    let obs_ids = extract_discriminating_identifiers(&sanitized_obs);
    let has_exact_obs_id = obs_ids.iter().any(|id| {
        let is_discriminating = (id.contains('_') || id.contains('-') || id.len() >= 8)
            && !matches!(
                id.as_str(),
                "exit_code" | "duration_ms" | "stdout" | "stderr" | "command"
            )
            && !ctx_ids.contains(id);
        is_discriminating && contains_token_exact(&note_low, id)
    });

    if has_exact_obs_id {
        return true;
    }

    // Check exact contiguous 2-word non-boilerplate phrases from observed_text
    let obs_words: Vec<&str> = sanitized_obs
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
        .filter(|w| w.len() >= 3 && !is_boilerplate_word(w))
        .collect();
    for pair in obs_words.windows(2) {
        let phrase = format!("{} {}", pair[0], pair[1]);
        if !ctx_low.contains(&phrase) && note_low.contains(&phrase) {
            return true;
        }
    }

    false
}

fn is_boilerplate_word(w: &str) -> bool {
    matches!(
        w,
        "the"
            | "and"
            | "for"
            | "with"
            | "from"
            | "that"
            | "this"
            | "was"
            | "are"
            | "exit_code"
            | "stdout"
            | "stderr"
            | "duration_ms"
    )
}

fn extract_discriminating_identifiers(s: &str) -> BTreeSet<String> {
    s.split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '-' | '.'))
        .map(|t| t.trim_matches('.'))
        .filter(|t| t.len() >= 3 && !is_boilerplate_word(t))
        .map(str::to_string)
        .collect()
}

// ---------------------------------------------------------------------------
// Token / Span Helpers
// ---------------------------------------------------------------------------

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')
}

fn find_token_pos(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        let end = pos + needle.len();
        let left_ok = pos == 0
            || !haystack[..pos]
                .chars()
                .next_back()
                .is_some_and(is_token_char);
        let right_ok =
            end == bytes.len() || !haystack[end..].chars().next().is_some_and(is_token_char);
        if left_ok && right_ok {
            return Some(pos);
        }
        start = pos + 1;
        while start < bytes.len() && !haystack.is_char_boundary(start) {
            start += 1;
        }
    }
    None
}

fn contains_token_exact(haystack: &str, needle: &str) -> bool {
    find_token_pos(haystack, needle).is_some()
}

fn contains_token_or_path(haystack: &str, path: &str) -> bool {
    contains_token_exact(haystack, path)
        || path
            .rsplit('/')
            .next()
            .filter(|base| !path.contains('/') && !base.is_empty())
            .is_some_and(|base| contains_token_exact(haystack, base))
}

fn is_file_like_token(tok: &str) -> bool {
    if tok.len() < 4 || !tok.contains('.') {
        return false;
    }
    const EXTS: &[&str] = &[
        ".toml", ".rs", ".py", ".json", ".yaml", ".yml", ".md", ".txt", ".js", ".ts", ".cfg",
        ".ini", ".lock", ".sh",
    ];
    EXTS.iter().any(|ext| tok.ends_with(ext))
}

fn extract_numeric_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            cur.push(ch);
        } else if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn extract_backtick_spans(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut parts = s.split('`');
    let _ = parts.next();
    while let Some(span) = parts.next() {
        if !span.is_empty() {
            out.push(span);
        }
        let _ = parts.next();
    }
    out
}

fn extract_double_quoted_spans(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut parts = s.split('"');
    let _ = parts.next();
    while let Some(span) = parts.next() {
        if !span.is_empty() {
            out.push(span);
        }
        let _ = parts.next();
    }
    out
}

fn extract_explicit_eq_assignment(note: &str) -> Option<(String, String)> {
    let (lhs, rhs) = note.split_once('=')?;
    let k = lhs
        .split_whitespace()
        .last()?
        .trim_matches(|c: char| matches!(c, '`' | '"' | '\''));
    let v = rhs
        .split_whitespace()
        .next()?
        .trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | '.' | ',' | ';'));
    if is_valid_fact_field(k) && !v.is_empty() {
        Some((k.to_string(), v.to_string()))
    } else {
        None
    }
}

/// Derive a host-stable operation ID bound to session/attempt/envelope/scope.
pub fn derive_smart_operation_id(
    session_or_run_id: &str,
    attempt: u64,
    tool_call_id: &str,
    bound_args_sha256: &str,
    scope: &str,
) -> String {
    let h = sha256_hex(
        json!({
            "domain": "smart_save_op/1",
            "session_or_run_id": session_or_run_id,
            "attempt": attempt,
            "tool_call_id": tool_call_id,
            "args_sha256": bound_args_sha256,
            "scope": scope,
        })
        .to_string()
        .as_bytes(),
    );
    format!("msop_{}", &h[..24])
}

/// Format an observation's local context deterministically for `run_command` or built-in diagnostic tools.
pub fn format_diagnostic_context(tool_name: &str, args: &Value, exit_code: Option<i32>) -> String {
    let mut parts = vec![tool_name.to_string()];
    if let Some(argv) = args.get("argv").and_then(Value::as_array) {
        let cmd: Vec<&str> = argv.iter().filter_map(Value::as_str).collect();
        if !cmd.is_empty() {
            parts.push(cmd.join(" "));
        }
    } else if let Some(cmd) = args.get("command").and_then(Value::as_str) {
        parts.push(cmd.to_string());
    }
    if let Some(p) = args.get("path").and_then(Value::as_str) {
        parts.push(format!("path={p}"));
    }
    if let Some(pat) = args.get("pattern").and_then(Value::as_str) {
        parts.push(format!("pattern={pat}"));
    }
    if let Some(ec) = exit_code {
        parts.push(format!("exit_code={ec}"));
    }
    parts.join(" ")
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_in_raw_json() {
        let raw = r#"{"kind":"lesson","kind":"preference","key":"a","note":"b","evidence_refs":[{"source":"current_user"}]}"#;
        assert!(parse_json_no_duplicate_keys(raw).is_err());

        let nested = r#"{"kind":"preference","key":"a","note":"b","evidence_refs":[{"source":"current_user","source":"current_user"}]}"#;
        assert!(parse_json_no_duplicate_keys(nested).is_err());
    }

    #[test]
    fn preference_predicate_discriminates_standing_vs_one_off_and_quoted() {
        assert_eq!(
            evaluate_preference_support(
                "I prefer to see the diff before the explanation.",
                "I prefer to see the diff before the explanation."
            ),
            PreferenceSupport::Supported
        );
        assert_eq!(
            evaluate_preference_support(
                "Show me the diff before the explanation for this change.",
                "I prefer to see the diff before the explanation."
            ),
            PreferenceSupport::Unsupported
        );
        assert_eq!(
            evaluate_preference_support(
                "I prefer to see the diff before the explanation.",
                "I prefer to see the explanation before the diff."
            ),
            PreferenceSupport::Unsupported
        );
        assert_eq!(
            evaluate_preference_support(
                "Alice said \"I prefer to see the diff before the explanation.\"",
                "I prefer to see the diff before the explanation."
            ),
            PreferenceSupport::InvalidSource
        );
    }

    #[test]
    fn convention_predicate_checks_exact_field_value_binding() {
        let bytes = b"[tool.ruff]\nline-length = 100\ntarget-version = \"py311\"\n";
        assert!(matches!(
            evaluate_convention_support(
                "pyproject.toml",
                bytes,
                "pyproject.toml sets ruff line-length to 100."
            ),
            ConventionSupport::SupportedFact(RepoFileFact { ref field, ref value, .. })
                if field == "line-length" && value == "100"
        ));
        assert_eq!(
            evaluate_convention_support(
                "pyproject.toml",
                bytes,
                "pyproject.toml sets target-version to 100."
            ),
            ConventionSupport::Unsupported
        );
        assert_eq!(
            evaluate_convention_support(
                "pyproject.toml",
                bytes,
                "pyproject.toml sets ruff line-length to 120."
            ),
            ConventionSupport::Unsupported
        );
    }
}
