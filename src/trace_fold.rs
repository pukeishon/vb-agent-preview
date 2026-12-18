//! Opt-in, provider-free trace projection for the Runtime pre-dispatch seam.
//!
//! This module is inert test/diagnostic infrastructure for the feasibility
//! slice. It never calls a provider, never writes a journal, never clears
//! review debt and never certifies `COMPLETE`. The append-only journal remains
//! the authoritative history; a projection is a derived request view whose
//! exact original bytes stay recoverable from a bind-once source ledger.

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// The embedded inert Hermes coding excerpt (supported fields only).
#[doc(hidden)]
pub fn hermes_excerpt() -> Vec<Value> {
    let v: Value = serde_json::from_str(HERMES_EXCERPT).expect("embedded fixture");
    v["messages"].as_array().cloned().unwrap_or_default()
}

pub const STUB_FIELD: &str = "trace_fold";
pub const OPEN_WORK_MARKER: &str = "trace_fold_required_by_open_work";

pub(crate) fn strip_message_metadata(mut message: Value) -> Value {
    if let Some(object) = message.as_object_mut() {
        object.remove(STUB_FIELD);
        object.remove(OPEN_WORK_MARKER);
    }
    message
}
const HERMES_EXCERPT: &str = include_str!("fixtures/hermes-coding-excerpt-20261113-a01.json");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoldRejection {
    NotImplemented,
    UnsupportedField(String),
    IncompleteBatch(String),
    PartialBatch(String),
    MissingSource(String),
    SourceChanged(String),
    StaleSource(String),
    OverBudget { estimate: usize, budget: usize },
    NoProgress { before: usize, after: usize },
    UnsafeHistory(String),
    NoEligibleUnit,
    DuplicateSource(String),
    MalformedStub(String),
    NotDelivered,
    InvalidProposal,
    LimitExceeded,
    Cancelled,
    Deadline,
    BudgetExhausted,
    JournalFailed,
    Plugin(&'static str),
}

impl FoldRejection {
    pub fn code(&self) -> &'static str {
        match self {
            FoldRejection::NotImplemented => "not_implemented",
            FoldRejection::UnsupportedField(_) => "unsupported_field",
            FoldRejection::IncompleteBatch(_) => "incomplete_batch",
            FoldRejection::PartialBatch(_) => "partial_batch",
            FoldRejection::MissingSource(_) => "missing_source",
            FoldRejection::SourceChanged(_) => "source_changed",
            FoldRejection::StaleSource(_) => "stale_source",
            FoldRejection::OverBudget { .. } => "over_budget",
            FoldRejection::NoProgress { .. } => "no_progress",
            FoldRejection::UnsafeHistory(_) => "unsafe_history",
            FoldRejection::NoEligibleUnit => "no_eligible_unit",
            FoldRejection::DuplicateSource(_) => "duplicate_source",
            FoldRejection::MalformedStub(_) => "malformed_stub",
            FoldRejection::NotDelivered => "not_delivered",
            FoldRejection::InvalidProposal => "invalid_proposal",
            FoldRejection::LimitExceeded => "compaction_limit",
            FoldRejection::Cancelled => "cancelled",
            FoldRejection::Deadline => "deadline_exceeded",
            FoldRejection::BudgetExhausted => "budget_exhausted",
            FoldRejection::JournalFailed => "journal_write_failed",
            FoldRejection::Plugin(_) => "compactor_plugin_failed",
        }
    }
}

impl std::fmt::Display for FoldRejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FoldRejection::NotImplemented => write!(f, "not implemented"),
            FoldRejection::UnsupportedField(s)
            | FoldRejection::IncompleteBatch(s)
            | FoldRejection::PartialBatch(s)
            | FoldRejection::MissingSource(s)
            | FoldRejection::SourceChanged(s)
            | FoldRejection::StaleSource(s)
            | FoldRejection::UnsafeHistory(s)
            | FoldRejection::DuplicateSource(s)
            | FoldRejection::MalformedStub(s) => write!(f, "{}: {}", self.code(), s),
            FoldRejection::OverBudget { estimate, budget } => {
                write!(f, "over_budget: estimate={estimate} budget={budget}")
            }
            FoldRejection::NoProgress { before, after } => {
                write!(f, "no_progress: before={before} after={after}")
            }
            FoldRejection::NoEligibleUnit => write!(f, "no_eligible_unit"),
            FoldRejection::NotDelivered => {
                write!(f, "not_delivered: no successful request witness")
            }
            FoldRejection::Plugin(s) => write!(f, "{}: {s}", self.code()),
            other => f.write_str(other.code()),
        }
    }
}

pub(crate) fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn digest_bytes(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes))
}

/// Bind-once source ledger: logical id -> (digest, fold revision, exact bytes).
#[derive(Debug, Clone, Default)]
pub struct SourceLedger {
    records: HashMap<String, (String, u64, Vec<u8>)>,
}

impl SourceLedger {
    pub fn bind(
        &mut self,
        id: &str,
        digest: &str,
        revision: u64,
        bytes: Vec<u8>,
    ) -> Result<(), FoldRejection> {
        if self.records.contains_key(id) {
            return Err(FoldRejection::DuplicateSource(id.to_string()));
        }
        let actual = digest_bytes(&bytes);
        if digest != actual {
            return Err(FoldRejection::SourceChanged(format!(
                "declared digest {digest} does not match source bytes {actual}"
            )));
        }
        self.records
            .insert(id.to_string(), (digest.to_string(), revision, bytes));
        Ok(())
    }

    pub fn read(&self, id: &str, digest: &str, revision: u64) -> Result<Vec<Value>, FoldRejection> {
        let (bound_digest, bound_revision, bytes) = self
            .records
            .get(id)
            .ok_or_else(|| FoldRejection::MissingSource(id.to_string()))?;
        if bound_digest != digest
            || bound_digest != &digest_bytes(bytes)
            || *bound_revision != revision
        {
            return Err(FoldRejection::SourceChanged(format!(
                "source {id} no longer matches bound digest/revision"
            )));
        }
        serde_json::from_slice(bytes).map_err(|e| {
            FoldRejection::SourceChanged(format!("source {id} bytes not decodable: {e}"))
        })
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn contains(&self, id: &str) -> bool {
        self.records.contains_key(id)
    }
}

#[derive(Debug, Clone)]
pub struct Projection {
    pub messages: Vec<Value>,
    pub original_estimate: usize,
    pub projected_estimate: usize,
    pub folded_sources: Vec<String>,
    pub revision: u64,
}

#[derive(Debug, Clone)]
pub struct CurrentState {
    pub revision: u64,
    pub tree_digest: String,
}

#[derive(Debug, Clone)]
pub struct RecoveredEvidence {
    pub source_id: String,
    pub digest: String,
    pub revision: u64,
    pub tree_digest: String,
    pub delivered_on_success: bool,
}

fn admit_evidence(
    evidence: &RecoveredEvidence,
    current: &CurrentState,
) -> Result<(), FoldRejection> {
    if !evidence.delivered_on_success {
        return Err(FoldRejection::NotDelivered);
    }
    if evidence.revision != current.revision || evidence.tree_digest != current.tree_digest {
        return Err(FoldRejection::StaleSource(format!(
            "evidence revision/tree {} / {} is not current {} / {}",
            evidence.revision, evidence.tree_digest, current.revision, current.tree_digest
        )));
    }
    Ok(())
}

pub fn can_clear_review_debt(
    evidence: &RecoveredEvidence,
    current: &CurrentState,
) -> Result<(), FoldRejection> {
    admit_evidence(evidence, current)
}

pub fn can_satisfy_verification(
    evidence: &RecoveredEvidence,
    current: &CurrentState,
) -> Result<(), FoldRejection> {
    admit_evidence(evidence, current)
}

#[derive(Debug, Clone)]
struct Unit {
    messages: Vec<Value>,
    foldable: bool,
}

fn is_protected(message: &Value) -> bool {
    if message.get(STUB_FIELD).is_some() {
        return true;
    }
    if message.get(OPEN_WORK_MARKER) == Some(&Value::Bool(true)) {
        return true;
    }
    [
        "reasoning",
        "reasoning_content",
        "reasoning_details",
        "codex_reasoning_items",
        "responses_output",
    ]
    .iter()
    .any(|k| message.get(*k).is_some_and(|v| !v.is_null()))
        || message
            .get("tool_calls")
            .and_then(Value::as_array)
            .is_some_and(|calls| {
                calls
                    .iter()
                    .any(|call| call.get("extra_content").is_some_and(|v| !v.is_null()))
            })
}

fn call_ids(message: &Value) -> Vec<String> {
    message["tool_calls"]
        .as_array()
        .map(|calls| {
            calls
                .iter()
                .filter_map(|c| c.get("id").and_then(Value::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn build_units(messages: &[Value], pinned_len: usize) -> Result<Vec<Unit>, FoldRejection> {
    let mut units: Vec<Unit> = messages[..pinned_len.min(messages.len())]
        .iter()
        .cloned()
        .map(|m| Unit {
            messages: vec![m],
            foldable: false,
        })
        .collect();
    let last = messages.len().saturating_sub(1);
    let mut i = pinned_len.min(messages.len());
    while i < messages.len() {
        let role = messages[i]
            .get("role")
            .and_then(Value::as_str)
            .unwrap_or("");
        if role == "assistant"
            && messages[i]
                .get("tool_calls")
                .and_then(Value::as_array)
                .is_some_and(|calls| !calls.is_empty())
        {
            let ids = call_ids(&messages[i]);
            if ids.is_empty() {
                return Err(FoldRejection::IncompleteBatch(
                    "assistant tool batch has no ids".into(),
                ));
            }
            let mut found = HashSet::new();
            let mut end = i + 1;
            while end < messages.len()
                && messages[end].get("role").and_then(Value::as_str) == Some("tool")
            {
                let id = messages[end]
                    .get("tool_call_id")
                    .and_then(Value::as_str)
                    .ok_or_else(|| FoldRejection::IncompleteBatch("tool reply has no id".into()))?;
                if !ids.iter().any(|x| x == id) {
                    return Err(FoldRejection::IncompleteBatch(format!(
                        "unexpected tool result {id}"
                    )));
                }
                if !found.insert(id.to_string()) {
                    return Err(FoldRejection::IncompleteBatch(format!(
                        "duplicate tool result {id}"
                    )));
                }
                end += 1;
            }
            for id in &ids {
                if !found.contains(id) {
                    return Err(FoldRejection::IncompleteBatch(format!(
                        "missing sibling tool result {id}"
                    )));
                }
            }
            units.push(Unit {
                messages: messages[i..end].to_vec(),
                foldable: end <= last && !messages[i..end].iter().any(is_protected),
            });
            i = end;
        } else if i >= last || is_protected(&messages[i]) {
            units.push(Unit {
                messages: vec![messages[i].clone()],
                foldable: false,
            });
            i += 1;
        } else {
            let mut end = i + 1;
            while end < last {
                let next = &messages[end];
                let next_role = next.get("role").and_then(Value::as_str).unwrap_or("");
                if !matches!(next_role, "user" | "assistant")
                    || is_protected(next)
                    || next.get("tool_calls").is_some()
                {
                    break;
                }
                end += 1;
            }
            units.push(Unit {
                messages: messages[i..end].to_vec(),
                foldable: true,
            });
            i = end;
        }
    }
    Ok(units)
}

fn stub_for(unit: &Unit, revision: u64, id: &str) -> Result<Value, FoldRejection> {
    let bytes = serde_json::to_vec(&unit.messages)
        .map_err(|e| FoldRejection::UnsafeHistory(format!("unit not serializable: {e}")))?;
    let digest = digest_bytes(&bytes);

    let mut ids = Vec::new();
    for message in &unit.messages {
        ids.extend(call_ids(message));
    }
    Ok(json!({
        "role": "user",
        "content": format!("[trace-fold: {} message(s) compacted; source {id}]", unit.messages.len()),
        STUB_FIELD: {
            "source_id": id,
            "digest": digest,
            "revision": revision,
            "count": unit.messages.len(),
            "tool_call_ids": ids,
        }
    }))
}

use crate::compactor::{Limits, ProjectionInput, Proposal, SourceRef};

pub(crate) struct SourceUnit {
    pub reference: SourceRef,
    pub messages: Vec<Value>,
    stub: Option<Value>,
    cost: usize,
    stub_cost: usize,
}

impl SourceUnit {
    pub(crate) fn proposal_costs(&self) -> (usize, Option<usize>) {
        (self.cost, self.stub.as_ref().map(|_| self.stub_cost))
    }
}

/// Host partition and protection. Live review observations pin whole batches.
pub(crate) fn source_units(
    messages: &[Value], pinned: usize, attempt: u64, bound: usize,
    review_ids: &HashSet<&str>,
) -> Result<Vec<SourceUnit>, FoldRejection> {
    build_units(messages, pinned)?.into_iter().enumerate().map(|(index, unit)| {
        let bytes = serde_json::to_vec(&unit.messages).map_err(|_| FoldRejection::InvalidProposal)?;
        let id = format!("fold:{attempt}:{bound}:{index}");
        let eligible = unit.foldable && !unit.messages.iter().any(|m| {
            m["tool_call_id"].as_str().is_some_and(|id| review_ids.contains(id))
        });
        let stub = eligible.then(|| stub_for(&unit, attempt, &id)).transpose()?;
        Ok(SourceUnit {
            reference: SourceRef { index, id, digest: digest_bytes(&bytes) },
            cost: crate::runtime::estimate_tokens(&unit.messages),
            stub_cost: stub.as_ref().map_or(0, |m| crate::runtime::estimate_tokens(std::slice::from_ref(m))),
            messages: unit.messages,
            stub,
        })
    }).collect()
}

fn select_units(
    units: &[SourceUnit], budget: usize, mut check: impl FnMut() -> Result<(), FoldRejection>,
) -> Result<Vec<SourceRef>, FoldRejection> {
    let before: usize = units.iter().map(|u| u.cost).sum();
    let mut after = before;
    let mut edits = Vec::new();
    // Fold the coldest (oldest) eligible units first: the hot tail keeps full
    // fidelity and the prefix stays cache-stable ("compacting only what is cold").
    for unit in units.iter().filter(|u| u.stub.is_some()) {
        check()?;
        if after <= budget { break; }
        // A stub that is not smaller than the unit it replaces buys nothing:
        // skip it and keep looking for a unit that saves space. If none does,
        // the no-progress refusal below still fires.
        if unit.stub_cost >= unit.cost { continue; }
        after = after - unit.cost + unit.stub_cost;
        edits.push(unit.reference.clone());
    }
    if edits.is_empty() {
        if units.iter().any(|u| u.stub.is_some()) {
            return Err(FoldRejection::NoProgress { before, after });
        }
        return Err(FoldRejection::NoEligibleUnit);
    }
    if after >= before { return Err(FoldRejection::NoProgress { before, after }); }
    if after > budget { return Err(FoldRejection::OverBudget { estimate: after, budget }); }
    Ok(edits)
}

pub(crate) fn propose_trace(input: &ProjectionInput<'_>, limits: &Limits<'_>) -> Result<Proposal, FoldRejection> {
    limits.check()?;
    if limits.target == 0 || input.units.iter().map(|u| u.cost).sum::<usize>() <= limits.target {
        return Ok(Proposal::Keep);
    }
    Ok(Proposal::Replace {
        revision: input.revision,
        input_digest: input.digest.to_owned(),
        edits: select_units(input.units, limits.target, || limits.check())?,
    })
}

/// Host renderer: no component-authored message, ID list, or review witness.
pub(crate) fn render_edits(
    units: &[SourceUnit], edits: &[SourceRef], revision: u64, ledger: &mut SourceLedger,
) -> Result<Projection, FoldRejection> {
    if edits.is_empty() || edits.len() > units.len() || edits.windows(2).any(|w| w[0].index >= w[1].index)
        || edits.iter().any(|edit| units.get(edit.index).is_none_or(|u| &u.reference != edit || u.stub.is_none())) {
        return Err(FoldRejection::InvalidProposal);
    }
    let mut selected = edits.iter().peekable();
    let mut messages = Vec::new();
    for unit in units {
        if selected.peek().is_some_and(|edit| edit.index == unit.reference.index) {
            let edit = selected.next().unwrap();
            let bytes = serde_json::to_vec(&unit.messages).map_err(|_| FoldRejection::InvalidProposal)?;
            ledger.bind(&edit.id, &edit.digest, revision, bytes)?;
            messages.push(unit.stub.clone().unwrap());
        } else {
            messages.extend(unit.messages.iter().cloned());
        }
    }
    Ok(Projection {
        original_estimate: units.iter().map(|u| u.cost).sum(),
        projected_estimate: crate::runtime::estimate_tokens(&messages),
        folded_sources: source_positions(&messages).into_iter().map(|(_, id)| id).collect(),
        messages, revision,
    })
}

/// Derive projected message origins strictly from validated `SourceUnit`
/// boundaries and selected `edits`, never via wire-byte equality search and
/// never falling back to role defaults.
///
/// Unmodified units preserve their exact original `MessageOrigin`s by position;
/// folded units emit one stub with explicit `MessageOrigin::HostInstruction`.
/// Any length, partition, selection, or role-origin inconsistency fails closed.
pub(crate) fn derive_projected_origins(
    source_messages: &[Value],
    source_origins: &[crate::session::MessageOrigin],
    units: &[SourceUnit],
    edits: &[SourceRef],
    projected_messages: &[Value],
) -> Result<Vec<crate::session::MessageOrigin>, FoldRejection> {
    if source_origins.len() != source_messages.len() {
        return Err(FoldRejection::UnsafeHistory(format!(
            "trace-fold source origins length ({}) disagrees with source messages length ({})",
            source_origins.len(),
            source_messages.len()
        )));
    }
    if edits.is_empty()
        || edits.len() > units.len()
        || edits.windows(2).any(|w| w[0].index >= w[1].index)
        || edits.iter().any(|edit| {
            units
                .get(edit.index)
                .is_none_or(|u| &u.reference != edit || u.stub.is_none())
        })
    {
        return Err(FoldRejection::InvalidProposal);
    }
    let mut selected = edits.iter().peekable();
    let mut projected_origins = Vec::with_capacity(projected_messages.len());
    let mut src_cursor = 0usize;
    for unit in units {
        let unit_len = unit.messages.len();
        let unit_end = src_cursor
            .checked_add(unit_len)
            .ok_or(FoldRejection::InvalidProposal)?;
        if unit_end > source_messages.len()
            || source_messages[src_cursor..unit_end] != unit.messages[..]
        {
            return Err(FoldRejection::UnsafeHistory(
                "trace-fold source unit partition does not match source messages".into(),
            ));
        }
        if selected
            .peek()
            .is_some_and(|edit| edit.index == unit.reference.index)
        {
            let _ = selected.next();
            projected_origins.push(crate::session::MessageOrigin::HostInstruction);
        } else {
            projected_origins.extend_from_slice(&source_origins[src_cursor..unit_end]);
        }
        src_cursor = unit_end;
    }
    if src_cursor != source_messages.len()
        || selected.peek().is_some()
        || projected_origins.len() != projected_messages.len()
    {
        return Err(FoldRejection::UnsafeHistory(
            "trace-fold projected origins do not cover source or projected history".into(),
        ));
    }
    for (idx, (msg, &orig)) in projected_messages
        .iter()
        .zip(projected_origins.iter())
        .enumerate()
    {
        crate::session::validate_message_origin(msg, orig).map_err(|e| {
            FoldRejection::UnsafeHistory(format!(
                "trace-fold projected message[{idx}] origin mismatch: {e}"
            ))
        })?;
    }
    Ok(projected_origins)
}

pub(crate) fn source_positions(messages: &[Value]) -> Vec<(usize, String)> {
    messages.iter().enumerate().filter_map(|(index, m)| {
        m.get(STUB_FIELD)?["source_id"].as_str().map(|id| (index, id.to_owned()))
    }).collect()
}

pub fn project_trace(
    messages: &[Value],
    pinned_prefix: &[Value],
    budget: usize,
    revision: u64,
    ledger: &mut SourceLedger,
) -> Result<Projection, FoldRejection> {
    if pinned_prefix.len() > messages.len()
        || messages[..pinned_prefix.len()].to_vec() != pinned_prefix.to_vec()
    {
        return Err(FoldRejection::UnsafeHistory(
            "pinned prefix mismatch".into(),
        ));
    }
    let units = source_units(messages, pinned_prefix.len(), revision, ledger.len(), &HashSet::new())?;
    if units.iter().any(|u| u.stub.is_some()) && crate::runtime::estimate_tokens(messages) <= budget {
        let before = crate::runtime::estimate_tokens(messages);
        return Err(FoldRejection::NoProgress { before, after: before });
    }
    let edits = select_units(&units, budget, || Ok(()))?;
    render_edits(&units, &edits, revision, ledger)
}

/// Reject a projection whose tool-call batch membership differs from the
/// original response, even when the projected messages look internally valid.
pub fn validate_tool_batch_membership(
    projected: &[Value],
    original: &[Value],
) -> Result<(), FoldRejection> {
    let mut seen_tool_results = HashSet::new();
    for message in projected {
        if message.get("role").and_then(Value::as_str) == Some("tool") {
            let id = message
                .get("tool_call_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    FoldRejection::PartialBatch("projected tool reply has no id".into())
                })?;
            if !seen_tool_results.insert(id.to_string()) {
                return Err(FoldRejection::PartialBatch(format!(
                    "duplicate tool result {id}"
                )));
            }
        }
    }
    for message in original {
        if message.get("role").and_then(Value::as_str) != Some("assistant") {
            continue;
        }
        let ids: HashSet<String> = call_ids(message).into_iter().collect();
        if ids.is_empty() {
            continue;
        }
        let retained: HashSet<String> = ids
            .iter()
            .filter(|id| seen_tool_results.contains(*id))
            .cloned()
            .collect();
        let mut stubbed = HashSet::new();
        for candidate in projected {
            if let Some(meta) = candidate.get(STUB_FIELD) {
                for id in meta["tool_call_ids"].as_array().into_iter().flatten() {
                    if let Some(id) = id.as_str() {
                        if ids.contains(id) {
                            stubbed.insert(id.to_string());
                        }
                    }
                }
            }
        }
        let covered: HashSet<String> = retained.union(&stubbed).cloned().collect();
        if (!retained.is_empty() && !stubbed.is_empty()) || covered != ids {
            return Err(FoldRejection::PartialBatch(format!(
                "batch split: retained={retained:?} stubbed={stubbed:?} original={ids:?}"
            )));
        }
    }
    Ok(())
}

pub fn recover_exact(
    projection: &Projection,
    ledger: &SourceLedger,
) -> Result<Vec<Value>, FoldRejection> {
    let sources = projection.messages.iter().filter_map(|m| m.get(STUB_FIELD));
    if !sources
        .map(|meta| meta["source_id"].as_str())
        .eq(projection.folded_sources.iter().map(|id| Some(id.as_str())))
    {
        return Err(FoldRejection::MalformedStub(
            "projection source list mismatch".into(),
        ));
    }
    recover_sources(&projection.messages, ledger, projection.revision)
}

/// Recover only canonical, unique references to this origin. Runtime owns
/// history validation; metadata alone cannot establish batch membership.
pub(crate) fn recover_sources(
    messages: &[Value],
    ledger: &SourceLedger,
    current_revision: u64,
) -> Result<Vec<Value>, FoldRejection> {
    let mut recovered = Vec::new();
    let mut seen = HashSet::new();
    for message in messages {
        if let Some(meta) = message.get(STUB_FIELD) {
            let id = meta["source_id"]
                .as_str()
                .ok_or_else(|| FoldRejection::MalformedStub("no source_id".into()))?;
            let digest = meta["digest"]
                .as_str()
                .ok_or_else(|| FoldRejection::MalformedStub("no digest".into()))?;
            let revision = meta["revision"]
                .as_u64()
                .ok_or_else(|| FoldRejection::MalformedStub("no revision".into()))?;
            if !seen.insert(id) {
                return Err(FoldRejection::DuplicateSource(id.into()));
            }
            let source = ledger.read(id, digest, revision)?;
            if revision != current_revision {
                return Err(FoldRejection::StaleSource(format!(
                    "source {id} is from revision {revision}, current {current_revision}"
                )));
            }
            let unit = Unit {
                messages: source,
                foldable: false,
            };
            if &stub_for(&unit, revision, id)? != message {
                return Err(FoldRejection::MalformedStub(format!(
                    "source {id} does not match its stub"
                )));
            }
            recovered.extend(unit.messages);
        } else {
            recovered.push(message.clone());
        }
    }
    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXCERPT_FIXTURE_SHA256: &str =
        "15ff3b69abbde8c10a15731ba397e039b594043c51b29be43967a33c67834637";

    #[test]
    fn opaque_extra_content_is_protected_but_null_is_not() {
        // Any non-null `extra_content` (including empty `[]`/`{}`) is replay
        // state and must protect the message from folding.
        for extra in [json!({}), json!([]), json!({"google": {"thought_signature": "SIG"}})] {
            let msg = json!({"role": "assistant", "content": "a", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"},
                 "extra_content": extra}
            ]});
            assert!(is_protected(&msg), "extra_content {:?} must protect", extra);
        }
        // Null or absent `extra_content` is not reasoning state.
        for msg in [
            json!({"role": "assistant", "content": "a", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"},
                 "extra_content": null}
            ]}),
            json!({"role": "assistant", "content": "a", "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}
            ]}),
        ] {
            assert!(!is_protected(&msg));
        }
    }

    fn excerpt() -> Vec<Value> {
        assert_eq!(
            hex(&Sha256::digest(HERMES_EXCERPT.as_bytes())),
            EXCERPT_FIXTURE_SHA256
        );
        let v: Value = serde_json::from_str(HERMES_EXCERPT).expect("fixture parses");
        v["messages"].as_array().expect("messages array").clone()
    }

    fn hex(bytes: impl AsRef<[u8]>) -> String {
        bytes.as_ref().iter().map(|b| format!("{b:02x}")).collect()
    }

    fn text(s: &str) -> Value {
        json!({"role": "user", "content": s})
    }

    fn two_fold_origin() -> Vec<Value> {
        let mut m = vec![
            json!({"role": "system", "content": "host"}),
            json!({"role": "user", "content": "task"}),
        ];
        let mut e = excerpt();
        assert_eq!(e.len(), 3);
        m.append(&mut e);
        m.push(json!({
            "role": "assistant",
            "content": "old passing test observation required by unfinished work",
            OPEN_WORK_MARKER: true,
        }));
        m.push(text(&"closed noise".repeat(400)));
        m.push(text("latest turn"));
        m
    }

    #[test]
    fn hermes_excerpt_admitted_only_in_supported_format() {
        let v: Value = serde_json::from_str(HERMES_EXCERPT).unwrap();
        let policy = v["field_policy"]["admitted"].as_array().unwrap();
        assert!(policy
            .iter()
            .any(|x| x.as_str().unwrap().contains("tool_calls")));
        let rejected = v["field_policy"]["rejected"].as_array().unwrap();
        assert!(rejected
            .iter()
            .any(|x| x.as_str().unwrap().contains("reasoning_details")));
        let e = excerpt();
        let calls = e[0]["tool_calls"].as_array().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(e[1]["tool_call_id"], calls[0]["id"]);
        assert_eq!(e[2]["tool_call_id"], calls[1]["id"]);
        assert!(
            calls[0].get("response_item_id").is_none(),
            "opaque field must not be copied"
        );
        assert!(calls[0]["args"].is_object());
        assert!(calls[0]["args_raw"].is_string());
    }

    #[test]
    fn two_folds_from_one_committed_origin_recover_exact_bytes() {
        let origin = two_fold_origin();
        let pinned = origin[..2].to_vec();
        let mut ledger = SourceLedger::default();
        let budget = 1_500;
        let first =
            project_trace(&origin, &pinned, budget, 1, &mut ledger).expect("first fold fits");
        assert!(first.projected_estimate < first.original_estimate);
        assert!(first.projected_estimate <= budget);
        assert!(!first.folded_sources.is_empty());
        let before_sources = ledger.len();

        let mut second_input = first.messages.clone();
        second_input.insert(
            second_input.len() - 1,
            text(&"second closed noise".repeat(300)),
        );
        let second = project_trace(&second_input, &pinned, budget, 1, &mut ledger)
            .expect("second fold fits");
        assert!(second.projected_estimate < second.original_estimate);
        assert!(second.projected_estimate <= budget);
        assert_eq!(
            ledger.len(),
            before_sources + 1,
            "second fold binds only the new unit"
        );

        validate_tool_batch_membership(&second.messages, &second_input).expect("batches complete");
        let recovered = recover_exact(&second, &ledger).expect("exact recovery");
        let mut expected = origin.clone();
        expected.insert(expected.len() - 1, text(&"second closed noise".repeat(300)));
        assert_eq!(
            recovered, expected,
            "source bytes recovered from committed origin, not a previous projection"
        );
        assert_eq!(
            recovered[3]["tool_call_id"],
            "call_7fea1da5bb3c4b49b599f1ec"
        );
    }

    #[test]
    fn partial_original_batch_is_rejected_even_when_view_looks_valid() {
        let mut origin = two_fold_origin();
        for call in origin[2]["tool_calls"].as_array_mut().unwrap() {
            call["function"] = json!({"name": call["name"], "arguments": call["args_raw"]});
        }
        crate::runtime::validate_history(&origin, &origin[..2]).unwrap();
        let mut reduced = origin.clone();
        reduced[2]["tool_calls"].as_array_mut().unwrap().remove(0);
        reduced.remove(3); // drop one completed call/result pair only
        crate::runtime::validate_history(&reduced, &origin[..2]).unwrap();
        let err = validate_tool_batch_membership(&reduced, &origin).unwrap_err();
        assert_eq!(err.code(), "partial_batch", "{err:?}");
    }

    #[test]
    fn stale_but_exact_evidence_clears_neither_debt_nor_verification() {
        let proof = RecoveredEvidence {
            source_id: "fold:abc".into(),
            digest: "deadbeef".into(),
            revision: 1,
            tree_digest: "old-tree".into(),
            delivered_on_success: true,
        };
        let current = CurrentState {
            revision: 2,
            tree_digest: "new-tree".into(),
        };
        assert_eq!(
            can_clear_review_debt(&proof, &current).unwrap_err().code(),
            "stale_source"
        );
        assert_eq!(
            can_satisfy_verification(&proof, &current)
                .unwrap_err()
                .code(),
            "stale_source"
        );
        let same_revision_other_tree = CurrentState {
            revision: 1,
            tree_digest: "new-tree".into(),
        };
        assert_eq!(
            can_clear_review_debt(&proof, &same_revision_other_tree)
                .unwrap_err()
                .code(),
            "stale_source"
        );
        let current_exact = CurrentState {
            revision: 1,
            tree_digest: "old-tree".into(),
        };
        assert!(can_clear_review_debt(&proof, &current_exact).is_ok());
        assert!(can_satisfy_verification(&proof, &current_exact).is_ok());
        let undelivered = RecoveredEvidence {
            delivered_on_success: false,
            ..proof.clone()
        };
        assert_eq!(
            can_clear_review_debt(&undelivered, &current_exact)
                .unwrap_err()
                .code(),
            "not_delivered"
        );
    }

    #[test]
    fn older_open_work_observation_survives_while_newer_closed_work_folds() {
        let origin = two_fold_origin();
        let pinned = origin[..2].to_vec();
        let mut ledger = SourceLedger::default();
        let projection = project_trace(&origin, &pinned, 1_500, 1, &mut ledger).unwrap();
        assert!(projection.messages.iter().any(|m| m["content"]
            .as_str()
            .unwrap_or("")
            .contains("old passing test observation required by unfinished work")));
        assert!(projection
            .messages
            .iter()
            .any(|m| m.get(STUB_FIELD).is_some()));
        assert!(projection.messages.last().unwrap()["content"] == "latest turn");
    }

    #[test]
    fn missing_or_changed_source_is_refused() {
        let origin = two_fold_origin();
        let pinned = origin[..2].to_vec();
        let mut ledger = SourceLedger::default();
        let projection = project_trace(&origin, &pinned, 1_500, 1, &mut ledger).unwrap();
        let empty = SourceLedger::default();
        assert_eq!(
            recover_exact(&projection, &empty).unwrap_err().code(),
            "missing_source"
        );
        let stub = projection
            .messages
            .iter()
            .find(|m| m.get(STUB_FIELD).is_some())
            .unwrap();
        let id = stub[STUB_FIELD]["source_id"].as_str().unwrap();
        let digest = stub[STUB_FIELD]["digest"].as_str().unwrap();
        assert_eq!(
            ledger.read(id, digest, 2).unwrap_err().code(),
            "source_changed"
        );
    }

    #[test]
    fn over_budget_and_no_progress_projections_are_refused() {
        let origin = two_fold_origin();
        let pinned = origin[..2].to_vec();
        let mut ledger = SourceLedger::default();
        let huge = project_trace(&origin, &pinned, 1, 1, &mut ledger).unwrap_err();
        assert_eq!(huge.code(), "over_budget", "{huge:?}");
        let tiny = vec![
            json!({"role": "system", "content": "host"}),
            json!({"role": "user", "content": "task"}),
            text("x"),
            text("last"),
        ];
        let mut no_progress = SourceLedger::default();
        let under = project_trace(&tiny, &tiny[..2], 1, 1, &mut no_progress).unwrap_err();
        assert_eq!(under.code(), "no_progress", "{under:?}");
    }

    #[test]
    fn f_c1_trace_fold_projected_origins_from_unit_boundaries_handles_duplicate_bytes_with_distinct_origins() {
        use crate::session::MessageOrigin::*;

        let dup_text = "repeat ".repeat(700);
        let source_messages = vec![
            json!({"role": "system", "content": "host"}),
            json!({"role": "user", "content": "Q1"}),
            // Unit 2 (foldable): HostInstruction carrying exact text `dup_text`
            json!({"role": "user", "content": dup_text}),
            // Unit 3 (`i == last`, immediately retained right after folded unit 2
            // with NO intervening unique message): genuine UserTurn carrying
            // IDENTICAL wire bytes `dup_text`. A faulty forward byte-equality
            // search without cursor advancement over folded unit 2 matches
            // index 2 instead of index 3.
            json!({"role": "user", "content": dup_text}),
        ];
        let source_origins = vec![
            System,
            UserTurn,
            HostInstruction,
            UserTurn,
        ];

        let units = source_units(&source_messages, 2, 1, 0, &HashSet::new()).unwrap();
        // Fold ONLY unit 2 (containing the HostInstruction duplicate).
        let fold_ref = units
            .iter()
            .find(|u| u.stub.is_some() && u.messages == vec![source_messages[2].clone()])
            .expect("first duplicate unit must be foldable")
            .reference
            .clone();
        let mut ledger = SourceLedger::default();
        let projected = render_edits(&units, std::slice::from_ref(&fold_ref), 1, &mut ledger).unwrap();

        let projected_origins = derive_projected_origins(
            &source_messages,
            &source_origins,
            &units,
            std::slice::from_ref(&fold_ref),
            &projected.messages,
        )
        .unwrap();

        assert_eq!(projected.messages.len(), 4);
        assert!(projected.messages[2].get(STUB_FIELD).is_some());
        assert_eq!(projected.messages[3], source_messages[3]);
        assert_eq!(
            projected_origins,
            vec![
                System,
                UserTurn,
                HostInstruction, // explicit origin on generated stub
                UserTurn,        // immediately retained duplicate keeps its OWN UserTurn origin!
            ]
        );

        // Reverse direction: folded UserTurn duplicate immediately followed by retained HostInstruction duplicate.
        let reverse_origins = vec![
            System,
            UserTurn,
            UserTurn,
            HostInstruction,
        ];
        let reverse_projected = derive_projected_origins(
            &source_messages,
            &reverse_origins,
            &units,
            std::slice::from_ref(&fold_ref),
            &projected.messages,
        )
        .unwrap();
        assert_eq!(reverse_projected[2], HostInstruction, "stub has explicit HostInstruction origin");
        assert_eq!(
            reverse_projected[3], HostInstruction,
            "immediately retained duplicate must keep HostInstruction and never inherit folded UserTurn"
        );

        // Inconsistent mapping (wrong source_origins length or mutated projected message) fails closed.
        assert!(derive_projected_origins(
            &source_messages,
            &source_origins[..source_origins.len() - 1],
            &units,
            std::slice::from_ref(&fold_ref),
            &projected.messages,
        )
        .is_err());
        let mut bad_projected = projected.messages.clone();
        bad_projected[3] = json!({"role": "tool", "tool_call_id": "t1", "content": "mismatch"});
        assert!(derive_projected_origins(
            &source_messages,
            &source_origins,
            &units,
            std::slice::from_ref(&fold_ref),
            &bad_projected,
        )
        .is_err());
    }
}
