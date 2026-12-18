//! Bounded, offline verification of committed projection payloads.

use super::*;
use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use trace_fold::{
    recover_exact, recover_sources, render_edits, source_positions, source_units, SourceLedger,
};

/// Verify ordered projection payloads linked from the trusted receipt head.
/// Unlinked prepared records are not part of this chain. This establishes
/// exact normalized bytes, coverage, and linkage, not delivery, semantics,
/// live review-state eligibility, or full-run replay.
pub fn verify_projection_records(records: &[Value], expected_head: &str) -> bool {
    verify(records, expected_head, None).is_some()
}

/// The descriptor and head must come from a trusted effective config and
/// receipt, not from the unverified records. No subprocess is executed.
pub fn verify_projection_records_with_descriptor(
    records: &[Value],
    expected_head: &str,
    descriptor: &CompactorDescriptor,
) -> bool {
    verify(records, expected_head, Some(descriptor)).is_some()
}

fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn verify(
    records: &[Value],
    expected_head: &str,
    expected_descriptor: Option<&CompactorDescriptor>,
) -> Option<()> {
    if records.is_empty() || records.len() > MAX_MESSAGES {
        return None;
    }
    let mut ledger = SourceLedger::default();
    let mut positions = Vec::new();
    let mut attempt = None;
    let mut previous: Option<String> = None;
    let mut descriptor: Option<&Value> = None;
    let mut request_id = 0;
    let mut bound_target = None;
    for record in records {
        bounded_json(record, MAX_V1_EVIDENCE_RECORD_BYTES).ok()?;
        let input = record["input_json"].as_str()?;
        let origin = record["origin_json"].as_str()?;
        let projected = record["projection_json"].as_str()?;
        if [input, origin, projected]
            .iter()
            .any(|s| s.len() > MAX_V1_EVIDENCE_RECORD_BYTES)
        {
            return None;
        }
        let mut body = record.clone();
        let head = body.as_object_mut()?.remove("evidence_sha256")?;
        if head.as_str()? != sha256_json(&body)
            || body["previous_evidence_sha256"] != json!(previous)
            || body["schema"] != "vbag-projection-evidence/1"
            || body["event"] != "context_projection_applied"
            || body["disposition"] != "prepared_before_dispatch"
        {
            return None;
        }
        let revision: SourceRevision = serde_json::from_value(body["revision"].clone()).ok()?;
        if attempt != Some(revision.attempt) {
            if attempt.is_some_and(|old| old >= revision.attempt) {
                return None;
            }
            attempt = Some(revision.attempt);
            ledger = SourceLedger::default();
            positions.clear();
        }
        let target = usize::try_from(body["budget_tokens"].as_u64()?).ok()?;
        let current = record.get("compactor")?;
        let builtin = || BoundCompactorV1::bind(ContextPolicy::TraceFold, target).evidence();
        let expected = match expected_descriptor {
            None => builtin()?,
            Some(expected)
                if expected.contract == CONTRACT && Some(expected) == builtin().as_ref() =>
            {
                expected.clone()
            }
            Some(expected)
                if expected.contract == PLUGIN_CONTRACT
                    && valid_plugin_id(&expected.id)
                    && !expected.version.trim().is_empty()
                    && expected.version.len() <= 128
                    && digest(&expected.config_sha256) =>
            {
                expected.clone()
            }
            _ => return None,
        };
        if expected.contract == PLUGIN_CONTRACT {
            let inv = body.get("invocation")?;
            let id = inv["request_id"].as_u64()?;
            if id <= request_id
                || bound_target.is_some_and(|previous| previous != target)
                || inv["event"] != "compactor_invocation"
                || inv["outcome"] != "proposed"
                || inv["compactor"] != *current
                || inv["input_sha256"] != body["input_sha256"]
                || inv["revision"] != body["revision"]
                || inv["spawned"] != true
                || inv["request_written"] != true
                || inv["stdio_settled"] != true
                || inv["exit_code"] != 0
                || inv["cleanup"] != "Closed"
                || !matches!(
                    inv["settlement"]["outcome"].as_str(),
                    Some("settled" | "not_applicable")
                )
                || !digest(inv["request_sha256"].as_str()?)
            {
                return None;
            }
            request_id = id;
            bound_target = Some(target);
        } else if body.get("invocation").is_some() {
            return None;
        }
        if current != &serde_json::to_value(expected).ok()?
            || descriptor.is_some_and(|prior| prior != current)
            || revision.bound_occurrences != ledger.len()
            || body["input_sha256"] != input_digest(revision, input.as_bytes())
            || body["projection_sha256"] != crate::types::sha256_hex(projected.as_bytes())
        {
            return None;
        }
        descriptor = Some(current);
        let messages: Vec<Value> = serde_json::from_str(input).ok()?;
        let pinned_len = usize::try_from(body["pinned_len"].as_u64()?).ok()?;
        let pinned = messages.get(..pinned_len)?;
        if messages.len() > MAX_MESSAGES
            || source_positions(&messages) != positions
            || serialize_messages_bounded(&messages).ok()? != input.as_bytes()
        {
            return None;
        }
        let original = recover_sources(&messages, &ledger, revision.attempt).ok()?;
        if original.len() > MAX_MESSAGES
            || serialize_messages_bounded(&original).ok()? != origin.as_bytes()
        {
            return None;
        }
        crate::runtime::validate_history(&messages, pinned).ok()?;
        crate::runtime::validate_history(&original, pinned).ok()?;
        let units = source_units(
            &messages,
            pinned_len,
            revision.attempt,
            ledger.len(),
            &HashSet::new(),
        )
        .ok()?;
        let edits: Vec<SourceRef> = serde_json::from_value(body["edits"].clone()).ok()?;
        let view = render_edits(&units, &edits, revision.attempt, &mut ledger).ok()?;
        if view.projected_estimate >= view.original_estimate
            || (target != 0 && view.projected_estimate > target)
            || body["original_estimate"] != json!(view.original_estimate)
            || body["projected_estimate"] != json!(view.projected_estimate)
            || body["folded_sources"] != json!(view.folded_sources)
            || serialize_messages_bounded(&view.messages).ok()? != projected.as_bytes()
            || serialize_messages_bounded(&recover_exact(&view, &ledger).ok()?).ok()?
                != origin.as_bytes()
        {
            return None;
        }
        crate::runtime::validate_history(&view.messages, pinned).ok()?;
        trace_fold::validate_tool_batch_membership(&view.messages, &original).ok()?;
        positions = source_positions(&view.messages);
        previous = Some(head.as_str()?.to_owned());
    }
    (previous.as_deref() == Some(expected_head)).then_some(())
}

/// Expected parent-dispatch identity bound to the head record of a
/// `vbag-projection-evidence/5` chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParentDispatchBinding {
    pub parent_epoch: String,
    pub parent_message_count: usize,
    pub parent_request_digest: String,
}

/// Expected session, durable JSONL session log path, and optional
/// parent-dispatch binding for verifying committed `vbag-projection-evidence/5`
/// chains.
///
/// Trust boundary:
/// - `verify_v2` authenticates the sidecar evidence chain against the trusted
///   committed `expected_head`, streams the durable session log (`session_log`)
///   under per-record byte bounds (`Read::take`) to resolve and hash-verify
///   every referenced `seq` range (`session_log_range`), and verifies
///   `boundary_evidence` (`vbag-turn-boundary-evidence/2` with exact-field
///   rejection) against the reconstructed messages and durable log origins.
/// - `protected_tool_call_ids` is sourced from the hash-bound `boundary_evidence`
///   rather than independently reconstructed from runtime protection sets, and
///   durable session replay supplies `parent: None` while checking the committed
///   session lineage (`session_seq`, durable pinned prefix, durable tail, and
///   durable origins) against the trusted JSONL log head. This detects sidecar
///   corruption or range tampering relative to trusted durable session records
///   and committed heads; it does not defend against coordinated adversarial
///   rewriting of both the session JSONL head and sidecar files simultaneously.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionEvidenceBinding<'a> {
    pub session_id: &'a str,
    pub session_log: &'a Path,
    pub parent: Option<&'a ParentDispatchBinding>,
}

pub(crate) struct ResolvedSessionLogRange {
    pub pinned_prefix: Vec<Value>,
    pub pinned_origins: Vec<crate::session::MessageOrigin>,
    pub tail_messages: Vec<Value>,
    pub tail_origins: Vec<crate::session::MessageOrigin>,
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    cap: usize,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<usize>> {
    buf.clear();
    let n = reader.take((cap as u64).saturating_add(1)).read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > cap {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "session log line exceeds per-record byte cap",
        ));
    }
    Ok(Some(n))
}

fn trim_line_endings(buf: &[u8]) -> &[u8] {
    let mut end = buf.len();
    if end > 0 && buf[end - 1] == b'\n' {
        end -= 1;
        if end > 0 && buf[end - 1] == b'\r' {
            end -= 1;
        }
    }
    &buf[..end]
}

fn validate_log_range_structure(range: &SessionLogRangeRef, max_seq: u64) -> Option<()> {
    crate::session::validate_session_id(&range.session_id).ok()?;
    if range.pinned_prefix_seq == 0
        || range.pinned_prefix_seq > max_seq
        || !digest(&range.pinned_prefix_sha256)
        || !digest(&range.log_range_sha256)
        || range.message_seqs.len() > MAX_MESSAGES
        || range.summarized_seqs.len() > MAX_MESSAGES
    {
        return None;
    }
    let base_count = if let Some(slice) = &range.base_compaction {
        if slice.seq == 0
            || slice.seq > max_seq
            || slice.start_index >= slice.end_index
            || slice.end_index - slice.start_index > MAX_MESSAGES
        {
            return None;
        }
        if let Some(&first_msg_seq) = range.message_seqs.first() {
            if first_msg_seq <= slice.seq {
                return None;
            }
        }
        slice.end_index - slice.start_index
    } else {
        0
    };
    if base_count.checked_add(range.message_seqs.len())? > MAX_MESSAGES {
        return None;
    }
    if range.message_seqs.is_empty() {
        if range.start_seq != 0 || range.end_seq != 0 {
            return None;
        }
    } else {
        if range.message_seqs.iter().any(|&s| s == 0 || s > max_seq)
            || range.message_seqs.windows(2).any(|w| w[0] >= w[1])
            || range.start_seq != *range.message_seqs.first()?
            || range.end_seq != *range.message_seqs.last()?
        {
            return None;
        }
    }
    if range.summarized_seqs.is_empty() {
        if range.summarized_start_seq != 0 || range.summarized_end_seq != 0 {
            return None;
        }
    } else {
        if range.summarized_seqs.iter().any(|&s| s == 0 || s > max_seq)
            || range.summarized_seqs.windows(2).any(|w| w[0] >= w[1])
            || range.summarized_start_seq != *range.summarized_seqs.first()?
            || range.summarized_end_seq != *range.summarized_seqs.last()?
            || !range.message_seqs.starts_with(&range.summarized_seqs)
        {
            return None;
        }
    }
    Some(())
}

/// Stream a durable session JSONL log under per-record byte bounds (`Read::take`),
/// resolve every sequence referenced by `range`, and verify `log_range_sha256`
/// and `pinned_prefix_sha256` fail-closed.
pub(crate) fn resolve_and_verify_session_log_range(
    session_log: &Path,
    range: &SessionLogRangeRef,
    max_seq: u64,
) -> Option<ResolvedSessionLogRange> {
    use crate::session::{
        legacy_default_origin_for_message, pinned_prefix_origins, supported_schema,
        validate_message_origin, validate_no_duplicate_json_keys, validate_session_message_shape,
        MessageOrigin, SessionRecord, PROVENANCE_SCHEMA_VERSION,
    };

    validate_log_range_structure(range, max_seq)?;
    let meta = std::fs::symlink_metadata(session_log).ok()?;
    if !meta.is_file() {
        return None;
    }
    let file = File::open(session_log).ok()?;
    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();

    // Line 1: SessionHeader
    read_bounded_line(&mut reader, MAX_LOG_LINE_BYTES, &mut line_buf).ok()??;
    let first_bytes = trim_line_endings(&line_buf);
    if first_bytes.is_empty() {
        return None;
    }
    let first_str = std::str::from_utf8(first_bytes).ok()?;
    validate_no_duplicate_json_keys(first_str).ok()?;
    let header: SessionRecord = serde_json::from_str(first_str).ok()?;
    let provenance_version = match header {
        SessionRecord::SessionHeader {
            schema_version,
            session_id,
            provenance_version,
            ..
        } => {
            if !supported_schema(schema_version) || session_id != range.session_id {
                return None;
            }
            if let Some(pv) = provenance_version {
                if pv != PROVENANCE_SCHEMA_VERSION {
                    return None;
                }
            }
            provenance_version
        }
        _ => return None,
    };

    let mut resolved_pinned: Option<(Vec<Value>, Vec<MessageOrigin>)> = None;
    let mut resolved_base: Option<(Vec<Value>, Vec<MessageOrigin>)> = None;
    let mut resolved_messages: Vec<(u64, Value, MessageOrigin)> =
        Vec::with_capacity(range.message_seqs.len());
    let mut msg_cursor = 0usize;

    for expected_seq in 1..=max_seq {
        read_bounded_line(&mut reader, MAX_LOG_LINE_BYTES, &mut line_buf).ok()??;
        let bytes = trim_line_endings(&line_buf);
        if bytes.is_empty() {
            return None;
        }
        let line_str = std::str::from_utf8(bytes).ok()?;
        validate_no_duplicate_json_keys(line_str).ok()?;
        let record: SessionRecord = serde_json::from_str(line_str).ok()?;
        let seq = record.seq()?;
        if seq != expected_seq {
            return None;
        }

        let need_pinned = seq == range.pinned_prefix_seq;
        let need_base = range
            .base_compaction
            .as_ref()
            .is_some_and(|slice| slice.seq == seq);
        let need_msg = range.message_seqs.get(msg_cursor) == Some(&seq);

        let is_segment_update = matches!(record, SessionRecord::SegmentPrefixUpdate { .. });
        match record {
            SessionRecord::PinnedPrefix {
                goal,
                goal_span,
                pinned_user_message,
                pinned_prefix,
                ..
            } => {
                if need_base || need_msg {
                    return None;
                }
                let resolved = crate::session::resolve_pinned_prefix_record(
                    goal,
                    goal_span,
                    pinned_user_message,
                    pinned_prefix,
                )
                .ok()?;
                if need_pinned {
                    let origins = pinned_prefix_origins(&resolved.pinned_prefix).ok()?;
                    if sha256_messages(&resolved.pinned_prefix).ok()? != range.pinned_prefix_sha256 {
                        return None;
                    }
                    resolved_pinned = Some((resolved.pinned_prefix, origins));
                }
            }
            SessionRecord::SegmentPrefixUpdate { pinned_prefix, .. } => {
                if need_base || need_msg {
                    return None;
                }
                if need_pinned {
                    let origins = pinned_prefix_origins(&pinned_prefix).ok()?;
                    if sha256_messages(&pinned_prefix).ok()? != range.pinned_prefix_sha256 {
                        return None;
                    }
                    resolved_pinned = Some((pinned_prefix, origins));
                } else if is_segment_update && seq > range.pinned_prefix_seq {
                    // A newer SegmentPrefixUpdate superseded `pinned_prefix_seq` before `max_seq`.
                    return None;
                }
            }
            SessionRecord::Compaction {
                compactor,
                messages,
                origins,
                ..
            } => {
                if need_pinned || need_msg {
                    return None;
                }
                if compactor == "checkpoint_restart"
                    && (msg_cursor > 0 || resolved_base.is_some())
                {
                    // A checkpoint restart resets all prior tail messages.
                    return None;
                }
                if need_base {
                    if compactor.starts_with(SUMMARY_V2_COMPACTOR_PREFIX) {
                        return None;
                    }
                    let slice = range.base_compaction.as_ref()?;
                    let msg_slice = messages.get(slice.start_index..slice.end_index)?;
                    let resolved_origins: Vec<MessageOrigin> = match origins {
                        Some(origs) => {
                            if origs.len() != messages.len() {
                                return None;
                            }
                            let orig_slice = origs.get(slice.start_index..slice.end_index)?;
                            for (m, &o) in msg_slice.iter().zip(orig_slice.iter()) {
                                validate_session_message_shape(m).ok()?;
                                validate_message_origin(m, o).ok()?;
                            }
                            orig_slice.to_vec()
                        }
                        None => {
                            if provenance_version.is_some() {
                                return None;
                            }
                            let mut derived = Vec::with_capacity(msg_slice.len());
                            for m in msg_slice {
                                validate_session_message_shape(m).ok()?;
                                derived.push(legacy_default_origin_for_message(m).ok()?);
                            }
                            derived
                        }
                    };
                    resolved_base = Some((msg_slice.to_vec(), resolved_origins));
                }
            }
            SessionRecord::Message {
                message, origin, ..
            } => {
                if need_pinned || need_base {
                    return None;
                }
                if need_msg {
                    validate_session_message_shape(&message).ok()?;
                    let resolved_origin = match origin {
                        Some(orig) => {
                            validate_message_origin(&message, orig).ok()?;
                            orig
                        }
                        None => {
                            if provenance_version.is_some() {
                                return None;
                            }
                            legacy_default_origin_for_message(&message).ok()?
                        }
                    };
                    resolved_messages.push((seq, message, resolved_origin));
                    msg_cursor += 1;
                }
            }
            SessionRecord::TaskPlanCommitted { reply, .. } => {
                if need_pinned || need_base {
                    return None;
                }
                if need_msg {
                    let message = reply?;
                    validate_session_message_shape(&message).ok()?;
                    validate_message_origin(&message, MessageOrigin::Tool).ok()?;
                    resolved_messages.push((seq, message, MessageOrigin::Tool));
                    msg_cursor += 1;
                }
            }
            _ => {
                if need_pinned || need_base || need_msg {
                    return None;
                }
            }
        }
    }

    let (pinned_prefix, pinned_origins) = resolved_pinned?;
    if range.base_compaction.is_some() != resolved_base.is_some()
        || msg_cursor != range.message_seqs.len()
    {
        return None;
    }

    let base_entries: Vec<(&Value, MessageOrigin)> = match &resolved_base {
        Some((msgs, origs)) => msgs.iter().zip(origs.iter().copied()).collect(),
        None => Vec::new(),
    };
    let msg_entries: Vec<(u64, &Value, MessageOrigin)> = resolved_messages
        .iter()
        .map(|(seq, msg, orig)| (*seq, msg, *orig))
        .collect();
    let computed_digest = session_log_range_digest(
        &range.session_id,
        range.pinned_prefix_seq,
        &pinned_prefix,
        range.base_compaction.as_ref(),
        &base_entries,
        &msg_entries,
    )
    .ok()?;
    if computed_digest != range.log_range_sha256 {
        return None;
    }

    let total_tail = base_entries.len().checked_add(resolved_messages.len())?;
    let mut tail_messages = Vec::with_capacity(total_tail);
    let mut tail_origins = Vec::with_capacity(total_tail);
    if let Some((base_msgs, base_origs)) = resolved_base {
        tail_messages.extend(base_msgs);
        tail_origins.extend(base_origs);
    }
    for (_, msg, orig) in resolved_messages {
        tail_messages.push(msg);
        tail_origins.push(orig);
    }

    Some(ResolvedSessionLogRange {
        pinned_prefix,
        pinned_origins,
        tail_messages,
        tail_origins,
    })
}

/// Public offline verifier for a `SessionLogRangeRef` against a durable session
/// JSONL log up to `max_seq` (the committed `session_seq` at compaction time).
pub fn verify_session_log_range(
    session_log: &Path,
    range: &SessionLogRangeRef,
    max_seq: u64,
) -> bool {
    resolve_and_verify_session_log_range(session_log, range, max_seq).is_some()
}

/// Verify an ordered `vbag-projection-evidence/5` chain ending at `expected_head`
/// against the durable session JSONL log. Strictly separate from v1
/// (`verify_projection_records`) and fails closed on legacy `/2`, `/3`, and
/// inline-blob `/4` chains with no silent migration; enforces session-log
/// seq-range verification, session/parent-binding structure, versioned
/// `vbag-turn-boundary-evidence/2` exact-field rejection, append-only
/// progressive summary integrity, logical turn boundaries, protected tail,
/// Tier-1 boundary consistency, and tamper detection.
pub fn verify_projection_records_v2(
    records: &[Value],
    expected_head: &str,
    session_log: &Path,
) -> bool {
    verify_v2(records, expected_head, session_log, None, None).is_some()
}

/// Verify an ordered `vbag-projection-evidence/5` chain against an explicitly
/// trusted v2 descriptor, committed head, and durable session log.
pub fn verify_projection_records_v2_with_descriptor(
    records: &[Value],
    expected_head: &str,
    descriptor: &CompactorDescriptor,
    session_log: &Path,
) -> bool {
    verify_v2(records, expected_head, session_log, Some(descriptor), None).is_some()
}

/// Verify an ordered `vbag-projection-evidence/5` chain against an explicit
/// session, durable session log, and optional parent-dispatch binding.
pub fn verify_projection_records_v2_bound(
    records: &[Value],
    expected_head: &str,
    binding: &ProjectionEvidenceBinding<'_>,
) -> bool {
    verify_v2(
        records,
        expected_head,
        binding.session_log,
        None,
        Some(binding),
    )
    .is_some()
}

/// Verify an ordered `vbag-projection-evidence/5` chain against both an
/// explicitly trusted descriptor and an explicit session/log/parent binding.
pub fn verify_projection_records_v2_with_descriptor_and_binding(
    records: &[Value],
    expected_head: &str,
    descriptor: &CompactorDescriptor,
    binding: &ProjectionEvidenceBinding<'_>,
) -> bool {
    verify_v2(
        records,
        expected_head,
        binding.session_log,
        Some(descriptor),
        Some(binding),
    )
    .is_some()
}

pub(crate) fn extract_v2_committed_state(
    records: &[Value],
    expected_head: &str,
    expected_binding: &ProjectionEvidenceBinding<'_>,
) -> Option<crate::session::CommittedSummaryV2State> {
    verify_v2(
        records,
        expected_head,
        expected_binding.session_log,
        None,
        Some(expected_binding),
    )
}

fn verify_v2(
    records: &[Value],
    expected_head: &str,
    session_log: &Path,
    expected_descriptor: Option<&CompactorDescriptor>,
    expected_binding: Option<&ProjectionEvidenceBinding<'_>>,
) -> Option<crate::session::CommittedSummaryV2State> {
    if records.is_empty() || records.len() > MAX_MESSAGES || !digest(expected_head) {
        return None;
    }
    if let Some(binding) = expected_binding {
        crate::session::validate_session_id(binding.session_id).ok()?;
        if let Some(parent) = binding.parent {
            if parent.parent_message_count == 0
                || !digest(&parent.parent_epoch)
                || !digest(&parent.parent_request_digest)
            {
                return None;
            }
        }
    }
    let mut previous: Option<String> = None;
    let mut descriptor: Option<&Value> = None;
    let mut attempt: Option<u64> = None;
    let mut expected_prior_sealed: usize = 0;
    let mut prior_sealed_prefix: Vec<Value> = Vec::new();
    let mut prior_pinned_len: Option<usize> = None;
    let mut prior_parent: Option<(&str, &str)> = None;
    let mut chain_session_id: Option<&str> = None;
    let mut last_parent_binding: Option<(&str, usize, &str)> = None;
    let mut sealed_records: Vec<crate::session::SealedSummaryRecord> = Vec::new();
    let mut all_summarized_ids: Vec<String> = Vec::new();
    let mut seen_summarized_ids: HashSet<String> = HashSet::new();
    let mut last_committed_tail: Vec<Value> = Vec::new();
    let mut last_committed_tail_origins: Vec<crate::session::MessageOrigin> = Vec::new();
    let mut last_session_seq: Option<u64> = None;
    let mut last_input_tail_sha256: Option<String> = None;
    let mut last_log_range: Option<SessionLogRangeRef> = None;

    for record in records {
        bounded_json(record, MAX_SUMMARY_RECORD_BYTES).ok()?;
        // Reject legacy inline whole-history blobs fail-closed.
        if record.get("input_json").is_some()
            || record.get("projection_json").is_some()
            || record.get("origin_json").is_some()
        {
            return None;
        }
        let mut body = record.clone();
        let head_val = body.as_object_mut()?.remove("evidence_sha256")?;
        let head = head_val.as_str()?;
        if !digest(head)
            || head != sha256_json(&body)
            || body["previous_evidence_sha256"] != json!(previous)
            || body["schema"] != SUMMARY_EVIDENCE_SCHEMA
            || body["event"] != "context_summary_projection_prepared"
            || body["disposition"] != "prepared_pending_session_commit"
        {
            return None;
        }

        let revision: SourceRevision = serde_json::from_value(body["revision"].clone()).ok()?;
        let record_attempt = body["attempt"].as_u64()?;
        if record_attempt != revision.attempt {
            return None;
        }
        if attempt != Some(revision.attempt) {
            if attempt.is_some_and(|old| old >= revision.attempt) {
                return None;
            }
            attempt = Some(revision.attempt);
            expected_prior_sealed = 0;
            prior_sealed_prefix.clear();
            prior_parent = None;
            sealed_records.clear();
        }

        let target = usize::try_from(body["budget_tokens"].as_u64()?).ok()?;
        let current_desc = record.get("compactor")?;
        let trigger = match body.get("summary_trigger_tokens") {
            None => None,
            Some(value) => {
                let n = usize::try_from(value.as_u64()?).ok()?;
                if n == 0 || n >= target {
                    return None;
                }
                Some(n)
            }
        };
        let builtin = summary_descriptor(target, trigger);
        let expected_desc = match expected_descriptor {
            None => builtin,
            Some(exp) if exp.contract == SUMMARY_CONTRACT && *exp == builtin => exp.clone(),
            _ => return None,
        };
        let input_sha = body["input_sha256"].as_str()?;
        let projection_sha = body["projection_sha256"].as_str()?;
        let summary_binding = body["summary_binding"].as_str()?;
        let summary_request_sha = body["summary_request_sha256"].as_str()?;
        if current_desc != &serde_json::to_value(&expected_desc).ok()?
            || descriptor.is_some_and(|prior| prior != current_desc)
            || !digest(input_sha)
            || !digest(projection_sha)
            || !matches!(summary_binding, "f5_fork" | "standalone_summary_request")
            || !digest(summary_request_sha)
        {
            return None;
        }
        descriptor = Some(current_desc);

        let pinned_len = usize::try_from(body["pinned_len"].as_u64()?).ok()?;
        let prior_sealed_count = usize::try_from(body["prior_sealed_count"].as_u64()?).ok()?;
        let new_sealed_count = usize::try_from(body["new_sealed_count"].as_u64()?).ok()?;
        let protected_recent =
            usize::try_from(body["protected_recent_complete_turns"].as_u64()?).ok()?;
        let protected_tail_start = usize::try_from(body["protected_tail_start"].as_u64()?).ok()?;
        let start_occ = usize::try_from(body["start_occurrence"].as_u64()?).ok()?;
        let end_occ = usize::try_from(body["end_occurrence"].as_u64()?).ok()?;
        let range_digest = body["range_digest"].as_str()?;
        let summary_id = body["summary_id"].as_str()?;
        let summary_message = body.get("summary_message")?;
        let summary_msg_sha = body["summary_message_sha256"].as_str()?;

        if summary_id.trim().is_empty()
            || prior_sealed_count != expected_prior_sealed
            || new_sealed_count != prior_sealed_count.checked_add(1)?
            || protected_recent < PROTECTED_RECENT_COMPLETE_TURNS
            || revision.bound_occurrences != prior_sealed_count
        {
            return None;
        }

        // Bind every record in the chain to a single valid session identity
        // and validate its parent-dispatch metadata.
        let record_session_id = record["session_id"].as_str()?;
        crate::session::validate_session_id(record_session_id).ok()?;
        if chain_session_id.is_some_and(|prior| prior != record_session_id)
            || expected_binding.is_some_and(|b| b.session_id != record_session_id)
        {
            return None;
        }
        chain_session_id = Some(record_session_id);

        let parent_epoch = record["parent_epoch"].as_str()?;
        let parent_stable = record["parent_stable_region_sha256"].as_str()?;
        let parent_message_count = usize::try_from(record["parent_message_count"].as_u64()?).ok()?;
        let parent_request_digest = record["parent_request_digest"].as_str()?;
        if !digest(parent_epoch)
            || !digest(parent_stable)
            || parent_message_count == 0
            || parent_message_count < pinned_len
            || !digest(parent_request_digest)
        {
            return None;
        }

        // Authenticate versioned boundary evidence (`vbag-turn-boundary-evidence/2`)
        // using a `#[serde(deny_unknown_fields)]` payload so any unknown or
        // missing field fails closed explicitly.
        let mut boundary_body = body.get("boundary_evidence")?.clone();
        let boundary_obj = boundary_body.as_object_mut()?;
        let boundary_sha_val = boundary_obj.remove("boundary_sha256")?;
        let boundary_sha = boundary_sha_val.as_str()?;
        if !digest(boundary_sha) || boundary_sha != sha256_json(&boundary_body) {
            return None;
        }
        let boundary: BoundaryEvidencePayload = serde_json::from_value(boundary_body).ok()?;
        if boundary.schema != BOUNDARY_EVIDENCE_SCHEMA
            || boundary.session_id != record_session_id
            || boundary.parent_request_digest != parent_request_digest
            || boundary.input_sha256 != input_sha
            || boundary.pinned_len != pinned_len
            || boundary.prior_sealed_count != prior_sealed_count
            || boundary.protected_tail_start != protected_tail_start
            || boundary.protected_recent_complete_turns != protected_recent
        {
            return None;
        }
        let record_session_seq = boundary.session_seq;
        if last_session_seq.is_some_and(|prev| record_session_seq <= prev) {
            return None;
        }

        // Resolve and hash-verify the durable session-log range backing this
        // compaction record (streaming via Read::take, bounded per record).
        let log_range: SessionLogRangeRef =
            serde_json::from_value(body.get("session_log_range")?.clone()).ok()?;
        if log_range.session_id != record_session_id {
            return None;
        }
        let base_count = log_range
            .base_compaction
            .as_ref()
            .map_or(0, |s| s.end_index.saturating_sub(s.start_index));
        let sum_count = end_occ.checked_sub(start_occ)?;
        if sum_count == 0 {
            return None;
        }
        let expected_sum_log_count = sum_count.saturating_sub(base_count);
        if log_range.summarized_seqs.len() != expected_sum_log_count {
            return None;
        }
        let resolved =
            resolve_and_verify_session_log_range(session_log, &log_range, record_session_seq)?;
        if resolved.pinned_prefix.len() != pinned_len {
            return None;
        }

        // Reconstruct `input_messages` and durable origins from:
        // [pinned_prefix from log] + [prior_sealed_prefix from chain] + [unsummarized tail from log].
        let sealed_end = pinned_len.checked_add(prior_sealed_count)?;
        let total_input_len = sealed_end.checked_add(resolved.tail_messages.len())?;
        if total_input_len > MAX_MESSAGES {
            return None;
        }
        let mut input_messages = Vec::with_capacity(total_input_len);
        input_messages.extend_from_slice(&resolved.pinned_prefix);
        input_messages.extend_from_slice(&prior_sealed_prefix);
        input_messages.extend_from_slice(&resolved.tail_messages);

        let mut expected_input_origins = Vec::with_capacity(total_input_len);
        expected_input_origins.extend_from_slice(&resolved.pinned_origins);
        expected_input_origins.extend(std::iter::repeat_n(
            crate::session::MessageOrigin::SealedSummary,
            prior_sealed_count,
        ));
        expected_input_origins.extend_from_slice(&resolved.tail_origins);

        if boundary.occurrence_origins != expected_input_origins
            || input_sha != input_digest_messages(revision, &input_messages).ok()?
        {
            return None;
        }

        let pinned = input_messages.get(..pinned_len)?;
        if parent_stable != crate::prompt_context::stable_prefix_sha256(pinned)
            || prior_parent.is_some_and(|(old_epoch, old_stable)| {
                old_epoch == parent_epoch && old_stable != parent_stable
            })
            || parent_message_count > input_messages.len()
            || input_messages[pinned_len..sealed_end] != prior_sealed_prefix[..]
        {
            return None;
        }
        prior_parent = Some((parent_epoch, parent_stable));
        last_parent_binding = Some((parent_epoch, parent_message_count, parent_request_digest));

        crate::runtime::validate_history(&input_messages, pinned).ok()?;

        if boundary.protected_tool_call_ids.iter().any(|id| id.trim().is_empty())
            || boundary
                .protected_tool_call_ids
                .windows(2)
                .any(|w| w[0] >= w[1])
        {
            return None;
        }
        let protected_set: HashSet<&str> = boundary
            .protected_tool_call_ids
            .iter()
            .map(String::as_str)
            .collect();

        // Re-verify host logical turn boundaries and protected tail cutoff
        // using the verified durable occurrence origins and protected tool-call IDs.
        let seg = parse_logical_turns(
            &input_messages,
            &boundary.occurrence_origins,
            pinned_len,
            prior_sealed_count,
            &protected_set,
        )
        .ok()?;
        if seg.protected_tail_start != protected_tail_start
            || seg.protected_recent_complete_turns != protected_recent
            || boundary.boundary_indices != seg.boundary_indices
            || boundary.turns != BoundaryTurnWitness::from_segments(&seg.turns)
        {
            return None;
        }
        validate_summarize_range(
            &input_messages,
            &seg,
            pinned_len,
            prior_sealed_count,
            start_occ,
            end_occ,
            range_digest,
        )
        .ok()?;

        // Re-verify deterministic Tier-1 boundary reduction metadata.
        let tier1 = compute_tier1_segment_reduction(&input_messages[start_occ..end_occ]).ok()?;
        if body["tier1_applied"] != json!(tier1.applied)
            || body["tier1_reduced_units"] != json!(tier1.reduced_units)
            || body["tier1_digest"] != json!(tier1.digest)
        {
            return None;
        }
        // Re-verify deterministic concrete evidence index when present.
        if let Some(raw_idx) = body.get("summary_evidence_index") {
            let recorded_idx: SummaryEvidenceIndex =
                serde_json::from_value(raw_idx.clone()).ok()?;
            let expected_idx = extract_summary_evidence_index(&input_messages[start_occ..end_occ]);
            if recorded_idx != expected_idx {
                return None;
            }
        }

        // Verify summary message shape, hash, and exact append-only byte layout.
        validate_summary_message_shape(summary_message).ok()?;
        let (_, text) = summary_message["content"].as_str()?.split_once('\n')?;
        if summary_id != format!("{}-{}", revision.attempt, new_sealed_count)
            || summary_echoes_reasoning(&input_messages, text)
            || *summary_message
                != build_summary_message(summary_id, start_occ, end_occ, range_digest, text)
        {
            return None;
        }
        let summary_msg_bytes = bounded_json(summary_message, MAX_SUMMARY_BYTES + 1024).ok()?;
        if summary_msg_sha != crate::types::sha256_hex(&summary_msg_bytes) {
            return None;
        }

        // Derive projected messages and verify projection/tail digests.
        let projected_len = sealed_end
            .checked_add(1)?
            .checked_add(input_messages.len().checked_sub(end_occ)?)?;
        if projected_len > MAX_MESSAGES {
            return None;
        }
        let mut projected_messages = Vec::with_capacity(projected_len);
        projected_messages.extend_from_slice(&input_messages[..sealed_end]);
        projected_messages.push(summary_message.clone());
        projected_messages.extend_from_slice(&input_messages[end_occ..]);
        crate::runtime::validate_history(&projected_messages, pinned).ok()?;
        if projection_sha != sha256_messages(&projected_messages).ok()? {
            return None;
        }

        let mut expected_projected_origins = Vec::with_capacity(projected_messages.len());
        expected_projected_origins.extend_from_slice(&boundary.occurrence_origins[..sealed_end]);
        expected_projected_origins.push(crate::session::MessageOrigin::SealedSummary);
        expected_projected_origins.extend_from_slice(&boundary.occurrence_origins[end_occ..]);
        let recorded_projected_origins: Vec<crate::session::MessageOrigin> =
            serde_json::from_value(body["projected_origins"].clone()).ok()?;
        if recorded_projected_origins != expected_projected_origins {
            return None;
        }

        // Verify estimates and budget compliance.
        let orig_est = crate::runtime::estimate_tokens(&input_messages);
        let proj_est = crate::runtime::estimate_tokens(&projected_messages);
        let trigger_est = match body.get("trigger_estimate") {
            None => None,
            Some(v) => {
                let n = usize::try_from(v.as_u64()?).ok()?;
                if n == 0 {
                    return None;
                }
                Some(n)
            }
        };
        if proj_est >= orig_est
            || body["original_estimate"] != json!(orig_est)
            || body["projected_estimate"] != json!(proj_est)
        {
            return None;
        }
        if let Some(t_est) = trigger_est {
            let proj_wire = crate::runtime::estimate_wire_delta_tokens(&projected_messages);
            if body.get("projected_wire_estimate") != Some(&json!(proj_wire))
                || trigger.is_some_and(|n| t_est <= n)
                || (target != 0 && proj_wire > target)
            {
                return None;
            }
        } else {
            let mut proj_omitted_msgs = projected_messages.clone();
            omit_chat_reasoning(&mut proj_omitted_msgs[pinned_len..]);
            let proj_omitted = crate::runtime::estimate_tokens(&proj_omitted_msgs);
            if body.get("projected_wire_estimate").is_some()
                || trigger.is_some_and(|n| orig_est <= n)
                || (target != 0 && proj_omitted > target)
            {
                return None;
            }
        }

        // The durable v2 session replacement retains exact raw-tail bytes.
        let tail = &projected_messages[pinned_len..];
        if body["session_tail_sha256"] != sha256_messages(tail).ok()? {
            return None;
        }

        // Verify summarized tool call IDs match the summarized occurrence slice.
        let expected_ids = collect_tool_call_ids_in_slice(&input_messages[start_occ..end_occ]);
        let recorded_ids: Vec<String> =
            serde_json::from_value(body["summarized_tool_call_ids"].clone()).ok()?;
        if recorded_ids != expected_ids {
            return None;
        }
        for id in recorded_ids {
            if seen_summarized_ids.insert(id.clone()) {
                all_summarized_ids.push(id);
            }
        }

        let input_tail_sha = sha256_messages(&input_messages[pinned_len..]).ok()?;
        sealed_records.push(crate::session::SealedSummaryRecord {
            summary_id: summary_id.to_owned(),
            evidence_sha256: head.to_owned(),
            message_sha256: summary_msg_sha.to_owned(),
            range_digest: range_digest.to_owned(),
            start_occurrence: start_occ,
            end_occurrence: end_occ,
        });
        prior_pinned_len = Some(pinned_len);
        expected_prior_sealed = new_sealed_count;
        prior_sealed_prefix =
            projected_messages[pinned_len..pinned_len + new_sealed_count].to_vec();
        last_committed_tail = tail.to_vec();
        last_committed_tail_origins = expected_projected_origins[pinned_len..].to_vec();
        last_session_seq = Some(record_session_seq);
        last_input_tail_sha256 = Some(input_tail_sha);
        last_log_range = Some(log_range);
        previous = Some(head.to_owned());
    }

    if previous.as_deref() != Some(expected_head) {
        return None;
    }
    let session_id = chain_session_id?;
    let (last_parent_epoch, last_parent_message_count, last_parent_request_digest) =
        last_parent_binding?;
    if let Some(expected_parent) = expected_binding.and_then(|b| b.parent) {
        if last_parent_epoch != expected_parent.parent_epoch
            || last_parent_message_count != expected_parent.parent_message_count
            || last_parent_request_digest != expected_parent.parent_request_digest
        {
            return None;
        }
    }
    Some(crate::session::CommittedSummaryV2State {
        descriptor: serde_json::from_value(descriptor?.clone()).ok()?,
        evidence_sha256: expected_head.to_owned(),
        session_id: session_id.to_owned(),
        session_seq: last_session_seq?,
        parent_message_count: last_parent_message_count,
        parent_request_digest: last_parent_request_digest.to_owned(),
        attempt: attempt?,
        pinned_len: prior_pinned_len?,
        sealed_summaries: sealed_records,
        summarized_tool_call_ids: all_summarized_ids,
        committed_tail_messages: last_committed_tail,
        committed_tail_origins: last_committed_tail_origins,
        input_tail_sha256: last_input_tail_sha256?,
        session_log_range: last_log_range?,
    })
}
