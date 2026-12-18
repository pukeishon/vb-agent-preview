//! Bounded W4 live qualification aggregate per-run request & wall-clock
//! accounting harness (BASE-DESIGN §6.1 item 8 & §6.2 — R2).
//!
//! Enforces ONE shared monotonic run budget across ALL probes combined:
//! - Default aggregate ceiling: `<= 15` counted browser-initiated requests TOTAL
//!   across all probes (all resource types: document, redirect, subresource,
//!   xhr_fetch, form_post, websocket_handshake), NOT 15 per probe.
//! - Default aggregate wall-clock ceiling: `<= 120_000 ms` TOTAL across all probes.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const DEFAULT_QUALIFICATION_MAX_REQUESTS_TOTAL: u64 = 15;
pub const DEFAULT_QUALIFICATION_MAX_WALL_SECONDS: u64 = 120;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCountsByType {
    pub document: u64,
    pub redirect: u64,
    pub subresource: u64,
    pub xhr_fetch: u64,
    pub form_post: u64,
    pub websocket_handshake: u64,
}

impl NetworkCountsByType {
    pub fn total(&self) -> u64 {
        self.document
            .saturating_add(self.redirect)
            .saturating_add(self.subresource)
            .saturating_add(self.xhr_fetch)
            .saturating_add(self.form_post)
            .saturating_add(self.websocket_handshake)
    }

    pub fn add_assign(&mut self, other: &Self) {
        self.document = self.document.saturating_add(other.document);
        self.redirect = self.redirect.saturating_add(other.redirect);
        self.subresource = self.subresource.saturating_add(other.subresource);
        self.xhr_fetch = self.xhr_fetch.saturating_add(other.xhr_fetch);
        self.form_post = self.form_post.saturating_add(other.form_post);
        self.websocket_handshake = self
            .websocket_handshake
            .saturating_add(other.websocket_handshake);
    }

    pub fn from_summary_value(summary: &Value) -> Option<(u64, Self, u64)> {
        if summary.get("telemetry_available").and_then(Value::as_bool) != Some(true) {
            return None;
        }
        let bt = summary.get("by_type")?;
        let by_type = Self {
            document: bt.get("document").and_then(Value::as_u64).unwrap_or(0),
            redirect: bt.get("redirect").and_then(Value::as_u64).unwrap_or(0),
            subresource: bt.get("subresource").and_then(Value::as_u64).unwrap_or(0),
            xhr_fetch: bt.get("xhr_fetch").and_then(Value::as_u64).unwrap_or(0),
            form_post: bt.get("form_post").and_then(Value::as_u64).unwrap_or(0),
            websocket_handshake: bt
                .get("websocket_handshake")
                .and_then(Value::as_u64)
                .unwrap_or(0),
        };
        let total = summary
            .get("requests_total")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| by_type.total());
        let blocked = summary
            .get("blocked_by_policy")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        Some((total, by_type, blocked))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualificationProbeRecord {
    pub probe_id: String,
    pub adapter_id: String,
    pub requested_url: String,
    pub final_url: Option<String>,
    pub final_url_verification: String,
    pub requests_total: u64,
    pub by_type: NetworkCountsByType,
    pub blocked_by_policy: u64,
    pub latency_ms: u64,
    pub settlement_outcome: String,
    pub verdict: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualificationAggregate {
    pub max_requests_total: u64,
    pub max_wall_ms: u64,
    pub requests_total: u64,
    pub by_type: NetworkCountsByType,
    pub blocked_by_policy: u64,
    pub elapsed_ms: u64,
    pub cap_aborted: bool,
    pub abort_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QualificationReport {
    pub schema: String,
    pub verdict: String,
    pub probes: Vec<QualificationProbeRecord>,
    pub aggregate: QualificationAggregate,
}

/// Shared monotonic run-wide budget enforcing aggregate request & wall ceilings
/// across all probes in a qualification run (BASE-DESIGN §6.2 R2).
pub struct QualificationRunBudget {
    max_requests_total: u64,
    max_wall_ms: u64,
    requests_used: u64,
    by_type: NetworkCountsByType,
    blocked_total: u64,
    elapsed_ms: u64,
    cap_aborted: bool,
    abort_reason: Option<String>,
    probes: Vec<QualificationProbeRecord>,
}

impl QualificationRunBudget {
    pub fn new(max_requests_total: u64, max_wall_seconds: u64) -> Self {
        Self {
            max_requests_total,
            max_wall_ms: max_wall_seconds.saturating_mul(1_000),
            requests_used: 0,
            by_type: NetworkCountsByType::default(),
            blocked_total: 0,
            elapsed_ms: 0,
            cap_aborted: false,
            abort_reason: None,
            probes: Vec::new(),
        }
    }

    pub fn default_bounded() -> Self {
        Self::new(
            DEFAULT_QUALIFICATION_MAX_REQUESTS_TOTAL,
            DEFAULT_QUALIFICATION_MAX_WALL_SECONDS,
        )
    }

    pub fn remaining_requests(&self) -> u64 {
        self.max_requests_total.saturating_sub(self.requests_used)
    }

    pub fn is_aborted(&self) -> bool {
        self.cap_aborted
    }

    /// Admit and account a probe's observed request stream against the shared
    /// aggregate ceiling. If a probe's requests would push the aggregate over
    /// `max_requests_total` (e.g. a fan-out page), requests beyond the ceiling
    /// are aborted/blocked at the exact aggregate cap so `aggregate.requests_total <= max_requests_total`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_probe(
        &mut self,
        probe_id: &str,
        adapter_id: &str,
        requested_url: &str,
        final_url: Option<String>,
        final_url_verification: &str,
        observed_by_type: &NetworkCountsByType,
        observed_blocked: u64,
        latency_ms: u64,
        settlement_outcome: &str,
    ) -> Result<(), &'static str> {
        if self.cap_aborted {
            self.probes.push(QualificationProbeRecord {
                probe_id: probe_id.to_string(),
                adapter_id: adapter_id.to_string(),
                requested_url: requested_url.to_string(),
                final_url: None,
                final_url_verification: "unverifiable".to_string(),
                requests_total: 0,
                by_type: NetworkCountsByType::default(),
                blocked_by_policy: observed_by_type.total(),
                latency_ms: 0,
                settlement_outcome: "Closed".to_string(),
                verdict: "ABORTED_BY_CAP".to_string(),
                reason: self.abort_reason.clone(),
            });
            return Err("qualification_request_cap_reached");
        }

        self.elapsed_ms = self.elapsed_ms.saturating_add(latency_ms);
        if self.elapsed_ms > self.max_wall_ms {
            self.cap_aborted = true;
            self.abort_reason = Some("qualification_wall_cap_reached".to_string());
            self.probes.push(QualificationProbeRecord {
                probe_id: probe_id.to_string(),
                adapter_id: adapter_id.to_string(),
                requested_url: requested_url.to_string(),
                final_url,
                final_url_verification: final_url_verification.to_string(),
                requests_total: 0,
                by_type: NetworkCountsByType::default(),
                blocked_by_policy: observed_blocked,
                latency_ms,
                settlement_outcome: settlement_outcome.to_string(),
                verdict: "FAILED".to_string(),
                reason: self.abort_reason.clone(),
            });
            return Err("qualification_wall_cap_reached");
        }

        let rem = self.remaining_requests();
        let wanted = observed_by_type.total();
        if wanted <= rem {
            self.requests_used += wanted;
            self.by_type.add_assign(observed_by_type);
            self.blocked_total = self.blocked_total.saturating_add(observed_blocked);
            self.probes.push(QualificationProbeRecord {
                probe_id: probe_id.to_string(),
                adapter_id: adapter_id.to_string(),
                requested_url: requested_url.to_string(),
                final_url,
                final_url_verification: final_url_verification.to_string(),
                requests_total: wanted,
                by_type: observed_by_type.clone(),
                blocked_by_policy: observed_blocked,
                latency_ms,
                settlement_outcome: settlement_outcome.to_string(),
                verdict: "QUALIFIED".to_string(),
                reason: None,
            });
            Ok(())
        } else {
            // Abort fan-out at exact aggregate ceiling!
            let (admitted, excess) = clamp_counts_to_budget(observed_by_type, rem);
            let admitted_total = admitted.total();
            self.requests_used += admitted_total;
            self.by_type.add_assign(&admitted);
            let blocked = observed_blocked.saturating_add(excess);
            self.blocked_total = self.blocked_total.saturating_add(blocked);
            self.cap_aborted = true;
            self.abort_reason = Some("qualification_request_cap_reached".to_string());
            self.probes.push(QualificationProbeRecord {
                probe_id: probe_id.to_string(),
                adapter_id: adapter_id.to_string(),
                requested_url: requested_url.to_string(),
                final_url,
                final_url_verification: final_url_verification.to_string(),
                requests_total: admitted_total,
                by_type: admitted,
                blocked_by_policy: blocked,
                latency_ms,
                settlement_outcome: settlement_outcome.to_string(),
                verdict: "FAILED".to_string(),
                reason: Some("qualification_request_cap_reached".to_string()),
            });
            Err("qualification_request_cap_reached")
        }
    }

    pub fn finish(self) -> QualificationReport {
        let sum_probes: u64 = self.probes.iter().map(|p| p.requests_total).sum();
        debug_assert_eq!(sum_probes, self.requests_used);
        let verdict = if self.cap_aborted
            || self.requests_used > self.max_requests_total
            || self.elapsed_ms > self.max_wall_ms
        {
            "FAILED"
        } else {
            "QUALIFIED"
        };
        QualificationReport {
            schema: "vb-agent-w4-qualification/1".to_string(),
            verdict: verdict.to_string(),
            probes: self.probes,
            aggregate: QualificationAggregate {
                max_requests_total: self.max_requests_total,
                max_wall_ms: self.max_wall_ms,
                requests_total: self.requests_used,
                by_type: self.by_type,
                blocked_by_policy: self.blocked_total,
                elapsed_ms: self.elapsed_ms,
                cap_aborted: self.cap_aborted,
                abort_reason: self.abort_reason,
            },
        }
    }
}

fn clamp_counts_to_budget(
    counts: &NetworkCountsByType,
    mut rem: u64,
) -> (NetworkCountsByType, u64) {
    let mut out = NetworkCountsByType::default();
    let mut take = |n: u64| -> u64 {
        let k = n.min(rem);
        rem -= k;
        k
    };
    out.document = take(counts.document);
    out.redirect = take(counts.redirect);
    out.subresource = take(counts.subresource);
    out.xhr_fetch = take(counts.xhr_fetch);
    out.form_post = take(counts.form_post);
    out.websocket_handshake = take(counts.websocket_handshake);
    let excess = counts.total().saturating_sub(out.total());
    (out, excess)
}
