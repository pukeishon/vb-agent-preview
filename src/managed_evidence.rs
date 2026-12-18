//! Managed execution evidence. Values in these records never restore a grant.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::types::{sha256_hex, Budget, Receipt, TaskContract, Verdict};

pub(crate) fn digest_value(value: &Value) -> String {
    sha256_hex(value.to_string().as_bytes())
}

pub(crate) const RECONCILE: &str = "RECONCILE_REQUIRED";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Run,
    Goal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSpec {
    pub task_id: String,
    pub revision: u64,
    pub kind: TaskKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_policy: Option<GoalPolicy>,
    pub contract_ref: TaskContract,
    pub contract_hash: String,
    pub admitted_config_binding: String,
    pub config_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_ref: Option<PlanRef>,
    pub execution_session_id: String,
    pub head: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRef {
    pub session_id: String,
    pub rev: u64,
    pub sha256: String,
}

impl PartialEq for TaskSpec {
    fn eq(&self, other: &Self) -> bool {
        json!(self) == json!(other)
    }
}

impl TaskSpec {
    pub fn digest(&self) -> String {
        digest_value(&json!(self))
    }

    pub(crate) fn validate(&self) -> bool {
        (match (&self.kind, &self.goal_policy) {
            (TaskKind::Run, None) => true,
            (TaskKind::Goal, Some(policy)) => policy.validate(&self.contract_ref).is_ok(),
            _ => false,
        }) && self.plan_ref.is_none()
            && self.contract_ref.task_id == self.task_id
            && self.contract_hash == digest_value(&json!(self.contract_ref))
            && serde_json::from_str::<Value>(&self.admitted_config_binding)
                .is_ok_and(|v| v.is_object())
            && crate::session::validate_no_duplicate_json_keys(&self.admitted_config_binding)
                .is_ok()
            && self.config_hash == sha256_hex(self.admitted_config_binding.as_bytes())
            && crate::session::validate_session_id(&self.execution_session_id).is_ok()
            && tree_id(&self.head)
            && self
                .contract_ref
                .verification
                .as_ref()
                .is_some_and(|p| !p.steps.is_empty())
            && serde_json::to_vec(self).is_ok_and(|b| b.len() <= 64 * 1024)
    }
}

pub(crate) fn tree_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64)
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn candidate_id(s: &str) -> bool {
    // The ordinary Runtime seal uses a short candidate projection ID.
    s.len() == 16
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptAdmitted {
    pub manager_id: String,
    pub task_id: String,
    pub spec_rev: u64,
    pub spec_hash: String,
    pub attempt: u64,
    pub run_id: String,
    pub execution_session_id: String,
    pub admission_budget: Budget,
    pub contract_hash: String,
    pub config_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_limits: Option<GoalLimits>,
}

impl PartialEq for AttemptAdmitted {
    fn eq(&self, other: &Self) -> bool {
        self.matches(other)
    }
}

impl AttemptAdmitted {
    pub(crate) fn matches(&self, other: &Self) -> bool {
        json!(self) == json!(other)
    }
    pub(crate) fn matches_spec(&self, spec: &TaskSpec) -> bool {
        self.task_id == spec.task_id
            && self.spec_rev == spec.revision
            && self.spec_hash == spec.digest()
            && self.execution_session_id == spec.execution_session_id
            && self.contract_hash == spec.contract_hash
            && self.config_hash == spec.config_hash
            && self.goal_limits == spec.goal_policy.as_ref().map(GoalPolicy::limits)
            && json!(self.admission_budget) == json!(spec.contract_ref.max_budget)
            && crate::session::validate_session_id(&self.run_id).is_ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Succeeded,
    Incomplete,
    Paused,
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedRunSettled {
    pub identity: AttemptAdmitted,
    pub receipt_bytes: String,
    pub receipt_sha256: String,
    pub journal_sha256: String,
    pub outcome: Outcome,
    pub candidate: Option<String>,
    pub verifier_plan: Option<String>,
    pub resume_tree: Option<String>,
    pub resume_index: Option<String>,
    pub session_clean: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<SettlementConflict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goal_progress: Option<GoalProgress>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementConflict {
    pub code: ConflictCode,
    pub expected_head: String,
    pub observed_head: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictCode {
    HeadChanged,
    HeadUnavailable,
    SettlementEvidenceIncomplete,
}

impl ConflictCode {
    pub(crate) fn diagnostic(self) -> &'static str {
        match self {
            Self::HeadChanged => "HEAD_CHANGED",
            Self::HeadUnavailable => "HEAD_UNAVAILABLE",
            Self::SettlementEvidenceIncomplete => "SETTLEMENT_EVIDENCE_INCOMPLETE",
        }
    }
}

impl ManagedRunSettled {
    pub(crate) fn validate(&self, identity: &AttemptAdmitted) -> Result<Receipt, &'static str> {
        if !identity.matches(&self.identity)
            || self.receipt_bytes.len() > 64 * 1024
            || sha256_hex(self.receipt_bytes.as_bytes()) != self.receipt_sha256
            || self.journal_sha256.len() != 64
            || !tree_id(&self.journal_sha256)
        {
            return Err("managed final identity or digest mismatch");
        }
        // Bind the exact emitted bytes above. Parsing an f64 and serializing
        // it again can round differently with serde_json's default parser.
        crate::session::validate_no_duplicate_json_keys(&self.receipt_bytes)
            .map_err(|_| "invalid managed receipt JSON")?;
        let receipt: Receipt =
            serde_json::from_str(&self.receipt_bytes).map_err(|_| "invalid managed receipt")?;
        if receipt.task_id != identity.task_id
            || receipt.schema_version != crate::types::SCHEMA_VERSION
        {
            return Err("invalid managed receipt binding");
        }
        let settled = self.session_clean
            && receipt.journal_durable
            && !receipt.cleanup_unknown
            && !receipt.cleanup_failed;
        if let Some(conflict) = &self.conflict {
            if self.outcome != Outcome::Blocked
                || self.session_clean
                || !receipt.journal_durable
                || receipt.journal_write_failures != 0
                || !tree_id(&conflict.expected_head)
                || conflict
                    .observed_head
                    .as_deref()
                    .is_some_and(|h| !tree_id(h))
                || match conflict.code {
                    ConflictCode::HeadChanged => {
                        receipt.cleanup_unknown
                            || receipt.cleanup_failed
                            || !conflict
                                .observed_head
                                .as_ref()
                                .is_some_and(|h| h != &conflict.expected_head)
                    }
                    ConflictCode::HeadUnavailable => conflict.observed_head.is_some(),
                    ConflictCode::SettlementEvidenceIncomplete => false,
                }
            {
                return Err("invalid managed settlement conflict");
            }
        }
        if !match self.outcome {
            Outcome::Succeeded => {
                settled
                    && receipt.verdict == Verdict::Complete
                    && self.candidate.as_deref().is_some_and(candidate_id)
                    && tree_id(&receipt.diff_sha)
                    && self
                        .verifier_plan
                        .as_deref()
                        .is_some_and(|h| h.len() == 64 && tree_id(h))
                    && self.resume_tree.is_none()
                    && self.resume_index.is_none()
            }
            Outcome::Paused => {
                settled
                    && receipt.verdict == Verdict::Incomplete
                    && self.resume_tree.as_deref().is_some_and(tree_id)
                    && self
                        .resume_index
                        .as_deref()
                        .is_some_and(|v| v.len() == 64 && tree_id(v))
            }
            Outcome::Incomplete => {
                settled
                    && receipt.verdict == Verdict::Incomplete
                    && self.resume_tree.is_none()
                    && self.resume_index.is_none()
            }
            Outcome::Blocked => {
                !settled
                    && (receipt.verdict == Verdict::Incomplete
                        || (receipt.verdict == Verdict::Complete && self.conflict.is_some()))
                    && self.resume_tree.is_none()
                    && self.resume_index.is_none()
            }
        } {
            return Err("managed receipt is inconsistent with settlement");
        }
        Ok(receipt)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedBaseline {
    pub identity: AttemptAdmitted,
    pub anchor_tree: String,
    pub candidate: String,
    pub verifier_plan: String,
    pub observations: std::collections::BTreeMap<String, BaselineObservation>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineObservation {
    pub exit: i32,
    pub normal: bool,
    pub expected: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ManagedEvent {
    Bind {
        spec: TaskSpec,
    },
    Admit {
        identity: AttemptAdmitted,
    },
    Project {
        identity: AttemptAdmitted,
        outcome: Outcome,
        outcome_ref: String,
    },
    Retire {
        identity: AttemptAdmitted,
        evidence: RetirementEvidence,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RetirementEvidence {
    // Matching initial child admission exists, but the run directory was
    // never allocated. Child and manager locks remain held through retirement.
    BeforeDispatch,
    HeadConflict { outcome_ref: String },
    GoalPaused { outcome_ref: String },
}

/// The fixed contract budget is reserved in full on each admission;
/// max_attempts bounds the total authorized envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalPolicy {
    pub criteria: Vec<String>,
    pub max_attempts: u8,
    pub max_continuations: u8,
    pub max_tool_dispatches: u8,
}

impl GoalPolicy {
    pub(crate) fn limits(&self) -> GoalLimits {
        GoalLimits {
            max_attempts: self.max_attempts,
            max_continuations: self.max_continuations,
            max_tool_dispatches: self.max_tool_dispatches,
        }
    }

    pub(crate) fn validate(&self, contract: &TaskContract) -> Result<(), &'static str> {
        use std::collections::BTreeSet;
        if !self.limits().validate() {
            return Err("goal policy limits out of range");
        }
        let plan = contract
            .verification
            .as_ref()
            .ok_or("goal criteria must map to a verifier plan")?;
        let steps: BTreeSet<_> = plan.steps.iter().map(|s| &s.id).collect();
        let criteria: BTreeSet<_> = self.criteria.iter().collect();
        if !plan.all_must_pass
            || steps.is_empty()
            || steps.len() > 16
            || steps.len() != plan.steps.len()
            || criteria.len() != self.criteria.len()
            || steps != criteria
            || contract.goal.trim().is_empty()
            || plan.steps.iter().any(|s| {
                !matches!(s.expect.as_str(), "exit_0" | "exit_nonzero")
                    || s.id.len() > 64
                    || s.id.trim().is_empty()
            })
        {
            return Err("goal criteria must map exactly once to every required verifier step");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalLimits {
    pub max_attempts: u8,
    pub max_continuations: u8,
    pub max_tool_dispatches: u8,
}

impl GoalLimits {
    fn validate(self) -> bool {
        (1..=2).contains(&self.max_attempts)
            && self.max_continuations <= 8
            && (1..=128).contains(&self.max_tool_dispatches)
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalProgress {
    pub continuations_used: u8,
    pub tool_dispatches_used: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalGap {
    ReviewRequired,
    InconclusiveVerification,
}

#[derive(Default, Debug, Clone)]
pub(crate) struct ChildEvidence {
    pub active: Option<AttemptAdmitted>,
    pub baseline: Option<ManagedBaseline>,
    pub final_record: Option<ManagedRunSettled>,
    anchor: Option<String>,
    goal_progress: GoalProgress,
    goal_gaps: std::collections::BTreeSet<String>,
}

impl ChildEvidence {
    pub(crate) fn goal_progress(&self) -> Option<GoalProgress> {
        self.active
            .as_ref()?
            .goal_limits
            .map(|_| self.goal_progress)
    }

    pub(crate) fn has_goal_gap(&self, digest: &str) -> bool {
        self.goal_gaps.contains(digest)
    }

    pub(crate) fn replay(
        &mut self,
        record: &crate::session::SessionRecord,
        child_id: &str,
    ) -> Result<(), &'static str> {
        use crate::session::SessionRecord::*;
        match record {
            ManagedChildStarted { identity, .. } => {
                if identity
                    .goal_limits
                    .is_some_and(|g| !g.validate() || identity.attempt > u64::from(g.max_attempts))
                {
                    return Err("invalid goal admission limits");
                }
                let valid = match (&self.active, &self.final_record) {
                    (None, None) => identity.attempt == 1,
                    (Some(prior), Some(final_record)) => {
                        identity.attempt == prior.attempt + 1
                            && final_record.outcome == Outcome::Paused
                            && prior.run_id != identity.run_id
                            && prior.spec_hash == identity.spec_hash
                            && prior.manager_id == identity.manager_id
                            && prior.task_id == identity.task_id
                            && prior.spec_rev == identity.spec_rev
                            && prior.contract_hash == identity.contract_hash
                            && prior.config_hash == identity.config_hash
                            && prior.goal_limits == identity.goal_limits
                            && json!(prior.admission_budget) == json!(identity.admission_budget)
                    }
                    _ => false,
                };
                if !valid || child_id != identity.execution_session_id {
                    return Err("duplicate or mismatched child admission");
                }
                self.active = Some(identity.clone());
                self.final_record = None;
                self.goal_progress = GoalProgress::default();
                self.goal_gaps.clear();
            }
            _ if self.active.is_none() || self.final_record.is_some() => {
                return Err("child record outside an admitted unsettled attempt");
            }
            WorkspaceAnchor { tree_sha, .. } => {
                if self.anchor.is_some() {
                    return Err("duplicate managed anchor");
                }
                self.anchor = Some(tree_sha.clone());
            }
            ManagedBaseline { baseline, .. } => {
                if self.baseline.is_some()
                    || !baseline.identity.matches(self.active.as_ref().unwrap())
                    || self.anchor.as_deref() != Some(&baseline.anchor_tree)
                    || !candidate_id(&baseline.candidate)
                    || baseline.verifier_plan.len() != 64
                    || !tree_id(&baseline.verifier_plan)
                    || !baseline.observations.values().all(|o| o.normal)
                {
                    return Err("duplicate or mismatched managed baseline");
                }
                self.baseline = Some(baseline.clone());
            }
            ManagedRunSettled { final_record, .. } => {
                final_record.validate(self.active.as_ref().unwrap())?;
                if final_record.goal_progress != self.goal_progress() {
                    return Err("managed final goal progress disagrees with child events");
                }
                if matches!(final_record.outcome, Outcome::Succeeded | Outcome::Paused)
                    && self.baseline.as_ref().is_none_or(|b| {
                        final_record.verifier_plan.as_deref() != Some(&b.verifier_plan)
                    })
                {
                    return Err("managed final lacks matching verifier baseline");
                }
                self.final_record = Some(final_record.clone());
            }
            ToolCallDispatched { .. } if self.baseline.is_none() => {
                return Err("managed dispatch lacks durable baseline");
            }
            ToolCallDispatched { .. } => {
                if let Some(limits) = self.active.as_ref().and_then(|a| a.goal_limits) {
                    if self.goal_progress.tool_dispatches_used >= limits.max_tool_dispatches {
                        return Err("goal tool dispatch limit reached");
                    }
                    self.goal_progress.tool_dispatches_used += 1;
                }
            }
            GoalContinued {
                attempt,
                ordinal,
                gap,
                ..
            } => {
                let active = self.active.as_ref().unwrap();
                let limits = active
                    .goal_limits
                    .ok_or("goal continuation in a non-goal attempt")?;
                if self.baseline.is_none()
                    || active.attempt != *attempt
                    || *ordinal != self.goal_progress.continuations_used + 1
                    || *ordinal > limits.max_continuations
                    || gap.len() != 64
                    || !tree_id(gap)
                    || !self.goal_gaps.insert(gap.clone())
                {
                    return Err("invalid or duplicate goal continuation admission");
                }
                self.goal_progress.continuations_used = *ordinal;
            }
            _ => {}
        }
        Ok(())
    }
}
