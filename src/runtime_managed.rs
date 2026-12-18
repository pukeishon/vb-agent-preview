//! Operator-managed admission and recovery, over the ordinary Runtime.
use super::*;
use crate::managed_evidence::{
    digest_value, tree_id, AttemptAdmitted, ConflictCode, GoalGap, GoalPolicy, ManagedBaseline,
    ManagedEvent, ManagedRunSettled, Outcome, RetirementEvidence, SettlementConflict, TaskKind,
    TaskSpec,
};
use crate::session::SessionStore;
use crate::types::sha256_hex;
use std::path::Path;

#[cfg(test)]
#[path = "runtime_managed_tests.rs"]
mod tests;

fn reconcile(reason: impl std::fmt::Display) -> String {
    format!("{}: {reason}", crate::managed_evidence::RECONCILE)
}
fn head(worktree: &Path) -> Result<String, String> {
    git::git_run(worktree, &["rev-parse", "--verify", "HEAD"], None)
}
fn index_digest(worktree: &Path) -> Result<String, String> {
    git::git_run_z(worktree, &["ls-files", "--stage", "-z"], None).map(|s| sha256_hex(s.as_bytes()))
}
fn require_clean_checkout(worktree: &Path) -> Result<(), String> {
    if git::git_run(
        worktree,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
        ],
        None,
    )?
    .trim()
    .is_empty()
    {
        Ok(())
    } else {
        Err(reconcile("fresh managed run requires a clean checkout"))
    }
}

fn runtime_binding(cfg: &EngineConfig, effective: &Value) -> Value {
    json!({"effective":effective, "runtime":{
        "loop":"react", "context_budget":cfg.context_budget_tokens,
        "context_policy": format!("{:?}",cfg.context_policy), "model":cfg.model_id,
        "scope_paths":cfg.scope_paths, "policy":cfg.policy, "generated_roots":cfg.generated_roots,
        "candidate_overrides":cfg.candidate_overrides,
    }})
}

fn check_inputs(
    manager: &SessionStore,
    id: &str,
    contract: &TaskContract,
    cfg: &EngineConfig,
    effective: &Value,
    secret_envs: &[String],
) -> Result<(), String> {
    if cfg.context_policy == crate::ContextPolicy::ProgressiveSummary {
        return Err("managed Runtime does not admit progressive-summary compaction".into());
    }
    if contract.task_id != id
        || cfg.loop_kind != crate::loops::LoopKind::React
        || cfg.plugin_dir.is_some()
        || !cfg.tool_plugins.is_empty()
        || cfg.policy.command_mode != Some(crate::policy::CommandMode::Full)
        || crate::session::canonical_workspace_root(&cfg.worktree).map_err(reconcile)?
            != manager.workspace_root()
        || cfg.scope_paths != contract.scope_paths
    {
        return Err(reconcile("managed Runtime requires exact workspace, contract and built-in Full/ReAct configuration"));
    }
    if crate::policy::contains_credential(
        &json!([contract, effective, runtime_binding(cfg, effective)]).to_string(),
        secret_envs,
    ) {
        return Err("managed input contains a configured credential".into());
    }
    let plan = contract
        .verification
        .as_ref()
        .ok_or("managed execution requires a verifier plan")?;
    let ids: BTreeSet<_> = plan.steps.iter().map(|s| &s.id).collect();
    let captures: BTreeSet<_> = plan.baseline_capture.iter().collect();
    if ids.is_empty()
        || ids.len() != plan.steps.len()
        || captures.len() != plan.baseline_capture.len()
        || !captures.is_subset(&ids)
        || plan.steps.iter().any(|s| {
            s.id.trim().is_empty()
                || (s.discriminating && !captures.contains(&s.id))
                || !matches!(
                    cfg.policy.check(&s.command),
                    crate::policy::PolicyDecision::Admitted(_)
                )
        })
    {
        return Err("invalid managed verifier plan or baseline capture".into());
    }
    let b = &contract.max_budget;
    if !(1..=128).contains(&b.max_steps)
        || !(1..=131_072).contains(&b.max_output_tokens)
        || !(1.0..=1800.0).contains(&b.max_wall_seconds)
        || !(1.0..=1800.0).contains(&b.max_tool_seconds)
        || b.max_wall_seconds.fract() != 0.0
        || b.max_tool_seconds.fract() != 0.0
    {
        return Err("invalid managed admission budget".into());
    }
    Ok(())
}

impl Runtime {
    /// Stores reviewed inputs, but does not authorize, construct a provider, or launch.
    pub fn bind_managed_task(
        manager: &mut SessionStore,
        id: &str,
        contract: TaskContract,
        cfg: &EngineConfig,
        effective: &Value,
        secret_envs: &[String],
    ) -> Result<String, String> {
        Self::bind_managed_spec(manager, id, contract, cfg, effective, secret_envs, None)
    }

    pub fn bind_goal_task(
        manager: &mut SessionStore,
        id: &str,
        contract: TaskContract,
        cfg: &EngineConfig,
        effective: &Value,
        secret_envs: &[String],
        policy: GoalPolicy,
    ) -> Result<String, String> {
        Self::bind_managed_spec(
            manager,
            id,
            contract,
            cfg,
            effective,
            secret_envs,
            Some(policy),
        )
    }

    fn bind_managed_spec(
        manager: &mut SessionStore,
        id: &str,
        contract: TaskContract,
        cfg: &EngineConfig,
        effective: &Value,
        secret_envs: &[String],
        goal_policy: Option<GoalPolicy>,
    ) -> Result<String, String> {
        let _lane = manager.acquire_managed_lane().map_err(reconcile)?;
        check_inputs(manager, id, &contract, cfg, effective, secret_envs)?;
        if let Some(policy) = &goal_policy {
            policy.validate(&contract)?;
        }
        require_clean_checkout(&cfg.worktree)?;
        let head = head(&cfg.worktree)?.trim().to_owned();
        if !crate::managed_evidence::tree_id(&head)
            || !(contract.base_ref == "HEAD" || contract.base_ref == head)
        {
            return Err(reconcile(
                "base_ref must be HEAD or its current exact commit",
            ));
        }
        let admitted_config_binding = runtime_binding(cfg, effective).to_string();
        let spec = TaskSpec {
            task_id: id.into(),
            revision: manager.tasks.next_revision(id)?,
            kind: if goal_policy.is_some() {
                TaskKind::Goal
            } else {
                TaskKind::Run
            },
            goal_policy,
            contract_hash: digest_value(&json!(contract)),
            contract_ref: contract,
            config_hash: sha256_hex(admitted_config_binding.as_bytes()),
            admitted_config_binding,
            plan_ref: None,
            execution_session_id: crate::session::generate_session_id(),
            head,
        };
        let digest = spec.digest();
        manager
            .commit_managed_event(ManagedEvent::Bind { spec }, secret_envs)
            .map_err(|e| e.to_string())?;
        Ok(digest)
    }

    /// The caller is an operator adapter. This must be a fresh explicit decision,
    /// not a value restored from the task board, session or provider transcript.
    pub fn run_managed_task(
        manager: &mut SessionStore,
        id: &str,
        digest: &str,
        resume: bool,
        contract: &TaskContract,
        cfg: EngineConfig,
        effective: &Value,
        secret_envs: Vec<String>,
        provider: &dyn ModelProvider,
        cancel: &CancellationToken,
    ) -> Result<Receipt, String> {
        Self::run_managed_attempt(
            manager,
            id,
            digest,
            resume,
            contract,
            cfg,
            effective,
            secret_envs,
            provider,
            cancel,
            false,
        )
    }

    /// Operator-only route; an injected cancellation token can request a cooperative pause.
    pub fn run_goal_task(
        manager: &mut SessionStore,
        id: &str,
        digest: &str,
        resume: bool,
        contract: &TaskContract,
        cfg: EngineConfig,
        effective: &Value,
        secret_envs: Vec<String>,
        provider: &dyn ModelProvider,
        cancel: &CancellationToken,
    ) -> Result<Receipt, String> {
        Self::run_managed_attempt(
            manager,
            id,
            digest,
            resume,
            contract,
            cfg,
            effective,
            secret_envs,
            provider,
            cancel,
            true,
        )
    }

    fn run_managed_attempt(
        manager: &mut SessionStore,
        id: &str,
        digest: &str,
        resume: bool,
        contract: &TaskContract,
        mut cfg: EngineConfig,
        effective: &Value,
        secret_envs: Vec<String>,
        provider: &dyn ModelProvider,
        cancel: &CancellationToken,
        goal: bool,
    ) -> Result<Receipt, String> {
        let _lane = manager.acquire_managed_lane().map_err(reconcile)?;
        check_inputs(manager, id, contract, &cfg, effective, &secret_envs)?;
        let spec = manager
            .tasks
            .binding(id)
            .ok_or("task has no bound contract")?
            .clone();
        if goal != spec.goal_policy.is_some() {
            return Err(reconcile(if goal {
                "goal admission requires a bound goal policy"
            } else {
                "explicit goal admission required"
            }));
        }
        let config = runtime_binding(&cfg, effective).to_string();
        if spec.digest() != digest
            || spec.contract_hash != digest_value(&json!(contract))
            || config != spec.admitted_config_binding
            || head(&cfg.worktree)?.trim() != spec.head
        {
            return Err(reconcile("spec, contract, config or HEAD binding changed"));
        }
        for dependency in manager.tasks.dependencies(id).ok_or("unknown task ID")? {
            let (admitted, projection) = manager
                .tasks
                .attempt(dependency)
                .ok_or_else(|| reconcile("dependency did not settle"))?;
            let Some((Outcome::Succeeded, reference)) = projection else {
                return Err(reconcile("dependency did not succeed"));
            };
            let spec = manager
                .tasks
                .binding(dependency)
                .ok_or_else(|| reconcile("dependency lacks a binding"))?;
            let child = manager
                .open_managed_child(&admitted.execution_session_id)
                .map_err(reconcile)?;
            let record = checked_final(manager, &child, admitted, spec)?;
            if record.outcome != Outcome::Succeeded || digest_value(&json!(record)) != *reference {
                return Err(reconcile("dependency projection disagrees with child"));
            }
        }
        let (attempt, child, resume_tree) = match manager.tasks.attempt(id) {
            None if !resume => {
                require_clean_checkout(&cfg.worktree)?;
                (1, None, None)
            }
            Some((prior, Some((Outcome::Paused, reference)))) if resume => {
                if prior.attempt
                    >= spec
                        .goal_policy
                        .as_ref()
                        .map_or(2, |g| u64::from(g.max_attempts))
                {
                    return Err(reconcile("managed attempt limit reached"));
                }
                let child = manager
                    .open_managed_child(&prior.execution_session_id)
                    .map_err(reconcile)?;
                let record = checked_final(manager, &child, prior, &spec)?;
                if digest_value(&json!(record)) != *reference || record.outcome != Outcome::Paused {
                    return Err(reconcile("paused outcome binding does not match"));
                }
                if record.resume_index.as_deref() != Some(&index_digest(&cfg.worktree)?) {
                    return Err(reconcile("paused worktree index changed"));
                }
                let tree = record.resume_tree.clone();
                (prior.attempt + 1, Some(child), tree)
            }
            _ => return Err(reconcile(
                "task is already admitted or terminal; resume needs a reconciled paused outcome",
            )),
        };
        if cancel.is_cancelled() {
            return Err("managed admission cancelled".into());
        }
        let run_id = crate::session::generate_session_id();
        let identity = AttemptAdmitted {
            manager_id: manager.session_id().into(),
            task_id: id.into(),
            spec_rev: spec.revision,
            spec_hash: spec.digest(),
            attempt,
            run_id: run_id.clone(),
            execution_session_id: spec.execution_session_id.clone(),
            admission_budget: contract.max_budget.clone(),
            contract_hash: spec.contract_hash.clone(),
            config_hash: spec.config_hash.clone(),
            goal_limits: spec.goal_policy.as_ref().map(GoalPolicy::limits),
        };
        // Before child creation, journal allocation, Runtime construction or any command.
        manager
            .commit_managed_event(
                ManagedEvent::Admit {
                    identity: identity.clone(),
                },
                &secret_envs,
            )
            .map_err(|e| e.to_string())?;
        let mut child = match child {
            Some(child) => child,
            None => manager
                .create_managed_child(&spec.execution_session_id)
                .map_err(reconcile)?,
        };
        child
            .begin_managed_child(identity.clone(), &secret_envs)
            .map_err(reconcile)?;
        let dir = canonical_manager_dir(manager)?;
        cfg.journal_path =
            crate::journal::allocate_run_journal_path_with_id(&cfg.worktree, &dir, Some(&run_id))
                .map_err(reconcile)?
                .1;
        cfg.index_path = cfg.journal_path.with_file_name("managed-index.tmp");
        let mut runtime = Self::with_bound_context_and_session(cfg, secret_envs, None, None, None);
        runtime.managed_attempt = Some(identity.clone());
        runtime.managed_goal_criteria = spec
            .goal_policy
            .as_ref()
            .map(|policy| policy.criteria.clone());
        runtime.managed_head = Some(spec.head.clone());
        runtime.managed_resume_tree = resume_tree;
        let managed_continue_active = resume
            && child
                .resumed()
                .is_some_and(|r| !r.ends_at_terminal_boundary());
        runtime.set_session(child);
        if managed_continue_active {
            // Freshly authorized managed resume of an unfinished paused child
            // (after identity, contract, attempt-limit, and worktree checks)
            // explicitly continues the active durable request.
            runtime.set_resume_mode(crate::runtime::ResumeMode::ContinueActiveRequest);
        }
        if !runtime.journal.is_durable() || runtime.startup_error.is_some() {
            return Err(reconcile("managed Runtime startup failed"));
        }
        runtime.contract_hash = spec.contract_hash.clone();
        runtime.journal(
            KIND_ENGINE,
            json!({"event":"managed_admitted","identity":identity}),
            0,
            0,
            0.0,
        );
        if !runtime.journal.is_durable() {
            return Err(reconcile("managed admission journal failed"));
        }
        // The only grant comes from this fresh host admission. Neither replay nor digest restores it.
        runtime.authorize_verification(contract.verification.as_ref().unwrap())?;
        let receipt = runtime.run(contract, provider, cancel);
        let mut child = runtime
            .session
            .take()
            .ok_or("missing managed execution session")?;
        if let Some(error) = &runtime.session_write_error {
            return Err(reconcile(error));
        }
        if !receipt.journal_durable || !runtime.journal.is_durable() {
            return Err(reconcile("journal barrier failed"));
        }
        let plan_digest = digest_value(&json!(contract.verification.as_ref().unwrap()));
        let local_evidence_clean = !runtime.cleanup_unknown
            && !runtime.cleanup_failed
            && !runtime.classification_unresolved
            && !runtime.session_anchor_unavailable
            && runtime.pending_issued.is_empty()
            && runtime.managed_setup_complete
            && next_pending_tool_call_id(&runtime.messages).is_none()
            && child.managed.baseline.is_some();
        let observed_head = head(&runtime.cfg.worktree)
            .ok()
            .map(|h| h.trim().to_string())
            .filter(|h| tree_id(h));
        let session_clean =
            local_evidence_clean && observed_head.as_deref() == Some(spec.head.as_str());
        let conflict = (!session_clean).then(|| SettlementConflict {
            code: if !local_evidence_clean {
                ConflictCode::SettlementEvidenceIncomplete
            } else if observed_head.is_none() {
                ConflictCode::HeadUnavailable
            } else {
                ConflictCode::HeadChanged
            },
            expected_head: spec.head.clone(),
            observed_head,
        });
        let (outcome, resume_tree) = if receipt.verdict == Verdict::Complete && session_clean {
            (Outcome::Succeeded, None)
        } else if !session_clean {
            (Outcome::Blocked, None)
        } else if cancel.is_cancelled() && runtime.managed_setup_complete {
            let tree = runtime.snapshot_tree().map_err(reconcile)?;
            (Outcome::Paused, Some(tree))
        } else {
            (Outcome::Incomplete, None)
        };
        let receipt_bytes = serde_json::to_string(&receipt).map_err(reconcile)?;
        let secret_envs = runtime.secret_envs.clone();
        let resume_index = resume_tree
            .as_ref()
            .map(|_| index_digest(&runtime.cfg.worktree))
            .transpose()?;
        let mut record = ManagedRunSettled {
            identity: identity.clone(),
            receipt_sha256: sha256_hex(receipt_bytes.as_bytes()),
            receipt_bytes,
            journal_sha256: String::new(),
            outcome,
            candidate: (outcome == Outcome::Succeeded).then(|| runtime.candidate_tree.clone()),
            verifier_plan: matches!(outcome, Outcome::Succeeded | Outcome::Paused)
                .then_some(plan_digest),
            resume_tree,
            resume_index,
            session_clean,
            conflict,
            goal_progress: child.managed.goal_progress(),
        };
        runtime.journal(KIND_ENGINE, final_audit(&record), 0, 0, 0.0);
        if !runtime.journal.is_durable() {
            return Err(reconcile("final audit barrier failed"));
        }
        record.journal_sha256 = journal_digest(Path::new(&receipt.journal_path))?;
        record.validate(&identity).map_err(reconcile)?;
        drop(runtime);
        // No further Runtime, tool, verifier, journal, or workspace writes after this record.
        child
            .finish_managed_child(record, &secret_envs)
            .map_err(reconcile)?;
        let final_record = checked_final(manager, &child, &identity, &spec)?;
        project(manager, &identity, final_record, &secret_envs)?;
        if let Some(conflict) = &final_record.conflict {
            return Err(reconcile(conflict.code.diagnostic()));
        }
        Ok(receipt)
    }

    /// Reconcile bookkeeping only; no provider or verifier is reachable.
    pub fn reconcile_managed_task(manager: &mut SessionStore, id: &str) -> Result<Value, String> {
        Self::reconcile_managed_generation(manager, id, None)
    }

    /// Permanently retire this exact generation, only with host evidence that
    /// no dispatch occurred or the blocked result had a known local settlement.
    pub fn retire_managed_task(
        manager: &mut SessionStore,
        id: &str,
        run_id: &str,
    ) -> Result<Value, String> {
        Self::reconcile_managed_generation(manager, id, Some(run_id))
    }

    fn reconcile_managed_generation(
        manager: &mut SessionStore,
        id: &str,
        retire: Option<&str>,
    ) -> Result<Value, String> {
        let _lane = manager.acquire_managed_lane().map_err(reconcile)?;
        let (identity, projected) = manager
            .tasks
            .attempt(id)
            .ok_or("task has no admitted attempt")?;
        let (identity, projected) = (identity.clone(), projected.cloned());
        if retire.is_some_and(|run_id| run_id != identity.run_id) {
            return Err(reconcile("retirement requires the exact admitted run ID"));
        }
        if manager.tasks.is_retired(id) {
            return managed_board(manager, id);
        }
        let spec = manager
            .tasks
            .binding(id)
            .ok_or_else(|| reconcile("missing task spec"))?
            .clone();
        let child = match manager.open_managed_child(&identity.execution_session_id) {
            Ok(child) => child,
            Err(crate::session::SessionError::NotFound(_))
                if projected.is_none() && retire.is_none() =>
            {
                return Ok(interrupted(&identity))
            }
            Err(e) => return Err(reconcile(e)),
        };
        if child.managed_recovery_pending() {
            return Err(reconcile("child has unfinished log recovery"));
        }
        if child.managed.final_record.is_none() && projected.is_none() {
            if retire.is_none() {
                let mut state = interrupted(&identity);
                if child
                    .managed
                    .active
                    .as_ref()
                    .is_some_and(|a| a.matches(&identity))
                {
                    if let Some(progress) = child.managed.goal_progress() {
                        state["goal_progress"] = json!(progress);
                    }
                }
                return Ok(state);
            }
            let worktree = Path::new(manager.workspace_root());
            let run_dir = managed_run_dir(manager, &identity)?;
            let absent = matches!(std::fs::symlink_metadata(run_dir), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
            // Allocation precedes Runtime construction. A missing final record
            // alone, even on a clean checkout, does NOT meet this gate.
            if identity.attempt != 1
                || !child.has_only_managed_admission(&identity)
                || !absent
                || !identity.matches_spec(&spec)
                || head(worktree)?.trim() != spec.head
            {
                return Err(reconcile(
                    "cannot prove interruption occurred before dispatch",
                ));
            }
            require_clean_checkout(worktree)?;
            manager
                .commit_managed_event(
                    ManagedEvent::Retire {
                        identity,
                        evidence: RetirementEvidence::BeforeDispatch,
                    },
                    &[],
                )
                .map_err(reconcile)?;
            return managed_board(manager, id);
        }
        let record = checked_final(manager, &child, &identity, &spec)?;
        let reference = digest_value(&json!(record));
        if let Some(prior) = projected {
            if prior != (record.outcome, reference.clone()) {
                return Err(reconcile("parent projection disagrees with child"));
            }
        } else {
            project(manager, &identity, record, &[])?;
        }
        if retire.is_some() {
            let evidence = if child.resumed().is_some_and(|s| s.has_settlement_unknown()) {
                return Err(reconcile("unknown child settlement blocks retirement"));
            } else if spec.goal_policy.is_some() && record.outcome == Outcome::Paused {
                RetirementEvidence::GoalPaused {
                    outcome_ref: reference,
                }
            } else if record
                .conflict
                .as_ref()
                .is_some_and(|c| c.code == ConflictCode::HeadChanged)
            {
                RetirementEvidence::HeadConflict {
                    outcome_ref: reference,
                }
            } else {
                return Err(reconcile(
                    "child does not prove a retireable HEAD-only conflict or goal pause",
                ));
            };
            manager
                .commit_managed_event(ManagedEvent::Retire { identity, evidence }, &[])
                .map_err(reconcile)?;
            return managed_board(manager, id);
        }
        let mut board = managed_board(manager, id)?;
        if let Some(progress) = record.goal_progress {
            board["goal_progress"] = json!(progress);
        }
        if let Some(conflict) = &record.conflict {
            board["conflict"] = json!(conflict);
        }
        Ok(board)
    }

    pub(crate) fn is_managed_goal(&self) -> bool {
        self.managed_attempt
            .as_ref()
            .is_some_and(|a| a.goal_limits.is_some())
    }

    pub(super) fn goal_batch_refusal(
        &self,
        contract: &TaskContract,
        calls: &[crate::types::ToolCall],
    ) -> Option<&'static str> {
        let limits = self.managed_attempt.as_ref().and_then(|a| a.goal_limits)?;
        if self.output_unknown || self.output_tokens > contract.max_budget.max_output_tokens {
            return Some("output_usage_unavailable");
        }
        if calls.iter().any(|call| call.name == "run_command") {
            return Some("model_command_not_admitted");
        }
        if !self
            .session
            .as_ref()
            .and_then(|s| s.managed.goal_progress())
            .is_some_and(|p| {
                calls.len()
                    <= usize::from(
                        limits
                            .max_tool_dispatches
                            .saturating_sub(p.tool_dispatches_used),
                    )
            })
        {
            return Some("tool_dispatch_limit");
        }
        None
    }

    /// Authorize one same-attempt continuation at a settled Runtime decision
    /// point. This records intent before another completion can be requested.
    pub(super) fn continue_goal(
        &mut self,
        contract: &TaskContract,
        cancel: &CancellationToken,
        reason: GoalGap,
    ) -> bool {
        let Some(identity) = self.managed_attempt.as_ref() else {
            return false;
        };
        let Some(limits) = identity.goal_limits else {
            return false;
        };
        let attempt = identity.attempt;
        let gap = digest_value(&json!([
            reason,
            self.candidate_tree,
            self.unreviewed_edit_paths
        ]));
        let Some(child) = self.session.as_ref() else {
            return false;
        };
        let Some(progress) = child.managed.goal_progress() else {
            return false;
        };
        let stop = if cancel.is_cancelled()
            || !self.execution_allowed()
            || !self.journal.is_durable()
            || self.session_write_error.is_some()
            || self.cleanup_unknown
            || self.cleanup_failed
            || self.session_anchor_unavailable
            || self.classification_unresolved
            || !self.managed_setup_complete
            || child.managed_recovery_pending()
            || !self.pending_issued.is_empty()
            || next_pending_tool_call_id(&self.messages).is_some()
        {
            Some("unsafe_to_continue")
        } else if child.managed.has_goal_gap(&gap) {
            Some("no_progress")
        } else if progress.continuations_used >= limits.max_continuations {
            Some("continuation_limit")
        } else if progress.tool_dispatches_used >= limits.max_tool_dispatches
            || self.output_unknown
            || self.budget_exhausted(contract, cancel)
            || self.tool_budget_exhausted(contract, cancel)
            || self.in_final_verification_reserve(contract)
        {
            Some("budget_unavailable")
        } else if head(&self.cfg.worktree).as_deref().map(str::trim).ok()
            != self.managed_head.as_deref()
        {
            Some("head_binding_changed")
        } else {
            None
        };
        if let Some(stop) = stop {
            self.journal(
                KIND_ENGINE,
                json!({"event":"goal_continuation_refused","reason":stop}),
                0,
                0,
                0.0,
            );
            return false;
        }
        let ordinal = progress.continuations_used + 1;
        if let Err(e) = self
            .session
            .as_mut()
            .unwrap()
            .record_goal_continuation(attempt, ordinal, reason, gap)
        {
            self.record_session_write_error("goal_continuation", e.to_string());
            return false;
        }
        self.journal(KIND_ENGINE, json!({"event":"goal_continuation_committed","attempt":attempt,"ordinal":ordinal,"reason":reason}),0,0,0.0);
        if !self.journal.is_durable() {
            return false;
        }
        let instruction = match reason {
            GoalGap::ReviewRequired => "Review the current candidate with git_diff/read_file before submitting again.",
            GoalGap::InconclusiveVerification => "The verifier found no discriminating improvement. Continue only with the bound objective and criteria; do not claim certification.",
        };
        self.append_host_instruction(format!(
            "[HOST goal continuation {ordinal}/{}] {instruction}",
            limits.max_continuations
        ));
        self.sync_session_messages(None).is_ok()
    }

    pub(super) fn capture_managed_baseline(
        &mut self,
        plan: &crate::types::VerificationPlan,
        initial_tree: &str,
        original_candidate: &str,
    ) -> Result<(), String> {
        let Some(identity) = self.managed_attempt.clone() else {
            return Ok(());
        };
        if self.classification_unresolved
            || self.candidate_tree != original_candidate
            || self.current_tree != initial_tree
        {
            return Err(reconcile("baseline changed its starting worktree"));
        }
        let observations = self
            .verifier
            .baseline_observations(plan)
            .ok_or_else(|| reconcile("baseline did not settle normally"))?;
        self.session
            .as_mut()
            .unwrap()
            .record_managed_baseline(
                ManagedBaseline {
                    identity,
                    anchor_tree: initial_tree.into(),
                    candidate: original_candidate.into(),
                    verifier_plan: digest_value(&json!(plan)),
                    observations,
                },
                &self.secret_envs,
            )
            .map_err(|e| self.record_session_write_error("managed_baseline", e.to_string()))
    }

    pub(super) fn managed_task_status(
        &mut self,
        call: &crate::types::ToolCall,
        cancel: &CancellationToken,
    ) -> crate::tools::ToolResult {
        let identity = self
            .managed_attempt
            .as_ref()
            .expect("managed task admission");
        let ok = call.args.as_object().is_some_and(|v| {
            v.is_empty()
                || (v.len() == 1 && v.get("id").and_then(Value::as_str) == Some(&identity.task_id))
        });
        let mut output = if ok {
            let mut state = json!({"task_id":identity.task_id, "spec_rev":identity.spec_rev,
                "attempt":identity.attempt, "phase":"running"});
            if let Some(limits) = identity.goal_limits {
                state["limits"] = json!(limits);
                state["progress"] = json!(self
                    .session
                    .as_ref()
                    .and_then(|s| s.managed.goal_progress()));
            }
            state.to_string()
        } else {
            format!("{} can only read the current managed task", call.name)
        };
        let reply = if ok {
            crate::task_plan::reply(&call.id, &output)
        } else {
            json!({"role":"tool","tool_call_id":call.id,"content":format!("[UNTRUSTED tool result {}] error {output}",call.id)})
        };
        let sync = if history_has_pending_tool_call(&self.messages, &call.id) {
            self.push_message_with_origin(reply, crate::session::MessageOrigin::Tool);
            self.sync_session_messages(None)
        } else {
            self.record_tool_call_completed(call)
        };
        let durable = sync.is_ok();
        if let Err(e) = sync {
            cancel.cancel();
            output = e;
        }
        crate::tools::ToolResult {
            ok: ok && durable,
            output,
            policy: "TASK_STATUS".into(),
            truncated: false,
            coverage_complete: false,
            read_window: None,
            tool_wall_seconds: 0.0,
            command_status: None,
        }
    }

    pub(super) fn restore_managed_baseline(
        &mut self,
        plan: &crate::types::VerificationPlan,
        live_tree: &str,
    ) -> Result<(), String> {
        if self.managed_resume_tree.as_deref() != Some(live_tree)
            || self.cleanup_unknown
            || self.session_anchor_unavailable
        {
            return Err(reconcile(
                "resume worktree drift, missing anchor or unknown settlement",
            ));
        }
        let baseline = self
            .session
            .as_ref()
            .and_then(|s| s.managed.baseline.as_ref())
            .ok_or_else(|| reconcile("missing original baseline"))?;
        if baseline.anchor_tree != self.initial_tree
            || baseline.verifier_plan != digest_value(&json!(plan))
            || !self.verifier.restore_baseline(plan, &baseline.observations)
        {
            return Err(reconcile("baseline or verifier plan binding mismatch"));
        }
        self.journal(
            KIND_VERIFIER,
            json!({"verdict":"BASELINE_REUSED","anchor":self.initial_tree}),
            0,
            0,
            0.0,
        );
        Ok(())
    }
}

fn managed_board(manager: &SessionStore, id: &str) -> Result<Value, String> {
    serde_json::to_value(manager.task_board(Some(id)).map_err(reconcile)?).map_err(reconcile)
}

fn interrupted(identity: &AttemptAdmitted) -> Value {
    json!({"schema":"vb-agent-task-recovery/1","phase":"interrupted","reason":"RECONCILE_REQUIRED",
        "evidence":"no_conclusive_child_final", "task_id":identity.task_id, "attempt":identity.attempt,
        "run_id":identity.run_id, "execution_authorized":false})
}

fn managed_run_dir(
    manager: &SessionStore,
    identity: &AttemptAdmitted,
) -> Result<std::path::PathBuf, String> {
    Ok(canonical_manager_dir(manager)?
        .join("runs")
        .join(&identity.run_id))
}

fn final_audit(record: &ManagedRunSettled) -> Value {
    let mut audit = json!({"event":"managed_final_evidence","identity":record.identity,"receipt_sha256":record.receipt_sha256,
        "candidate":record.candidate,"verifier_plan":record.verifier_plan,"outcome":record.outcome,
        "resume_tree":record.resume_tree,"resume_index":record.resume_index,"session_clean":record.session_clean});
    if let Some(conflict) = &record.conflict {
        audit["conflict"] = json!(conflict);
    }
    if let Some(progress) = record.goal_progress {
        audit["goal_progress"] = json!(progress);
    }
    audit
}

fn journal_digest(path: &Path) -> Result<String, String> {
    use std::io::Read;
    const CAP: u64 = 32 * 1024 * 1024;
    let file = std::fs::File::open(path).map_err(reconcile)?;
    let mut bytes = Vec::new();
    file.take(CAP + 1)
        .read_to_end(&mut bytes)
        .map_err(reconcile)?;
    if bytes.len() as u64 > CAP || bytes.is_empty() {
        return Err(reconcile("invalid journal length"));
    }
    Ok(sha256_hex(&bytes))
}

fn checked_final<'a>(
    manager: &SessionStore,
    child: &'a SessionStore,
    identity: &AttemptAdmitted,
    spec: &TaskSpec,
) -> Result<&'a ManagedRunSettled, String> {
    let record = child
        .managed
        .final_record
        .as_ref()
        .ok_or_else(|| reconcile("no conclusive child outcome"))?;
    let receipt = record.validate(identity).map_err(reconcile)?;
    if child.managed_recovery_pending()
        || !identity.matches_spec(spec)
        || record
            .conflict
            .as_ref()
            .is_some_and(|c| c.expected_head != spec.head)
        || child.resumed().is_some_and(|s| s.has_settlement_unknown())
            && record.outcome != Outcome::Blocked
        || record
            .verifier_plan
            .as_ref()
            .is_some_and(|hash| *hash != digest_value(&json!(spec.contract_ref.verification)))
    {
        return Err(reconcile(
            "child settlement or verifier provenance disagrees",
        ));
    }
    let path = managed_run_dir(manager, identity)?.join("journal.jsonl");
    if Path::new(&receipt.journal_path) != path || journal_digest(&path)? != record.journal_sha256 {
        return Err(reconcile("final journal does not match receipt"));
    }
    let entries = Journal::read_entries(&path).map_err(reconcile)?;
    if entries
        .iter()
        .filter(|e| {
            e.payload["event"] == "managed_admitted" && e.payload["identity"] == json!(identity)
        })
        .count()
        != 1
        || entries
            .last()
            .is_none_or(|e| e.payload != final_audit(record))
    {
        return Err(reconcile(
            "journal lacks matching managed admission and final evidence",
        ));
    }
    Ok(record)
}

fn project(
    manager: &mut SessionStore,
    identity: &AttemptAdmitted,
    record: &ManagedRunSettled,
    secret_envs: &[String],
) -> Result<(), String> {
    manager
        .commit_managed_event(
            ManagedEvent::Project {
                identity: identity.clone(),
                outcome: record.outcome,
                outcome_ref: digest_value(&json!(record)),
            },
            secret_envs,
        )
        .map_err(reconcile)
}

fn canonical_manager_dir(manager: &SessionStore) -> Result<std::path::PathBuf, String> {
    let dir = manager
        .jsonl_path()
        .parent()
        .ok_or("missing manager session directory")?;
    crate::session::canonical_workspace_root(dir)
        .map(Into::into)
        .map_err(reconcile)
}
