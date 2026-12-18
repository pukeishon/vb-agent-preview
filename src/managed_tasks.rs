//! Task metadata and its pure replay reducer. No launch, grant, or receipt types.
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::managed_evidence::{
    AttemptAdmitted, ManagedEvent, Outcome, RetirementEvidence, TaskSpec,
};
use crate::session::TornTailRepair;

const MAX_TASKS: usize = 128;
const MAX_DEPENDENCIES: usize = 16;
const MAX_CHANGES: usize = 4096;

/// Operator-supplied labels, not authenticated identities or a worker lease.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handoff {
    pub agent: Option<String>,
    pub assignee: Option<String>,
    pub claim: Option<String>,
    pub provenance: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum TaskChange {
    Create {
        id: String,
        objective: String,
        handoff: Handoff,
    },
    Link {
        id: String,
        dependency: String,
    },
    Unlink {
        id: String,
        dependency: String,
    },
    Ready {
        id: String,
    },
    Cancel {
        id: String,
    },
}

impl TaskChange {
    pub fn id(&self) -> &str {
        match self {
            Self::Create { id, .. }
            | Self::Link { id, .. }
            | Self::Unlink { id, .. }
            | Self::Ready { id }
            | Self::Cancel { id } => id,
        }
    }
}

#[derive(Clone, Debug)]
struct Task {
    objective: String,
    handoff: Handoff,
    dependencies: BTreeSet<String>,
    revision: u64,
    readiness_requested: bool,
    cancelled: bool,
    spec: Option<TaskSpec>,
    attempt: Option<AttemptAdmitted>,
    outcome: Option<(Outcome, String)>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Draft,
    Blocked,
    Ready,
    Cancelled,
    Running,
    Succeeded,
    Incomplete,
    Paused,
}

#[derive(Serialize)]
struct TaskView<'a> {
    id: &'a str,
    revision: u64,
    objective: &'a str,
    handoff: &'a Handoff,
    dependencies: &'a BTreeSet<String>,
    state: State,
    blocked_by: Option<BTreeSet<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    spec_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempt: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    outcome_ref: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    goal: Option<GoalView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

#[derive(Serialize)]
pub struct TaskBoard<'a> {
    schema: &'static str,
    manager_id: &'a str,
    workspace_root: &'a str,
    execution_authorized: bool,
    tasks: Vec<TaskView<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repair: Option<TornTailRepair>,
}

#[derive(Serialize)]
struct GoalView<'a> {
    policy: &'a crate::managed_evidence::GoalPolicy,
    attempts_reserved: u64,
    per_attempt_budget: &'a crate::types::Budget,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TaskLedger {
    tasks: BTreeMap<String, Task>,
    changes: usize,
    run_ids: BTreeSet<String>,
}

fn identity(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn text(s: &str, max: usize) -> bool {
    !s.trim().is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

impl TaskLedger {
    pub(crate) fn apply(&mut self, change: &TaskChange) -> Result<(), &'static str> {
        if self.changes == MAX_CHANGES {
            return Err("task change limit reached");
        }
        let id = change.id();
        if !identity(id) {
            return Err("invalid task ID");
        }
        match change {
            TaskChange::Create {
                objective, handoff, ..
            } => {
                if self.tasks.contains_key(id) {
                    return Err("duplicate task ID");
                }
                if self.tasks.len() == MAX_TASKS {
                    return Err("task manager is full");
                }
                if !text(objective, 2048)
                    || handoff.agent.as_deref().is_some_and(|x| !identity(x))
                    || handoff.assignee.as_deref().is_some_and(|x| !identity(x))
                    || handoff.claim.as_deref().is_some_and(|x| !text(x, 1024))
                    || handoff
                        .provenance
                        .as_deref()
                        .is_some_and(|x| !text(x, 1024))
                {
                    return Err("invalid task objective or handoff metadata");
                }
                self.tasks.insert(
                    id.to_owned(),
                    Task {
                        objective: objective.clone(),
                        handoff: handoff.clone(),
                        dependencies: BTreeSet::new(),
                        revision: 1,
                        readiness_requested: false,
                        cancelled: false,
                        spec: None,
                        attempt: None,
                        outcome: None,
                    },
                );
            }
            _ => self.update(id, change)?,
        }
        self.changes += 1;
        Ok(())
    }

    fn update(&mut self, id: &str, change: &TaskChange) -> Result<(), &'static str> {
        let task = self.tasks.get(id).ok_or("unknown task ID")?;
        if task.cancelled {
            return Err("task is cancelled");
        }
        if task.attempt.is_some() {
            return Err("an admitted task cannot be edited");
        }
        if let TaskChange::Link { dependency, .. } = change {
            if !self.tasks.contains_key(dependency) {
                return Err("unknown dependency");
            }
            if task.dependencies.contains(dependency) {
                return Err("duplicate dependency");
            }
            if task.dependencies.len() == MAX_DEPENDENCIES {
                return Err("task dependency limit reached");
            }
            if self.reaches(dependency, id) {
                return Err("dependency cycle");
            }
        }
        let task = self.tasks.get_mut(id).expect("validated task ID");
        match change {
            TaskChange::Link { dependency, .. } => {
                task.dependencies.insert(dependency.clone());
            }
            TaskChange::Unlink { dependency, .. } => {
                if !task.dependencies.remove(dependency) {
                    return Err("dependency does not exist");
                }
            }
            TaskChange::Ready { .. } => {
                if task.readiness_requested {
                    return Err("readiness already requested");
                }
                task.readiness_requested = true;
            }
            TaskChange::Cancel { .. } => task.cancelled = true,
            TaskChange::Create { .. } => unreachable!("create handled by apply"),
        }
        task.revision += 1;
        Ok(())
    }

    /// Cycle validation only. Returns neither a schedule nor a dispatch order.
    fn reaches(&self, from: &str, target: &str) -> bool {
        let mut seen = BTreeSet::new();
        let mut remaining = vec![from];
        while let Some(id) = remaining.pop() {
            if id == target {
                return true;
            }
            if seen.insert(id) {
                remaining.extend(self.tasks[id].dependencies.iter().map(String::as_str));
            }
        }
        false
    }

    fn blocked_by(&self, task: &Task) -> BTreeSet<String> {
        task.dependencies
            .iter()
            .filter(|id| !matches!(self.tasks[*id].outcome, Some((Outcome::Succeeded, _))))
            .cloned()
            .collect()
    }

    pub(crate) fn binding(&self, id: &str) -> Option<&TaskSpec> {
        self.tasks.get(id)?.spec.as_ref()
    }

    pub(crate) fn attempt(
        &self,
        id: &str,
    ) -> Option<(&AttemptAdmitted, Option<&(Outcome, String)>)> {
        let task = self.tasks.get(id)?;
        Some((task.attempt.as_ref()?, task.outcome.as_ref()))
    }

    pub(crate) fn next_revision(&self, id: &str) -> Result<u64, &'static str> {
        self.tasks
            .get(id)
            .map(|task| task.revision + 1)
            .ok_or("unknown task ID")
    }

    pub(crate) fn dependencies(&self, id: &str) -> Option<&BTreeSet<String>> {
        Some(&self.tasks.get(id)?.dependencies)
    }

    pub(crate) fn is_retired(&self, id: &str) -> bool {
        self.tasks
            .get(id)
            .is_some_and(|t| t.cancelled && t.attempt.is_some())
    }

    pub(crate) fn apply_managed(
        &mut self,
        manager: &str,
        change: &ManagedEvent,
    ) -> Result<(), &'static str> {
        let id = match change {
            ManagedEvent::Bind { spec } => &spec.task_id,
            ManagedEvent::Admit { identity }
            | ManagedEvent::Project { identity, .. }
            | ManagedEvent::Retire { identity, .. } => &identity.task_id,
        };
        // These bounded, one-per-admission transitions cannot be starved by the cap.
        let closes_attempt = matches!(
            change,
            ManagedEvent::Project { .. } | ManagedEvent::Retire { .. }
        );
        if self.changes >= MAX_CHANGES && !closes_attempt {
            return Err("task change limit reached");
        }
        let task = self.tasks.get(id).ok_or("unknown task ID")?;
        if task.cancelled {
            return Err("task is cancelled");
        }
        match change {
            ManagedEvent::Bind { spec } => {
                if task.attempt.is_some()
                    || spec.revision != task.revision + 1
                    || !spec.validate()
                    || self.tasks.values().any(|t| {
                        t.spec
                            .as_ref()
                            .is_some_and(|s| s.execution_session_id == spec.execution_session_id)
                    })
                {
                    return Err("invalid binding revision, contract, or execution session");
                }
                let task = self.tasks.get_mut(id).unwrap();
                task.revision = spec.revision;
                task.spec = Some(spec.clone());
            }
            ManagedEvent::Admit { identity } => {
                let spec = task.spec.as_ref().ok_or("task has no bound contract")?;
                let next = match (&task.attempt, &task.outcome) {
                    (None, None) => 1,
                    (Some(prior), Some((Outcome::Paused, _))) => {
                        prior.attempt.checked_add(1).ok_or("attempt overflow")?
                    }
                    _ => {
                        return Err(
                            "RECONCILE_REQUIRED: active or terminal attempt cannot be admitted",
                        )
                    }
                };
                if identity.manager_id != manager
                    || !identity.matches_spec(spec)
                    || task.revision != spec.revision
                    || identity.attempt != next
                    || identity.attempt
                        > identity
                            .goal_limits
                            .map_or(2, |g| u64::from(g.max_attempts))
                    || !task.readiness_requested
                    || !self.blocked_by(task).is_empty()
                    || self.run_ids.contains(&identity.run_id)
                    || self.tasks.iter().any(|(other, t)| {
                        other != id
                            && !t.cancelled
                            && t.attempt.is_some()
                            && matches!(
                                t.outcome,
                                None | Some((Outcome::Blocked | Outcome::Paused, _))
                            )
                    })
                {
                    return Err(
                        "RECONCILE_REQUIRED: task not ready or admission binding/lane mismatch",
                    );
                }
                let task = self.tasks.get_mut(id).unwrap();
                task.attempt = Some(identity.clone());
                task.outcome = None;
                self.run_ids.insert(identity.run_id.clone());
            }
            ManagedEvent::Project {
                identity,
                outcome,
                outcome_ref,
            } => {
                if !task.attempt.as_ref().is_some_and(|a| a.matches(identity))
                    || task.outcome.is_some()
                    || outcome_ref.len() != 64
                    || !crate::managed_evidence::tree_id(outcome_ref)
                {
                    return Err("RECONCILE_REQUIRED: duplicate or mismatched outcome projection");
                }
                self.tasks.get_mut(id).unwrap().outcome = Some((*outcome, outcome_ref.clone()));
            }
            ManagedEvent::Retire { identity, evidence } => {
                let matches_evidence = match (evidence, &task.outcome) {
                    (RetirementEvidence::BeforeDispatch, None) => identity.attempt == 1,
                    (
                        RetirementEvidence::HeadConflict { outcome_ref },
                        Some((Outcome::Blocked, reference)),
                    ) => outcome_ref == reference,
                    (
                        RetirementEvidence::GoalPaused { outcome_ref },
                        Some((Outcome::Paused, reference)),
                    ) => identity.goal_limits.is_some() && outcome_ref == reference,
                    _ => false,
                };
                if !matches_evidence || !task.attempt.as_ref().is_some_and(|a| a.matches(identity))
                {
                    return Err(
                        "RECONCILE_REQUIRED: retirement does not match the admitted generation",
                    );
                }
                // Retire permanently. Keep the attempt and any child projection.
                self.tasks.get_mut(id).unwrap().cancelled = true;
            }
        }
        if !closes_attempt {
            self.changes += 1;
        }
        Ok(())
    }

    pub(crate) fn view<'a>(
        &'a self,
        manager_id: &'a str,
        workspace: &'a str,
        filter: Option<&str>,
    ) -> Result<TaskBoard<'a>, &'static str> {
        if filter.is_some_and(|id| !self.tasks.contains_key(id)) {
            return Err("unknown task ID");
        }
        let tasks = self
            .tasks
            .iter()
            .filter(|(id, _)| filter.is_none_or(|wanted| wanted == id.as_str()))
            .map(|(id, task)| {
                // Only certified settlement satisfies a prerequisite, never a claim or cancellation.
                let blocked = self.blocked_by(task);
                let state = if task.cancelled {
                    State::Cancelled
                } else if let Some((outcome, _)) = &task.outcome {
                    match outcome {
                        Outcome::Succeeded => State::Succeeded,
                        Outcome::Incomplete => State::Incomplete,
                        Outcome::Paused => State::Paused,
                        Outcome::Blocked => State::Blocked,
                    }
                } else if task.attempt.is_some() {
                    State::Running
                } else if !task.readiness_requested {
                    State::Draft
                } else if blocked.is_empty() {
                    State::Ready
                } else {
                    State::Blocked
                };
                TaskView {
                    id,
                    revision: task.revision,
                    objective: &task.objective,
                    handoff: &task.handoff,
                    dependencies: &task.dependencies,
                    state,
                    blocked_by: matches!(state, State::Blocked).then_some(blocked),
                    spec_digest: task.spec.as_ref().map(TaskSpec::digest),
                    attempt: task.attempt.as_ref().map(|a| a.attempt),
                    run_id: task.attempt.as_ref().map(|a| a.run_id.as_str()),
                    outcome_ref: task.outcome.as_ref().map(|(_, r)| r.as_str()),
                    goal: task.spec.as_ref().and_then(|spec| {
                        Some(GoalView {
                            policy: spec.goal_policy.as_ref()?,
                            attempts_reserved: task.attempt.as_ref().map_or(0, |a| a.attempt),
                            per_attempt_budget: &spec.contract_ref.max_budget,
                        })
                    }),
                    reason: if task.cancelled && task.attempt.is_some() {
                        Some("retired")
                    } else {
                        task.outcome
                            .as_ref()
                            .and_then(|(outcome, _)| match outcome {
                                Outcome::Blocked => Some("RECONCILE_REQUIRED"),
                                Outcome::Paused => Some("cooperative_cancellation"),
                                Outcome::Incomplete => Some("uncertified_runtime_exit"),
                                Outcome::Succeeded => None,
                            })
                    },
                }
            })
            .collect();
        Ok(TaskBoard {
            schema: "vb-agent-task-manager/1",
            manager_id,
            workspace_root: workspace,
            execution_authorized: false,
            tasks,
            repair: None,
        })
    }
}
