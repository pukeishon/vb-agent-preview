//! Deterministic external verifier (spec §4 / §4a): baseline + transition check.

use std::collections::HashMap;
use std::time::Duration;

use crate::policy::PolicyDecision;
use crate::process::{run_argv, ExecutionOutcome};
use crate::tools::ToolExecutor;
use crate::types::{CancellationToken, VerificationPlan, VerificationStep};

#[derive(Debug, Clone)]
pub struct VerifierResult {
    pub passed: bool,
    pub verdict: String,
    pub failing_steps: Vec<String>,
    pub improved: bool,
    pub inconclusive: bool,
    /// Every plan step was captured at baseline, executed normally, and its
    /// expectation was already satisfied there. When true, a green candidate
    /// can never produce "discriminating improvement" evidence: the baseline
    /// itself was green, so that requirement is unsatisfiable by construction.
    pub baseline_green: bool,
    pub diagnostics: String,
    pub step_exits: HashMap<String, i32>,
}

pub struct Verifier {
    baseline: HashMap<String, i32>,
    baseline_normal: HashMap<String, bool>,
    baseline_expect_satisfied: HashMap<String, bool>,
    pub baseline_captured: bool,
    cumulative_seconds: f64,
}

impl Verifier {
    pub(crate) fn baseline_observations(
        &self,
        plan: &VerificationPlan,
    ) -> Option<std::collections::BTreeMap<String, crate::managed_evidence::BaselineObservation>>
    {
        if !self.baseline_captured {
            return None;
        }
        plan.baseline_capture
            .iter()
            .map(|id| {
                let exit = *self.baseline.get(id)?;
                let normal = *self.baseline_normal.get(id)?;
                let expected = *self.baseline_expect_satisfied.get(id)?;
                normal.then(|| {
                    (
                        id.clone(),
                        crate::managed_evidence::BaselineObservation {
                            exit,
                            normal,
                            expected,
                        },
                    )
                })
            })
            .collect()
    }

    pub(crate) fn restore_baseline(
        &mut self,
        plan: &VerificationPlan,
        observations: &std::collections::BTreeMap<
            String,
            crate::managed_evidence::BaselineObservation,
        >,
    ) -> bool {
        if plan.baseline_capture.len() != observations.len()
            || !plan.baseline_capture.iter().all(|id| {
                observations.get(id).is_some_and(|o| {
                    o.normal
                        && plan
                            .steps
                            .iter()
                            .any(|s| s.id == *id && expect_met(o.exit, &s.expect) == o.expected)
                })
            })
        {
            return false;
        }
        self.baseline = observations
            .iter()
            .map(|(id, o)| (id.clone(), o.exit))
            .collect();
        self.baseline_normal = observations
            .iter()
            .map(|(id, o)| (id.clone(), o.normal))
            .collect();
        self.baseline_expect_satisfied = observations
            .iter()
            .map(|(id, o)| (id.clone(), o.expected))
            .collect();
        self.baseline_captured = true;
        true
    }

    pub fn new() -> Self {
        Self {
            baseline: HashMap::new(),
            baseline_normal: HashMap::new(),
            baseline_expect_satisfied: HashMap::new(),
            baseline_captured: false,
            cumulative_seconds: 0.0,
        }
    }

    /// Capture pre-edit baseline exit codes for the requested steps.
    pub fn capture_baseline(
        &mut self,
        plan: &VerificationPlan,
        exec: &ToolExecutor,
        cancel: &CancellationToken,
    ) -> VerifierResult {
        self.capture_baseline_with_remaining(plan, exec, cancel, None)
    }

    /// Cumulative-deadline version: `remaining_seconds` is the wall time
    /// left at call time; each step deducts cumulatively so later steps
    /// see less, never a reset per-command allowance.
    pub fn capture_baseline_with_remaining(
        &mut self,
        plan: &VerificationPlan,
        exec: &ToolExecutor,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
    ) -> VerifierResult {
        let mut exits = HashMap::new();
        let mut normals = HashMap::new();
        let mut expect_satisfied = HashMap::new();
        let mut diag = String::new();
        let mut used = 0.0f64;
        for id in &plan.baseline_capture {
            match plan.steps.iter().find(|s| &s.id == id) {
                Some(step) => {
                    if cancel.is_cancelled() {
                        exits.insert(id.clone(), -1);
                        normals.insert(id.clone(), false);
                        expect_satisfied.insert(id.clone(), false);
                        diag.push_str(&format!(
                            "baseline {}: exit=-1 CANCELLED remaining-wall-exhausted\n",
                            step.id
                        ));
                        continue;
                    }
                    let remaining = remaining_seconds.map(|r| (r - used).max(0.0));
                    if matches!(remaining, Some(r) if r <= 0.0) {
                        exits.insert(id.clone(), -1);
                        normals.insert(id.clone(), false);
                        expect_satisfied.insert(id.clone(), false);
                        diag.push_str(&format!(
                            "baseline {}: exit=-1 DEADLINE_EXCEEDED remaining-wall-exhausted\n",
                            step.id
                        ));
                        continue;
                    }
                    let t0 = std::time::Instant::now();
                    let remaining = remaining_seconds.map(|r| (r - used).max(0.0));
                    let (code, note, normal) = run_step(step, exec, cancel, remaining);
                    used += t0.elapsed().as_secs_f64();
                    self.cumulative_seconds += t0.elapsed().as_secs_f64();
                    exits.insert(id.clone(), code);
                    normals.insert(id.clone(), normal);
                    expect_satisfied
                        .insert(id.clone(), normal && expect_met(code, &step.expect));
                    diag.push_str(&format!("baseline {}: exit={} {}\n", step.id, code, note));
                    if note.starts_with("OUTCOME=SETTLEMENT_UNKNOWN ") {
                        return unsettled(&step.id);
                    }
                }
                None => diag.push_str(&format!("baseline {}: step id not found\n", id)),
            }
        }
        self.baseline = exits;
        self.baseline_normal = normals;
        self.baseline_expect_satisfied = expect_satisfied;
        self.baseline_captured = true;
        VerifierResult {
            passed: true,
            verdict: "BASELINE".into(),
            failing_steps: vec![],
            improved: false,
            inconclusive: false,
            baseline_green: false,
            diagnostics: diag,
            step_exits: self.baseline.clone(),
        }
    }

    /// Run all plan steps and judge against baseline.
    pub fn run_all(
        &mut self,
        plan: &VerificationPlan,
        exec: &ToolExecutor,
        cancel: &CancellationToken,
    ) -> VerifierResult {
        self.run_all_with_remaining(plan, exec, cancel, None)
    }

    /// Cumulative-deadline version of `run_all`: `remaining_seconds` is the
    /// wall time left at call time, deducted cumulatively per step.
    pub fn run_all_with_remaining(
        &mut self,
        plan: &VerificationPlan,
        exec: &ToolExecutor,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
    ) -> VerifierResult {
        if plan.steps.is_empty() {
            return VerifierResult {
                passed: false,
                verdict: "EMPTY_PLAN".into(),
                failing_steps: vec![],
                improved: false,
                inconclusive: false,
                baseline_green: false,
                diagnostics: "verification plan has no steps; no verification was executed".into(),
                step_exits: HashMap::new(),
            };
        }
        let mut exits = HashMap::new();
        let mut failing: Vec<String> = Vec::new();
        let mut diag = String::new();
        let mut any_discriminating_improved = false;
        let mut regression = false;
        let mut used = 0.0f64;
        for step in &plan.steps {
            let code = if cancel.is_cancelled() {
                -1
            } else if matches!(remaining_seconds.map(|r| (r - used).max(0.0)), Some(r) if r <= 0.0) {
                -1
            } else { -999 };
            let (code, note, normal) = if code == -999 {
                let remaining = remaining_seconds.map(|r| (r - used).max(0.0));
                let t0 = std::time::Instant::now();
                let (c, n, norm) = run_step(step, exec, cancel, remaining);
                used += t0.elapsed().as_secs_f64();
                self.cumulative_seconds += t0.elapsed().as_secs_f64();
                (c, n, norm)
            } else if cancel.is_cancelled() {
                (-1, "OUTCOME=CANCELLED remaining-wall-exhausted".to_string(), false)
            } else {
                (-1, "OUTCOME=DEADLINE_EXCEEDED remaining-wall-exhausted".to_string(), false)
            };
            if note.starts_with("OUTCOME=SETTLEMENT_UNKNOWN ") {
                return unsettled(&step.id);
            }
            let base = self.baseline.get(&step.id).copied();
            let step_pass = normal && expect_met(code, &step.expect);
            let base_normal = self.baseline_normal.get(&step.id).copied().unwrap_or(false);
            let base_satisfied = self
                .baseline_expect_satisfied
                .get(&step.id)
                .copied()
                .unwrap_or(false);
            // Item 3: only a normally-executed now-failing step is a
            // demonstrated regression. Timeouts/cancels/spawn failures
            // (normal == false) are resource failures: still fail-closed
            // (passed == false) via FAIL below, but must not masquerade
            // as a code regression or hard-stop as one.
            if base_normal && base_satisfied && normal && !step_pass {
                regression = true;
            }
            if step.discriminating && base_normal && !base_satisfied && step_pass {
                any_discriminating_improved = true;
            }
            if !step_pass {
                failing.push(step.id.clone());
            }
            diag.push_str(&format!(
                "step {}: exit={} expected={} baseline={:?} {}\n",
                step.id, code, step.expect, base, note
            ));
            exits.insert(step.id.clone(), code);
        }
        let (passed, verdict) = if regression {
            (false, "REGRESSION")
        } else if !failing.is_empty() {
            (false, "FAIL")
        } else if plan.at_least_one_discriminating_improves && !any_discriminating_improved {
            (false, "NO_DISCRIMINATING_EVIDENCE")
        } else {
            (true, "PASS")
        };
        let inconclusive = verdict == "NO_DISCRIMINATING_EVIDENCE";
        // Baseline-green attestation: every step was captured, ran normally and
        // already satisfied its expectation before any edit. Only then is the
        // discriminating-improvement requirement impossible to satisfy.
        let baseline_green = !plan.steps.is_empty()
            && plan.steps.iter().all(|s| {
                self.baseline_normal.get(&s.id).copied().unwrap_or(false)
                    && self.baseline_expect_satisfied.get(&s.id).copied().unwrap_or(false)
            });
        VerifierResult {
            passed,
            verdict: verdict.into(),
            failing_steps: failing,
            improved: any_discriminating_improved,
            inconclusive,
            baseline_green,
            diagnostics: diag,
            step_exits: exits,
        }
    }
}

fn unsettled(step_id: &str) -> VerifierResult {
    VerifierResult {
        passed: false, verdict: "SETTLEMENT_UNKNOWN".into(), failing_steps: vec![step_id.into()],
        improved: false, inconclusive: false, baseline_green: false, diagnostics: "verification process did not settle".into(),
        step_exits: Default::default(),
    }
}

fn run_step(
    step: &VerificationStep,
    exec: &ToolExecutor,
    cancel: &CancellationToken,
    remaining_seconds: Option<f64>,
) -> (i32, String, bool) {
    match exec.policy.check(&step.command) {
        PolicyDecision::Denied(r) => (-1, format!("POLICY_DENIED: {}", r), false),
        PolicyDecision::Admitted(ac) => {
            if exec.policy.command_mode.is_some() && crate::policy::contains_credential(&serde_json::json!(step.command).to_string(), &exec.secret_envs) {
                return (-1, "POLICY_DENIED: credential literal in verifier command".into(), false);
            }
            if cancel.is_cancelled() {
                return (
                    -1,
                    "OUTCOME=CANCELLED remaining-wall-exhausted".to_string(),
                    false,
                );
            }
            let timeout: Duration = match remaining_seconds {
                Some(r) if r <= 0.0 => Duration::from_millis(0),
                Some(r) => {
                    let r_dur = Duration::from_millis((r * 1000.0) as u64);
                    let cap = ac.timeout();
                    if r_dur < cap { r_dur } else { cap }
                }
                None => ac.timeout(),
            };
            if timeout.is_zero() {
                return (
                    -1,
                    "OUTCOME=DEADLINE_EXCEEDED remaining-wall-exhausted".to_string(),
                    false,
                );
            }
            let env = exec.policy.build_env_without(std::env::vars().collect(), &exec.secret_envs);
            let out = run_argv(
                &step.command,
                &exec.worktree,
                &env,
                timeout,
                cancel,
                ac.max_bytes(),
            );
            let (outcome_name, normal) = match out.outcome {
                ExecutionOutcome::Normal => ("NORMAL", true),
                ExecutionOutcome::Cancelled => ("CANCELLED", false),
                ExecutionOutcome::TimedOut => ("TIMED_OUT", false),
                ExecutionOutcome::SpawnFailed => ("SPAWN_FAILED", false),
                ExecutionOutcome::Abnormal => ("ABNORMAL", false),
                ExecutionOutcome::EmptyArgv => ("EMPTY_ARGV", false),
                ExecutionOutcome::SettlementUnknown => ("SETTLEMENT_UNKNOWN", false),
            };
            (
                out.exit_code,
                format!(
                    "OUTCOME={} out_tail={} err_tail={}",
                    outcome_name,
                    safe_tail(&out.stdout, exec),
                    safe_tail(&out.stderr, exec)
                ),
                normal,
            )
        }
    }
}

fn expect_met(code: i32, expect: &str) -> bool {
    match expect {
        "exit_0" => code == 0,
        "exit_nonzero" => code != 0,
        _ => false,
    }
}

fn safe_tail(s: &str, exec: &ToolExecutor) -> String {
    if exec.policy.command_mode.is_some() && crate::policy::contains_credential(s, &exec.secret_envs) {
        return "[credential withheld]".into();
    }
    tail(s, 800)
}

fn tail(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        // Advance to the next char boundary so multi-byte output can
        // never panic the verifier (Sol consolidation).
        let mut start = s.len() - max;
        while start < s.len() && !s.is_char_boundary(start) {
            start += 1;
        }
        s[start..].to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifier output tails must never panic on UTF-8 boundaries
    /// (Sol consolidation): long Unicode output previously panicked
    /// during baseline/final verification when the slice landed inside
    /// a multi-byte character.
    #[test]
    fn tail_respects_utf8_boundaries() {
        let s = "é".repeat(1000); // 2000 bytes, 2-byte chars
        let t = tail(&s, 801); // naive byte slice would split a char
        assert!(t.len() <= 801);
        assert!(s.ends_with(&t), "tail must be a suffix of the output");
        assert!(t.chars().all(|c| c == 'é'));
        // ASCII behavior unchanged.
        assert_eq!(tail("hello world", 5), "world");
        assert_eq!(tail("hi", 800), "hi");
    }
}
