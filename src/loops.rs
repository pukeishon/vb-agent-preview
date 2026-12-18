//! Agent loop strategies (DeepSeek Harness `ctx.agentLoop` adaptation).
//!
//! A loop is a selectable driver over the shared [`crate::runtime::Runtime`].
//! Loops may only act through the runtime's services (provider, tools,
//! verifier, journal, budgets, cancellation); completion invariants live
//! in the runtime and cannot be bypassed. Adding a strategy means adding
//! one `AgentLoop` implementation and one `LoopKind` variant — the
//! only runtime wiring is the built-in/plugin registration match.

mod focus;

pub use focus::FocusLoop;

use crate::provider::ModelProvider;
use crate::runtime::{FailureAction, Runtime};
use crate::types::{CancellationToken, GeneralOutcome, Receipt, TaskContract};

/// Selectable loop strategies. `React` is the default built-in implementation;
/// `Focus` is the review-aware coding driver.
/// `Single` is the host-owned PC-6a strategy executing the same root-owned
/// ReAct path; `Plugin` loads an external subprocess plugin by id at run time.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum LoopKind {
    #[default]
    React,
    Focus,
    Single,
    Plugin(String),
}

impl LoopKind {
    pub fn name(&self) -> String {
        match self {
            LoopKind::React => "react".to_string(),
            LoopKind::Focus => "focus".to_string(),
            LoopKind::Single => "single".to_string(),
            LoopKind::Plugin(id) => format!("plugin:{}", id),
        }
    }

    pub fn parse(s: &str) -> Option<LoopKind> {
        if s == "react" {
            Some(LoopKind::React)
        } else if s == "focus" {
            Some(LoopKind::Focus)
        } else if s == "single" {
            Some(LoopKind::Single)
        } else if let Some(id) = s.strip_prefix("plugin:") {
            if id.is_empty() {
                None
            } else {
                Some(LoopKind::Plugin(id.to_string()))
            }
        } else {
            None
        }
    }
}

/// Loop return type (design v3 §5.4): intent confusion is a type error.
/// `Verified` is Execute-only; `General` is General-only.
pub enum LoopOutcome {
    Verified(Receipt),
    General(GeneralOutcome),
}

/// One agent-loop strategy: drives the runtime to a [`LoopOutcome`].
pub trait AgentLoop {
    fn run(
        &mut self,
        runtime: &mut Runtime,
        contract: &TaskContract,
        provider: &dyn ModelProvider,
        cancel: &CancellationToken,
    ) -> LoopOutcome;
}

/// Factory mirroring profile/bundle composition: config selects the loop.
/// Plugin loops need a plugin search dir, which is runtime configuration —
/// use [`create_loop_with`] (the runtime does); this legacy entry point
/// resolves plugin dirs from the environment only.
pub fn create_loop(kind: LoopKind) -> Box<dyn AgentLoop> {
    create_loop_with(kind, None, Vec::new())
}

/// As [`create_loop`], with an explicit plugin search directory and the env
/// var names the host treats as credentials (never forwarded to the plugin).
pub fn create_loop_with(
    kind: LoopKind,
    plugin_dir: Option<std::path::PathBuf>,
    secret_envs: Vec<String>,
) -> Box<dyn AgentLoop> {
    match kind {
        LoopKind::React => Box::new(ReactLoop),
        LoopKind::Focus => Box::new(FocusLoop),
        LoopKind::Single => Box::new(SingleLoop),
        LoopKind::Plugin(id) => Box::new(crate::plugin::PluginLoop::new(id, plugin_dir, secret_envs)),
    }
}

/// Host-owned `single` strategy (PC-6a): one root model owns the conversation
/// using the classic ReAct execution path over the shared Runtime.
pub struct SingleLoop;

impl AgentLoop for SingleLoop {
    fn run(
        &mut self,
        rt: &mut Runtime,
        contract: &TaskContract,
        provider: &dyn ModelProvider,
        cancel: &CancellationToken,
    ) -> LoopOutcome {
        ReactLoop.run(rt, contract, provider, cancel)
    }
}

/// Classic ReAct: complete -> execute tools -> repeat, with verifier-driven
/// completion, checkpoint restart, and post-edit review gates (all enforced
/// by the runtime). Behavior is byte-identical to the pre-refactor engine.
pub struct ReactLoop;

impl AgentLoop for ReactLoop {
    fn run(
        &mut self,
        rt: &mut Runtime,
        contract: &TaskContract,
        provider: &dyn ModelProvider,
        cancel: &CancellationToken,
    ) -> LoopOutcome {
        if rt.is_general() {
            return self.run_general_react(rt, contract, provider, cancel);
        }
        let mut pace = focus::Pace::default();
        'outer: loop {
            if rt.budget_exhausted(contract, cancel) {
                break 'outer;
            }

            if rt.in_final_verification_reserve(contract) {
                return LoopOutcome::Verified(rt.final_verify_and_finish(contract, cancel));
            }

            // Context truncation lives in the shared completion path
            // (Runtime::complete) for policy parity across loop kinds.
            pace.checkpoint(rt, contract);
            let Some(resp) = rt.complete(contract, provider, cancel) else {
                break 'outer;
            };
            if resp.tool_calls.is_empty() {
                // C5: length/refusal finishes are not intentional final answers.
                // Append the assistant turn (with reasoning) so continuation
                // preserves state, then break without finalising.
                if matches!(resp.finish_reason.as_deref(), Some("length") | Some("content_filter")) {
                    let _ = rt.append_last_assistant();
                    break 'outer;
                }
                // D3: preserve the tool-free assistant turn (content +
                // reasoning state) BEFORE try_complete. try_complete may
                // append verifier/review feedback and continue; dropping
                // this turn would lose the reasoning_content replay that
                // native providers (DeepSeek) require on the next request.
                // try_complete's own continuations (restart) deliberately
                // truncate history as a new attempt and are unaffected.
                if rt.append_last_assistant().is_err() {
                    break 'outer;
                }
                match rt.try_complete(contract, cancel) {
                    (Some(receipt), _) => return LoopOutcome::Verified(receipt),
                    (None, true) => break 'outer,
                    (None, false) => continue 'outer,
                }
            }

            // OpenAI tool protocol: assistant message carrying tool_calls,
            // then one `tool` message per call. (Phase 0–2 sent plain user
            // text; MockProvider ignores messages, real APIs require this.)
            // Item 1: shared lossless constructor (reasoning + args_raw).
            if rt.append_last_assistant().is_err() {
                break 'outer;
            }
            for (tc_idx, tc) in resp.tool_calls.iter().enumerate() {
                if rt.tool_budget_exhausted(contract, cancel) {
                    break 'outer;
                }
                let tr = rt.execute_tool(tc, cancel);
                if tr.ok && tc_idx + 1 == resp.tool_calls.len() && rt.is_green_tail(tc, &tr.output) {
                    if rt.is_managed_goal() {
                        match rt.try_complete(contract, cancel) {
                            (Some(receipt), _) => return LoopOutcome::Verified(receipt),
                            (None, true) => break 'outer,
                            (None, false) => continue 'outer,
                        }
                    }
                    if rt.demand_review() {
                        break;
                    }
                    let plan = rt.plan.clone().unwrap();
                    let vr = rt.verify(&plan, cancel);
                    if vr.passed {
                        // Shared completion seal (F2): reconciles
                        // post-verification mutations, enforces review
                        // debt and budgets, certifies the verified tree.
                        if let Some(r) = rt.seal_verified_complete(contract, cancel) {
                            return LoopOutcome::Verified(r);
                        }
                        break 'outer;
                    }
                    if vr.verdict == "REGRESSION" {
                        break 'outer;
                    }
                    match rt.handle_verifier_failure(contract, &vr) {
                        FailureAction::Continue | FailureAction::Restarted => {
                            break;
                        }
                        FailureAction::Abort => break 'outer,
                    }
                }
            }
        }

        LoopOutcome::Verified(rt.incomplete_receipt(contract))
    }
}

impl ReactLoop {
    /// General-purpose ReAct (design v3 §5.3): same complete -> tools loop,
    /// but delivery is the host's seal-free `finish_general`; the green-tail
    /// verify path and the verification reserve are unreachable.
    fn run_general_react(
        &mut self,
        rt: &mut Runtime,
        contract: &TaskContract,
        provider: &dyn ModelProvider,
        cancel: &CancellationToken,
    ) -> LoopOutcome {
        let mut pace = focus::Pace::default();
        // Consecutive empty search results. Three in a row means the current
        // discovery strategy is exhausted; say so once instead of letting the
        // model repeat misses. A hit resets the streak.
        let mut low_yield = 0u32;
        'outer: loop {
            if rt.budget_exhausted(contract, cancel) {
                break 'outer;
            }
            pace.checkpoint(rt, contract);
            let Some(resp) = rt.complete(contract, provider, cancel) else {
                break 'outer;
            };
            if resp.tool_calls.is_empty() {
                if matches!(resp.finish_reason.as_deref(), Some("length") | Some("content_filter")) {
                    let _ = rt.append_last_assistant();
                    rt.record_stop_cause(crate::runtime::StopCause::LengthFinish);
                    break 'outer;
                }
                if rt.append_last_assistant().is_err() {
                    break 'outer;
                }
                match rt.finish_general(contract, cancel) {
                    Some(outcome) => return LoopOutcome::General(outcome),
                    None => break 'outer,
                }
            }
            if rt.append_last_assistant().is_err() {
                break 'outer;
            }
            for tc in resp.tool_calls.iter() {
                if rt.tool_budget_exhausted(contract, cancel) {
                    break 'outer;
                }
                let tr = rt.execute_tool(tc, cancel);
                if tc.name == "search_files" {
                    if tr.ok && tr.output.trim().is_empty() {
                        low_yield += 1;
                        if low_yield == 3 {
                            rt.journal(
                                crate::journal::KIND_ENGINE,
                                serde_json::json!({
                                    "event": "focus_guidance",
                                    "reason": "low_new_evidence",
                                    "step": rt.steps,
                                }),
                                0,
                                0,
                                0.0,
                            );
                            rt.append_host_instruction(
                                "[Focus] little new evidence from the last searches. Change \
                                 strategy: narrow the pattern, read a candidate file, or \
                                 synthesize what you have instead of repeating misses.",
                            );
                            low_yield = 0;
                        }
                    } else {
                        low_yield = 0;
                    }
                }
            }
        }
        LoopOutcome::General(rt.general_outcome_from_stop(contract, cancel))
    }
}
