//! Verifiable Backtrack v2 — bounded coding agent with selectable loop strategies.

pub mod broker;
pub mod config;
pub mod context;
pub mod compactor;
pub mod loops;
pub mod plugin;
pub mod planning;
pub mod runtime;
pub mod git;
pub mod journal;
pub mod interaction;
pub mod managed_evidence;
pub mod managed_tasks;
pub mod memory;
pub mod policy;
pub mod prompt_context;
pub mod session;
pub mod siwc;
pub mod strategy;
pub mod command_approval;
pub mod process;
pub mod terminal;
pub mod provider;
pub mod replay;
pub mod tools;
pub mod trace_fold;
pub mod types;
pub mod verifier;
pub mod web;
mod review;
mod task_plan;
#[cfg(test)]
mod correctness_tests;
#[cfg(test)]
mod general_tests;

pub use loops::{AgentLoop, FocusLoop, LoopKind, LoopOutcome, ReactLoop, SingleLoop};
pub use plugin::{load_plugin, PluginLoop, PROTOCOL_VERSION};
pub use replay::{CanonicalizationMode, ReplayError, ReplayReport, ReplayedCapabilityCall};
pub use runtime::{ContextPolicy, Engine, EngineConfig, Runtime, DEFAULT_CONTEXT_BUDGET_TOKENS};
// Backwards-compatible module alias for the pre-v2 `engine` path.
pub use runtime as engine;
pub use policy::{default_policy, shell_policy, AllowedCommand, PolicyManifest};
pub use provider::{pricing_from_env, MockProvider, ModelProvider, OpenAiCompatProvider};
pub use types::{
    Budget, CancellationToken, CompletionRequest, CompletionResponse, GeneralOutcome,
    GeneralTermination, ModelPricing, ProviderError, Receipt, TaskContract, ToolCall, Usage,
    Verdict,
};
