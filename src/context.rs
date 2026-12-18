//! Host-owned route capacity, independent of serialized evidence limits.
use serde::Serialize;

use crate::{config::AuthKind, provider::WireApi};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ContextCapacity {
    pub window_tokens: usize,
    /// Independent per-request ceiling, if the route declares one. Not a rate limit.
    pub max_output_tokens: Option<usize>,
}

impl ContextCapacity {
    pub(crate) fn for_route(
        base: &str,
        model: &str,
        wire: WireApi,
        auth: AuthKind,
    ) -> Option<Self> {
        (auth == AuthKind::ApiKey
            && wire == WireApi::Chat
            && base.trim_end_matches('/') == "https://api.subq.ai/v1"
            && model == "subq-savant-1.4")
            .then_some(Self {
                window_tokens: 4_194_304,
                // SubQ Chat: max_tokens covers reasoning + answer, up to remaining context.
                // https://docs.subq.ai/endpoints/chat-completions-api/#token-limits
                max_output_tokens: None,
            })
    }

    pub fn envelope(self, remaining: usize) -> ContextEnvelope {
        let reserve = remaining.min(self.max_output_tokens.unwrap_or(remaining));
        // Heuristic headroom for tokenizer and template differences, NOT an error bound.
        let safety = (self.window_tokens / 50).max(1024);
        ContextEnvelope {
            capacity: self,
            safety_tokens: safety,
            output_reserve_tokens: reserve,
            prompt_limit_tokens: self
                .window_tokens
                .saturating_sub(safety)
                .saturating_sub(reserve),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ContextEnvelope {
    pub capacity: ContextCapacity,
    pub safety_tokens: usize,
    pub output_reserve_tokens: usize,
    pub prompt_limit_tokens: usize,
}

impl ContextEnvelope {
    pub(crate) fn admits(self, prompt: usize) -> bool {
        self.output_reserve_tokens > 0
            && self.prompt_limit_tokens > 0
            && prompt <= self.prompt_limit_tokens
    }
}

/// Same estimator as history, plus lowered tool-choice names and a framing
/// allowance for model/options, request fields and template delimiters.
/// This counts logical inputs, not provider tokens or a serialized evidence cap.
pub(crate) fn overhead(tools: &[serde_json::Value], mask: Option<&[String]>) -> usize {
    let mut tokens = 128usize.saturating_add(crate::runtime::estimate_tokens(tools));
    for name in mask.unwrap_or_default() {
        tokens = tokens.saturating_add(serde_json::to_string(name).expect("string").len() / 4 + 16);
    }
    tokens
}

pub(crate) fn fits(
    cap: ContextCapacity,
    req: &crate::types::CompletionRequest,
    mask: Option<&[String]>,
) -> bool {
    let envelope = cap.envelope(req.max_output_tokens);
    envelope.output_reserve_tokens == req.max_output_tokens
        && envelope.admits(
            crate::runtime::estimate_tokens(&req.messages)
                .saturating_add(overhead(&req.tools, mask)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn context_capacity_reserves_the_same_per_call_cap_even_at_the_boundary() {
        let cap = ContextCapacity {
            window_tokens: 8192,
            max_output_tokens: Some(2048),
        };
        let e = cap.envelope(usize::MAX);
        assert_eq!(e.output_reserve_tokens, 2048);
        assert!(e.admits(5120));
        assert!(!e.admits(5121));
        assert_eq!(cap.envelope(100).output_reserve_tokens, 100);
        assert!(!cap.envelope(0).admits(1));
        assert!(!ContextCapacity {
            window_tokens: 1024,
            max_output_tokens: None
        }
        .envelope(usize::MAX)
        .admits(0));
    }
}
