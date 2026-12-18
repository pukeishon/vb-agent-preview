//! Opt-in, presentation-only runtime notifications. Not a second transcript or
//! an authority channel: dropping the receiver never changes execution.
use serde_json::Value;

#[derive(Debug, Clone)]
pub enum RuntimeEvent {
    Context {
        estimated_tokens: usize,
        budget_tokens: usize,
    },
    TextDelta(String),
    Completion {
        text: Option<String>,
        prompt_tokens: usize,
        completion_tokens: usize,
        estimated: bool,
        cache_read: Option<u64>,
        cache_write: Option<u64>,
        cache_telemetry: String,
    },
    ToolStarted {
        name: String,
        arguments: String,
    },
    ToolFinished {
        name: String,
        ok: bool,
        policy: String,
    },
    Notice(String),
    Compaction(String),
}

/// Terminal-safe plain text. No provider-supplied ANSI, C0/C1, carriage-return
/// overwrites, or bidi overrides. LF/TAB remain useful in answers.
pub fn terminal_text(text: &str) -> String {
    text.chars()
        .filter(|c| {
            (*c == '\n' || *c == '\t' || !c.is_control())
                && !matches!(*c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

pub fn compact(text: &str, limit: usize) -> String {
    let text = terminal_text(text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = text.chars();
    let mut result: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        result.push_str("...");
    }
    result
}

/// Deliberately allowlisted, bounded argument preview: never dump file bodies,
/// scripts nested in unknown structures, or arbitrary plugin payloads.
pub fn key_arguments(args: &Value) -> String {
    let mut parts = Vec::new();
    for key in [
        "path",
        "pattern",
        "query",
        "url",
        "command",
        "argv",
        "session_id",
        "id",
        "skill",
    ] {
        if let Some(value) = args.get(key) {
            let value = if let Some(s) = value.as_str() {
                compact(s, 100)
            } else if let Some(a) = value.as_array() {
                compact(
                    &a.iter()
                        .filter_map(Value::as_str)
                        .take(8)
                        .collect::<Vec<_>>()
                        .join(" "),
                    100,
                )
            } else {
                continue;
            };
            parts.push(format!("{key}={value}"));
        }
    }
    compact(&parts.join(" "), 160)
}

impl RuntimeEvent {
    pub(crate) fn from_record(
        kind: &str,
        p: &Value,
        input: usize,
        output: usize,
        estimated: bool,
    ) -> Option<Self> {
        if kind == crate::journal::KIND_MODEL {
            return Some(Self::Completion {
                text: p["text"].as_str().map(str::to_owned),
                prompt_tokens: input,
                completion_tokens: output,
                estimated,
                cache_read: p["cache_read_tokens"]
                    .as_u64()
                    .or_else(|| p["usage_cached_tokens"].as_u64()),
                cache_write: p["cache_write_tokens"].as_u64(),
                cache_telemetry: p["cache_telemetry"].as_str().unwrap_or("unmeasured").into(),
            });
        }
        if kind == crate::journal::KIND_TOOL {
            return Some(Self::ToolFinished {
                name: p["name"].as_str().unwrap_or("tool").into(),
                ok: p["ok"].as_bool().unwrap_or(false),
                policy: p["policy"].as_str().unwrap_or("unknown").into(),
            });
        }
        let event = p["event"].as_str()?;
        match event {
            "context_truncated"
            | "context_projection_applied"
            | "context_summary_projection_prepared" => Some(Self::Compaction(event.into())),
            "provider_error"
            | "provider_retry"
            | "completion_credential_refused"
            | "completion_batch_rejected"
            | "journal_write_failed"
            | "session_write_failed"
            | "context_projection_refused"
            | "context_truncation_rejected"
            | "context_summary_budget_exhausted"
            | "context_summary_deferred"
            | "cleanup_unknown"
            | "cleanup_failed" => Some(Self::Notice(format!(
                "{event}: {}",
                compact(
                    p["reason"]
                        .as_str()
                        .or_else(|| p["reason_code"].as_str())
                        .unwrap_or(""),
                    180
                )
            ))),
            _ => None,
        }
    }
}

/// Prevent configured credentials split across SSE chunks from being printed.
/// Hold any suffix that could still become a credential. Presentation only;
/// the runtime's whole-response credential gate remains unchanged.
pub(crate) struct StreamRedactor {
    secrets: Vec<String>,
    pending: String,
}
impl StreamRedactor {
    pub(crate) fn new(names: &[String]) -> Self {
        let secrets = names
            .iter()
            .filter_map(|name| std::env::var(name).ok())
            .filter(|s| !s.is_empty())
            .collect();
        Self {
            secrets,
            pending: String::new(),
        }
    }
    pub(crate) fn push(&mut self, delta: &str) -> String {
        self.pending.push_str(delta);
        let mut out = String::new();
        let mut offset = 0;
        while offset < self.pending.len() {
            let remaining = &self.pending[offset..];
            if let Some(secret) = self
                .secrets
                .iter()
                .filter(|s| remaining.starts_with(s.as_str()))
                .max_by_key(|s| s.len())
            {
                offset += secret.len();
                out.push_str("[credential withheld]");
            } else if self.secrets.iter().any(|s| s.starts_with(remaining)) {
                break;
            } else {
                let c = remaining.chars().next().unwrap();
                offset += c.len_utf8();
                out.push(c);
            }
        }
        // Drain once, not once per character (large SSE deltas stay linear).
        self.pending.drain(..offset);
        out
    }
    pub(crate) fn finish(&mut self) -> String {
        std::mem::take(&mut self.pending)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn terminal_controls_and_utf8_are_safe() {
        assert_eq!(
            terminal_text("hé\r\x1b[31m\u{009b}\u{202e}llo\n\t"),
            "hé[31mllo\n\t"
        );
        assert_eq!(compact("éééé", 3), "ééé...");
        assert_eq!(
            key_arguments(&json!({"path":"a\r\nb", "content":"PRIVATE", "secret":"PRIVATE"})),
            "path=a b"
        );
    }
    #[test]
    fn split_credentials_are_withheld_in_every_chunking() {
        let input = "before secret-α after";
        for split in input
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(input.len()))
        {
            let mut r = StreamRedactor {
                secrets: vec!["secret-α".into()],
                pending: String::new(),
            };
            let out = r.push(&input[..split]) + &r.push(&input[split..]) + &r.finish();
            assert_eq!(out, "before [credential withheld] after");
        }
    }
    #[test]
    fn event_projection_never_contains_tool_output_or_reasoning() {
        let event = RuntimeEvent::from_record(
            crate::journal::KIND_TOOL,
            &json!({"name":"read_file","ok":true,"output":"PRIVATE"}),
            0,
            0,
            false,
        )
        .unwrap();
        assert!(!format!("{event:?}").contains("PRIVATE"));
        assert!(
            RuntimeEvent::from_record("ENGINE", &json!({"event":"unrelated"}), 0, 0, false)
                .is_none()
        );
    }
}
