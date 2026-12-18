//! Per-dispatch transport observations. Never retain headers, credentials or deltas.
use super::{
    CacheHint, CancellationToken, CompletionRequest, CompletionResponse, Dispatch, ModelProvider,
    ProviderError,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub(super) const IDLE: Duration = Duration::from_secs(60);

#[derive(Default, Serialize)]
pub(crate) struct Attempt {
    attempt_us: u64,
    timeout_ms: u64,
    headers_us: Option<u64>,
    status: Option<u16>,
    first_reasoning_us: Option<u64>,
    first_content_us: Option<u64>,
    last_delta_us: Option<u64>,
    parse_us: Option<u64>,
    retry_us: Option<u64>,
    retry_reason: Option<&'static str>,
    backoff_ms: Option<u64>,
}

/// Relative to the runtime's monotonic entry clock, not Unix time.
#[doc(hidden)]
pub struct RequestTiming {
    origin: Instant,
    admission_us: u64,
    pub(crate) attempts: Vec<Attempt>,
    pub(crate) effort: Option<String>,
}

impl RequestTiming {
    pub(crate) fn new(origin: Option<Instant>) -> Self {
        let origin = origin.unwrap_or_else(Instant::now);
        Self {
            origin,
            admission_us: origin.elapsed().as_micros() as u64,
            attempts: Vec::new(),
            effort: None,
        }
    }

    pub(crate) fn now(&self) -> u64 {
        self.origin.elapsed().as_micros() as u64
    }

    pub(crate) fn dispatch(
        &mut self,
        provider: &dyn ModelProvider,
        req: &CompletionRequest,
        hint: &CacheHint,
        cancel: &CancellationToken,
        mode: Dispatch<'_>,
        request_id: usize,
    ) -> (Result<CompletionResponse, ProviderError>, Value) {
        let kind = match mode {
            Dispatch::Main(_) => "main",
            Dispatch::Auxiliary => "auxiliary",
            Dispatch::NoRetry => "summary",
        };
        let dispatch_us = self.now();
        let result = provider.dispatch_timed(req, hint, cancel, mode, self);
        let return_us = self.now();
        let trace = json!({
            "event": "request_timing", "request_id": request_id, "kind": kind,
            "admission_us": self.admission_us, "dispatch_us": dispatch_us,
            "return_us": return_us, "attempts": self.attempts,
            "max_output_tokens": req.max_output_tokens, "deadline_secs": req.deadline_secs,
            "ok": result.is_ok(), "timeout": matches!(result, Err(ProviderError::Timeout)),
        });
        (result, trace)
    }

    pub(super) fn start(&mut self, timeout: Duration) {
        self.attempts.push(Attempt {
            attempt_us: self.now(),
            timeout_ms: timeout.as_millis() as u64,
            ..Attempt::default()
        });
    }

    pub(super) fn headers(&mut self, status: u16) {
        let now = self.now();
        let a = self.attempts.last_mut().unwrap();
        a.headers_us = Some(now);
        a.status = Some(status);
    }

    pub(crate) fn received_headers(&self) -> bool {
        self.attempts.last().is_some_and(|a| a.status.is_some())
    }

    pub(super) fn retry(&mut self, reason: &'static str, delay: Duration) {
        let now = self.now();
        let a = self.attempts.last_mut().unwrap();
        a.retry_us = Some(now);
        a.retry_reason = Some(reason);
        a.backoff_ms = Some(delay.as_millis() as u64);
    }

    pub(super) fn parse(&mut self) {
        let now = self.now();
        self.attempts.last_mut().unwrap().parse_us = Some(now);
    }

    pub(super) fn delta(&mut self, content: bool, reasoning: bool, tool: bool) -> bool {
        if !(content || reasoning || tool) {
            return false;
        }
        let now = self.now();
        let a = self.attempts.last_mut().unwrap();
        if content {
            a.first_content_us.get_or_insert(now);
        }
        if reasoning {
            a.first_reasoning_us.get_or_insert(now);
        }
        a.last_delta_us = Some(now);
        true
    }

    pub(super) fn responses_delta(&mut self, block: &str) -> bool {
        let Some((name, data)) = super::sse_block_data(block) else {
            return false;
        };
        let Ok(event) = serde_json::from_str::<Value>(&data) else {
            return false;
        };
        let kind = event["type"]
            .as_str()
            .or(name.as_deref())
            .unwrap_or_default();
        if !kind.ends_with(".delta") || !nonempty(&event["delta"]) {
            return false;
        }
        self.delta(
            kind == "response.output_text.delta",
            kind.contains("reasoning"),
            kind == "response.function_call_arguments.delta",
        )
    }
}

pub(super) fn nonempty(v: &Value) -> bool {
    match v {
        Value::String(v) => !v.is_empty(),
        Value::Array(v) => !v.is_empty(),
        Value::Object(v) => !v.is_empty(),
        _ => false,
    }
}

#[test]
fn pace_responses_event_field_counts_progress_but_heartbeats_do_not() {
    let mut trace = RequestTiming::new(None);
    trace.start(IDLE);
    assert!(!trace.responses_delta(": ping"));
    assert!(!trace.responses_delta("event: response.output_text.delta\ndata: {\"delta\":\"\"}"));
    assert!(
        trace.responses_delta("event: response.output_text.delta\ndata: {\"delta\":\"answer\"}")
    );
    assert!(trace.attempts[0].first_content_us.is_some());
}
