//! Explicit operator-authored fallback chain execution engine (REV1 §2.2, W2).
//!
//! Guarantees:
//! - Only operator-declared backends in `entries` are ever attempted.
//! - Fair-share per-attempt budget splitting so a slow/hung primary cannot
//!   starve downstream fallback backends.
//! - Strict failover eligibility: advances ONLY on provider/transport/timeout/
//!   rate-limit/empty-with-unresponsive-engines failures — NEVER on policy,
//!   SSRF, secret-in-URL, cancellation, invalid-args, or origin HTTP errors.
//! - Non-sticky failover: every call starts fresh at the first configured
//!   backend; fallback hits are never aliased to the primary.
//! - Honest provenance & degradation receipts (`served_by`, `fallback_from`,
//!   `degraded_reasons`, `attempted[]`) and fail-closed `WEB_CHAIN_EXHAUSTED`
//!   when every backend fails.

use std::future::Future;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::types::CancellationToken;
use crate::web::guard::GuardError;
use crate::web::policy::ResolvedChainEntry;

/// Structured classification of a single backend attempt's failure.
#[derive(Debug, Clone)]
pub enum BackendFailure {
    // --- Failover-eligible (provider / transport failures) ---
    Transport(String),
    Timeout(String),
    RateLimited {
        message: String,
        challenge_detected: bool,
        retry_after_ms: Option<u64>,
    },
    ProviderAuth(String),
    ProviderUnavailable(String),
    EmptyWithUnresponsiveEngines(String),
    EmptyExtraction(String),

    // --- Non-failover (host guard, cancellation, invalid args, or origin errors) ---
    Guard(GuardError),
    OriginError {
        status: u16,
        message: String,
    },
    RobotsDisallowed(String),
    FetchTooLarge(String),
    ExtractMalformed(String),
    InvalidArgs(String),
    Cancelled(String),
}

impl BackendFailure {
    /// Strict failover eligibility per REV1 §2.2:
    /// Advance ONLY on transport, per-attempt timeout, `rate_limited`,
    /// `provider_auth`, `provider_unavailable`, `empty_with_unresponsive_engines`,
    /// or `empty_extraction`.
    pub fn is_failover_eligible(&self) -> bool {
        matches!(
            self,
            Self::Transport(_)
                | Self::Timeout(_)
                | Self::RateLimited { .. }
                | Self::ProviderAuth(_)
                | Self::ProviderUnavailable(_)
                | Self::EmptyWithUnresponsiveEngines(_)
                | Self::EmptyExtraction(_)
        )
    }

    pub fn outcome_label(&self) -> &'static str {
        match self {
            Self::Transport(_) => "transport_error",
            Self::Timeout(_) => "timeout",
            Self::RateLimited { .. } => "rate_limited",
            Self::ProviderAuth(_) => "provider_auth",
            Self::ProviderUnavailable(_) => "provider_unavailable",
            Self::EmptyWithUnresponsiveEngines(_) => "empty_with_unresponsive_engines",
            Self::EmptyExtraction(_) => "empty_extraction",
            Self::Guard(g) => g.code(),
            Self::OriginError { .. } => "origin_http_error",
            Self::RobotsDisallowed(_) => "robots_disallowed",
            Self::FetchTooLarge(_) => "fetch_too_large",
            Self::ExtractMalformed(_) => "extract_malformed",
            Self::InvalidArgs(_) => "invalid_args",
            Self::Cancelled(_) => "cancelled",
        }
    }

    pub fn challenge_detected(&self) -> bool {
        matches!(
            self,
            Self::RateLimited {
                challenge_detected: true,
                ..
            }
        )
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Transport(m)
            | Self::Timeout(m)
            | Self::RateLimited { message: m, .. }
            | Self::ProviderAuth(m)
            | Self::ProviderUnavailable(m)
            | Self::EmptyWithUnresponsiveEngines(m)
            | Self::EmptyExtraction(m)
            | Self::OriginError { message: m, .. }
            | Self::RobotsDisallowed(m)
            | Self::FetchTooLarge(m)
            | Self::ExtractMalformed(m)
            | Self::InvalidArgs(m)
            | Self::Cancelled(m) => m,
            Self::Guard(g) => g.message(),
        }
    }

    pub fn guard_error(&self) -> Option<&GuardError> {
        match self {
            Self::Guard(g) => Some(g),
            _ => None,
        }
    }

    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::OriginError { status, .. } => Some(*status),
            _ => None,
        }
    }

    pub fn retry_after_ms(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after_ms, .. } => *retry_after_ms,
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AttemptReceipt {
    pub backend: String,
    pub outcome: String,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub challenge_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provider_attempts: Vec<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub degraded_reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChainProvenance {
    pub served_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fallback_from: Option<String>,
    pub degraded_reasons: Vec<String>,
    pub attempted: Vec<AttemptReceipt>,
}

#[derive(Debug, Clone)]
pub struct ChainSuccess<T> {
    pub value: T,
    pub provenance: ChainProvenance,
}

#[derive(Debug, Clone)]
pub struct ChainFailure {
    /// True if all runnable backends failed with failover-eligible errors.
    pub exhausted: bool,
    pub last_backend: String,
    pub primary_error: BackendFailure,
    pub attempted: Vec<AttemptReceipt>,
    pub degraded_reasons: Vec<String>,
}

impl ChainFailure {
    /// Human- and machine-readable structured error naming every attempted backend.
    pub fn formatted_error(&self) -> String {
        if self.exhausted {
            let summary: Vec<String> = self
                .attempted
                .iter()
                .map(|a| {
                    if a.challenge_detected {
                        format!("{}:{}(challenge_detected)", a.backend, a.outcome)
                    } else {
                        format!("{}:{}", a.backend, a.outcome)
                    }
                })
                .collect();
            format!(
                "WEB_CHAIN_EXHAUSTED: all configured backends failed [{}]; last error: {}",
                summary.join(", "),
                self.primary_error.message()
            )
        } else {
            self.primary_error.message().to_string()
        }
    }
}

/// Compute the fair-share per-attempt deadline when `remaining_runnable`
/// backends (including the current one) remain before `call_deadline`.
pub fn fair_share_deadline(
    now: Instant,
    call_deadline: Instant,
    remaining_runnable: usize,
) -> Instant {
    let rem = call_deadline.saturating_duration_since(now);
    let divisor = remaining_runnable.max(1) as u32;
    let slice = if divisor <= 1 {
        rem
    } else {
        let split = rem / divisor;
        if split.is_zero() && !rem.is_zero() {
            Duration::from_millis(1)
        } else {
            split
        }
    };
    now + slice
}

/// Execute an explicit operator-authored backend chain non-stickily from index 0.
pub async fn execute_chain<T, F, Fut>(
    entries: &[ResolvedChainEntry],
    call_deadline: Instant,
    cancel: &CancellationToken,
    mut run_backend: F,
) -> Result<ChainSuccess<T>, ChainFailure>
where
    F: FnMut(String, Instant) -> Fut,
    Fut: Future<Output = Result<T, BackendFailure>>,
{
    let mut attempted: Vec<AttemptReceipt> = Vec::with_capacity(entries.len());
    let mut degraded_reasons: Vec<String> = Vec::new();
    let mut primary_name: Option<String> = None;
    let mut last_failure: Option<(String, BackendFailure)> = None;

    for (idx, entry) in entries.iter().enumerate() {
        if cancel.is_cancelled() {
            let err = BackendFailure::Cancelled("WEB_CANCELLED: request cancelled".into());
            attempted.push(AttemptReceipt {
                backend: entry.backend.clone(),
                outcome: "cancelled".into(),
                latency_ms: 0,
                challenge_detected: false,
                reason: Some(err.message().to_string()),
                retry_after_ms: None,
                provider_attempts: Vec::new(),
                degraded_reasons: Vec::new(),
            });
            return Err(ChainFailure {
                exhausted: false,
                last_backend: entry.backend.clone(),
                primary_error: err,
                attempted,
                degraded_reasons,
            });
        }

        if entry.unconfigured {
            attempted.push(AttemptReceipt {
                backend: entry.backend.clone(),
                outcome: "unconfigured_optional".into(),
                latency_ms: 0,
                challenge_detected: false,
                reason: Some("optional backend unconfigured".into()),
                retry_after_ms: None,
                provider_attempts: Vec::new(),
                degraded_reasons: Vec::new(),
            });
            degraded_reasons.push(format!("{}:unconfigured_optional", entry.backend));
            if primary_name.is_none() {
                primary_name = Some(entry.backend.clone());
            }
            continue;
        }

        if primary_name.is_none() {
            primary_name = Some(entry.backend.clone());
        }

        let remaining_runnable = entries[idx..]
            .iter()
            .filter(|e| !e.unconfigured)
            .count()
            .max(1);
        let now = Instant::now();
        if now >= call_deadline {
            let err = BackendFailure::Timeout("WEB_TIMEOUT: call deadline exceeded".into());
            attempted.push(AttemptReceipt {
                backend: entry.backend.clone(),
                outcome: "timeout".into(),
                latency_ms: 0,
                challenge_detected: false,
                reason: Some(err.message().to_string()),
                retry_after_ms: None,
                provider_attempts: Vec::new(),
                degraded_reasons: Vec::new(),
            });
            degraded_reasons.push(format!("{}:timeout", entry.backend));
            last_failure = Some((entry.backend.clone(), err));
            continue;
        }

        let attempt_deadline = fair_share_deadline(now, call_deadline, remaining_runnable);
        let t0 = Instant::now();
        match run_backend(entry.backend.clone(), attempt_deadline).await {
            Ok(value) => {
                let latency_ms = t0.elapsed().as_millis() as u64;
                attempted.push(AttemptReceipt {
                    backend: entry.backend.clone(),
                    outcome: "ok".into(),
                    latency_ms,
                    challenge_detected: false,
                    reason: None,
                    retry_after_ms: None,
                    provider_attempts: Vec::new(),
                    degraded_reasons: Vec::new(),
                });
                let fallback_from = primary_name
                    .as_ref()
                    .filter(|p| p.as_str() != entry.backend.as_str())
                    .cloned();
                return Ok(ChainSuccess {
                    value,
                    provenance: ChainProvenance {
                        served_by: entry.backend.clone(),
                        fallback_from,
                        degraded_reasons,
                        attempted,
                    },
                });
            }
            Err(failure) => {
                let latency_ms = t0.elapsed().as_millis() as u64;
                let challenge = failure.challenge_detected();
                let outcome = failure.outcome_label().to_string();
                let msg = failure.message().to_string();
                let retry_after_ms = failure.retry_after_ms();
                attempted.push(AttemptReceipt {
                    backend: entry.backend.clone(),
                    outcome: outcome.clone(),
                    latency_ms,
                    challenge_detected: challenge,
                    reason: Some(msg),
                    retry_after_ms,
                    provider_attempts: Vec::new(),
                    degraded_reasons: Vec::new(),
                });
                let reason_tag = if challenge {
                    format!("{}:{}(challenge_detected)", entry.backend, outcome)
                } else {
                    format!("{}:{}", entry.backend, outcome)
                };
                degraded_reasons.push(reason_tag);

                if !failure.is_failover_eligible() {
                    // Fail immediately — never advance chain on policy/SSRF/secret/
                    // cancel/origin errors.
                    return Err(ChainFailure {
                        exhausted: false,
                        last_backend: entry.backend.clone(),
                        primary_error: failure,
                        attempted,
                        degraded_reasons,
                    });
                }
                last_failure = Some((entry.backend.clone(), failure));
            }
        }
    }

    let (last_backend, primary_error) = last_failure.unwrap_or_else(|| {
        (
            "none".into(),
            BackendFailure::ProviderUnavailable(
                "WEB_CHAIN_EXHAUSTED: no runnable backend configured".into(),
            ),
        )
    });
    Err(ChainFailure {
        exhausted: true,
        last_backend,
        primary_error,
        attempted,
        degraded_reasons,
    })
}
