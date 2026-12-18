//! External-effect interaction tier classification, escalation-only risk
//! resolution, and policy matrix evaluation (Increment W4 — BASE-DESIGN §2 D3, R5).

use serde::{Deserialize, Serialize};

use crate::web::browser::policy::{BrowserPolicy, EnforcementLabel};
use crate::web::browser::snapshot::SnapshotNode;
use crate::web::policy::{BrowserInteractionPolicy, BrowserJsEvalPolicy, EgressMode};

/// Totally ordered interaction tiers: `T0 < T1 < T2 < T3`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum InteractionTier {
    T0,
    T1,
    T2,
    T3,
}

impl InteractionTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::T0 => "T0",
            Self::T1 => "T1",
            Self::T2 => "T2",
            Self::T3 => "T3",
        }
    }

    pub fn parse_model_declared(raw: &str) -> Result<Self, String> {
        match raw {
            "T2" => Ok(Self::T2),
            "T3" => Ok(Self::T3),
            other => Err(format!(
                "WEB_INVALID_ARGS: invalid risk_tier {:?}; expected \"T2\" or \"T3\"",
                other
            )),
        }
    }
}

/// Supported `browser_act` action kinds (BASE-DESIGN §3.3.A).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    // T1 — Reversible navigation / observation manipulation
    Scroll,
    Hover,
    Wait,
    Focus,
    ResizeViewport,
    SwitchTab,
    // T2 — Interactive / authenticated mutation
    Click,
    DoubleClick,
    Type,
    Fill,
    Select,
    Check,
    Uncheck,
    Press,
    DragAndDrop,
    Submit,
    ClearCookies,
    // T3 — Structural high-impact external effect
    Upload,
}

impl ActionKind {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "scroll" => Ok(Self::Scroll),
            "hover" => Ok(Self::Hover),
            "wait" => Ok(Self::Wait),
            "focus" => Ok(Self::Focus),
            "resize_viewport" => Ok(Self::ResizeViewport),
            "switch_tab" => Ok(Self::SwitchTab),
            "click" => Ok(Self::Click),
            "double_click" => Ok(Self::DoubleClick),
            "type" => Ok(Self::Type),
            "fill" => Ok(Self::Fill),
            "select" => Ok(Self::Select),
            "check" => Ok(Self::Check),
            "uncheck" => Ok(Self::Uncheck),
            "press" => Ok(Self::Press),
            "drag_and_drop" => Ok(Self::DragAndDrop),
            "submit" => Ok(Self::Submit),
            "clear_cookies" => Ok(Self::ClearCookies),
            "upload" => Ok(Self::Upload),
            other => Err(format!(
                "WEB_INVALID_ARGS: unknown browser_act action {:?}",
                other
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Scroll => "scroll",
            Self::Hover => "hover",
            Self::Wait => "wait",
            Self::Focus => "focus",
            Self::ResizeViewport => "resize_viewport",
            Self::SwitchTab => "switch_tab",
            Self::Click => "click",
            Self::DoubleClick => "double_click",
            Self::Type => "type",
            Self::Fill => "fill",
            Self::Select => "select",
            Self::Check => "check",
            Self::Uncheck => "uncheck",
            Self::Press => "press",
            Self::DragAndDrop => "drag_and_drop",
            Self::Submit => "submit",
            Self::ClearCookies => "clear_cookies",
            Self::Upload => "upload",
        }
    }

    pub fn base_tier(self) -> InteractionTier {
        match self {
            Self::Scroll
            | Self::Hover
            | Self::Wait
            | Self::Focus
            | Self::ResizeViewport
            | Self::SwitchTab => InteractionTier::T1,
            Self::Click
            | Self::DoubleClick
            | Self::Type
            | Self::Fill
            | Self::Select
            | Self::Check
            | Self::Uncheck
            | Self::Press
            | Self::DragAndDrop
            | Self::Submit
            | Self::ClearCookies => InteractionTier::T2,
            Self::Upload => InteractionTier::T3,
        }
    }

    /// True for actions that require a `snapshot_id` and `@eN` `ref` bound to
    /// the tab's latest snapshot (BASE-DESIGN §3.3.A & A04 §3.1).
    pub fn requires_ref(self) -> bool {
        matches!(
            self,
            Self::Hover
                | Self::Focus
                | Self::Click
                | Self::DoubleClick
                | Self::Type
                | Self::Fill
                | Self::Select
                | Self::Check
                | Self::Uncheck
                | Self::Press
                | Self::DragAndDrop
                | Self::Submit
                | Self::Upload
        )
    }
}

/// Heuristic T3 keywords matched against accessible node names / URLs (`PARTIAL`,
/// never claiming complete semantic coverage — BASE-DESIGN §2 D3 & §4).
const T3_HEURISTIC_KEYWORDS: &[&str] = &[
    "delete", "remove", "purchase", "checkout", "pay", "buy", "send", "publish", "password",
    "revoke", "transfer", "grant",
];

pub fn detect_t3_heuristic(name: &str, url: Option<&str>) -> Option<String> {
    let lower_name = name.to_ascii_lowercase();
    for kw in T3_HEURISTIC_KEYWORDS {
        if contains_word(&lower_name, kw) {
            return Some(format!("heuristic_name_match:{}", kw));
        }
    }
    if let Some(u) = url {
        let lower_url = u.to_ascii_lowercase();
        for kw in [
            "checkout", "payment", "purchase", "delete", "revoke", "transfer",
        ] {
            if lower_url.contains(kw) {
                return Some(format!("heuristic_url_match:{}", kw));
            }
        }
    }
    None
}

fn contains_word(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let nlen = needle.len();
    let mut pos = 0;
    while let Some(idx) = haystack[pos..].find(needle) {
        let abs = pos + idx;
        let left_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let right_idx = abs + nlen;
        let right_ok = right_idx >= bytes.len() || !bytes[right_idx].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        pos = abs + 1;
    }
    false
}

/// Result of escalation-only tier classification (BASE-DESIGN R5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierClassification {
    pub host_computed_tier: InteractionTier,
    pub model_declared_risk_tier: Option<InteractionTier>,
    pub effective_tier: InteractionTier,
    pub deescalation_ignored: bool,
    pub tier_classification_basis: String,
    pub classification_enforcement: EnforcementLabel,
}

/// Compute escalation-only effective tier:
/// `effective_tier = max(host_computed_tier, model_declared_risk_tier)` (R5).
pub fn classify_action_tier(
    action: ActionKind,
    target_node: Option<&SnapshotNode>,
    current_url: Option<&str>,
    model_declared: Option<InteractionTier>,
) -> TierClassification {
    let (host_tier, host_basis, host_enforcement) = if action == ActionKind::Upload {
        (
            InteractionTier::T3,
            "HOST-ENFORCED:structural_upload".to_string(),
            EnforcementLabel::HostEnforced,
        )
    } else {
        let base = action.base_tier();
        // Check target node t3_signal or heuristic match on interactive mutations
        if base >= InteractionTier::T2 {
            if let Some(node) = target_node {
                if let Some(ref sig) = node.t3_signal {
                    (
                        InteractionTier::T3,
                        format!("PARTIAL:{}", sig),
                        EnforcementLabel::Partial,
                    )
                } else if let Some(sig) = detect_t3_heuristic(&node.name, current_url) {
                    (
                        InteractionTier::T3,
                        format!("PARTIAL:{}", sig),
                        EnforcementLabel::Partial,
                    )
                } else {
                    (
                        base,
                        format!("HOST-ENFORCED:action_{}", action.as_str()),
                        EnforcementLabel::HostEnforced,
                    )
                }
            } else {
                (
                    base,
                    format!("HOST-ENFORCED:action_{}", action.as_str()),
                    EnforcementLabel::HostEnforced,
                )
            }
        } else {
            (
                base,
                format!("HOST-ENFORCED:action_{}", action.as_str()),
                EnforcementLabel::HostEnforced,
            )
        }
    };

    let declared_for_max = model_declared.unwrap_or(InteractionTier::T0);
    let effective_tier = host_tier.max(declared_for_max);
    let deescalation_ignored = model_declared.is_some_and(|m| m < host_tier);

    let (basis, enforcement) = if model_declared.is_some_and(|m| m > host_tier) {
        (
            format!(
                "HOST-ENFORCED:model_declared_escalation(host_computed={})",
                host_tier.as_str()
            ),
            EnforcementLabel::HostEnforced,
        )
    } else {
        (host_basis, host_enforcement)
    };

    TierClassification {
        host_computed_tier: host_tier,
        model_declared_risk_tier: model_declared,
        effective_tier,
        deescalation_ignored,
        tier_classification_basis: basis,
        classification_enforcement: enforcement,
    }
}

/// Decision produced by the policy matrix evaluator (BASE-DESIGN §2 D3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TierDecision {
    Allow {
        approval_source: &'static str,
        risk_acceptance_sha256: Option<String>,
    },
    Confirm,
    Deny {
        error_code: &'static str,
        reason: String,
    },
}

/// Evaluate the tier matrix for an action or `browser_eval` strictly against `effective_tier`.
pub fn evaluate_tier_policy(
    policy: &BrowserPolicy,
    egress_mode: EgressMode,
    effective_tier: InteractionTier,
    is_eval: bool,
    is_upload: bool,
) -> TierDecision {
    // Secondary gate: uploads
    if is_upload && !policy.allow_uploads {
        return TierDecision::Deny {
            error_code: "WEB_BROWSER_POLICY_DENIED",
            reason: "uploads are disabled (allow_uploads=false)".into(),
        };
    }

    // Secondary gate: js_eval
    if is_eval {
        match policy.js_eval {
            BrowserJsEvalPolicy::Disabled => {
                return TierDecision::Deny {
                    error_code: "WEB_BROWSER_POLICY_DENIED",
                    reason: "browser_eval is disabled (js_eval=disabled)".into(),
                };
            }
            BrowserJsEvalPolicy::Ask => {
                // Still denied under read_only, otherwise requires CONFIRM even on ephemeral interactive
                if policy.interaction_policy == BrowserInteractionPolicy::ReadOnly {
                    return TierDecision::Deny {
                        error_code: "WEB_BROWSER_POLICY_DENIED",
                        reason: "browser_eval denied under interaction_policy=read_only".into(),
                    };
                }
                return TierDecision::Confirm;
            }
            BrowserJsEvalPolicy::Allow => {
                // Falls through to T2/T3 matrix below
            }
        }
    }

    match effective_tier {
        InteractionTier::T0 | InteractionTier::T1 => TierDecision::Allow {
            approval_source: "policy_allow",
            risk_acceptance_sha256: None,
        },
        InteractionTier::T2 => match policy.interaction_policy {
            BrowserInteractionPolicy::ReadOnly => TierDecision::Deny {
                error_code: "WEB_BROWSER_POLICY_DENIED",
                reason: "T2 interaction denied under interaction_policy=read_only".into(),
            },
            BrowserInteractionPolicy::Ask => TierDecision::Confirm,
            BrowserInteractionPolicy::Interactive => {
                if policy.is_ephemeral() {
                    TierDecision::Allow {
                        approval_source: "interactive_ephemeral",
                        risk_acceptance_sha256: None,
                    }
                } else if let Some(ref ra) = policy.risk_acceptance {
                    if ra.accepts_tier("T2") {
                        TierDecision::Allow {
                            approval_source: "risk_acceptance",
                            risk_acceptance_sha256: Some(ra.sha256()),
                        }
                    } else {
                        TierDecision::Confirm
                    }
                } else {
                    TierDecision::Confirm
                }
            }
            BrowserInteractionPolicy::InteractiveUnattended => {
                if let Some(ref ra) = policy.risk_acceptance {
                    if ra.accepts_tier("T2") {
                        TierDecision::Allow {
                            approval_source: "risk_acceptance",
                            risk_acceptance_sha256: Some(ra.sha256()),
                        }
                    } else {
                        TierDecision::Deny {
                            error_code: "WEB_BROWSER_POLICY_DENIED",
                            reason: "T2 not accepted in risk_acceptance".into(),
                        }
                    }
                } else {
                    TierDecision::Deny {
                        error_code: "WEB_BROWSER_POLICY_DENIED",
                        reason: "interactive_unattended requires valid risk_acceptance".into(),
                    }
                }
            }
        },
        InteractionTier::T3 => match policy.interaction_policy {
            BrowserInteractionPolicy::ReadOnly => TierDecision::Deny {
                error_code: "WEB_BROWSER_POLICY_DENIED",
                reason: "T3 interaction denied under interaction_policy=read_only".into(),
            },
            BrowserInteractionPolicy::Ask | BrowserInteractionPolicy::Interactive => {
                TierDecision::Confirm
            }
            BrowserInteractionPolicy::InteractiveUnattended => {
                if egress_mode != EgressMode::AllowlistOnly || policy.allowed_origins.is_empty() {
                    return TierDecision::Deny {
                        error_code: "WEB_BROWSER_POLICY_DENIED",
                        reason: "T3 under interactive_unattended requires egress_mode=allowlist_only and non-empty allowed_origins".into(),
                    };
                }
                if let Some(ref ra) = policy.risk_acceptance {
                    if ra.accepts_tier("T3") {
                        TierDecision::Allow {
                            approval_source: "risk_acceptance",
                            risk_acceptance_sha256: Some(ra.sha256()),
                        }
                    } else {
                        TierDecision::Deny {
                            error_code: "WEB_BROWSER_POLICY_DENIED",
                            reason: "T3 not included in risk_acceptance.accepted_tiers".into(),
                        }
                    }
                } else {
                    TierDecision::Deny {
                        error_code: "WEB_BROWSER_POLICY_DENIED",
                        reason: "interactive_unattended T3 requires valid risk_acceptance".into(),
                    }
                }
            }
        },
    }
}

/// Operator confirmation prompt payload (BASE-DESIGN §2 D3).
#[derive(Debug, Clone)]
pub struct BrowserConfirmRequest {
    pub effective_tier: InteractionTier,
    pub tier_classification_basis: String,
    pub action: String,
    pub origin: Option<String>,
    pub redacted_url: String,
    pub profile_id: String,
    pub profile_kind: String,
    pub ref_id: Option<String>,
    pub target_role: Option<String>,
    pub target_name: Option<String>,
    pub script_preview: Option<String>,
    pub enforcement_level: EnforcementLabel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserConfirmAnswer {
    Approve,
    Deny,
    Unavailable,
}

/// Trusted host confirmation callback for interactive `CONFIRM` decisions.
pub trait BrowserConfirmCallback: Send {
    fn confirm(&mut self, request: &BrowserConfirmRequest) -> BrowserConfirmAnswer;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_delete_node() -> SnapshotNode {
        SnapshotNode {
            ref_id: "@e2".into(),
            role: "button".into(),
            name: "Delete Workspace".into(),
            value_redacted: None,
            is_password: false,
            interactive: true,
            disabled: false,
            checked: None,
            href: None,
            inferred_tier: "T3".into(),
            t3_signal: Some("heuristic_name_match:delete".into()),
        }
    }

    #[test]
    fn escalation_only_never_deescalates_heuristic_t3() {
        let node = sample_delete_node();
        let cls = classify_action_tier(
            ActionKind::Click,
            Some(&node),
            Some("https://docs.example.com/settings"),
            Some(InteractionTier::T2),
        );
        assert_eq!(cls.host_computed_tier, InteractionTier::T3);
        assert_eq!(cls.effective_tier, InteractionTier::T3);
        assert!(cls.deescalation_ignored);
        assert_eq!(
            cls.tier_classification_basis,
            "PARTIAL:heuristic_name_match:delete"
        );
    }

    #[test]
    fn model_can_escalate_t2_to_t3() {
        let mut node = sample_delete_node();
        node.name = "Save".into();
        node.t3_signal = None;
        node.inferred_tier = "T2".into();
        let cls = classify_action_tier(
            ActionKind::Click,
            Some(&node),
            Some("https://docs.example.com/settings"),
            Some(InteractionTier::T3),
        );
        assert_eq!(cls.host_computed_tier, InteractionTier::T2);
        assert_eq!(cls.effective_tier, InteractionTier::T3);
        assert!(!cls.deescalation_ignored);
        assert_eq!(
            cls.tier_classification_basis,
            "HOST-ENFORCED:model_declared_escalation(host_computed=T2)"
        );
    }
}
