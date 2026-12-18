//! Structured Superplan sections. Locators and phase relationships are data only.
use super::{identifier, text};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fmt::Write;

const MAX_EVIDENCE: usize = 16;
const MAX_PHASES: usize = 16;
const MAX_PHASE_TEXT: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    Observed,
    Asserted,
    Unresolved,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Span {
    start_line: u32,
    end_line: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Locator {
    source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    span: Option<Span>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unavailable: Option<String>,
}

impl Locator {
    fn validate(&self, status: Status) -> Result<(), &'static str> {
        let source = &self.source;
        let path = || {
            !source.contains([':', '\\'])
                && source
                    .split('/')
                    .all(|p| !p.is_empty() && p != "." && p != "..")
        };
        let url = || {
            reqwest::Url::parse(source).is_ok_and(|u| {
                matches!(u.scheme(), "https" | "http")
                    && u.host_str().is_some()
                    && u.username().is_empty()
                    && u.password().is_none()
            })
        };
        if !text(source, 1024, false) || source.trim() != source || !(path() || url()) {
            return Err("invalid evidence locator (expected relative path or HTTP(S) URL)");
        }
        if let Some(reason) = &self.unavailable {
            if status != Status::Unresolved
                || self.pin.is_some()
                || self.span.is_some()
                || !text(reason, 1024, false)
            {
                return Err("unavailable evidence must be unresolved and have no pin or span");
            }
        } else if self.pin.is_none() && self.span.is_none() {
            return Err("evidence locator requires pin or span, or explicit unavailable");
        } else if self.pin.as_deref().is_some_and(|s| !text(s, 256, false))
            || self
                .span
                .as_ref()
                .is_some_and(|s| s.start_line == 0 || s.end_line < s.start_line)
        {
            return Err("invalid evidence pin or line span");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    id: String,
    status: Status,
    locator: Locator,
    observation: String,
    limitation: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Phase {
    id: String,
    prerequisites: Vec<String>,
    scope_notes: Vec<String>,
    change: String,
    criteria: Vec<String>,
    verification: String,
    rollback: String,
}

pub(super) fn validate(
    evidence: &[Evidence],
    phases: &[Phase],
    criteria: &HashSet<&str>,
) -> Result<(), &'static str> {
    if !(1..=MAX_EVIDENCE).contains(&evidence.len()) || !(1..=MAX_PHASES).contains(&phases.len()) {
        return Err("Superplan requires 1..=16 evidence entries and phases");
    }
    let mut ids = HashSet::new();
    for e in evidence {
        if !identifier(&e.id) || !ids.insert(&e.id) {
            return Err("invalid or duplicate evidence ID");
        }
        e.locator.validate(e.status)?;
        if !text(&e.observation, 2048, false) || !text(&e.limitation, 1024, false) {
            return Err("invalid evidence observation or limitation");
        }
    }
    let mut phases_by_id = HashSet::new();
    for phase in phases {
        if !identifier(&phase.id) || !phases_by_id.insert(phase.id.as_str()) {
            return Err("invalid or duplicate phase ID");
        }
    }
    for phase in phases {
        if !(1..=16).contains(&phase.scope_notes.len())
            || phase.scope_notes.iter().any(|s| !text(s, 1024, false))
            || [&phase.change, &phase.verification, &phase.rollback]
                .iter()
                .any(|s| !text(s, MAX_PHASE_TEXT, true))
        {
            return Err("invalid phase text or scope bounds");
        }
        let check = |refs: &[String], allowed: &HashSet<&str>, cap| {
            let mut seen = HashSet::new();
            refs.len() <= cap
                && refs
                    .iter()
                    .all(|r| allowed.contains(r.as_str()) && seen.insert(r))
        };
        if phase.criteria.is_empty() || !check(&phase.criteria, criteria, 32) {
            return Err("missing, duplicate or unknown criterion reference");
        }
        if !check(&phase.prerequisites, &phases_by_id, MAX_PHASES) {
            return Err("duplicate or unknown phase prerequisite");
        }
    }
    // Validation only, over at most 16 IDs. Do not produce an execution order.
    let mut resolved = HashSet::new();
    loop {
        let count = resolved.len();
        for phase in phases {
            if phase.prerequisites.iter().all(|r| resolved.contains(r)) {
                resolved.insert(&phase.id);
            }
        }
        if resolved.len() == phases.len() {
            return Ok(());
        }
        if resolved.len() == count {
            return Err("cyclic phase prerequisites");
        }
    }
}

pub(super) fn render_evidence(items: &[Evidence]) -> String {
    let mut out = String::new();
    for e in items {
        let status = match e.status {
            Status::Observed => "observed",
            Status::Asserted => "asserted",
            Status::Unresolved => "unresolved",
        };
        let _ = writeln!(out, "- **{}** ({status}): {}", e.id, e.locator.source);
        if let Some(pin) = &e.locator.pin {
            let _ = writeln!(out, "  - Pin: {pin}");
        }
        if let Some(span) = &e.locator.span {
            let _ = writeln!(out, "  - Lines: {}–{}", span.start_line, span.end_line);
        }
        if let Some(reason) = &e.locator.unavailable {
            let _ = writeln!(out, "  - unavailable: {reason}");
        }
        let _ = writeln!(
            out,
            "  - Observation: {}\n  - Limitation: {}",
            e.observation, e.limitation
        );
    }
    out
}

pub(super) fn render_phases(phases: &[Phase]) -> String {
    let mut out = String::new();
    for p in phases {
        let prerequisites = if p.prerequisites.is_empty() {
            "none".into()
        } else {
            p.prerequisites.join(", ")
        };
        let _ = writeln!(
            out,
            "### {}\n\nPrerequisites: {prerequisites}\n\nScope:",
            p.id
        );
        for s in &p.scope_notes {
            let _ = writeln!(out, "- {s}");
        }
        let _ = writeln!(
            out,
            "\nChange:\n{}\n\nCriteria: {}\n\nVerification:\n{}\n\nRollback:\n{}\n",
            p.change,
            p.criteria.join(", "),
            p.verification,
            p.rollback
        );
    }
    out
}

pub(super) fn add_schema(document: &mut Value) {
    let string = json!({"type":"string"});
    let strings = |cap| json!({"type":"array","items":string,"maxItems":cap});
    let closed = |fields, required| json!({"type":"object","additionalProperties":false,"properties":fields,"required":required});
    let line = json!({"type":"integer","minimum":1});
    let span = closed(
        json!({"start_line":line,"end_line":line}),
        json!(["start_line", "end_line"]),
    );
    let locator = closed(
        json!({"source":string,"pin":string,"span":span,"unavailable":string}),
        json!(["source"]),
    );
    let evidence = closed(
        json!({"id":string,"status":{"enum":["observed","asserted","unresolved"]},
        "locator":locator,"observation":string,"limitation":string}),
        json!(["id", "status", "locator", "observation", "limitation"]),
    );
    let phase = closed(
        json!({"id":string,"prerequisites":strings(MAX_PHASES),"scope_notes":strings(16),
        "change":string,"criteria":strings(32),"verification":string,"rollback":string}),
        json!([
            "id",
            "prerequisites",
            "scope_notes",
            "change",
            "criteria",
            "verification",
            "rollback"
        ]),
    );
    document["properties"]["evidence"] =
        json!({"type":"array","items":evidence,"minItems":1,"maxItems":MAX_EVIDENCE});
    document["properties"]["phases"] =
        json!({"type":"array","items":phase,"minItems":1,"maxItems":MAX_PHASES});
    document["required"]
        .as_array_mut()
        .expect("document schema")
        .extend([json!("evidence"), json!("phases")]);
}
