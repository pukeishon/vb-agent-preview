//! Host-owned strategy policy (strict v1), registry, and deterministic
//! selector (PC-6a).
//!
//! Invariants:
//! - A6 host authority (scoped to the host selection interface; not sandboxing
//!   of a same-user plugin): policy sources are resolved strictly from host
//!   configuration (CLI > env > profile), must be absolute paths that resolve
//!   canonically outside the resolved worktree root, and are opened once as a
//!   bounded regular file before task or plugin execution. Task contracts,
//!   manifests, plugins, tool results, session messages, and worktree files
//!   can never request, alter, or authorize a strategy.
//! - A7 modularity / fail closed: strategies are replaceable implementations
//!   behind one selector interface. Policy absence, unreadability, invalidity,
//!   unsupported version, unknown strategy, or missing capability fall back to
//!   `single` observably using the fixed reason taxonomy; they never abort,
//!   panic, or leak raw parser errors, policy bytes, or unvalidated
//!   identifiers.
//! - R2.6 runtime ignorance: selection resolves once before snapshot
//!   publication and plugin registration to a single `LoopKind` binding used
//!   throughout snapshot, plugin registration, factory construction, and
//!   dispatch.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{json, Value};

use crate::loops::LoopKind;
use crate::types::sha256_hex;

/// Supported strict v1 strategy policy schema version (PC-6a).
pub const STRATEGY_POLICY_VERSION: u32 = 1;

/// Built-in default/fallback strategy identifier.
pub const STRATEGY_SINGLE: &str = "single";

/// Bounded maximum size for a strategy policy document (256 KiB).
pub const MAX_STRATEGY_POLICY_BYTES: usize = 256 * 1024;

const MAX_SYMLINK_HOPS: usize = 16;

/// Strict v1 default-only host strategy policy document:
/// `{"version":1,"default":"single","allow":["single"],"fallback":"single"}`.
///
/// Rules are intentionally absent in v1 (`rule_id` is always `null`); rules
/// return with `cascade` in PC-6b.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyPolicy {
    pub version: u32,
    pub default: String,
    pub allow: Vec<String>,
    pub fallback: String,
}

/// Fixed, content-free fallback reason taxonomy (PC-6a C3).
/// Never carries raw parser errors, policy bytes, or unvalidated identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrategyFallbackReason {
    PolicyAbsent,
    PolicyUnreadable,
    PolicyInvalid,
    PolicyUnsupportedVersion,
    StrategyUnknown,
    StrategyNotAdmitted,
}

impl StrategyFallbackReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PolicyAbsent => "policy_absent",
            Self::PolicyUnreadable => "policy_unreadable",
            Self::PolicyInvalid => "policy_invalid",
            Self::PolicyUnsupportedVersion => "policy_unsupported_version",
            Self::StrategyUnknown => "strategy_unknown",
            Self::StrategyNotAdmitted => "strategy_not_admitted",
        }
    }
}

impl fmt::Display for StrategyFallbackReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Host path / trust-boundary startup errors (PC-6a C2/C3).
/// These are CLI/host configuration errors and fail loudly rather than falling
/// back silently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPolicyPathError {
    /// Policy path is empty or relative; C2 requires an absolute host path.
    NotAbsolute,
    /// Policy path resolves canonically at or below the resolved worktree root.
    InsideWorktree,
    /// Worktree root could not be resolved canonically.
    WorktreeUnresolvable,
    /// Policy path contains a configured credential literal (secret-free snapshot).
    ContainsCredential,
}

impl fmt::Display for HostPolicyPathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute => write!(f, "strategy policy path must be an absolute host path"),
            Self::InsideWorktree => write!(
                f,
                "strategy policy path must resolve outside the worktree root"
            ),
            Self::WorktreeUnresolvable => write!(
                f,
                "cannot resolve canonical worktree root for strategy policy validation"
            ),
            Self::ContainsCredential => write!(
                f,
                "strategy policy path contains a configured credential literal"
            ),
        }
    }
}

impl std::error::Error for HostPolicyPathError {}

/// Pre-captured host strategy policy bytes (opened and read once before task
/// or plugin execution so snapshot SHA-256 and selection evaluate the exact
/// same bytes).
#[derive(Debug, Clone)]
pub struct StrategyPolicySource {
    resolved_path: Option<String>,
    bytes: Result<Vec<u8>, StrategyFallbackReason>,
    sha256: Option<String>,
}

impl StrategyPolicySource {
    fn not_read(resolved_path: Option<String>, reason: StrategyFallbackReason) -> Self {
        Self {
            resolved_path,
            bytes: Err(reason),
            sha256: None,
        }
    }

    /// Validate that `path` is an absolute, secret-free host path that resolves
    /// canonically outside `worktree`, then open it once as a bounded regular
    /// file and capture its bytes and SHA-256 digest.
    ///
    /// - Relative paths, paths resolving inside the worktree (directly or via
    ///   symlink/junction), and credential-bearing paths return
    ///   `Err(HostPolicyPathError)` without ever opening the file.
    /// - Absent or unreadable/non-regular/oversized files outside the worktree
    ///   return `Ok(StrategyPolicySource)` carrying `PolicyAbsent` or
    ///   `PolicyUnreadable` and `sha256: None` so selection fails closed to
    ///   `single` observably.
    pub fn load_host_policy(
        path: &Path,
        worktree: &Path,
        secret_envs: &[String],
    ) -> Result<Self, HostPolicyPathError> {
        if path.as_os_str().is_empty() || !path.is_absolute() {
            return Err(HostPolicyPathError::NotAbsolute);
        }
        let raw_text = path.to_string_lossy();
        if crate::policy::contains_credential(&raw_text, secret_envs) {
            return Err(HostPolicyPathError::ContainsCredential);
        }
        let canon_wt =
            fs::canonicalize(worktree).map_err(|_| HostPolicyPathError::WorktreeUnresolvable)?;

        let canon_path = match fs::canonicalize(path) {
            Ok(p) => p,
            Err(err) => {
                // Even when the target does not exist or cannot be canonicalized,
                // verify its resolved ancestor / symlink target is outside the
                // worktree before reporting absence or unreadability.
                let resolved_anc = resolve_path_with_existing_ancestor(path, 0)
                    .map_err(|_| HostPolicyPathError::InsideWorktree)?;
                if path_is_inside_root(&resolved_anc, &canon_wt) {
                    return Err(HostPolicyPathError::InsideWorktree);
                }
                let display_path = strip_windows_verbatim(&resolved_anc);
                if crate::policy::contains_credential(&display_path, secret_envs) {
                    return Err(HostPolicyPathError::ContainsCredential);
                }
                let reason = if err.kind() == std::io::ErrorKind::NotFound {
                    StrategyFallbackReason::PolicyAbsent
                } else {
                    StrategyFallbackReason::PolicyUnreadable
                };
                return Ok(Self::not_read(Some(display_path), reason));
            }
        };

        if path_is_inside_root(&canon_path, &canon_wt) {
            return Err(HostPolicyPathError::InsideWorktree);
        }

        let display_path = strip_windows_verbatim(&canon_path);
        if crate::policy::contains_credential(&display_path, secret_envs) {
            return Err(HostPolicyPathError::ContainsCredential);
        }

        // Open the verified canonical path once through the shared
        // verified-open helper: no-follow, nonblocking where supported, and the
        // opened handle's identity/location is checked against the path that
        // passed the containment check, so a concurrent replacement or a FIFO
        // cannot redirect or hang startup. Only the regular-file handle's
        // bounded bytes are read and hashed.
        let mut file = match crate::prompt_context::open_file(&canon_path, None) {
            Ok((f, _)) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::not_read(
                    Some(display_path),
                    StrategyFallbackReason::PolicyAbsent,
                ));
            }
            Err(_) => {
                return Ok(Self::not_read(
                    Some(display_path),
                    StrategyFallbackReason::PolicyUnreadable,
                ));
            }
        };

        let mut buf = Vec::new();
        let limit = (MAX_STRATEGY_POLICY_BYTES as u64) + 1;
        if file.by_ref().take(limit).read_to_end(&mut buf).is_err() {
            return Ok(Self::not_read(
                Some(display_path),
                StrategyFallbackReason::PolicyUnreadable,
            ));
        }
        if buf.len() > MAX_STRATEGY_POLICY_BYTES {
            return Ok(Self::not_read(
                Some(display_path),
                StrategyFallbackReason::PolicyUnreadable,
            ));
        }

        let sha = sha256_hex(&buf);
        Ok(Self {
            resolved_path: Some(display_path),
            bytes: Ok(buf),
            sha256: Some(sha),
        })
    }

    /// Construct a policy source directly from in-memory bytes (bounded).
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        if bytes.len() > MAX_STRATEGY_POLICY_BYTES {
            return Self::not_read(None, StrategyFallbackReason::PolicyUnreadable);
        }
        let sha = sha256_hex(&bytes);
        Self {
            resolved_path: None,
            bytes: Ok(bytes),
            sha256: Some(sha),
        }
    }

    /// Secret-free normalized host path (if loaded from disk).
    pub fn resolved_path(&self) -> Option<&str> {
        self.resolved_path.as_deref()
    }

    /// SHA-256 hex digest of the bytes actually read; `None` if bytes were not read.
    pub fn sha256(&self) -> Option<&str> {
        self.sha256.as_deref()
    }
}

/// One registered strategy record with its `LoopKind` and declared required
/// host capabilities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyRecord {
    pub id: String,
    pub loop_kind: LoopKind,
    pub required_capabilities: BTreeSet<String>,
}

/// Single host-resolved strategy binding (PC-6a C1/C3).
///
/// Resolved exactly once before snapshot publication and plugin registration,
/// and passed unchanged to snapshot, `EngineConfig`, plugin registration,
/// `create_loop_with`, and the journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrategyDecision {
    /// Validated policy version (`Some(1)` for v1 policies; `None` when
    /// absent, unreadable, invalid before version validation, or unsupported).
    pub policy_version: Option<u32>,
    /// SHA-256 hex digest of the bytes actually read; `None` when bytes were
    /// not read; preserved for malformed bytes that were read.
    pub policy_sha256: Option<String>,
    /// Secret-free normalized host path for snapshot publication.
    pub snapshot_policy_path: Option<String>,
    /// Selected registered strategy id (e.g. `"single"`).
    pub strategy: String,
    /// Bound `LoopKind` used across snapshot, plugins, factory, and dispatch.
    pub loop_kind: LoopKind,
    /// Always `None` (`null` in JSON) in strict default-only v1.
    pub rule_id: Option<String>,
    /// Fixed fallback reason when fail-closed fallback occurred; `None` on
    /// normal selection.
    pub reason: Option<StrategyFallbackReason>,
}

impl StrategyDecision {
    pub fn is_fallback(&self) -> bool {
        self.reason.is_some()
    }

    /// Fixed-taxonomy journal payload for `strategy_policy_invalid` when a
    /// fallback occurred (`None` on normal selection). Never echoes raw parser
    /// errors, policy bytes, or unvalidated identifiers.
    pub fn fallback_event_payload(&self) -> Option<Value> {
        let reason = self.reason?;
        Some(json!({
            "event": "strategy_policy_invalid",
            "version": self.policy_version,
            "policy_sha256": self.policy_sha256,
            "strategy": self.strategy,
            "reason": reason.as_str(),
            "rule_id": self.rule_id,
        }))
    }

    /// Fixed-taxonomy journal payload for `strategy_selected`.
    /// Carries `{event, version, policy_sha256, strategy, reason, rule_id}`
    /// with `rule_id: null` in v1.
    pub fn selected_event_payload(&self) -> Value {
        json!({
            "event": "strategy_selected",
            "version": self.policy_version,
            "policy_sha256": self.policy_sha256,
            "strategy": self.strategy,
            "reason": self.reason.map(|r| r.as_str()),
            "rule_id": self.rule_id,
        })
    }
}

/// Host-internal registry of built-in strategies and deterministic selector.
#[derive(Debug, Clone, Default)]
pub struct StrategyRegistry {
    records: BTreeMap<String, StrategyRecord>,
}

impl StrategyRegistry {
    /// Built-in v1 registry: only `single` is registered, requiring no capabilities.
    pub fn v1_builtin() -> Self {
        let mut reg = Self::default();
        reg.register(StrategyRecord {
            id: STRATEGY_SINGLE.to_string(),
            loop_kind: LoopKind::Single,
            required_capabilities: BTreeSet::new(),
        });
        reg
    }

    pub fn register(&mut self, record: StrategyRecord) {
        self.records.insert(record.id.clone(), record);
    }

    pub fn get(&self, id: &str) -> Option<&StrategyRecord> {
        self.records.get(id)
    }

    pub fn contains(&self, id: &str) -> bool {
        self.records.contains_key(id)
    }

    fn fallback_loop_kind(&self) -> LoopKind {
        self.records
            .get(STRATEGY_SINGLE)
            .map(|r| r.loop_kind.clone())
            .unwrap_or(LoopKind::Single)
    }

    /// Parse and strictly validate a v1 default-only strategy policy document:
    /// `{"version":1,"default":"single","allow":["single"],"fallback":"single"}`.
    ///
    /// Rejects invalid UTF-8, invalid JSON, trailing tokens, duplicate JSON
    /// members at any depth, unknown members (including `rules` and `schema`),
    /// missing required members, wrong value types, unsupported versions,
    /// unregistered strategies, `default` not in `allow`, and non-`single`
    /// `fallback`.
    pub fn parse_and_validate_policy(
        &self,
        bytes: &[u8],
    ) -> Result<StrategyPolicy, StrategyFallbackReason> {
        let text = std::str::from_utf8(bytes).map_err(|_| StrategyFallbackReason::PolicyInvalid)?;
        let root = parse_strict_json(text)?;
        let StrictJson::Object(obj) = root else {
            return Err(StrategyFallbackReason::PolicyInvalid);
        };

        // Validate version first so future-version documents (e.g. v2 with
        // rules) report `policy_unsupported_version` rather than `policy_invalid`.
        let version = match obj.get("version") {
            Some(StrictJson::Int(v)) => *v,
            _ => return Err(StrategyFallbackReason::PolicyInvalid),
        };
        if version != STRATEGY_POLICY_VERSION as i128 {
            return Err(StrategyFallbackReason::PolicyUnsupportedVersion);
        }

        // Strict v1 member set: exactly version, default, allow, fallback.
        for key in obj.keys() {
            if !matches!(key.as_str(), "version" | "default" | "allow" | "fallback") {
                return Err(StrategyFallbackReason::PolicyInvalid);
            }
        }
        if obj.len() != 4 {
            return Err(StrategyFallbackReason::PolicyInvalid);
        }

        // Validate value types before registry lookup so wrong types always
        // produce `policy_invalid`.
        let allow_items = match obj.get("allow") {
            Some(StrictJson::Array(items)) => items,
            _ => return Err(StrategyFallbackReason::PolicyInvalid),
        };
        let mut allow = Vec::with_capacity(allow_items.len());
        let mut allow_set = BTreeSet::new();
        for item in allow_items {
            let StrictJson::String(id) = item else {
                return Err(StrategyFallbackReason::PolicyInvalid);
            };
            if id.trim().is_empty() {
                return Err(StrategyFallbackReason::PolicyInvalid);
            }
            allow.push(id.clone());
            allow_set.insert(id.clone());
        }
        // Duplicate entries are not a valid v1 document: `allow` is a set of
        // registered ids, so a repeat is a schema violation, not a selection.
        if allow_set.len() != allow.len() {
            return Err(StrategyFallbackReason::PolicyInvalid);
        }

        let default_str = match obj.get("default") {
            Some(StrictJson::String(s)) if !s.trim().is_empty() => s.as_str(),
            _ => return Err(StrategyFallbackReason::PolicyInvalid),
        };

        let fallback_str = match obj.get("fallback") {
            Some(StrictJson::String(s)) if s == STRATEGY_SINGLE => s.as_str(),
            _ => return Err(StrategyFallbackReason::PolicyInvalid),
        };

        // Check registered strategy ids.
        for id in &allow {
            if !self.contains(id) {
                return Err(StrategyFallbackReason::StrategyUnknown);
            }
        }
        if !self.contains(default_str) {
            return Err(StrategyFallbackReason::StrategyUnknown);
        }
        if !self.contains(STRATEGY_SINGLE) {
            return Err(StrategyFallbackReason::PolicyInvalid);
        }
        if !allow_set.contains(default_str) {
            return Err(StrategyFallbackReason::PolicyInvalid);
        }

        Ok(StrategyPolicy {
            version: STRATEGY_POLICY_VERSION,
            default: default_str.to_string(),
            allow,
            fallback: fallback_str.to_string(),
        })
    }

    /// Deterministically select from a validated v1 default-only policy and the
    /// frozen host capability set. Always emits `rule_id: None`.
    pub fn select(
        &self,
        policy: &StrategyPolicy,
        available_capabilities: &BTreeSet<String>,
        policy_sha256: Option<String>,
        snapshot_policy_path: Option<String>,
    ) -> StrategyDecision {
        let Some(record) = self.get(&policy.default) else {
            return StrategyDecision {
                policy_version: Some(policy.version),
                policy_sha256,
                snapshot_policy_path,
                strategy: policy.fallback.clone(),
                loop_kind: self.fallback_loop_kind(),
                rule_id: None,
                reason: Some(StrategyFallbackReason::StrategyUnknown),
            };
        };

        if !record
            .required_capabilities
            .is_subset(available_capabilities)
        {
            return StrategyDecision {
                policy_version: Some(policy.version),
                policy_sha256,
                snapshot_policy_path,
                strategy: policy.fallback.clone(),
                loop_kind: self.fallback_loop_kind(),
                rule_id: None,
                reason: Some(StrategyFallbackReason::StrategyNotAdmitted),
            };
        }

        StrategyDecision {
            policy_version: Some(policy.version),
            policy_sha256,
            snapshot_policy_path,
            strategy: record.id.clone(),
            loop_kind: record.loop_kind.clone(),
            rule_id: None,
            reason: None,
        }
    }

    /// Evaluate a pre-captured policy source deterministically against the
    /// frozen host capability set.
    pub fn select_from_source(
        &self,
        source: &StrategyPolicySource,
        available_capabilities: &BTreeSet<String>,
    ) -> StrategyDecision {
        let sha = source.sha256().map(str::to_string);
        let snap_path = source.resolved_path().map(str::to_string);
        let bytes = match &source.bytes {
            Ok(b) => b,
            Err(reason) => {
                return StrategyDecision {
                    policy_version: None,
                    policy_sha256: None,
                    snapshot_policy_path: snap_path,
                    strategy: STRATEGY_SINGLE.to_string(),
                    loop_kind: self.fallback_loop_kind(),
                    rule_id: None,
                    reason: Some(*reason),
                };
            }
        };
        match self.parse_and_validate_policy(bytes) {
            Ok(policy) => self.select(&policy, available_capabilities, sha, snap_path),
            Err(reason) => StrategyDecision {
                policy_version: matches!(reason, StrategyFallbackReason::StrategyUnknown)
                    .then_some(STRATEGY_POLICY_VERSION),
                policy_sha256: sha,
                snapshot_policy_path: snap_path,
                strategy: STRATEGY_SINGLE.to_string(),
                loop_kind: self.fallback_loop_kind(),
                rule_id: None,
                reason: Some(reason),
            },
        }
    }

    /// Single host-side binding entry point (PC-6a C1/C2): validate host path
    /// boundary, open and read bounded bytes once, hash, validate, and select
    /// before snapshot publication and plugin registration.
    pub fn bind_host_policy(
        &self,
        path: &Path,
        worktree: &Path,
        secret_envs: &[String],
        available_capabilities: &BTreeSet<String>,
    ) -> Result<StrategyDecision, HostPolicyPathError> {
        let source = StrategyPolicySource::load_host_policy(path, worktree, secret_envs)?;
        Ok(self.select_from_source(&source, available_capabilities))
    }
}

/// Strict JSON AST that distinguishes integer vs float numbers and rejects
/// duplicate object members at every depth.
enum StrictJson {
    Null,
    Bool,
    Int(i128),
    Float,
    String(String),
    Array(Vec<StrictJson>),
    Object(BTreeMap<String, StrictJson>),
}

impl<'de> Deserialize<'de> for StrictJson {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictJsonVisitor;

        impl<'de> Visitor<'de> for StrictJsonVisitor {
            type Value = StrictJson;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("valid JSON value without duplicate object members")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(StrictJson::Null)
            }

            fn visit_bool<E>(self, _v: bool) -> Result<Self::Value, E> {
                Ok(StrictJson::Bool)
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictJson::Int(v as i128))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(StrictJson::Int(v as i128))
            }

            fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E> {
                Ok(StrictJson::Float)
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(StrictJson::String(v.to_string()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(StrictJson::String(v))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(elem) = seq.next_element::<StrictJson>()? {
                    items.push(elem);
                }
                Ok(StrictJson::Array(items))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut out = BTreeMap::new();
                while let Some((k, v)) = map.next_entry::<String, StrictJson>()? {
                    if out.insert(k, v).is_some() {
                        return Err(serde::de::Error::custom("duplicate member"));
                    }
                }
                Ok(StrictJson::Object(out))
            }
        }

        deserializer.deserialize_any(StrictJsonVisitor)
    }
}

fn parse_strict_json(text: &str) -> Result<StrictJson, StrategyFallbackReason> {
    let mut de = serde_json::Deserializer::from_str(text);
    let root =
        StrictJson::deserialize(&mut de).map_err(|_| StrategyFallbackReason::PolicyInvalid)?;
    de.end()
        .map_err(|_| StrategyFallbackReason::PolicyInvalid)?;
    Ok(root)
}

fn strip_windows_verbatim(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", stripped)
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        s.into_owned()
    }
}

fn resolve_path_with_existing_ancestor(path: &Path, depth: usize) -> Result<PathBuf, ()> {
    if depth > MAX_SYMLINK_HOPS {
        return Err(());
    }
    let mut cur = PathBuf::new();
    let mut comps = path.components();
    while let Some(comp) = comps.next() {
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if let Ok(resolved) = fs::canonicalize(&cur) {
                    cur = PathBuf::from(strip_windows_verbatim(&resolved));
                }
                cur.pop();
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(resolved) = fs::canonicalize(&cur) {
                    cur = PathBuf::from(strip_windows_verbatim(&resolved));
                } else if let Ok(target) = fs::read_link(&cur) {
                    // Broken symlink or junction: resolve its target so a
                    // dangling link into the worktree is still caught.
                    let mut combined = if target.is_absolute() {
                        target
                    } else {
                        cur.parent().unwrap_or(Path::new("")).join(target)
                    };
                    for rest in comps {
                        combined.push(rest.as_os_str());
                    }
                    return resolve_path_with_existing_ancestor(&combined, depth + 1);
                }
            }
        }
    }
    Ok(cur)
}

fn path_is_inside_root(candidate: &Path, root: &Path) -> bool {
    let c_str = strip_windows_verbatim(candidate);
    let r_str = strip_windows_verbatim(root);
    if cfg!(windows) {
        let c_norm = c_str.replace('/', "\\").to_ascii_lowercase();
        let r_norm = r_str.replace('/', "\\").to_ascii_lowercase();
        let c_trim = c_norm.trim_end_matches('\\');
        let r_trim = r_norm.trim_end_matches('\\');
        c_trim == r_trim
            || c_trim
                .strip_prefix(r_trim)
                .is_some_and(|rest| rest.starts_with('\\'))
    } else {
        Path::new(&c_str).starts_with(Path::new(&r_str))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_builtin_registers_only_single_with_no_capabilities() {
        let reg = StrategyRegistry::v1_builtin();
        let single = reg.get("single").expect("single must be registered");
        assert_eq!(single.loop_kind, LoopKind::Single);
        assert!(single.required_capabilities.is_empty());
        assert!(!reg.contains("cascade"));
        assert!(!reg.contains("critique"));
        assert!(!reg.contains("react"));
    }

    #[test]
    fn strict_v1_rejects_duplicate_members_rules_and_wrong_types() {
        let reg = StrategyRegistry::v1_builtin();

        let valid = r#"{"version":1,"default":"single","allow":["single"],"fallback":"single"}"#;
        let parsed = reg.parse_and_validate_policy(valid.as_bytes()).unwrap();
        assert_eq!(parsed.version, 1);
        assert_eq!(parsed.default, "single");
        assert_eq!(parsed.allow, vec!["single".to_string()]);
        assert_eq!(parsed.fallback, "single");

        // Duplicate top-level JSON member.
        let dup = r#"{"version":1,"version":1,"default":"single","allow":["single"],"fallback":"single"}"#;
        assert_eq!(
            reg.parse_and_validate_policy(dup.as_bytes()),
            Err(StrategyFallbackReason::PolicyInvalid)
        );

        // `rules` is rejected in strict default-only v1.
        let with_rules =
            r#"{"version":1,"default":"single","allow":["single"],"rules":[],"fallback":"single"}"#;
        assert_eq!(
            reg.parse_and_validate_policy(with_rules.as_bytes()),
            Err(StrategyFallbackReason::PolicyInvalid)
        );

        // Float version is wrong type (`policy_invalid`), integer != 1 is `policy_unsupported_version`.
        let float_ver =
            r#"{"version":1.0,"default":"single","allow":["single"],"fallback":"single"}"#;
        assert_eq!(
            reg.parse_and_validate_policy(float_ver.as_bytes()),
            Err(StrategyFallbackReason::PolicyInvalid)
        );
        let v2 = r#"{"version":2,"default":"cascade","allow":["single","cascade"],"rules":[],"fallback":"single"}"#;
        assert_eq!(
            reg.parse_and_validate_policy(v2.as_bytes()),
            Err(StrategyFallbackReason::PolicyUnsupportedVersion)
        );
    }

    #[test]
    fn malformed_bytes_preserve_digest_and_never_leak_content() {
        let reg = StrategyRegistry::v1_builtin();
        let secret = "sk-live-secret-999999";
        let leaky = format!(
            r#"{{"version":1,"default":"single","allow":["single"],"fallback":"single","{}":"{}"}}"#,
            secret, secret
        );
        let expected_sha = sha256_hex(leaky.as_bytes());
        let src = StrategyPolicySource::from_bytes(leaky.into_bytes());
        let decision = reg.select_from_source(&src, &BTreeSet::new());

        assert_eq!(decision.strategy, "single");
        assert_eq!(decision.loop_kind, LoopKind::Single);
        assert_eq!(decision.policy_version, None);
        assert_eq!(
            decision.policy_sha256.as_deref(),
            Some(expected_sha.as_str())
        );
        assert_eq!(decision.rule_id, None);
        assert_eq!(decision.reason, Some(StrategyFallbackReason::PolicyInvalid));

        let payload_text = decision.selected_event_payload().to_string();
        assert!(!payload_text.contains(secret));
        let invalid_text = decision.fallback_event_payload().unwrap().to_string();
        assert!(!invalid_text.contains(secret));

        // Oversized policy does not read bytes => digest is None, reason policy_unreadable.
        let big = StrategyPolicySource::from_bytes(vec![b' '; MAX_STRATEGY_POLICY_BYTES + 1]);
        let d_big = reg.select_from_source(&big, &BTreeSet::new());
        assert_eq!(d_big.policy_sha256, None);
        assert_eq!(d_big.reason, Some(StrategyFallbackReason::PolicyUnreadable));
    }

    #[test]
    fn host_path_rejects_relative_and_inside_worktree_before_opening() {
        let dir = tempfile::tempdir().unwrap();
        let wt = dir.path().join("wt");
        fs::create_dir_all(&wt).unwrap();
        let inside = wt.join("policy.json");
        fs::write(
            &inside,
            r#"{"version":1,"default":"single","allow":["single"],"fallback":"single"}"#,
        )
        .unwrap();

        assert_eq!(
            StrategyPolicySource::load_host_policy(Path::new("relative/policy.json"), &wt, &[])
                .unwrap_err(),
            HostPolicyPathError::NotAbsolute
        );
        assert_eq!(
            StrategyPolicySource::load_host_policy(&inside, &wt, &[]).unwrap_err(),
            HostPolicyPathError::InsideWorktree
        );
        // Nonexistent path inside worktree is also rejected as InsideWorktree.
        assert_eq!(
            StrategyPolicySource::load_host_policy(&wt.join("missing.json"), &wt, &[]).unwrap_err(),
            HostPolicyPathError::InsideWorktree
        );
        // Nonexistent path outside worktree => PolicyAbsent with digest None.
        let outside_missing = dir.path().join("absent-policy.json");
        let absent_src =
            StrategyPolicySource::load_host_policy(&outside_missing, &wt, &[]).unwrap();
        assert_eq!(absent_src.sha256(), None);
        let d = StrategyRegistry::v1_builtin().select_from_source(&absent_src, &BTreeSet::new());
        assert_eq!(d.reason, Some(StrategyFallbackReason::PolicyAbsent));
        assert_eq!(d.policy_sha256, None);
        assert_eq!(d.rule_id, None);
    }
}
