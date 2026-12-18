//! Bounded host-owned capability broker — **approach A: composed primitives**.
//!
//! The Runtime keeps run authority (budgets, journal, cancellation, seal). This
//! module owns only the composition seam: capability registration, versioned
//! discovery, dependency ordering, host-mediated authorization, nested dispatch
//! and journal/replay of service results. It is built from a small number of
//! mature crates (`semver` for version requirements, `sha2` for content hashes)
//! plus a ~40-line stable topological sort. No framework dependency.
//!
//! Reentrancy: hosts live in `RefCell`s. A nested `host.call` borrows the target
//! host mutably; a call that would re-enter an already-in-flight host (self-call
//! or cycle) is rejected fail-closed with `ReentrancyDenied` instead of panicking.

use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::plugin::{LoadedPlugin, PluginToolHost, RpcError};
use crate::types::CancellationToken;

/// Maximum nested `host.call` depth. Bounds reentrancy; fail-closed beyond it.
pub const MAX_DEPTH: usize = 8;

/// Host-generated identifier for one top-level call tree (C2-R2.4).
///
/// Monotonic `u64` from the broker sequence: deterministic, dependency-free,
/// and stable across the run. A top-level call allocates the next id; every
/// nested `host.call` in that tree carries it unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CallTreeId(pub u64);

/// The in-flight `execute` context of the plugin that emitted a nested call
/// (C2-R2.4). `caller`/`capability` describe that context: the caller that
/// invoked the executing capability, and the capability being executed.
#[derive(Debug, Clone, Serialize)]
pub struct ParentCall {
    pub caller: String,
    pub capability: String,
    pub call_tree_id: CallTreeId,
    pub depth: usize,
}

/// One declared capability in a plugin manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDecl {
    pub name: String,
    pub version: String,
    pub tool: String,
    #[serde(default)]
    pub description: String,
}

/// One declared capability dependency in a plugin manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyDecl {
    pub capability: String,
    pub requirement: String,
}

#[derive(Debug, Clone)]
pub struct Capability {
    pub name: String,
    pub version: semver::Version,
    pub plugin_id: String,
    pub tool: String,
    pub deps: Vec<(String, semver::VersionReq)>,
}

#[derive(Debug, Clone, Default)]
pub struct Registry {
    pub caps: Vec<Capability>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrokerError {
    NotFound(String),
    VersionMismatch {
        name: String,
        requirement: String,
    },
    AuthorizationDenied {
        caller: String,
        capability: String,
    },
    ReentrancyDenied {
        capability: String,
    },
    DepthExceeded {
        capability: String,
    },
    DeadlineExceeded {
        capability: String,
    },
    HostMissing {
        plugin_id: String,
    },
    Plugin(String),
    /// Structured plugin-reported or transport error with its own code
    /// (e.g. `deadline_exceeded`, `cancelled`, or a plugin error code).
    Remote {
        code: String,
        message: String,
    },
    /// C6 fail-closed error when a mid-call termination fails to observe
    /// `ActiveProcesses == 0` within the bounded settlement window.
    SettlementUnknown {
        message: String,
        protocol_error: bool,
    },
    /// Wire/frame protocol desync in a plugin host (always fails closed with
    /// code `plugin_error` and aborts enclosing call trees).
    PluginProtocol(String),
    Protocol(String),
}

impl BrokerError {
    pub fn code(&self) -> String {
        match self {
            BrokerError::NotFound(_) => "capability_not_found".to_string(),
            BrokerError::VersionMismatch { .. } => "capability_version_mismatch".to_string(),
            BrokerError::AuthorizationDenied { .. } => "authorization_denied".to_string(),
            BrokerError::ReentrancyDenied { .. } => "reentrancy_denied".to_string(),
            BrokerError::DepthExceeded { .. } => "depth_exceeded".to_string(),
            BrokerError::DeadlineExceeded { .. } => "deadline_exceeded".to_string(),
            BrokerError::HostMissing { .. } => "host_missing".to_string(),
            BrokerError::Plugin(_) => "plugin_error".to_string(),
            BrokerError::Remote { code, .. } => code.clone(),
            BrokerError::SettlementUnknown { .. } => "settlement_unknown".to_string(),
            BrokerError::PluginProtocol(_) => "plugin_error".to_string(),
            BrokerError::Protocol(_) => "protocol_error".to_string(),
        }
    }

    pub fn message(&self) -> String {
        match self {
            BrokerError::NotFound(n) => format!("unknown capability {}", n),
            BrokerError::VersionMismatch { name, requirement } => {
                format!("no version of {} satisfies {}", name, requirement)
            }
            BrokerError::AuthorizationDenied { caller, capability } => {
                format!("caller {} is not authorized for {}", caller, capability)
            }
            BrokerError::ReentrancyDenied { capability } => format!(
                "capability {} is already in flight (reentrancy denied)",
                capability
            ),
            BrokerError::DepthExceeded { capability } => {
                format!("call depth exceeded at {}", capability)
            }
            BrokerError::DeadlineExceeded { capability } => {
                format!("deadline exceeded at {}", capability)
            }
            BrokerError::HostMissing { plugin_id } => {
                format!("no host for plugin {}", plugin_id)
            }
            BrokerError::Plugin(m) => m.clone(),
            BrokerError::Remote { message, .. } => message.clone(),
            BrokerError::SettlementUnknown { message, .. } => message.clone(),
            BrokerError::PluginProtocol(m) => m.clone(),
            BrokerError::Protocol(m) => m.clone(),
        }
    }

    pub(crate) fn to_rpc_error(&self) -> RpcError {
        match self {
            BrokerError::PluginProtocol(m) => RpcError::protocol("plugin_error", m),
            BrokerError::SettlementUnknown {
                message,
                protocol_error: true,
            } => RpcError::protocol("settlement_unknown", message),
            _ => RpcError::new(self.code(), self.message()),
        }
    }
}

/// Default-deny allow list of `(caller, capability)` pairs.
#[derive(Debug, Clone, Default)]
pub struct AuthorizationPolicy {
    allow: Vec<(String, String)>,
}

impl AuthorizationPolicy {
    pub fn new(allow: Vec<(String, String)>) -> Self {
        Self { allow }
    }

    /// Parse a default-deny allow-list:
    /// `{"allow": [{"caller": "plugin:x", "capability": "a.b"}]}`.
    pub fn from_json(text: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct PolicyFile {
            #[serde(default)]
            allow: Vec<Rule>,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Rule {
            caller: String,
            capability: String,
        }
        let f: PolicyFile =
            serde_json::from_str(text).map_err(|e| format!("parse capability policy: {}", e))?;
        Ok(Self::new(
            f.allow
                .into_iter()
                .map(|r| (r.caller, r.capability))
                .collect(),
        ))
    }

    pub fn entries(&self) -> Vec<(String, String)> {
        self.allow.clone()
    }

    pub fn allows(&self, caller: &str, capability: &str) -> bool {
        self.allow
            .iter()
            .any(|(c, cap)| c == caller && cap == capability)
    }
}

pub struct Broker {
    hosts: Vec<RefCell<PluginToolHost>>,
    plugin_host: HashMap<String, usize>,
    tool_map: HashMap<String, usize>,
    registry: RefCell<Registry>,
    frozen: RefCell<Option<Registry>>,
    frozen_dependencies: RefCell<Option<HashMap<String, Vec<(String, semver::VersionReq)>>>>,
    dependencies: RefCell<HashMap<String, Vec<(String, semver::VersionReq)>>>,
    sequence: Cell<u64>,
    policy: AuthorizationPolicy,
    events: RefCell<Vec<Value>>,
    next_tree_id: Cell<u64>,
}

impl Broker {
    pub fn new(policy: AuthorizationPolicy) -> Self {
        Self {
            hosts: Vec::new(),
            plugin_host: HashMap::new(),
            tool_map: HashMap::new(),
            registry: RefCell::new(Registry::default()),
            frozen: RefCell::new(None),
            frozen_dependencies: RefCell::new(None),
            dependencies: RefCell::new(HashMap::new()),
            sequence: Cell::new(0),
            policy,
            events: RefCell::new(Vec::new()),
            next_tree_id: Cell::new(0),
        }
    }

    pub fn set_policy(&mut self, policy: AuthorizationPolicy) {
        self.policy = policy;
    }

    /// Load a default-deny allow-list from a JSON file (C3-R3.2).
    pub fn set_policy_from_file(&mut self, path: &Path) -> Result<(), String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("read capability policy {}: {}", path.display(), e))?;
        let policy = AuthorizationPolicy::from_json(&text)?;
        self.policy = policy;
        Ok(())
    }

    /// Register an active tool host's dependencies and capabilities (no process yet).
    pub fn register_manifest(&self, loaded: &LoadedPlugin) -> Result<(), String> {
        self.register_manifest_for_roles(loaded, true)
    }

    /// Register an active loop caller without advertising an inactive tool host.
    pub(crate) fn register_loop_caller(&self, loaded: &LoadedPlugin) -> Result<(), String> {
        self.register_manifest_for_roles(loaded, false)
    }

    fn register_manifest_for_roles(
        &self,
        loaded: &LoadedPlugin,
        provides_capabilities: bool,
    ) -> Result<(), String> {
        let mut deps = Vec::new();
        for d in &loaded.manifest.dependencies {
            if !valid_capability_name(&d.capability) {
                return Err(format!("invalid dependency name {:?}", d.capability));
            }
            let req = semver::VersionReq::parse(&d.requirement).map_err(|e| {
                format!(
                    "dependency {} bad requirement {}: {}",
                    d.capability, d.requirement, e
                )
            })?;
            deps.push((d.capability.clone(), req));
        }
        let reg = self.registry.borrow();
        // Still validate every declaration, including inactive ones, but only
        // active tool hosts participate in the global provider registry.
        let registered = if provides_capabilities {
            reg.caps.as_slice()
        } else {
            &[]
        };
        let mut staged: Vec<Capability> = Vec::new();
        for c in &loaded.manifest.capabilities {
            if !valid_capability_name(&c.name)
                || !loaded.manifest.tools.iter().any(|t| t.name == c.tool)
            {
                return Err(format!(
                    "invalid capability name/tool {:?}/{:?}",
                    c.name, c.tool
                ));
            }
            let version = semver::Version::parse(&c.version)
                .map_err(|e| format!("capability {} bad version {}: {}", c.name, c.version, e))?;
            if registered.iter().chain(staged.iter()).any(|x| {
                x.name == c.name
                    && x.version == version
                    && x.plugin_id == loaded.manifest.id
                    && x.tool == c.tool
            }) {
                return Err(format!(
                    "capability {:?}@{} already registered",
                    c.name, c.version
                ));
            }
            if registered
                .iter()
                .chain(staged.iter())
                .any(|x| x.name == c.name && x.plugin_id != loaded.manifest.id)
            {
                return Err(format!(
                    "capability name {:?} is already provided by another plugin",
                    c.name
                ));
            }
            staged.push(Capability {
                name: c.name.clone(),
                version,
                plugin_id: loaded.manifest.id.clone(),
                tool: c.tool.clone(),
                deps: deps.clone(),
            });
        }
        drop(reg);
        if provides_capabilities {
            self.registry.borrow_mut().caps.extend(staged);
        }
        self.dependencies
            .borrow_mut()
            .insert(loaded.manifest.id.clone(), deps);
        Ok(())
    }

    /// Validate dependencies against the entire staged registry before any host spawns.
    pub fn validate_dependencies(&self) -> Result<(), String> {
        for (plugin, deps) in self.dependencies.borrow().iter() {
            for (name, req) in deps {
                self.resolve(name, &req.to_string())
                    .map_err(|e| format!("plugin {} dependency: {}", plugin, e.message()))?;
            }
        }
        Ok(())
    }

    pub fn clear_registry(&self) {
        self.registry.borrow_mut().caps.clear();
        self.dependencies.borrow_mut().clear();
        *self.frozen.borrow_mut() = None;
        *self.frozen_dependencies.borrow_mut() = None;
    }

    /// Bind the current registrations for a run. Discovery may see later registrations;
    /// dispatch cannot silently rebind a running call tree.
    pub fn freeze(&self) {
        *self.frozen.borrow_mut() = Some(self.registry.borrow().clone());
        *self.frozen_dependencies.borrow_mut() = Some(self.dependencies.borrow().clone());
    }

    /// Attach a spawned host; returns its index.
    pub fn attach_host(&mut self, loaded: &LoadedPlugin, host: PluginToolHost) -> usize {
        let idx = self.hosts.len();
        for t in &loaded.manifest.tools {
            self.tool_map.insert(t.name.clone(), idx);
        }
        self.plugin_host.insert(loaded.manifest.id.clone(), idx);
        self.hosts.push(RefCell::new(host));
        idx
    }

    pub fn host_index_for_tool(&self, tool: &str) -> Option<usize> {
        self.tool_map.get(tool).copied()
    }

    pub fn host_count(&self) -> usize {
        self.hosts.len()
    }

    /// C1-R1.5 discovery.
    pub fn list(&self) -> Vec<Capability> {
        self.registry.borrow().caps.clone()
    }

    pub fn host_borrow_mut(&self, idx: usize) -> Option<std::cell::RefMut<'_, PluginToolHost>> {
        self.hosts.get(idx).map(|h| h.borrow_mut())
    }

    pub fn resolve(&self, name: &str, requirement: &str) -> Result<Capability, BrokerError> {
        let req = semver::VersionReq::parse(requirement).map_err(|e| {
            BrokerError::Protocol(format!("bad requirement {}: {}", requirement, e))
        })?;
        let reg = self.registry.borrow();
        let mut best: Option<&Capability> = None;
        for c in &reg.caps {
            if c.name == name && req.matches(&c.version) {
                if best
                    .map(|b| {
                        c.version > b.version
                            || (c.version == b.version
                                && (c.plugin_id.as_str(), c.tool.as_str())
                                    < (b.plugin_id.as_str(), b.tool.as_str()))
                    })
                    .unwrap_or(true)
                {
                    best = Some(c);
                }
            }
        }
        match best {
            Some(c) => Ok(c.clone()),
            None => {
                if reg.caps.iter().any(|c| c.name == name) {
                    Err(BrokerError::VersionMismatch {
                        name: name.into(),
                        requirement: requirement.into(),
                    })
                } else {
                    Err(BrokerError::NotFound(name.into()))
                }
            }
        }
    }

    fn resolve_bound(&self, name: &str, requirement: &str) -> Result<Capability, BrokerError> {
        let frozen = self.frozen.borrow();
        let Some(reg) = frozen.as_ref() else {
            return self.resolve(name, requirement);
        };
        let req = semver::VersionReq::parse(requirement)
            .map_err(|e| BrokerError::Protocol(e.to_string()))?;
        let mut found: Vec<_> = reg
            .caps
            .iter()
            .filter(|c| c.name == name && req.matches(&c.version))
            .collect();
        found.sort_by(|a, b| {
            b.version
                .cmp(&a.version)
                .then_with(|| a.plugin_id.cmp(&b.plugin_id))
                .then_with(|| a.tool.cmp(&b.tool))
        });
        found.first().cloned().cloned().ok_or_else(|| {
            if reg.caps.iter().any(|c| c.name == name) {
                BrokerError::VersionMismatch {
                    name: name.into(),
                    requirement: requirement.into(),
                }
            } else {
                BrokerError::NotFound(name.into())
            }
        })
    }

    /// Authorized capability call (host service `capability.call`), as a
    /// top-level call-tree root.
    pub fn call(
        &self,
        caller: &str,
        capability: &str,
        args: Value,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<Value, BrokerError> {
        self.call_scoped(caller, capability, args, deadline, cancel, None)
    }

    /// Nested capability call emitted by an in-flight plugin `execute`.
    pub fn call_nested(
        &self,
        caller: &str,
        capability: &str,
        args: Value,
        deadline: Instant,
        cancel: &CancellationToken,
        parent: ParentCall,
    ) -> Result<Value, BrokerError> {
        self.call_scoped(caller, capability, args, deadline, cancel, Some(parent))
    }

    fn call_scoped(
        &self,
        caller: &str,
        capability: &str,
        args: Value,
        deadline: Instant,
        cancel: &CancellationToken,
        scope: Option<ParentCall>,
    ) -> Result<Value, BrokerError> {
        let (call_tree_id, depth, parent) = match scope {
            None => {
                let id = CallTreeId(self.next_tree_id.get() + 1);
                self.next_tree_id.set(id.0);
                (id, 0, None)
            }
            Some(p) => (p.call_tree_id, p.depth + 1, Some(p)),
        };
        if !self.policy.allows(caller, capability) {
            self.record_event(json!({
                "event": "capability_authorization_denied",
                "caller": caller,
                "capability": capability,
                "call_tree_id": call_tree_id.0,
                "parent": parent,
            }));
            return Err(BrokerError::AuthorizationDenied {
                caller: caller.into(),
                capability: capability.into(),
            });
        }
        let frozen = self.frozen_dependencies.borrow();
        let live = self.dependencies.borrow();
        let deps = frozen.as_ref().unwrap_or(&live);
        let requirement = deps
            .get(caller.strip_prefix("plugin:").unwrap_or(""))
            .and_then(|ds| {
                ds.iter()
                    .find(|(n, _)| n == capability)
                    .map(|(_, r)| r.to_string())
            })
            .unwrap_or_else(|| "*".into());
        let cap = match self.resolve_bound(capability, &requirement) {
            Ok(cap) => cap,
            Err(e) => {
                self.record_failure(caller, capability, &e, call_tree_id, parent.as_ref());
                return Err(e);
            }
        };
        let (v, _raw, _trunc) = self.dispatch(
            &cap, caller, args, deadline, cancel, true, call_tree_id, depth, parent,
        )?;
        Ok(v)
    }

    /// Top-level model-issued plugin execution. No capability authorization
    /// (the model/tool policy already admitted it), but nested `host.call`
    /// requests are still dispatched and authorized.
    pub fn execute_host(
        &self,
        host_idx: usize,
        tool: &str,
        args: Value,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Result<(String, bool), BrokerError> {
        let plugin_id = self
            .hosts
            .get(host_idx)
            .ok_or_else(|| BrokerError::HostMissing {
                plugin_id: format!("index {}", host_idx),
            })?
            .borrow()
            .plugin_id
            .clone();
        let cap = Capability {
            name: tool.to_string(),
            version: semver::Version::new(0, 0, 0),
            plugin_id,
            tool: tool.to_string(),
            deps: vec![],
        };
        let call_tree_id = CallTreeId(self.next_tree_id.get() + 1);
        self.next_tree_id.set(call_tree_id.0);
        let (_v, raw, trunc) = self.dispatch(
            &cap, "model", args, deadline, cancel, false, call_tree_id, 0, None,
        )?;
        Ok((raw, trunc))
    }

    fn dispatch(
        &self,
        cap: &Capability,
        caller: &str,
        args: Value,
        deadline: Instant,
        cancel: &CancellationToken,
        capability_event: bool,
        call_tree_id: CallTreeId,
        depth: usize,
        parent: Option<ParentCall>,
    ) -> Result<(Value, String, bool), BrokerError> {
        let start_seq = self.sequence.get();
        let operation = (|| -> Result<(Value, String, bool), BrokerError> {
            let host_idx =
                *self
                    .plugin_host
                    .get(&cap.plugin_id)
                    .ok_or_else(|| BrokerError::HostMissing {
                        plugin_id: cap.plugin_id.clone(),
                    })?;
            let timeout = deadline
                .checked_duration_since(Instant::now())
                .ok_or_else(|| BrokerError::DeadlineExceeded {
                    capability: cap.name.clone(),
                })?;
            if timeout.is_zero() {
                return Err(BrokerError::DeadlineExceeded {
                    capability: cap.name.clone(),
                });
            }
            if depth >= MAX_DEPTH {
                return Err(BrokerError::DepthExceeded {
                    capability: cap.name.clone(),
                });
            }
            let host = self
                .hosts
                .get(host_idx)
                .ok_or_else(|| BrokerError::HostMissing {
                    plugin_id: cap.plugin_id.clone(),
                })?;
            let mut borrow = host
                .try_borrow_mut()
                .map_err(|_| BrokerError::ReentrancyDenied {
                    capability: cap.name.clone(),
                })?;
            let plugin_id = borrow.plugin_id.clone();
            let call_seq = if capability_event {
                let seq = self.sequence.get() + 1;
                self.sequence.set(seq);
                self.record_event(json!({
                    "event": "capability_call",
                    "capability": cap.name,
                    "capability_version": cap.version.to_string(),
                    "provider_plugin_id": cap.plugin_id,
                    "tool": cap.tool,
                    "caller": caller,
                    "args": args,
                    "args_hash": content_hash(&cap.name, caller, &args),
                    "canonicalization": crate::replay::MODE_LEGACY_SERDE_V1,
                    "hash_version": crate::replay::HASH_DOMAIN,
                    "seq": seq,
                    "call_tree_id": call_tree_id.0,
                    "depth": depth,
                    "parent": parent,
                }));
                Some(seq)
            } else {
                None
            };
            let outcome = {
                let mut handler = |method: &str, params: &Value| -> Result<Value, RpcError> {
                    if method != "host.call" {
                        return Err(RpcError::new(
                            "unknown_method",
                            format!("unknown method {}", method),
                        ));
                    }
                    let target = params
                        .get("capability")
                        .and_then(Value::as_str)
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| RpcError::new("invalid_params", "missing capability"))?
                        .to_string();
                    let nargs = params.get("args").cloned().unwrap_or(json!({}));
                    let requested = match params.get("deadline_ms") {
                        None => None,
                        Some(v) => Some(v.as_u64().ok_or_else(|| {
                            RpcError::new(
                                "invalid_params",
                                "deadline_ms must be an unsigned integer",
                            )
                        })?),
                    };
                    let nested_deadline = requested
                        .map(|ms| (Instant::now() + Duration::from_millis(ms)).min(deadline))
                        .unwrap_or(deadline);
                    let identity = format!("plugin:{}", plugin_id);
                    let parent = ParentCall {
                        caller: caller.to_string(),
                        capability: cap.name.clone(),
                        call_tree_id,
                        depth,
                    };
                    self.call_nested(&identity, &target, nargs, nested_deadline, cancel, parent)
                        .map_err(|e| e.to_rpc_error())
                };
                let outcome = borrow.execute_with_cancel_and_dispatch(
                    &cap.tool,
                    &args,
                    deadline,
                    cancel,
                    &mut handler,
                );
                for ev in borrow.take_settlement_events() {
                    self.record_event(ev);
                }
                outcome
            };
            match outcome {
                Ok((raw, truncated)) => {
                    let v: Value =
                        serde_json::from_str(&raw).unwrap_or_else(|_| json!({ "output": raw }));
                    if let Some(seq) = call_seq {
                        self.record_event(json!({
                            "event": "capability_result",
                            "capability": cap.name,
                            "capability_version": cap.version.to_string(),
                            "provider_plugin_id": cap.plugin_id,
                            "tool": cap.tool,
                            "caller": caller,
                            "result": v,
                            "result_hash": content_hash(&cap.name, caller, &v),
                            "canonicalization": crate::replay::MODE_LEGACY_SERDE_V1,
                            "hash_version": crate::replay::HASH_DOMAIN,
                            "call_seq": seq,
                            "call_tree_id": call_tree_id.0,
                            "depth": depth,
                            "parent": parent,
                        }));
                    }
                    Ok((v, raw, truncated))
                }
                Err(e) => {
                    if let Some(seq) = call_seq {
                        self.record_event(json!({
                            "event": "capability_error",
                            "capability": cap.name,
                            "capability_version": cap.version.to_string(),
                            "provider_plugin_id": cap.plugin_id,
                            "tool": cap.tool,
                            "caller": caller,
                            "code": e.code,
                            "error": e.message,
                            "call_seq": seq,
                            "call_tree_id": call_tree_id.0,
                            "depth": depth,
                            "parent": parent,
                        }));
                    }
                    if e.code == "settlement_unknown" {
                        Err(BrokerError::SettlementUnknown {
                            message: e.message,
                            protocol_error: e.protocol_error,
                        })
                    } else if e.protocol_error {
                        Err(BrokerError::PluginProtocol(e.message))
                    } else {
                        Err(BrokerError::Remote {
                            code: e.code,
                            message: e.message,
                        })
                    }
                }
            }
        })();
        if let Err(e) = &operation {
            // Pre-dispatch failures have no call event. Dispatched failures were
            // already paired with their call above.
            if capability_event && self.sequence.get() == start_seq {
                self.record_failure(caller, &cap.name, e, call_tree_id, parent.as_ref());
            }
        }
        operation
    }

    fn record_failure(
        &self,
        caller: &str,
        capability: &str,
        error: &BrokerError,
        call_tree_id: CallTreeId,
        parent: Option<&ParentCall>,
    ) {
        self.record_event(json!({
            "event": "capability_error",
            "caller": caller,
            "capability": capability,
            "code": error.code(),
            "error": error.message(),
            "call_tree_id": call_tree_id.0,
            "parent": parent,
        }));
    }

    pub fn drain_events(&self) -> Vec<Value> {
        std::mem::take(&mut *self.events.borrow_mut())
    }

    fn record_event(&self, v: Value) {
        self.events.borrow_mut().push(v);
    }
}

/// Deterministic dependency-order spawn plan (C4-R4.2).
///
/// `loads` are the tool-plugin manifests in declaration order. The returned
/// indices order spawning so that a capability provider spawns before every
/// plugin that depends on it. Ties keep declaration order (stable Kahn with a
/// min-heap by index). A dependency cycle among the manifests is an error, so
/// validation fails closed before any subprocess is created.
pub fn spawn_order(loads: &[LoadedPlugin]) -> Result<Vec<usize>, String> {
    let n = loads.len();
    let mut provider: HashMap<&str, usize> = HashMap::new();
    for (i, l) in loads.iter().enumerate() {
        for c in &l.manifest.capabilities {
            provider.entry(c.name.as_str()).or_insert(i);
        }
    }
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indeg = vec![0usize; n];
    for (i, l) in loads.iter().enumerate() {
        for d in &l.manifest.dependencies {
            if let Some(&p) = provider.get(d.capability.as_str()) {
                if p == i {
                    return Err("plugin dependency cycle detected".into());
                }
                adj[p].push(i);
                indeg[i] += 1;
            }
        }
    }
    let mut ready: BinaryHeap<Reverse<usize>> = BinaryHeap::new();
    for (i, &d) in indeg.iter().enumerate() {
        if d == 0 {
            ready.push(Reverse(i));
        }
    }
    let mut order = Vec::with_capacity(n);
    while let Some(Reverse(i)) = ready.pop() {
        order.push(i);
        for &j in &adj[i] {
            indeg[j] -= 1;
            if indeg[j] == 0 {
                ready.push(Reverse(j));
            }
        }
    }
    if order.len() != n {
        return Err("plugin dependency cycle detected".into());
    }
    Ok(order)
}

fn valid_capability_name(name: &str) -> bool {
    let mut parts = name.split('.');
    parts.clone().count() == 2
        && parts.all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// Content hash over `(capability, caller, value)`. Deterministic for the same
/// `Value`; canonicalization (JCS) is a separate decision, not applied here.
pub fn content_hash(capability: &str, caller: &str, value: &Value) -> String {
    let mut h = Sha256::new();
    h.update(b"vbag-cap/1");
    h.update(capability.as_bytes());
    h.update(caller.as_bytes());
    h.update(serde_json::to_string(value).unwrap_or_default().as_bytes());
    format!("{:x}", h.finalize())
}

#[cfg(test)]
mod phase1_regression_tests {
    use super::*;
    use crate::plugin::{PluginEntry, PluginManifest, PluginToolDecl};
    use std::path::PathBuf;

    fn manifest(id: &str, caps: &[(&str, &str, &str)], deps: &[(&str, &str)]) -> LoadedPlugin {
        LoadedPlugin {
            manifest: PluginManifest {
                id: id.into(),
                version: "0.1.0".into(),
                protocol_version: "1".into(),
                roles: vec!["tool".into()],
                backend: "subprocess".into(),
                entry: PluginEntry {
                    command: vec!["python".into()],
                },
                tools: caps
                    .iter()
                    .map(|(_, _, t)| PluginToolDecl {
                        name: (*t).into(),
                        description: String::new(),
                        parameters: json!({}),
                    })
                    .collect(),
                capabilities: caps
                    .iter()
                    .map(|(n, v, t)| CapabilityDecl {
                        name: (*n).into(),
                        version: (*v).into(),
                        tool: (*t).into(),
                        description: String::new(),
                    })
                    .collect(),
                dependencies: deps
                    .iter()
                    .map(|(n, r)| DependencyDecl {
                        capability: (*n).into(),
                        requirement: (*r).into(),
                    })
                    .collect(),
                api_key_env: vec![],
                endpoints: vec![],
                browser_capabilities: None,
            },
            dir: PathBuf::new(),
            manifest_sha256: String::new(),
            code_sha256: vec![],
        }
    }

    #[test]
    fn frozen_resolution_and_dependency_constraints_do_not_rebind() {
        let b = Broker::new(AuthorizationPolicy::default());
        b.register_manifest(&manifest("calc", &[("math.add", "1.2.0", "add")], &[]))
            .unwrap();
        b.register_manifest(&manifest("driver", &[], &[("math.add", "<2.0.0")]))
            .unwrap();
        b.validate_dependencies().unwrap();
        b.freeze();
        b.register_manifest(&manifest("calc", &[("math.add", "2.0.0", "add")], &[]))
            .unwrap();
        assert_eq!(
            b.resolve("math.add", "*").unwrap().version.to_string(),
            "2.0.0"
        );
        assert_eq!(
            b.resolve_bound("math.add", "*")
                .unwrap()
                .version
                .to_string(),
            "1.2.0"
        );
        b.register_manifest(&manifest("driver", &[], &[("math.add", ">=2.0.0")]))
            .unwrap();
        assert_eq!(
            b.frozen_dependencies.borrow().as_ref().unwrap()["driver"][0]
                .1
                .to_string(),
            "<2.0.0"
        );
        let missing = Broker::new(AuthorizationPolicy::default());
        missing
            .register_manifest(&manifest("driver", &[], &[("math.unknown", ">=1.0.0")]))
            .unwrap();
        assert!(missing.validate_dependencies().is_err());
    }

    #[test]
    fn same_version_distinct_tools_resolve_stably() {
        let b = Broker::new(AuthorizationPolicy::default());
        b.register_manifest(&manifest(
            "calc",
            &[
                ("math.add", "1.0.0", "ztool"),
                ("math.add", "1.0.0", "atool"),
            ],
            &[],
        ))
        .unwrap();
        assert_eq!(b.resolve("math.add", "*").unwrap().tool, "atool");
    }

    #[test]
    fn depth_and_missing_capability_failures_are_journaled_without_orphan_calls() {
        let loaded = crate::plugin::load_plugin(
            "calc",
            Some(&PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("plugins")),
            "tool",
        )
        .unwrap();
        let mut b = Broker::new(AuthorizationPolicy::new(vec![
            ("plugin:driver".into(), "math.add".into()),
            ("plugin:driver".into(), "unknown.cap".into()),
        ]));
        b.register_manifest(&loaded).unwrap();
        let host = PluginToolHost::spawn(&loaded, &[]).unwrap();
        b.attach_host(&loaded, host);
        let deep_parent = ParentCall {
            caller: "plugin:driver".into(),
            capability: "math.add".into(),
            call_tree_id: CallTreeId(1),
            depth: MAX_DEPTH - 1,
        };
        let err = b
            .call_nested(
                "plugin:driver",
                "math.add",
                json!({}),
                Instant::now() + Duration::from_secs(1),
                &CancellationToken::new(),
                deep_parent,
            )
            .unwrap_err();
        assert_eq!(err.code(), "depth_exceeded");
        assert_eq!(b.drain_events()[0]["code"], "depth_exceeded");
        let err = b
            .call(
                "plugin:driver",
                "unknown.cap",
                json!({}),
                Instant::now() + Duration::from_secs(1),
                &CancellationToken::new(),
            )
            .unwrap_err();
        assert_eq!(err.code(), "capability_not_found");
        let events = b.drain_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["event"], "capability_error");
    }

    #[test]
    fn malformed_capability_declarations_refuse_unknown_fields() {
        assert!(serde_json::from_value::<CapabilityDecl>(json!({
            "name":"math.add","version":"1.0.0","tool":"add","unexpected":true
        }))
        .is_err());
        assert!(serde_json::from_value::<DependencyDecl>(json!({
            "capability":"math.add","requirement":"*","typo":true
        }))
        .is_err());
    }
}
