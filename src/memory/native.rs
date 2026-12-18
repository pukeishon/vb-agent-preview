//! Native local file-backed [`MemoryPort`] implementation (M1).
//!
//! Zero credentials, zero model weights, zero external service, zero network,
//! zero memory-specific inference, zero extra Cargo dependencies.
//!
//! On-disk layout inside `<store_dir>` (always outside the Git worktree):
//! - `store.json`  — canonical durable records, revocations, operation receipts,
//!                   and monotonic `store_epoch`
//! - `epoch.seal`  — companion monotonic epoch + SHA-256 + revocation seal to
//!                   detect and refuse stale-backup rollbacks fail-closed
//! - `fence.json`  — present while a mutation is in-flight or failed with an
//!                   ambiguous outcome (`AfterCommitBeforeResponse` or
//!                   `AtHostAuditReadback`); persists across restarts until
//!                   explicitly reconciled by the exact original `operation_id`
//! - `audit.jsonl` — append-only host audit & reconciliation log

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::types::{hash_json, now_ms, sha256_hex};

use super::{
    smart, validate_id, validate_key, validate_op_id, validate_scope, ContentPayload,
    EnrollRequest, EvidenceBinding, EvidenceRelation, EvidenceRelationKind, FenceState,
    ImportReport, MemoryError, MemoryPort, MemoryRecord, MutationFault, OpenSelector,
    PortableBundle, Provenance, ReconcileOutcome, RecordKind, RecordStatus, SearchHit, SearchQuery,
    SmartSaveOutcome, SmartSaveRequest, SupersedeRequest, SupersedeResult, TransitionKind,
    TransitionRequest, TrustLevel, BUNDLE_SCHEMA, MAX_SEARCH_LIMIT, RECORD_SCHEMA,
};

const STORE_SCHEMA: &str = "vb-agent-native-memory-store/1";
const SEAL_SCHEMA: &str = "vb-agent-native-memory-seal/1";
const COMMIT_INTENT_SCHEMA: &str = "vb-agent-native-memory-commit-intent/1";
const STORE_FILE: &str = "store.json";
const SEAL_FILE: &str = "epoch.seal";
const COMMIT_INTENT_FILE: &str = "commit.intent";
const FENCE_FILE: &str = "fence.json";
const AUDIT_FILE: &str = "audit.jsonl";
const BUNDLE_IMPORT_TARGET_ID: &str = "__bundle_import__";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationEntry {
    operation_id: String,
    scope: String,
    request_fingerprint: String,
    target_id: String,
    target_revision: u64,
    record_sha256: String,
    committed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreData {
    schema: String,
    store_epoch: u64,
    records: BTreeMap<String, MemoryRecord>,
    revocations: BTreeSet<String>,
    operations: BTreeMap<String, OperationEntry>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    evidence_bindings: BTreeMap<String, EvidenceBinding>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    evidence_relations: Vec<EvidenceRelation>,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            schema: STORE_SCHEMA.into(),
            store_epoch: 0,
            records: BTreeMap::new(),
            revocations: BTreeSet::new(),
            operations: BTreeMap::new(),
            evidence_bindings: BTreeMap::new(),
            evidence_relations: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochSeal {
    schema: String,
    store_epoch: u64,
    store_sha256: String,
    revocations: BTreeSet<String>,
}

/// Durable commit intent written before replacing `store.json` and cleared
/// after `epoch.seal` is updated (N1). Enables cryptographically verified
/// roll-forward recovery through `reconcile` if the process is interrupted
/// between `store.json` and `epoch.seal` replacement, without weakening
/// `MEMORY_STALE_STORE`, `MEMORY_CORRUPT_STORE`, or `MEMORY_FENCED`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommitIntent {
    schema: String,
    operation_id: String,
    previous_epoch: u64,
    previous_store_sha256: String,
    next_epoch: u64,
    next_store_sha256: String,
    next_revocations: BTreeSet<String>,
    #[serde(default)]
    is_bundle_import: bool,
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomic file write + fsync + replace (temp file in same directory).
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), MemoryError> {
    write_atomic_with_pre_rename_hook(path, bytes, || Ok(()))
}

fn write_atomic_with_pre_rename_hook<F>(
    path: &Path,
    bytes: &[u8],
    before_rename: F,
) -> Result<(), MemoryError>
where
    F: FnOnce() -> Result<(), MemoryError>,
{
    let parent = path.parent().ok_or_else(|| {
        MemoryError::Unavailable(format!("cannot determine parent dir for {:?}", path))
    })?;
    fs::create_dir_all(parent).map_err(|e| {
        MemoryError::Unavailable(format!("cannot create store dir {:?}: {}", parent, e))
    })?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{}.tmp.{}.{}.{}",
        path.file_name().and_then(|s| s.to_str()).unwrap_or("mem"),
        std::process::id(),
        now_ms(),
        seq
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| MemoryError::Unavailable(format!("create temp {:?}: {}", tmp, e)))?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| {
            let _ = fs::remove_file(&tmp);
            MemoryError::Unavailable(format!("write temp {:?}: {}", tmp, e))
        })?;
    drop(f);
    if let Err(e) = before_rename() {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // Single-step replace: Rust stdlib `fs::rename` on Windows uses
    // `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING)` (with `FileRenameInfoEx`
    // fallback), avoiding any destructive remove-then-rename window where the
    // destination could vanish. Arbitrary power-loss / parent-dir fsync
    // remains outside M1 scope per the approved roadmap.
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        MemoryError::Unavailable(format!("rename {:?} -> {:?}: {}", tmp, path, e))
    })?;
    Ok(())
}

fn append_audit_line(audit_path: &Path, entry: &serde_json::Value) -> Result<(), MemoryError> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(audit_path)
        .map_err(|e| MemoryError::Unavailable(format!("open audit log {:?}: {}", audit_path, e)))?;
    let line = serde_json::to_string(entry)
        .map_err(|e| MemoryError::Unavailable(format!("serialize audit entry: {}", e)))?;
    writeln!(f, "{}", line)
        .and_then(|_| f.sync_all())
        .map_err(|e| MemoryError::Unavailable(format!("write audit log: {}", e)))?;
    Ok(())
}

/// Native file-backed [`MemoryPort`] store.
pub struct NativeMemoryStore {
    root: PathBuf,
    #[cfg(test)]
    smart_fault: MutationFault,
}

impl NativeMemoryStore {
    #[cfg(test)]
    pub(crate) fn with_smart_fault_for_test(mut self, fault: MutationFault) -> Self {
        self.smart_fault = fault;
        self
    }

    /// Open an existing store strictly (read/reconcile/runtime path).
    /// Missing store directory or missing `store.json` returns
    /// [`MemoryError::Unavailable`], NEVER `NotFound`.
    pub fn open_existing(root: &Path) -> Result<Self, MemoryError> {
        if !root.exists() || !root.is_dir() {
            return Err(MemoryError::Unavailable(format!(
                "memory store directory {:?} does not exist or is not accessible",
                root
            )));
        }
        let store_path = root.join(STORE_FILE);
        if !store_path.is_file() {
            return Err(MemoryError::Unavailable(format!(
                "memory store file {:?} is missing",
                store_path
            )));
        }
        let me = Self {
            root: root.to_path_buf(),
            #[cfg(test)]
            smart_fault: MutationFault::None,
        };
        // Validate integrity and epoch seal immediately on open.
        // Permit opening (read-only, no disk mutation) ONLY if a fenced,
        // cryptographically verified torn commit intent is pending reconciliation;
        // normal reads/writes remain blocked by MEMORY_FENCED and genuine stale
        // backups or tampered stores still fail closed with MEMORY_STALE_STORE.
        match me.load_verified() {
            Ok(_) => Ok(me),
            Err(stale @ MemoryError::StaleStore(_)) => {
                if me.verify_torn_commit_intent()?.is_some() {
                    Ok(me)
                } else {
                    Err(stale)
                }
            }
            Err(e) => Err(e),
        }
    }

    /// Open an existing store or initialize a fresh empty store (owner write/CLI
    /// enrollment & import path).
    pub fn open_or_create(root: &Path) -> Result<Self, MemoryError> {
        if root.exists() && !root.is_dir() {
            return Err(MemoryError::Unavailable(format!(
                "memory store path {:?} exists and is not a directory",
                root
            )));
        }
        fs::create_dir_all(root).map_err(|e| {
            MemoryError::Unavailable(format!("cannot create store dir {:?}: {}", root, e))
        })?;
        let me = Self {
            root: root.to_path_buf(),
            #[cfg(test)]
            smart_fault: MutationFault::None,
        };
        let store_path = me.store_path();
        if !store_path.exists() {
            // If an epoch.seal already exists without store.json, refuse to re-init (stale/corrupt)!
            if me.seal_path().exists() {
                return Err(MemoryError::StaleStore(
                    "epoch.seal exists without store.json; refusing silent re-initialization".into(),
                ));
            }
            let init = StoreData::default();
            me.persist_initial_store_and_seal(&init)?;
        } else {
            match me.load_verified() {
                Ok(_) => {}
                Err(stale @ MemoryError::StaleStore(_)) => {
                    if me.verify_torn_commit_intent()?.is_none() {
                        return Err(stale);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Ok(me)
    }

    fn store_path(&self) -> PathBuf {
        self.root.join(STORE_FILE)
    }

    fn seal_path(&self) -> PathBuf {
        self.root.join(SEAL_FILE)
    }

    fn commit_intent_path(&self) -> PathBuf {
        self.root.join(COMMIT_INTENT_FILE)
    }

    fn fence_path(&self) -> PathBuf {
        self.root.join(FENCE_FILE)
    }

    fn audit_path(&self) -> PathBuf {
        self.root.join(AUDIT_FILE)
    }

    fn read_commit_intent(&self) -> Result<Option<CommitIntent>, MemoryError> {
        let p = self.commit_intent_path();
        if !p.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&p)
            .map_err(|e| MemoryError::Unavailable(format!("read commit.intent: {}", e)))?;
        let intent: CommitIntent = serde_json::from_str(&raw)
            .map_err(|e| MemoryError::CorruptStore(format!("corrupt commit.intent: {}", e)))?;
        if intent.schema != COMMIT_INTENT_SCHEMA {
            return Err(MemoryError::CorruptStore(format!(
                "unsupported commit.intent schema {:?}",
                intent.schema
            )));
        }
        Ok(Some(intent))
    }

    fn write_commit_intent(&self, intent: &CommitIntent) -> Result<(), MemoryError> {
        let bytes = serde_json::to_vec_pretty(intent)
            .map_err(|e| MemoryError::Unavailable(format!("serialize commit.intent: {}", e)))?;
        write_atomic(&self.commit_intent_path(), &bytes)
    }

    fn clear_commit_intent(&self) -> Result<(), MemoryError> {
        let p = self.commit_intent_path();
        if p.exists() {
            fs::remove_file(&p)
                .map_err(|e| MemoryError::Unavailable(format!("clear commit.intent: {}", e)))?;
        }
        Ok(())
    }

    fn read_seal(&self) -> Result<EpochSeal, MemoryError> {
        let seal_path = self.seal_path();
        if !seal_path.exists() {
            return Err(MemoryError::CorruptStore(
                "missing epoch.seal for existing store.json".into(),
            ));
        }
        let seal_raw = fs::read_to_string(&seal_path)
            .map_err(|e| MemoryError::Unavailable(format!("cannot read epoch.seal: {}", e)))?;
        let seal: EpochSeal = serde_json::from_str(&seal_raw)
            .map_err(|e| MemoryError::CorruptStore(format!("malformed epoch.seal: {}", e)))?;
        if seal.schema != SEAL_SCHEMA {
            return Err(MemoryError::CorruptStore(format!(
                "unsupported seal schema {:?}",
                seal.schema
            )));
        }
        Ok(seal)
    }

    fn read_fence(&self) -> Result<Option<FenceState>, MemoryError> {
        let p = self.fence_path();
        if !p.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&p)
            .map_err(|e| MemoryError::Unavailable(format!("read fence.json: {}", e)))?;
        let state: FenceState = serde_json::from_str(&raw)
            .map_err(|e| MemoryError::CorruptStore(format!("corrupt fence.json: {}", e)))?;
        Ok(Some(state))
    }

    fn write_fence(&self, fence: &FenceState) -> Result<(), MemoryError> {
        let bytes = serde_json::to_vec_pretty(fence)
            .map_err(|e| MemoryError::Unavailable(format!("serialize fence: {}", e)))?;
        write_atomic(&self.fence_path(), &bytes)
    }

    fn clear_fence(&self) -> Result<(), MemoryError> {
        let p = self.fence_path();
        if p.exists() {
            fs::remove_file(&p)
                .map_err(|e| MemoryError::Unavailable(format!("clear fence.json: {}", e)))?;
        }
        Ok(())
    }

    fn require_unfenced(&self) -> Result<(), MemoryError> {
        if let Some(f) = self.read_fence()? {
            return Err(MemoryError::Fenced {
                operation_id: f.operation_id,
                reason: f.reason,
            });
        }
        Ok(())
    }

    /// Load `store.json` and verify against `epoch.seal` (rejecting corrupted
    /// files, stale backups, or missing revocations fail-closed).
    fn load_verified(&self) -> Result<StoreData, MemoryError> {
        let store_bytes = fs::read(self.store_path()).map_err(|e| {
            MemoryError::Unavailable(format!("cannot read store.json: {}", e))
        })?;
        let store_sha = sha256_hex(&store_bytes);
        let data: StoreData = serde_json::from_slice(&store_bytes)
            .map_err(|e| MemoryError::CorruptStore(format!("malformed store.json: {}", e)))?;
        if data.schema != STORE_SCHEMA {
            return Err(MemoryError::CorruptStore(format!(
                "unsupported store schema {:?}",
                data.schema
            )));
        }
        let seal_path = self.seal_path();
        if !seal_path.exists() {
            return Err(MemoryError::CorruptStore(
                "missing epoch.seal for existing store.json".into(),
            ));
        }
        let seal_raw = fs::read_to_string(&seal_path)
            .map_err(|e| MemoryError::Unavailable(format!("cannot read epoch.seal: {}", e)))?;
        let seal: EpochSeal = serde_json::from_str(&seal_raw)
            .map_err(|e| MemoryError::CorruptStore(format!("malformed epoch.seal: {}", e)))?;
        if seal.schema != SEAL_SCHEMA {
            return Err(MemoryError::CorruptStore(format!(
                "unsupported seal schema {:?}",
                seal.schema
            )));
        }
        if data.store_epoch < seal.store_epoch {
            return Err(MemoryError::StaleStore(format!(
                "store_epoch {} is older than sealed epoch {} (stale backup rejected)",
                data.store_epoch, seal.store_epoch
            )));
        }
        if store_sha != seal.store_sha256 {
            return Err(MemoryError::StaleStore(format!(
                "store.json digest {} does not match sealed digest {} (tampered or stale backup)",
                store_sha, seal.store_sha256
            )));
        }
        for rev in &seal.revocations {
            if !data.revocations.contains(rev) {
                return Err(MemoryError::StaleStore(format!(
                    "sealed revocation {} missing from store.json (rollback rejected)",
                    rev
                )));
            }
        }
        for rec in data.records.values() {
            rec.verify_integrity()?;
        }
        Ok(data)
    }

    /// Verify whether the on-disk store/seal mismatch corresponds to an exact,
    /// fenced, cryptographically verified torn commit intent (interruption
    /// immediately after `store.json` replacement and before `epoch.seal`
    /// replacement). Read-only: never mutates disk. Returns `Ok(None)` for any
    /// mismatch (e.g. stale backup, tampered store, missing fence/intent).
    fn verify_torn_commit_intent(
        &self,
    ) -> Result<Option<(StoreData, EpochSeal, CommitIntent)>, MemoryError> {
        let Some(intent) = self.read_commit_intent()? else {
            return Ok(None);
        };
        let Some(fence) = self.read_fence()? else {
            return Ok(None);
        };
        if intent.operation_id != fence.operation_id {
            return Ok(None);
        }
        let store_bytes = fs::read(self.store_path()).map_err(|e| {
            MemoryError::Unavailable(format!("cannot read store.json: {}", e))
        })?;
        let store_sha = sha256_hex(&store_bytes);
        let data: StoreData = serde_json::from_slice(&store_bytes)
            .map_err(|e| MemoryError::CorruptStore(format!("malformed store.json: {}", e)))?;
        if data.schema != STORE_SCHEMA {
            return Err(MemoryError::CorruptStore(format!(
                "unsupported store schema {:?}",
                data.schema
            )));
        }
        let seal = self.read_seal()?;

        // Strict cryptographic & monotonic preconditions for torn commit recovery:
        if seal.store_epoch != intent.previous_epoch
            || seal.store_sha256 != intent.previous_store_sha256
            || intent.next_epoch != intent.previous_epoch + 1
            || data.store_epoch != intent.next_epoch
            || store_sha != intent.next_store_sha256
            || data.revocations != intent.next_revocations
            || !seal.revocations.is_subset(&data.revocations)
        {
            return Ok(None);
        }
        for rec in data.records.values() {
            rec.verify_integrity()?;
        }
        let next_seal = EpochSeal {
            schema: SEAL_SCHEMA.into(),
            store_epoch: data.store_epoch,
            store_sha256: store_sha,
            revocations: data.revocations.clone(),
        };
        Ok(Some((data, next_seal, intent)))
    }

    fn persist_initial_store_and_seal(&self, data: &StoreData) -> Result<(), MemoryError> {
        let bytes = serde_json::to_vec_pretty(data)
            .map_err(|e| MemoryError::Unavailable(format!("serialize store.json: {}", e)))?;
        let store_sha = sha256_hex(&bytes);
        write_atomic(&self.store_path(), &bytes)?;
        let seal = EpochSeal {
            schema: SEAL_SCHEMA.into(),
            store_epoch: data.store_epoch,
            store_sha256: store_sha,
            revocations: data.revocations.clone(),
        };
        let seal_bytes = serde_json::to_vec_pretty(&seal)
            .map_err(|e| MemoryError::Unavailable(format!("serialize epoch.seal: {}", e)))?;
        write_atomic(&self.seal_path(), &seal_bytes)?;
        Ok(())
    }

    fn persist_store_and_seal_with_fault(
        &self,
        data: &StoreData,
        fault: MutationFault,
        operation_id: &str,
    ) -> Result<(), MemoryError> {
        self.persist_store_and_seal_tx(data, fault, operation_id, false)
    }

    fn persist_store_and_seal_tx(
        &self,
        data: &StoreData,
        fault: MutationFault,
        operation_id: &str,
        is_bundle_import: bool,
    ) -> Result<(), MemoryError> {
        let prev_seal = self.read_seal()?;
        let bytes = serde_json::to_vec_pretty(data)
            .map_err(|e| MemoryError::Unavailable(format!("serialize store.json: {}", e)))?;
        let store_sha = sha256_hex(&bytes);
        let intent = CommitIntent {
            schema: COMMIT_INTENT_SCHEMA.into(),
            operation_id: operation_id.to_string(),
            previous_epoch: prev_seal.store_epoch,
            previous_store_sha256: prev_seal.store_sha256,
            next_epoch: data.store_epoch,
            next_store_sha256: store_sha.clone(),
            next_revocations: data.revocations.clone(),
            is_bundle_import,
        };
        // Step 0: persist durable commit intent before touching store.json.
        self.write_commit_intent(&intent)?;
        // Step 1: single-step replacement of store.json.
        write_atomic(&self.store_path(), &bytes)?;
        if fault == MutationFault::BetweenStoreAndSeal {
            return Err(MemoryError::OutcomeUnknown {
                operation_id: operation_id.to_string(),
                reason: "injected interruption after store.json replace before epoch.seal replace"
                    .into(),
            });
        }
        // Step 2: single-step replacement of epoch.seal.
        let seal = EpochSeal {
            schema: SEAL_SCHEMA.into(),
            store_epoch: data.store_epoch,
            store_sha256: store_sha,
            revocations: data.revocations.clone(),
        };
        let seal_bytes = serde_json::to_vec_pretty(&seal)
            .map_err(|e| MemoryError::Unavailable(format!("serialize epoch.seal: {}", e)))?;
        write_atomic(&self.seal_path(), &seal_bytes)?;
        // Step 3: clear commit intent after both files match durably.
        self.clear_commit_intent()?;
        Ok(())
    }

    fn check_existing_operation(
        &self,
        data: &StoreData,
        operation_id: &str,
        expected_fingerprint: &str,
    ) -> Result<Option<MemoryRecord>, MemoryError> {
        let Some(entry) = data.operations.get(operation_id) else {
            return Ok(None);
        };
        if entry.request_fingerprint != expected_fingerprint {
            return Err(MemoryError::OperationConflict {
                operation_id: operation_id.to_string(),
                reason: "operation_id already committed with mismatching request content".into(),
            });
        }
        let rec = data.records.get(&entry.target_id).ok_or_else(|| {
            MemoryError::CorruptStore(format!(
                "operation {} references missing record {}",
                operation_id, entry.target_id
            ))
        })?;
        Ok(Some(rec.clone()))
    }
}

impl MemoryPort for NativeMemoryStore {
    fn backend_id(&self) -> &'static str {
        "native"
    }

    fn enroll(
        &mut self,
        req: &EnrollRequest,
        fault: MutationFault,
    ) -> Result<MemoryRecord, MemoryError> {
        validate_op_id(&req.operation_id)?;
        validate_scope(&req.scope)?;
        validate_key(&req.key)?;
        self.require_unfenced()?;

        let mut data = self.load_verified()?;
        let fp = req.fingerprint();
        if let Some(existing) = self.check_existing_operation(&data, &req.operation_id, &fp)? {
            return Ok(existing);
        }

        let id = req.deterministic_id();
        if data.revocations.contains(&id) {
            return Err(MemoryError::Revoked(format!(
                "record id {} is permanently retired/revoked and cannot be re-enrolled",
                id
            )));
        }
        if let Some(existing) = data.records.get(&id) {
            return Err(MemoryError::OperationConflict {
                operation_id: req.operation_id.clone(),
                reason: format!(
                    "identical source occurrence {} already enrolled at revision {}",
                    existing.id, existing.revision
                ),
            });
        }

        if fault == MutationFault::BeforeMutation {
            return Err(MemoryError::Unavailable(
                "injected fault before mutation (store unchanged)".into(),
            ));
        }

        let ts = now_ms();
        let fence = FenceState {
            operation_id: req.operation_id.clone(),
            scope: req.scope.clone(),
            target_id: id.clone(),
            expected_revision: None,
            request_fingerprint: fp.clone(),
            reason: "mutation in progress awaiting host read-back and audit".into(),
            created_at_ms: ts,
        };
        self.write_fence(&fence)?;

        let mut rec = MemoryRecord {
            schema: RECORD_SCHEMA.into(),
            id: id.clone(),
            scope: req.scope.clone(),
            key: req.key.clone(),
            revision: 1,
            kind: req.kind,
            trust: TrustLevel::OwnerConfirmed,
            status: RecordStatus::Active,
            payload: req.payload.clone(),
            provenance: Provenance {
                origin: req.origin.clone(),
                source_locator: req.source_locator.clone(),
                source_sha256: req.payload.content_sha256().to_string(),
                occurrence_id: req.occurrence_id.clone(),
                created_at_ms: ts,
                updated_at_ms: ts,
            },
            superseded_by: None,
            last_operation_id: req.operation_id.clone(),
            record_sha256: String::new(),
        };
        rec.record_sha256 = rec.compute_record_sha256();

        data.store_epoch += 1;
        data.records.insert(id.clone(), rec.clone());
        data.operations.insert(
            req.operation_id.clone(),
            OperationEntry {
                operation_id: req.operation_id.clone(),
                scope: req.scope.clone(),
                request_fingerprint: fp,
                target_id: id,
                target_revision: 1,
                record_sha256: rec.record_sha256.clone(),
                committed_at_ms: ts,
            },
        );
        self.persist_store_and_seal_with_fault(&data, fault, &req.operation_id)?;

        if fault == MutationFault::AfterCommitBeforeResponse {
            return Err(MemoryError::OutcomeUnknown {
                operation_id: req.operation_id.clone(),
                reason: "injected fault after backend commit before response (fence retained)"
                    .into(),
            });
        }
        Ok(rec)
    }

    fn transition(
        &mut self,
        req: &TransitionRequest,
        fault: MutationFault,
    ) -> Result<MemoryRecord, MemoryError> {
        validate_op_id(&req.operation_id)?;
        validate_scope(&req.scope)?;
        validate_id(&req.id)?;
        self.require_unfenced()?;

        let mut data = self.load_verified()?;
        let fp = req.fingerprint();
        if let Some(existing) = self.check_existing_operation(&data, &req.operation_id, &fp)? {
            return Ok(existing);
        }

        let current = data
            .records
            .get(&req.id)
            .ok_or_else(|| MemoryError::NotFound(format!("record {} not found", req.id)))?
            .clone();
        if current.scope != req.scope {
            return Err(MemoryError::ScopeDenied(format!(
                "record {} belongs to scope {:?}, not {:?}",
                req.id, current.scope, req.scope
            )));
        }
        if current.revision != req.expected_revision {
            return Err(MemoryError::RevisionMismatch {
                expected: req.expected_revision,
                actual: current.revision,
            });
        }
        if let Some(ref exp_dig) = req.expected_digest {
            if &current.record_sha256 != exp_dig {
                return Err(MemoryError::OperationConflict {
                    operation_id: req.operation_id.clone(),
                    reason: format!(
                        "expected_digest {} != actual {}",
                        exp_dig, current.record_sha256
                    ),
                });
            }
        }

        // Validate state machine transitions strictly.
        let mut next = current.clone();
        match &req.kind {
            TransitionKind::Correct { new_payload } => {
                if current.status != RecordStatus::Active {
                    return Err(MemoryError::InvalidTransition(format!(
                        "cannot correct record {} in status {:?}",
                        req.id, current.status
                    )));
                }
                next.payload = new_payload.clone();
                // Preserve original trust level; cannot lift needs_review or dispute into recall.
                if current.provenance.source_sha256 == current.payload.content_sha256() {
                    next.provenance.source_sha256 = new_payload.content_sha256().to_string();
                }
                next.status = RecordStatus::Active;
            }
            TransitionKind::Confirm => {
                if data.revocations.contains(&req.id) || current.status == RecordStatus::Retired {
                    return Err(MemoryError::Revoked(format!(
                        "record {} is retired/revoked and cannot be confirmed",
                        req.id
                    )));
                }
                if current.trust != TrustLevel::Provisional
                    || !matches!(
                        current.status,
                        RecordStatus::Active | RecordStatus::NeedsReview
                    )
                {
                    return Err(MemoryError::InvalidTransition(format!(
                        "cannot confirm record {} with status {:?} and trust {:?}",
                        req.id, current.status, current.trust
                    )));
                }
                if is_record_disputed(&data, &current) {
                    return Err(MemoryError::Disputed(format!(
                        "cannot confirm record {} while an unresolved dispute exists",
                        req.id
                    )));
                }
                next.status = RecordStatus::Active;
                next.trust = TrustLevel::OwnerConfirmed;
            }
            TransitionKind::Archive => {
                if current.status != RecordStatus::Active {
                    return Err(MemoryError::InvalidTransition(format!(
                        "cannot archive record {} in status {:?}",
                        req.id, current.status
                    )));
                }
                next.status = RecordStatus::Archived;
            }
            TransitionKind::Suppress => {
                if current.status != RecordStatus::Active {
                    return Err(MemoryError::InvalidTransition(format!(
                        "cannot suppress record {} in status {:?}",
                        req.id, current.status
                    )));
                }
                next.status = RecordStatus::Suppressed;
            }
            TransitionKind::Restore => {
                if !matches!(current.status, RecordStatus::Archived | RecordStatus::Suppressed) {
                    return Err(MemoryError::InvalidTransition(format!(
                        "cannot restore record {} from status {:?} (retired/superseded records are irreversible)",
                        req.id, current.status
                    )));
                }
                if data.revocations.contains(&req.id) {
                    return Err(MemoryError::Revoked(format!(
                        "record {} is revoked and cannot be restored",
                        req.id
                    )));
                }
                next.status = RecordStatus::Active;
            }
            TransitionKind::Retire => {
                if current.status == RecordStatus::Retired {
                    return Err(MemoryError::InvalidTransition(format!(
                        "record {} is already retired",
                        req.id
                    )));
                }
                next.status = RecordStatus::Retired;
            }
        }

        if fault == MutationFault::BeforeMutation {
            return Err(MemoryError::Unavailable(
                "injected fault before mutation (store unchanged)".into(),
            ));
        }

        let ts = now_ms();
        let fence = FenceState {
            operation_id: req.operation_id.clone(),
            scope: req.scope.clone(),
            target_id: req.id.clone(),
            expected_revision: Some(req.expected_revision),
            request_fingerprint: fp.clone(),
            reason: "transition in progress awaiting host read-back and audit".into(),
            created_at_ms: ts,
        };
        self.write_fence(&fence)?;

        next.revision = current.revision + 1;
        next.provenance.updated_at_ms = ts;
        next.last_operation_id = req.operation_id.clone();
        next.record_sha256 = next.compute_record_sha256();

        data.store_epoch += 1;
        if next.status == RecordStatus::Retired {
            data.revocations.insert(req.id.clone());
        }
        data.records.insert(req.id.clone(), next.clone());
        data.operations.insert(
            req.operation_id.clone(),
            OperationEntry {
                operation_id: req.operation_id.clone(),
                scope: req.scope.clone(),
                request_fingerprint: fp,
                target_id: req.id.clone(),
                target_revision: next.revision,
                record_sha256: next.record_sha256.clone(),
                committed_at_ms: ts,
            },
        );
        self.persist_store_and_seal_with_fault(&data, fault, &req.operation_id)?;

        if fault == MutationFault::AfterCommitBeforeResponse {
            return Err(MemoryError::OutcomeUnknown {
                operation_id: req.operation_id.clone(),
                reason: "injected fault after backend commit before response (fence retained)"
                    .into(),
            });
        }
        Ok(next)
    }

    fn supersede(
        &mut self,
        req: &SupersedeRequest,
        fault: MutationFault,
    ) -> Result<SupersedeResult, MemoryError> {
        validate_op_id(&req.operation_id)?;
        validate_scope(&req.scope)?;
        validate_id(&req.old_id)?;
        validate_key(&req.new_key)?;
        self.require_unfenced()?;

        let mut data = self.load_verified()?;
        let fp = req.fingerprint();
        if let Some(entry) = data.operations.get(&req.operation_id) {
            if entry.request_fingerprint != fp {
                return Err(MemoryError::OperationConflict {
                    operation_id: req.operation_id.clone(),
                    reason: "operation_id already committed with mismatching content".into(),
                });
            }
            let old = data.records.get(&req.old_id).cloned().ok_or_else(|| {
                MemoryError::CorruptStore("missing old record for committed supersede".into())
            })?;
            let succ = data.records.get(&entry.target_id).cloned().ok_or_else(|| {
                MemoryError::CorruptStore("missing successor for committed supersede".into())
            })?;
            return Ok(SupersedeResult {
                superseded: old,
                successor: succ,
            });
        }

        let current = data
            .records
            .get(&req.old_id)
            .ok_or_else(|| MemoryError::NotFound(format!("record {} not found", req.old_id)))?
            .clone();
        if current.scope != req.scope {
            return Err(MemoryError::ScopeDenied(format!(
                "record {} belongs to scope {:?}, not {:?}",
                req.old_id, current.scope, req.scope
            )));
        }
        if current.revision != req.expected_revision {
            return Err(MemoryError::RevisionMismatch {
                expected: req.expected_revision,
                actual: current.revision,
            });
        }
        if current.status != RecordStatus::Active {
            return Err(MemoryError::InvalidTransition(format!(
                "cannot supersede record {} in status {:?}",
                req.old_id, current.status
            )));
        }
        let succ_id = req.successor_id();
        if succ_id == req.old_id || data.records.contains_key(&succ_id) {
            return Err(MemoryError::OperationConflict {
                operation_id: req.operation_id.clone(),
                reason: format!("successor id {} already exists", succ_id),
            });
        }
        if data.revocations.contains(&succ_id) {
            return Err(MemoryError::Revoked(format!(
                "successor id {} is revoked",
                succ_id
            )));
        }

        if fault == MutationFault::BeforeMutation {
            return Err(MemoryError::Unavailable(
                "injected fault before supersede mutation".into(),
            ));
        }

        let ts = now_ms();
        let fence = FenceState {
            operation_id: req.operation_id.clone(),
            scope: req.scope.clone(),
            target_id: succ_id.clone(),
            expected_revision: Some(req.expected_revision),
            request_fingerprint: fp.clone(),
            reason: "supersede in progress awaiting host read-back and audit".into(),
            created_at_ms: ts,
        };
        self.write_fence(&fence)?;

        let mut old_next = current.clone();
        old_next.revision = current.revision + 1;
        old_next.status = RecordStatus::Superseded;
        old_next.superseded_by = Some(succ_id.clone());
        old_next.provenance.updated_at_ms = ts;
        old_next.last_operation_id = req.operation_id.clone();
        old_next.record_sha256 = old_next.compute_record_sha256();

        let mut succ = MemoryRecord {
            schema: RECORD_SCHEMA.into(),
            id: succ_id.clone(),
            scope: req.scope.clone(),
            key: req.new_key.clone(),
            revision: 1,
            kind: req.new_kind,
            trust: TrustLevel::OwnerConfirmed,
            status: RecordStatus::Active,
            payload: req.new_payload.clone(),
            provenance: Provenance {
                origin: req.origin.clone(),
                source_locator: req.source_locator.clone(),
                source_sha256: req.new_payload.content_sha256().to_string(),
                occurrence_id: req.occurrence_id.clone(),
                created_at_ms: ts,
                updated_at_ms: ts,
            },
            superseded_by: None,
            last_operation_id: req.operation_id.clone(),
            record_sha256: String::new(),
        };
        succ.record_sha256 = succ.compute_record_sha256();

        data.store_epoch += 1;
        data.records.insert(req.old_id.clone(), old_next.clone());
        data.records.insert(succ_id.clone(), succ.clone());
        data.operations.insert(
            req.operation_id.clone(),
            OperationEntry {
                operation_id: req.operation_id.clone(),
                scope: req.scope.clone(),
                request_fingerprint: fp,
                target_id: succ_id,
                target_revision: 1,
                record_sha256: succ.record_sha256.clone(),
                committed_at_ms: ts,
            },
        );
        self.persist_store_and_seal_with_fault(&data, fault, &req.operation_id)?;

        if fault == MutationFault::AfterCommitBeforeResponse {
            return Err(MemoryError::OutcomeUnknown {
                operation_id: req.operation_id.clone(),
                reason: "injected fault after supersede commit before response".into(),
            });
        }
        Ok(SupersedeResult {
            superseded: old_next,
            successor: succ,
        })
    }

    fn inspect_exact(&self, scope: &str, id: &str) -> Result<MemoryRecord, MemoryError> {
        validate_scope(scope)?;
        validate_id(id)?;
        let data = self.load_verified()?;
        let rec = data
            .records
            .get(id)
            .ok_or_else(|| MemoryError::NotFound(format!("record {} not found", id)))?;
        if rec.scope != scope {
            return Err(MemoryError::ScopeDenied(format!(
                "record {} belongs to scope {:?}, not {:?}",
                id, rec.scope, scope
            )));
        }
        Ok(rec.clone())
    }

    fn open_exact(&self, scope: &str, selector: &OpenSelector) -> Result<MemoryRecord, MemoryError> {
        validate_scope(scope)?;
        self.require_unfenced()?;
        let data = self.load_verified()?;
        match selector {
            OpenSelector::Id(id) => {
                validate_id(id)?;
                if data.revocations.contains(id) {
                    return Err(MemoryError::Revoked(format!(
                        "record {} is retired/revoked",
                        id
                    )));
                }
                let rec = data
                    .records
                    .get(id)
                    .ok_or_else(|| MemoryError::NotFound(format!("record {} not found", id)))?;
                if rec.scope != scope {
                    return Err(MemoryError::ScopeDenied(format!(
                        "record {} belongs to scope {:?}, not {:?}",
                        id, rec.scope, scope
                    )));
                }
                if rec.status != RecordStatus::Active {
                    return Err(MemoryError::Revoked(format!(
                        "record {} is {:?}, not active",
                        id, rec.status
                    )));
                }
                if is_record_disputed(&data, rec) {
                    return Err(MemoryError::Disputed(format!(
                        "record {} is withheld due to an unresolved contradiction",
                        id
                    )));
                }
                Ok(rec.clone())
            }
            OpenSelector::Key(key) => {
                validate_key(key)?;
                let mut matches: Vec<&MemoryRecord> = data
                    .records
                    .values()
                    .filter(|r| {
                        r.scope == scope
                            && r.key == *key
                            && r.status == RecordStatus::Active
                            && !data.revocations.contains(&r.id)
                            && !is_record_disputed(&data, r)
                    })
                    .collect();
                matches.sort_by(|a, b| {
                    b.revision
                        .cmp(&a.revision)
                        .then_with(|| b.provenance.updated_at_ms.cmp(&a.provenance.updated_at_ms))
                        .then_with(|| a.id.cmp(&b.id))
                });
                matches.into_iter().next().cloned().ok_or_else(|| {
                    MemoryError::NotFound(format!(
                        "no active record with key {:?} in scope {:?}",
                        key, scope
                    ))
                })
            }
        }
    }

    fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, MemoryError> {
        let limit = query.limit.clamp(1, MAX_SEARCH_LIMIT);
        let mut hits: Vec<SearchHit> = self
            .search_candidates(query)?
            .into_iter()
            .map(|(h, _, _)| h)
            .collect();
        hits.truncate(limit);
        Ok(hits)
    }

    fn export_bundle(&self, scope: &str) -> Result<PortableBundle, MemoryError> {
        validate_scope(scope)?;
        self.require_unfenced()?;
        let data = self.load_verified()?;
        let records: Vec<MemoryRecord> = data
            .records
            .values()
            .filter(|r| r.scope == scope)
            .cloned()
            .collect();
        let scope_ids: BTreeSet<String> = records.iter().map(|r| r.id.clone()).collect();
        let revocations: BTreeSet<String> = data
            .revocations
            .iter()
            .filter(|id| scope_ids.contains(*id) || !data.records.contains_key(*id))
            .cloned()
            .collect();
        let evidence_bindings: BTreeMap<String, EvidenceBinding> = data
            .evidence_bindings
            .iter()
            .filter(|(id, _)| scope_ids.contains(*id))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let evidence_relations: Vec<EvidenceRelation> = data
            .evidence_relations
            .iter()
            .filter(|r| r.scope == scope)
            .cloned()
            .collect();
        let mut bundle = PortableBundle {
            schema: BUNDLE_SCHEMA.into(),
            scope: scope.to_string(),
            store_epoch: data.store_epoch,
            records,
            revocations,
            evidence_bindings,
            evidence_relations,
            bundle_sha256: String::new(),
        };
        bundle.bundle_sha256 = bundle.compute_bundle_sha256();
        Ok(bundle)
    }

    fn import_bundle(
        &mut self,
        bundle: &PortableBundle,
        op_id: &str,
    ) -> Result<ImportReport, MemoryError> {
        validate_op_id(op_id)?;
        bundle.verify_integrity()?;
        self.require_unfenced()?;
        let mut data = self.load_verified()?;

        let mut revocations_applied = 0usize;
        for rev in &bundle.revocations {
            if data.revocations.insert(rev.clone()) {
                revocations_applied += 1;
            }
            // If an existing record in the store is now revoked by the bundle, retire it!
            if let Some(existing) = data.records.get_mut(rev) {
                if existing.status != RecordStatus::Retired {
                    existing.status = RecordStatus::Retired;
                    existing.revision += 1;
                    existing.last_operation_id = op_id.to_string();
                    existing.record_sha256 = existing.compute_record_sha256();
                }
            }
        }

        let mut imported = 0usize;
        let mut skipped_revoked = 0usize;
        let mut skipped_existing = 0usize;
        for rec in &bundle.records {
            if rec.status == RecordStatus::Retired {
                if data.revocations.insert(rec.id.clone()) {
                    revocations_applied += 1;
                }
            }
            // NEVER resurrect a retired/revoked record from an older export!
            if data.revocations.contains(&rec.id) && rec.status != RecordStatus::Retired {
                skipped_revoked += 1;
                continue;
            }
            if let Some(existing) = data.records.get(&rec.id) {
                if existing.status == RecordStatus::Retired {
                    skipped_revoked += 1;
                    continue;
                }
                if rec.revision <= existing.revision {
                    skipped_existing += 1;
                    continue;
                }
            }
            data.records.insert(rec.id.clone(), rec.clone());
            if let Some(b) = bundle.evidence_bindings.get(&rec.id) {
                data.evidence_bindings.insert(rec.id.clone(), b.clone());
            }
            imported += 1;
        }
        for rel in &bundle.evidence_relations {
            if rel.scope == bundle.scope && !data.evidence_relations.iter().any(|e| e.id == rel.id)
            {
                data.evidence_relations.push(rel.clone());
            }
        }

        let ts = now_ms();
        let fence = FenceState {
            operation_id: op_id.to_string(),
            scope: bundle.scope.clone(),
            target_id: BUNDLE_IMPORT_TARGET_ID.into(),
            expected_revision: None,
            request_fingerprint: bundle.bundle_sha256.clone(),
            reason: "bundle import in progress awaiting seal and audit".into(),
            created_at_ms: ts,
        };
        self.write_fence(&fence)?;

        data.store_epoch += 1;
        data.operations.insert(
            op_id.to_string(),
            OperationEntry {
                operation_id: op_id.to_string(),
                scope: bundle.scope.clone(),
                request_fingerprint: bundle.bundle_sha256.clone(),
                target_id: BUNDLE_IMPORT_TARGET_ID.into(),
                target_revision: data.store_epoch,
                record_sha256: bundle.bundle_sha256.clone(),
                committed_at_ms: ts,
            },
        );
        self.persist_store_and_seal_tx(&data, MutationFault::None, op_id, true)?;
        append_audit_line(
            &self.audit_path(),
            &json!({
                "event": "memory_import",
                "operation_id": op_id,
                "scope": bundle.scope,
                "bundle_sha256": bundle.bundle_sha256,
                "imported": imported,
                "skipped_revoked": skipped_revoked,
                "skipped_existing": skipped_existing,
                "revocations_applied": revocations_applied,
                "ts_ms": now_ms(),
            }),
        )?;
        self.clear_fence()?;
        Ok(ImportReport {
            imported,
            skipped_revoked,
            skipped_existing,
            revocations_applied,
        })
    }

    fn reconcile(
        &mut self,
        scope: &str,
        operation_id: &str,
        expected_fingerprint: &str,
    ) -> Result<ReconcileOutcome, MemoryError> {
        validate_scope(scope)?;
        validate_op_id(operation_id)?;
        let Some(fence) = self.read_fence()? else {
            return Ok(ReconcileOutcome::NoFence);
        };
        if fence.operation_id != operation_id {
            return Err(MemoryError::OperationConflict {
                operation_id: operation_id.to_string(),
                reason: format!(
                    "active fence belongs to operation {:?}, cannot reconcile with {:?}",
                    fence.operation_id, operation_id
                ),
            });
        }
        if fence.scope != scope {
            return Err(MemoryError::ScopeDenied(format!(
                "active fence belongs to scope {:?}, not {:?}",
                fence.scope, scope
            )));
        }
        if expected_fingerprint.trim().is_empty() {
            return Err(MemoryError::InvalidInput(
                "reconcile requires a non-empty expected_fingerprint".into(),
            ));
        }
        if fence.request_fingerprint != expected_fingerprint {
            return Err(MemoryError::OperationConflict {
                operation_id: operation_id.to_string(),
                reason: "reconcile request content does not match fenced operation fingerprint"
                    .into(),
            });
        }

        let data = match self.load_verified() {
            Ok(d) => {
                // Store and seal already match (e.g. interruption happened before
                // store.json replace or after epoch.seal replace). Remove any
                // leftover commit.intent belonging to this exact operation.
                if let Some(intent) = self.read_commit_intent()? {
                    if intent.operation_id == operation_id {
                        self.clear_commit_intent()?;
                    }
                }
                d
            }
            Err(stale @ MemoryError::StaleStore(_)) => {
                let Some((_torn_data, next_seal, intent)) = self.verify_torn_commit_intent()? else {
                    return Err(stale);
                };
                if intent.operation_id != operation_id {
                    return Err(MemoryError::OperationConflict {
                        operation_id: operation_id.to_string(),
                        reason: format!(
                            "torn commit intent belongs to operation {:?}, cannot reconcile with {:?}",
                            intent.operation_id, operation_id
                        ),
                    });
                }
                // Roll forward Step 2 (single-step atomic replacement of epoch.seal)
                // and clear commit.intent, then re-verify store + seal cleanly.
                let seal_bytes = serde_json::to_vec_pretty(&next_seal).map_err(|e| {
                    MemoryError::Unavailable(format!("serialize epoch.seal: {}", e))
                })?;
                write_atomic(&self.seal_path(), &seal_bytes)?;
                self.clear_commit_intent()?;
                append_audit_line(
                    &self.audit_path(),
                    &json!({
                        "event": "memory_torn_commit_recovered",
                        "operation_id": operation_id,
                        "scope": scope,
                        "previous_epoch": intent.previous_epoch,
                        "recovered_epoch": next_seal.store_epoch,
                        "store_sha256": next_seal.store_sha256,
                        "ts_ms": now_ms(),
                    }),
                )?;
                self.load_verified()?
            }
            Err(e) => return Err(e),
        };
        if let Some(entry) = data.operations.get(operation_id) {
            if entry.request_fingerprint != expected_fingerprint {
                return Err(MemoryError::OperationConflict {
                    operation_id: operation_id.to_string(),
                    reason: "committed operation fingerprint mismatch".into(),
                });
            }
            if entry.target_id == BUNDLE_IMPORT_TARGET_ID {
                append_audit_line(
                    &self.audit_path(),
                    &json!({
                        "event": "memory_reconciled_committed_bundle",
                        "operation_id": operation_id,
                        "scope": scope,
                        "bundle_sha256": entry.record_sha256,
                        "ts_ms": now_ms(),
                    }),
                )?;
                self.clear_fence()?;
                return Ok(ReconcileOutcome::CommittedBundle {
                    operation_id: operation_id.to_string(),
                });
            }
            let rec = data.records.get(&entry.target_id).cloned().ok_or_else(|| {
                MemoryError::CorruptStore(format!(
                    "committed operation {} missing record {}",
                    operation_id, entry.target_id
                ))
            })?;
            rec.verify_integrity()?;
            append_audit_line(
                &self.audit_path(),
                &json!({
                    "event": "memory_reconciled_committed",
                    "operation_id": operation_id,
                    "scope": scope,
                    "record_id": rec.id,
                    "revision": rec.revision,
                    "record_sha256": rec.record_sha256,
                    "ts_ms": now_ms(),
                }),
            )?;
            self.clear_fence()?;
            Ok(ReconcileOutcome::Committed { record: rec })
        } else {
            append_audit_line(
                &self.audit_path(),
                &json!({
                    "event": "memory_reconciled_not_committed",
                    "operation_id": operation_id,
                    "scope": scope,
                    "ts_ms": now_ms(),
                }),
            )?;
            self.clear_fence()?;
            Ok(ReconcileOutcome::NotCommitted {
                operation_id: operation_id.to_string(),
            })
        }
    }

    fn active_fence(&self) -> Result<Option<FenceState>, MemoryError> {
        self.read_fence()
    }

    fn confirm_host_audit(
        &mut self,
        operation_id: &str,
        record_sha256: &str,
        fault: MutationFault,
    ) -> Result<(), MemoryError> {
        validate_op_id(operation_id)?;
        if fault == MutationFault::AtHostAuditReadback {
            // Keep fence.json durably on disk!
            return Err(MemoryError::OutcomeUnknown {
                operation_id: operation_id.to_string(),
                reason: "injected fault at host audit/read-back (durable fence retained)".into(),
            });
        }
        append_audit_line(
            &self.audit_path(),
            &json!({
                "event": "memory_commit_confirmed",
                "operation_id": operation_id,
                "record_sha256": record_sha256,
                "ts_ms": now_ms(),
            }),
        )?;
        self.clear_fence()?;
        Ok(())
    }

    fn smart_save(&mut self, req: &SmartSaveRequest) -> Result<SmartSaveOutcome, MemoryError> {
        #[cfg(test)]
        let fault = std::mem::take(&mut self.smart_fault);
        #[cfg(not(test))]
        let fault = MutationFault::None;

        validate_op_id(&req.operation_id)?;
        validate_scope(&req.scope)?;
        validate_key(&req.key)?;
        self.require_unfenced()?;

        let mut data = self.load_verified()?;
        let fp = req.fingerprint();
        if let Some(existing) = self.check_existing_operation(&data, &req.operation_id, &fp)? {
            return Ok(SmartSaveOutcome::Unchanged(existing));
        }

        let id = req.deterministic_id();
        if data.revocations.contains(&id) {
            return Err(MemoryError::Revoked(format!(
                "record id {} is permanently retired/revoked and cannot be re-saved",
                id
            )));
        }

        // Exact duplicate adjudication against durable state BEFORE any new effect.
        if let Some(existing) = data.records.get(&id) {
            let exact_identity_match = existing.scope == req.scope
                && existing.kind == req.kind
                && existing.key == req.key
                && existing.payload == req.payload
                && existing.provenance.source_locator == req.source_locator
                && existing.provenance.occurrence_id == req.occurrence_id
                && existing.provenance.source_sha256 == req.source_sha256;
            if existing.status == RecordStatus::Retired {
                return Err(MemoryError::Revoked(format!(
                    "record {} is retired and cannot be revived",
                    id
                )));
            }
            if matches!(
                existing.status,
                RecordStatus::Suppressed | RecordStatus::Archived | RecordStatus::Superseded
            ) {
                return Err(MemoryError::Revoked(format!(
                    "record {} has owner disposition {:?}; refusing duplicate match",
                    id, existing.status
                )));
            }
            if !exact_identity_match {
                return Err(MemoryError::OperationConflict {
                    operation_id: req.operation_id.clone(),
                    reason: format!("record {} exists with mismatching identity/body", id),
                });
            }
            let same_key_confirmed_rival = data.records.values().any(|r| {
                r.id != existing.id
                    && r.scope == req.scope
                    && r.key == req.key
                    && r.status == RecordStatus::Active
                    && r.trust == TrustLevel::OwnerConfirmed
                    && !data.revocations.contains(&r.id)
                    && !is_record_disputed(&data, r)
                    && r.payload != req.payload
            });
            // Do not cast a NeedsReview/Active disposition mismatch as unchanged if the
            // owner already changed its disposition or if status diverges unexpectedly.
            let eligible_dup = (existing.status == req.initial_status
                && existing.trust == TrustLevel::Provisional)
                || (existing.status == RecordStatus::Active
                    && existing.trust == TrustLevel::OwnerConfirmed
                    && req.initial_status == RecordStatus::Active)
                || (existing.status == RecordStatus::NeedsReview
                    && existing.trust == TrustLevel::Provisional
                    && (same_key_confirmed_rival
                        || data
                            .evidence_relations
                            .iter()
                            .any(|r| r.source_record_id == existing.id)));
            if eligible_dup {
                return Ok(SmartSaveOutcome::Unchanged(existing.clone()));
            }
            return Err(MemoryError::OperationConflict {
                operation_id: req.operation_id.clone(),
                reason: format!(
                    "record {} has incompatible owner disposition ({:?}/{:?})",
                    id, existing.status, existing.trust
                ),
            });
        }

        // Independent contradiction detection: ONLY when independently bound admissible
        // repo-file evidence establishes that the same admitted (path, field) now has a
        // different value than an existing active record in this scope.
        let mut contradictions: Vec<(String, u64, String, String, String, String)> = Vec::new();
        if req.supported {
            if let EvidenceBinding::RepoFile {
                path: ref new_path,
                file_sha256: ref new_sha,
                field: Some(ref new_field),
                value: Some(ref new_val),
                ..
            } = req.evidence_binding
            {
                let norm_new_path = new_path.replace('\\', "/");
                for existing in data.records.values() {
                    if existing.scope != req.scope
                        || existing.status != RecordStatus::Active
                        || data.revocations.contains(&existing.id)
                    {
                        continue;
                    }
                    let existing_val_opt = match data.evidence_bindings.get(&existing.id) {
                        Some(EvidenceBinding::RepoFile {
                            path: old_path,
                            field: Some(old_field),
                            value: Some(old_val),
                            ..
                        }) if old_path.replace('\\', "/") == norm_new_path
                            && old_field.eq_ignore_ascii_case(new_field) =>
                        {
                            Some(old_val.clone())
                        }
                        None if existing.kind == RecordKind::Convention
                            && existing.provenance.source_locator.replace('\\', "/")
                                == norm_new_path =>
                        {
                            smart::extract_text_field_value(
                                existing.payload.searchable_text(),
                                new_field,
                            )
                        }
                        _ => None,
                    };
                    if let Some(old_val) = existing_val_opt {
                        if !old_val.eq_ignore_ascii_case(new_val) {
                            contradictions.push((
                                existing.id.clone(),
                                existing.revision,
                                norm_new_path.clone(),
                                new_field.clone(),
                                new_val.clone(),
                                new_sha.clone(),
                            ));
                        }
                    }
                }
            }
        }

        // A pending/competing same-key proposal against an active owner-confirmed record
        // without independent contradiction is retained as `needs_review` (never modifies
        // or hides the confirmed record).
        let has_same_key_confirmed = req.supported
            && contradictions.is_empty()
            && data.records.values().any(|r| {
                r.scope == req.scope
                    && r.key == req.key
                    && r.status == RecordStatus::Active
                    && r.trust == TrustLevel::OwnerConfirmed
                    && !data.revocations.contains(&r.id)
                    && !is_record_disputed(&data, r)
                    && r.payload != req.payload
            });

        let effective_status =
            if !req.supported || !contradictions.is_empty() || has_same_key_confirmed {
                RecordStatus::NeedsReview
            } else {
                req.initial_status
            };

        if fault == MutationFault::BeforeMutation {
            return Err(MemoryError::Unavailable(
                "injected fault before smart_save mutation (store unchanged)".into(),
            ));
        }

        let ts = now_ms();
        let fence = FenceState {
            operation_id: req.operation_id.clone(),
            scope: req.scope.clone(),
            target_id: id.clone(),
            expected_revision: None,
            request_fingerprint: fp.clone(),
            reason: "smart_save in progress awaiting host read-back and audit".into(),
            created_at_ms: ts,
        };
        self.write_fence(&fence)?;

        let mut rec = MemoryRecord {
            schema: RECORD_SCHEMA.into(),
            id: id.clone(),
            scope: req.scope.clone(),
            key: req.key.clone(),
            revision: 1,
            kind: req.kind,
            trust: TrustLevel::Provisional,
            status: effective_status,
            payload: req.payload.clone(),
            provenance: Provenance {
                origin: req.origin.clone(),
                source_locator: req.source_locator.clone(),
                source_sha256: req.source_sha256.clone(),
                occurrence_id: req.occurrence_id.clone(),
                created_at_ms: ts,
                updated_at_ms: ts,
            },
            superseded_by: None,
            last_operation_id: req.operation_id.clone(),
            record_sha256: String::new(),
        };
        rec.record_sha256 = rec.compute_record_sha256();

        data.store_epoch += 1;
        data.records.insert(id.clone(), rec.clone());
        data.evidence_bindings
            .insert(id.clone(), req.evidence_binding.clone());
        for (target_id, target_rev, path, field, obs_val, src_sha) in contradictions {
            let rel_h = hash_json(&json!({
                "scope": req.scope,
                "source_record_id": id,
                "target_record_id": target_id,
                "subject_path": path,
                "subject_field": field,
                "observed_value": obs_val,
                "source_file_sha256": src_sha,
            }));
            data.evidence_relations.push(EvidenceRelation {
                id: format!("er_{}", &rel_h[..16]),
                scope: req.scope.clone(),
                kind: EvidenceRelationKind::ContradictsSubject,
                source_record_id: id.clone(),
                target_record_id: target_id,
                target_revision: target_rev,
                subject_path: path,
                subject_field: field,
                observed_value: obs_val,
                source_file_sha256: src_sha,
                operation_id: req.operation_id.clone(),
                created_at_ms: ts,
            });
        }
        data.operations.insert(
            req.operation_id.clone(),
            OperationEntry {
                operation_id: req.operation_id.clone(),
                scope: req.scope.clone(),
                request_fingerprint: fp,
                target_id: id,
                target_revision: 1,
                record_sha256: rec.record_sha256.clone(),
                committed_at_ms: ts,
            },
        );
        self.persist_store_and_seal_with_fault(&data, fault, &req.operation_id)?;

        if fault == MutationFault::AfterCommitBeforeResponse {
            return Err(MemoryError::OutcomeUnknown {
                operation_id: req.operation_id.clone(),
                reason: "injected fault after smart_save commit before response (fence retained)"
                    .into(),
            });
        }
        Ok(SmartSaveOutcome::Committed(rec))
    }

    fn evidence_binding(
        &self,
        scope: &str,
        id: &str,
    ) -> Result<Option<EvidenceBinding>, MemoryError> {
        validate_scope(scope)?;
        validate_id(id)?;
        let data = self.load_verified()?;
        if let Some(rec) = data.records.get(id) {
            if rec.scope != scope {
                return Err(MemoryError::ScopeDenied(format!(
                    "record {} belongs to scope {:?}, not {:?}",
                    id, rec.scope, scope
                )));
            }
        }
        Ok(data.evidence_bindings.get(id).cloned())
    }

    fn is_disputed(&self, scope: &str, id: &str) -> Result<bool, MemoryError> {
        validate_scope(scope)?;
        validate_id(id)?;
        let data = self.load_verified()?;
        let Some(rec) = data.records.get(id) else {
            return Ok(false);
        };
        if rec.scope != scope {
            return Err(MemoryError::ScopeDenied(format!(
                "record {} belongs to scope {:?}, not {:?}",
                id, rec.scope, scope
            )));
        }
        Ok(is_record_disputed(&data, rec))
    }

    fn search_candidates(
        &self,
        query: &SearchQuery,
    ) -> Result<Vec<(SearchHit, ContentPayload, Option<EvidenceBinding>)>, MemoryError> {
        validate_scope(&query.scope)?;
        self.require_unfenced()?;
        let data = self.load_verified()?;
        let q_trim = query.query.trim();
        let q_low = q_trim.to_ascii_lowercase();
        let q_tokens = tokenize(&q_low);

        // Filter strictly by scope, active status, non-revocation, and non-dispute BEFORE scoring and top-k!
        let mut scored: Vec<(SearchHit, ContentPayload, Option<EvidenceBinding>)> = Vec::new();
        for rec in data.records.values() {
            if rec.scope != query.scope
                || rec.status != RecordStatus::Active
                || data.revocations.contains(&rec.id)
                || is_record_disputed(&data, rec)
            {
                continue;
            }
            if let Some(ref exact_key) = query.key {
                if &rec.key != exact_key {
                    continue;
                }
            }

            let mut score: u64 = 0;
            if let Some(ref exact_key) = query.key {
                if &rec.key == exact_key {
                    score += 500;
                }
            }
            if !q_low.is_empty() {
                if rec.id.eq_ignore_ascii_case(q_trim) {
                    score += 1000;
                }
                if rec.key.eq_ignore_ascii_case(q_trim) {
                    score += 500;
                }
                let key_low = rec.key.to_ascii_lowercase();
                let text_low = rec.payload.searchable_text().to_ascii_lowercase();
                let loc_low = rec.provenance.source_locator.to_ascii_lowercase();
                if text_low.contains(&q_low) || key_low.contains(&q_low) {
                    score += 30;
                }
                let key_toks = tokenize(&key_low);
                let body_toks = tokenize(&text_low);
                let loc_toks = tokenize(&loc_low);
                for tok in &q_tokens {
                    if key_toks.contains(tok) {
                        score += 20;
                    }
                    if body_toks.contains(tok) {
                        score += 5;
                    }
                    if loc_toks.contains(tok) {
                        score += 5;
                    }
                }
            }
            if score == 0 {
                continue;
            }

            let preview = make_preview(rec.payload.searchable_text(), 160);
            let hit = SearchHit {
                id: rec.id.clone(),
                scope: rec.scope.clone(),
                key: rec.key.clone(),
                revision: rec.revision,
                kind: rec.kind,
                trust: rec.trust,
                status: rec.status,
                source_locator: rec.provenance.source_locator.clone(),
                occurrence_id: rec.provenance.occurrence_id.clone(),
                record_sha256: rec.record_sha256.clone(),
                preview,
                score,
            };
            scored.push((
                hit,
                rec.payload.clone(),
                data.evidence_bindings.get(&rec.id).cloned(),
            ));
        }

        // Deterministic stable tie-break: score DESC, revision DESC, id ASC.
        scored.sort_by(|(a, _, _), (b, _, _)| {
            b.score
                .cmp(&a.score)
                .then_with(|| b.revision.cmp(&a.revision))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(scored)
    }

    fn open_key_candidates(
        &self,
        scope: &str,
        key: &str,
    ) -> Result<Vec<(MemoryRecord, Option<EvidenceBinding>)>, MemoryError> {
        validate_scope(scope)?;
        validate_key(key)?;
        self.require_unfenced()?;
        let data = self.load_verified()?;
        let mut matches: Vec<&MemoryRecord> = data
            .records
            .values()
            .filter(|r| {
                r.scope == scope
                    && r.key == *key
                    && r.status == RecordStatus::Active
                    && !data.revocations.contains(&r.id)
                    && !is_record_disputed(&data, r)
            })
            .collect();
        matches.sort_by(|a, b| {
            b.revision
                .cmp(&a.revision)
                .then_with(|| b.provenance.updated_at_ms.cmp(&a.provenance.updated_at_ms))
                .then_with(|| a.id.cmp(&b.id))
        });
        Ok(matches
            .into_iter()
            .map(|r| (r.clone(), data.evidence_bindings.get(&r.id).cloned()))
            .collect())
    }
}

fn is_record_disputed(data: &StoreData, rec: &MemoryRecord) -> bool {
    for rel in &data.evidence_relations {
        if rel.scope != rec.scope || rel.kind != EvidenceRelationKind::ContradictsSubject {
            continue;
        }
        // Contradicted target stays withheld unless the contradicting evidence record was retired/revoked.
        if rel.target_record_id == rec.id {
            let source_retired = data.revocations.contains(&rel.source_record_id)
                || data
                    .records
                    .get(&rel.source_record_id)
                    .is_some_and(|s| s.status == RecordStatus::Retired);
            if !source_retired {
                return true;
            }
        }
        // Contradicting candidate stays disputed while its rival target record is still Active.
        if rel.source_record_id == rec.id {
            let target_active = !data.revocations.contains(&rel.target_record_id)
                && data
                    .records
                    .get(&rel.target_record_id)
                    .is_some_and(|t| t.status == RecordStatus::Active);
            if target_active {
                return true;
            }
        }
    }
    false
}

fn tokenize(s: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut cur = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            cur.push(ch.to_ascii_lowercase());
        } else if cur.len() >= 2 {
            out.insert(std::mem::take(&mut cur));
        } else {
            cur.clear();
        }
    }
    if cur.len() >= 2 {
        out.insert(cur);
    }
    out
}

fn make_preview(s: &str, max_chars: usize) -> String {
    let clean: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if clean.chars().count() <= max_chars {
        clean
    } else {
        let mut out: String = clean.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}


#[cfg(test)]
mod r1_windows_durability_tests {
    use super::*;
    use crate::memory::{ContentPayload, GovernedMemoryPort, RecordKind};
    use tempfile::TempDir;

    #[test]
    fn r1_interrupted_store_replace_preserves_previously_committed_memory() {
        let tmp = TempDir::new().unwrap();
        let store_dir = tmp.path().join("mem-store");

        // 1. Commit v1 record durably through GovernedMemoryPort
        let req = EnrollRequest {
            operation_id: "op-r1-v1".into(),
            scope: "project:r1".into(),
            key: "durable.note".into(),
            kind: RecordKind::Note,
            payload: ContentPayload::inline_note("Previously committed v1 memory").unwrap(),
            source_locator: "README.md".into(),
            occurrence_id: "occ-r1-1".into(),
            origin: "owner_test".into(),
        };
        let committed_id = {
            let store = NativeMemoryStore::open_or_create(&store_dir).unwrap();
            let mut port = GovernedMemoryPort::new(Box::new(store), "project:r1", None).unwrap();
            let rec = port.enroll(&req, MutationFault::None).unwrap();
            assert_eq!(rec.revision, 1);
            rec.id
        };

        let store_path = store_dir.join(STORE_FILE);
        let seal_path = store_dir.join(SEAL_FILE);
        assert!(store_path.is_file());
        assert!(seal_path.is_file());
        let v1_bytes = fs::read(&store_path).unwrap();

        // 2. Simulate an interruption right before `fs::rename(&tmp, &store_path)`
        //    (the former remove-then-rename window on Windows).
        let candidate_v2 = b"{\"replacement\":\"in-flight\"}";
        let err = write_atomic_with_pre_rename_hook(&store_path, candidate_v2, || {
            Err(MemoryError::Unavailable(
                "injected interruption immediately before rename".into(),
            ))
        })
        .expect_err("injected interruption before rename must return Err");
        assert_eq!(err.code(), "MEMORY_UNAVAILABLE");

        // Required R1 property: destination MUST still exist and remain byte-identical to v1;
        // previously committed memory MUST remain readable through both open_existing and open_or_create.
        assert!(
            store_path.is_file(),
            "interrupted replace deleted existing store.json (destructive remove-then-rename window!)"
        );
        assert_eq!(
            fs::read(&store_path).unwrap(),
            v1_bytes,
            "store.json bytes must remain intact after pre-rename interruption"
        );
        let reopened_existing = NativeMemoryStore::open_existing(&store_dir)
            .expect("previously committed store must stay readable via open_existing");
        let rec = reopened_existing
            .inspect_exact("project:r1", &committed_id)
            .expect("v1 record must still be inspectable");
        assert_eq!(rec.revision, 1);
        assert_eq!(
            rec.payload,
            ContentPayload::inline_note("Previously committed v1 memory").unwrap()
        );
        let _reopened_create = NativeMemoryStore::open_or_create(&store_dir)
            .expect("open_or_create must not fail with STALE_STORE after interrupted replace");

        // 3. Prove single-step replacement over an existing destination works on this toolchain
        //    across both raw write_atomic and a full GovernedMemoryPort revision transition (v1 -> v2).
        {
            let store = NativeMemoryStore::open_existing(&store_dir).unwrap();
            let mut port = GovernedMemoryPort::new(Box::new(store), "project:r1", None).unwrap();
            let updated = port
                .transition(
                    &TransitionRequest {
                        operation_id: "op-r1-v2".into(),
                        scope: "project:r1".into(),
                        id: committed_id.clone(),
                        expected_revision: 1,
                        expected_digest: None,
                        kind: TransitionKind::Correct {
                            new_payload: ContentPayload::inline_note("Committed v2 memory")
                                .unwrap(),
                        },
                    },
                    MutationFault::None,
                )
                .expect("single-step replacement over existing store.json must succeed");
            assert_eq!(updated.revision, 2);
        }

        // Verify no leftover temp files remain in store_dir
        let leftover_tmps: Vec<String> = fs::read_dir(&store_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains(".tmp."))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "no leftover temp files should remain, found: {:?}",
            leftover_tmps
        );
    }

    #[test]
    fn n1_pre_store_intent_and_corrupt_intent_controls() {
        let tmp = TempDir::new().unwrap();
        let store_dir = tmp.path().join("mem-store");

        // 1. Commit v1 cleanly
        let req = EnrollRequest {
            operation_id: "op-n1-unit-1".into(),
            scope: "project:n1u".into(),
            key: "unit.note".into(),
            kind: RecordKind::Note,
            payload: ContentPayload::inline_note("Stable v1 body").unwrap(),
            source_locator: "README.md".into(),
            occurrence_id: "occ-n1u-1".into(),
            origin: "owner_test".into(),
        };
        let id = {
            let store = NativeMemoryStore::open_or_create(&store_dir).unwrap();
            let mut port = GovernedMemoryPort::new(Box::new(store), "project:n1u", None).unwrap();
            port.enroll(&req, MutationFault::None).unwrap().id
        };

        // 2. Simulate interruption AFTER writing fence.json and commit.intent,
        //    but BEFORE replacing store.json (store.json and epoch.seal still match v1).
        let corr_req = TransitionRequest {
            operation_id: "op-n1-unit-2".into(),
            scope: "project:n1u".into(),
            id: id.clone(),
            expected_revision: 1,
            expected_digest: None,
            kind: TransitionKind::Correct {
                new_payload: ContentPayload::inline_note("Unwritten v2 body").unwrap(),
            },
        };
        {
            let store = NativeMemoryStore::open_existing(&store_dir).unwrap();
            let seal = store.read_seal().unwrap();
            store
                .write_fence(&FenceState {
                    operation_id: corr_req.operation_id.clone(),
                    scope: corr_req.scope.clone(),
                    target_id: id.clone(),
                    expected_revision: Some(1),
                    request_fingerprint: corr_req.fingerprint(),
                    reason: "simulated crash after intent before store replace".into(),
                    created_at_ms: now_ms(),
                })
                .unwrap();
            store
                .write_commit_intent(&CommitIntent {
                    schema: COMMIT_INTENT_SCHEMA.into(),
                    operation_id: corr_req.operation_id.clone(),
                    previous_epoch: seal.store_epoch,
                    previous_store_sha256: seal.store_sha256,
                    next_epoch: seal.store_epoch + 1,
                    next_store_sha256: "0000000000000000000000000000000000000000000000000000000000000000".into(),
                    next_revocations: seal.revocations,
                    is_bundle_import: false,
                })
                .unwrap();
        }
        {
            let store = NativeMemoryStore::open_existing(&store_dir).unwrap();
            let mut port = GovernedMemoryPort::new(Box::new(store), "project:n1u", None).unwrap();
            let out = port
                .reconcile(&corr_req.operation_id, &corr_req.fingerprint())
                .expect("pre-store interrupted intent must reconcile cleanly as NotCommitted");
            assert_eq!(
                out,
                ReconcileOutcome::NotCommitted {
                    operation_id: corr_req.operation_id.clone(),
                }
            );
            assert!(!store_dir.join(COMMIT_INTENT_FILE).exists());
            assert!(port.active_fence().unwrap().is_none());
            let v1 = port.inspect(&id).unwrap();
            assert_eq!(v1.revision, 1);
            assert_eq!(v1.payload, ContentPayload::inline_note("Stable v1 body").unwrap());
        }

        // 3. Corrupt commit.intent during a torn mismatch MUST fail closed with MEMORY_CORRUPT_STORE
        fs::write(store_dir.join(COMMIT_INTENT_FILE), b"{corrupt intent").unwrap();
        // Force a digest mismatch so open_existing consults verify_torn_commit_intent
        let mut s_bytes = fs::read(store_dir.join(STORE_FILE)).unwrap();
        s_bytes.push(b'\n');
        fs::write(store_dir.join(STORE_FILE), s_bytes).unwrap();
        let err = NativeMemoryStore::open_existing(&store_dir)
            .err()
            .expect("corrupt commit.intent must fail closed");
        assert_eq!(err.code(), "MEMORY_CORRUPT_STORE");
    }
}
