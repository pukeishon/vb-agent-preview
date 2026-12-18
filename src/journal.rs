//! Append-only event journal (spec §3).

use std::fmt;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::types::now_ms;

pub const KIND_MODEL: &str = "MODEL";
pub const KIND_TOOL: &str = "TOOL";
pub const KIND_VERIFIER: &str = "VERIFIER";
pub const KIND_CHECKPOINT: &str = "CHECKPOINT";
pub const KIND_ENGINE: &str = "ENGINE";

/// Structured engine event emitted when resuming a session synthesizes tool
/// results for tool calls interrupted by a prior process exit.
pub const EVENT_SESSION_INTERRUPTED_TOOL_RECOVERED: &str = "session_interrupted_tool_recovered";

/// Legacy journal filename used by older runs inside the worktree root.
pub const LEGACY_JOURNAL_FILENAME: &str = "journal.jsonl";
/// Per-run identity metadata file written alongside each exclusive run journal.
pub const RUN_IDENTITY_FILENAME: &str = "run-identity.json";

const EXPECTED_JOURNAL_ENTRY_KEYS: [&str; 13] = [
    "seq",
    "kind",
    "payload",
    "workspace_epoch",
    "timestamp_ms",
    "model_id",
    "prompt_tokens",
    "completion_tokens",
    "usage_estimated",
    "tool_wall_seconds",
    "estimated_cost_usd",
    "task_contract_hash",
    "policy_hash",
];

static RUN_JOURNAL_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum JournalReadError {
    Io(std::io::Error),
    InvalidEntry { line: usize, message: String },
}

impl fmt::Display for JournalReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "failed to read journal: {}", e),
            Self::InvalidEntry { line, message } => {
                write!(f, "invalid journal entry at line {}: {}", line, message)
            }
        }
    }
}

impl std::error::Error for JournalReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::InvalidEntry { .. } => None,
        }
    }
}

fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut cur = abs.as_path();
    let mut trailing: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if cur.exists() {
            let mut base = std::fs::canonicalize(cur).ok()?;
            for seg in trailing.iter().rev() {
                base.push(seg);
            }
            return Some(base);
        }
        let name = cur.file_name()?.to_os_string();
        trailing.push(name);
        cur = cur.parent()?;
    }
}

fn path_is_inside(candidate: &Path, root: &Path) -> bool {
    if candidate == root || candidate.starts_with(root) {
        return true;
    }
    if let (Some(cand_c), Some(root_c)) = (
        canonicalize_best_effort(candidate),
        canonicalize_best_effort(root),
    ) {
        return cand_c == root_c || cand_c.starts_with(&root_c);
    }
    false
}

/// Legacy journal path inside `worktree` (`<worktree>/journal.jsonl`).
pub fn legacy_journal_path(worktree: &Path) -> PathBuf {
    worktree.join(LEGACY_JOURNAL_FILENAME)
}

/// Metadata side directory beside `worktree` (`<parent>/<stem>.vb-agent`).
/// Refuses any resolution that would place the side directory inside `worktree`.
pub fn side_dir_for_worktree(worktree: &Path) -> std::io::Result<PathBuf> {
    let base = if worktree.file_name().is_some() {
        worktree.to_path_buf()
    } else {
        std::fs::canonicalize(worktree).or_else(|_| {
            std::env::current_dir().map(|cwd| cwd.join(worktree))
        })?
    };
    let stem = base
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("run");
    let side = match base.parent() {
        Some(p) => p.join(format!("{}.vb-agent", stem)),
        None => std::env::temp_dir().join(format!("{}.vb-agent", stem)),
    };
    if path_is_inside(&side, worktree) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing side directory {} inside worktree {}",
                side.display(),
                worktree.display()
            ),
        ));
    }
    Ok(side)
}

/// Validate a caller-supplied or generated `run_id` safe for a single path component.
pub fn validate_run_id(raw: &str) -> std::io::Result<&str> {
    if raw.is_empty()
        || raw.len() > 128
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "invalid run_id {:?}: expected 1..=128 ASCII letters, digits, '-' or '_'",
                raw
            ),
        ));
    }
    Ok(raw)
}

/// Allocate a unique per-run journal path inside `side_dir/runs/<run-id>/journal.jsonl`.
/// When `explicit_run_id` is supplied, creates `side_dir/runs/<explicit_run_id>`
/// exclusively without retry and fails closed on collision.
pub fn allocate_run_journal_path_with_id(
    worktree: &Path,
    side_dir: &Path,
    explicit_run_id: Option<&str>,
) -> std::io::Result<(String, PathBuf)> {
    if path_is_inside(side_dir, worktree) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing run journal side directory {} inside worktree {}",
                side_dir.display(),
                worktree.display()
            ),
        ));
    }
    let runs_dir = side_dir.join("runs");
    std::fs::create_dir_all(&runs_dir)?;
    if let Some(raw_id) = explicit_run_id {
        let id = validate_run_id(raw_id)?;
        let run_dir = runs_dir.join(id);
        std::fs::create_dir(&run_dir)?;
        let journal_path = run_dir.join(LEGACY_JOURNAL_FILENAME);
        if path_is_inside(&journal_path, worktree) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "refusing run journal path {} inside worktree {}",
                    journal_path.display(),
                    worktree.display()
                ),
            ));
        }
        return Ok((id.to_string(), journal_path));
    }
    let pid = std::process::id();
    let dur = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    for _ in 0..64 {
        let seq = RUN_JOURNAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let run_id = format!(
            "run-{}-{:09}-p{}-{}",
            dur.as_secs(),
            dur.subsec_nanos(),
            pid,
            seq
        );
        let run_dir = runs_dir.join(&run_id);
        match std::fs::create_dir(&run_dir) {
            Ok(()) => {
                let journal_path = run_dir.join(LEGACY_JOURNAL_FILENAME);
                if path_is_inside(&journal_path, worktree) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "refusing run journal path {} inside worktree {}",
                            journal_path.display(),
                            worktree.display()
                        ),
                    ));
                }
                return Ok((run_id, journal_path));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "failed to allocate unique run directory under {}",
            runs_dir.display()
        ),
    ))
}

/// Allocate a unique per-run journal path inside `side_dir/runs/<run-id>/journal.jsonl`.
/// Fails closed if `side_dir` is inside `worktree` or if exclusive run-directory
/// allocation collides repeatedly.
pub fn allocate_run_journal_path(worktree: &Path, side_dir: &Path) -> std::io::Result<PathBuf> {
    allocate_run_journal_path_with_id(worktree, side_dir, None).map(|(_, p)| p)
}

fn strip_windows_verbatim(p: &Path) -> String {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        s.into_owned()
    }
}

/// Exclusively publish `<run_dir>/run-identity.json` binding `run_id`,
/// `task_id`, `worktree`, `journal_path`, and published snapshot/manifest hashes.
pub fn write_run_identity(
    journal_path: &Path,
    run_id: &str,
    task_id: &str,
    worktree: &Path,
    effective_config_sha256: &str,
    resolved_manifest_sha256: &str,
) -> std::io::Result<PathBuf> {
    let run_dir = journal_path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "journal path has no parent")
    })?;
    let meta_path = run_dir.join(RUN_IDENTITY_FILENAME);
    let wt_canon = std::fs::canonicalize(worktree)
        .ok()
        .map(|p| strip_windows_verbatim(&p));
    let payload = json!({
        "schema_version": "1",
        "run_id": run_id,
        "task_id": task_id,
        "worktree": strip_windows_verbatim(worktree),
        "worktree_canonical": wt_canon,
        "journal_path": strip_windows_verbatim(journal_path),
        "effective_config_sha256": effective_config_sha256,
        "resolved_manifest_sha256": resolved_manifest_sha256,
        "pid": std::process::id(),
    });
    let bytes = serde_json::to_vec_pretty(&payload).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string())
    })?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&meta_path)?;
    file.write_all(&bytes)?;
    file.sync_data()?;
    Ok(meta_path)
}

/// Strict content ownership check for a VB-Agent `journal.jsonl` file.
/// Returns `true` only when `path` is a non-empty regular non-symlink file
/// whose every line has the exact 13-key `JournalEntry` schema, sequential
/// `1..=N` `seq` values, a known `kind`, and an object `payload`.
pub fn is_vb_agent_journal_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    let mut count = 0u64;
    for line in text.lines() {
        if line.trim().is_empty() {
            return false;
        }
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        let Some(map) = val.as_object() else {
            return false;
        };
        if map.len() != EXPECTED_JOURNAL_ENTRY_KEYS.len()
            || !EXPECTED_JOURNAL_ENTRY_KEYS.iter().all(|k| map.contains_key(*k))
        {
            return false;
        }
        let Ok(entry) = serde_json::from_value::<JournalEntry>(val) else {
            return false;
        };
        count += 1;
        if entry.seq != count {
            return false;
        }
        if !matches!(
            entry.kind.as_str(),
            KIND_MODEL | KIND_TOOL | KIND_VERIFIER | KIND_CHECKPOINT | KIND_ENGINE
        ) {
            return false;
        }
        if !entry.payload.is_object() {
            return false;
        }
    }
    count > 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JournalEntry {
    pub seq: u64,
    pub kind: String,
    pub payload: Value,
    pub workspace_epoch: u64,
    pub timestamp_ms: u64,
    pub model_id: String,
    pub prompt_tokens: usize,
    pub completion_tokens: usize,
    pub usage_estimated: bool,
    pub tool_wall_seconds: f64,
    /// Priced USD cost of the step, or `None` when pricing is unknown.
    pub estimated_cost_usd: Option<f64>,
    pub task_contract_hash: String,
    pub policy_hash: String,
}

pub struct Journal {
    entries: Vec<JournalEntry>,
    path: Option<PathBuf>,
    initialized: bool,
    /// C11: durable write failures are recorded, never silently discarded.
    pub write_failures: usize,
    pub last_write_error: Option<String>,
}

impl Journal {
    /// Create a brand-new durable journal exclusively at `path`.
    /// Never truncates or overwrites an existing file; fails closed on collision.
    pub fn create_new(path: PathBuf) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                std::fs::create_dir_all(dir)?;
            }
        }
        OpenOptions::new().write(true).create_new(true).open(&path)?;
        Ok(Self {
            entries: Vec::new(),
            path: Some(path),
            initialized: true,
            write_failures: 0,
            last_write_error: None,
        })
    }

    pub fn new(path: Option<PathBuf>) -> Self {
        let Some(p) = path else {
            return Self {
                entries: Vec::new(),
                path: None,
                initialized: false,
                write_failures: 0,
                last_write_error: None,
            };
        };
        match Self::create_new(p.clone()) {
            Ok(j) => j,
            Err(e) => {
                let message = if e.kind() == std::io::ErrorKind::AlreadyExists {
                    format!("refusing to overwrite existing journal {}: {}", p.display(), e)
                } else {
                    e.to_string()
                };
                let mut j = Self {
                    entries: Vec::new(),
                    path: Some(p),
                    initialized: false,
                    write_failures: 1,
                    last_write_error: Some(message.clone()),
                };
                // Keep initialization loss visible to the in-memory consumer
                // even when the path later becomes writable.
                j.record_in_memory(
                    KIND_ENGINE,
                    json!({"event": "journal_init_failed", "error": message}),
                    0,
                    "",
                    0,
                    0,
                    true,
                    0.0,
                    None,
                    "",
                    "",
                );
                j
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        kind: &str,
        payload: Value,
        workspace_epoch: u64,
        model_id: &str,
        prompt_tokens: usize,
        completion_tokens: usize,
        usage_estimated: bool,
        tool_wall_seconds: f64,
        estimated_cost_usd: Option<f64>,
        contract_hash: &str,
        policy_hash: &str,
    ) {
        let entry = JournalEntry {
            seq: self.entries.len() as u64 + 1,
            kind: kind.to_string(),
            payload,
            workspace_epoch,
            timestamp_ms: now_ms(),
            model_id: model_id.to_string(),
            prompt_tokens,
            completion_tokens,
            usage_estimated,
            tool_wall_seconds,
            estimated_cost_usd,
            task_contract_hash: contract_hash.to_string(),
            policy_hash: policy_hash.to_string(),
        };
        if let Some(p) = &self.path {
            if !self.initialized {
                self.write_failures += 1;
                if self.last_write_error.is_none() {
                    self.last_write_error = Some(format!(
                        "journal was not initialized at {}",
                        p.display()
                    ));
                }
            } else {
                match OpenOptions::new().append(true).open(p) {
                    Ok(mut f) => {
                        let write_result =
                            writeln!(f, "{}", serde_json::to_string(&entry).unwrap_or_default())
                                .and_then(|_| f.sync_data());
                        if let Err(e) = write_result {
                            self.write_failures += 1;
                            self.last_write_error = Some(e.to_string());
                        }
                    }
                    Err(e) => {
                        self.write_failures += 1;
                        self.last_write_error = Some(e.to_string());
                    }
                }
            }
        }
        self.entries.push(entry);
    }

    /// Synchronously append one serialized JSONL line to `journal.jsonl`
    /// (`write_all` -> `flush` -> `File::sync_data`), returning `Err` on any
    /// durability failure so callers (e.g. W4 R1 pre-dispatch browser side-effect
    /// journaling) can abort before dispatching external mutations.
    #[allow(clippy::too_many_arguments)]
    pub fn append_durable_checked(
        &mut self,
        kind: &str,
        payload: Value,
        workspace_epoch: u64,
        model_id: &str,
        prompt_tokens: usize,
        completion_tokens: usize,
        usage_estimated: bool,
        tool_wall_seconds: f64,
        estimated_cost_usd: Option<f64>,
        contract_hash: &str,
        policy_hash: &str,
    ) -> Result<(), String> {
        let entry = JournalEntry {
            seq: self.entries.len() as u64 + 1,
            kind: kind.to_string(),
            payload,
            workspace_epoch,
            timestamp_ms: now_ms(),
            model_id: model_id.to_string(),
            prompt_tokens,
            completion_tokens,
            usage_estimated,
            tool_wall_seconds,
            estimated_cost_usd,
            task_contract_hash: contract_hash.to_string(),
            policy_hash: policy_hash.to_string(),
        };
        if let Some(p) = &self.path {
            if !self.initialized {
                self.write_failures += 1;
                let msg = format!("journal was not initialized at {}", p.display());
                if self.last_write_error.is_none() {
                    self.last_write_error = Some(msg.clone());
                }
                return Err(msg);
            }
            let mut line = serde_json::to_string(&entry).map_err(|e| {
                self.write_failures += 1;
                let msg = e.to_string();
                self.last_write_error = Some(msg.clone());
                msg
            })?;
            line.push('\n');
            let mut f = OpenOptions::new().append(true).open(p).map_err(|e| {
                self.write_failures += 1;
                let msg = e.to_string();
                self.last_write_error = Some(msg.clone());
                msg
            })?;
            f.write_all(line.as_bytes())
                .and_then(|_| f.flush())
                .and_then(|_| f.sync_data())
                .map_err(|e| {
                    self.write_failures += 1;
                    let msg = e.to_string();
                    self.last_write_error = Some(msg.clone());
                    msg
                })?;
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Record a failure in memory without recursively attempting the failed
    /// persistence path. This is used for evidence about evidence failures.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_in_memory(
        &mut self,
        kind: &str,
        payload: Value,
        workspace_epoch: u64,
        model_id: &str,
        prompt_tokens: usize,
        completion_tokens: usize,
        usage_estimated: bool,
        tool_wall_seconds: f64,
        estimated_cost_usd: Option<f64>,
        contract_hash: &str,
        policy_hash: &str,
    ) {
        self.entries.push(JournalEntry {
            seq: self.entries.len() as u64 + 1,
            kind: kind.to_string(),
            payload,
            workspace_epoch,
            timestamp_ms: now_ms(),
            model_id: model_id.to_string(),
            prompt_tokens,
            completion_tokens,
            usage_estimated,
            tool_wall_seconds,
            estimated_cost_usd,
            task_contract_hash: contract_hash.to_string(),
            policy_hash: policy_hash.to_string(),
        });
    }

    pub fn is_durable(&self) -> bool {
        self.path.is_none() || (self.initialized && self.write_failures == 0)
    }

    pub fn durability_warning(&self) -> Option<&str> {
        self.last_write_error.as_deref()
    }

    pub fn path(&self) -> Option<&Path> {
        if self.initialized {
            self.path.as_deref()
        } else {
            None
        }
    }

    /// Read and parse a journal file from disk without creating, truncating,
    /// rewriting, or migrating it. Supports both per-run journals and legacy
    /// `<worktree>/journal.jsonl` files.
    pub fn read_entries(path: &Path) -> Result<Vec<JournalEntry>, JournalReadError> {
        let text = std::fs::read_to_string(path).map_err(JournalReadError::Io)?;
        let mut entries = Vec::new();
        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            if line.trim().is_empty() {
                return Err(JournalReadError::InvalidEntry {
                    line: line_no,
                    message: "empty journal line".into(),
                });
            }
            let entry: JournalEntry =
                serde_json::from_str(line).map_err(|e| JournalReadError::InvalidEntry {
                    line: line_no,
                    message: e.to_string(),
                })?;
            entries.push(entry);
        }
        Ok(entries)
    }

    /// Read a legacy `<worktree>/journal.jsonl` file in place without modifying it.
    pub fn read_legacy_worktree(worktree: &Path) -> Result<Vec<JournalEntry>, JournalReadError> {
        Self::read_entries(&legacy_journal_path(worktree))
    }

    pub fn entries(&self) -> &[JournalEntry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn initialization_failure_remains_visible_after_path_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.jsonl");
        std::fs::create_dir(&path).unwrap();
        let mut journal = Journal::new(Some(path.clone()));
        assert!(!journal.is_durable());
        assert!(journal.write_failures > 0);
        assert!(journal.entries().iter().any(|e| e.payload["event"] == "journal_init_failed"));
        std::fs::remove_dir(&path).unwrap();
        journal.append("ENGINE", json!({"event": "after_recovery"}), 0, "m", 0, 0, false, 0.0, None, "", "");
        assert!(!journal.is_durable(), "a recovered path cannot erase prior evidence loss");
        assert!(journal.entries().iter().any(|e| e.payload["event"] == "after_recovery"));
    }

    #[test]
    fn append_and_sync_failure_is_reported() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.jsonl");
        std::fs::create_dir(&path).unwrap();
        let mut journal = Journal::new(Some(path));
        journal.append("ENGINE", json!({"event": "x"}), 0, "m", 0, 0, false, 0.0, None, "", "");
        assert!(!journal.is_durable());
        assert!(journal.last_write_error.is_some());
    }

    #[test]
    fn create_new_refuses_existing_file_without_truncating() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.jsonl");
        let sentinel = b"{\"preserved\":true}\nDO-NOT-TRUNCATE\n";
        std::fs::write(&path, sentinel).unwrap();

        let err = match Journal::create_new(path.clone()) {
            Ok(_) => panic!("existing journal path must collide"),
            Err(e) => e,
        };
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).unwrap(), sentinel);
    }

    #[test]
    fn new_refuses_existing_file_without_truncating_or_appending() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("journal.jsonl");
        let sentinel = b"PRE-EXISTING-JOURNAL-OR-PROJECT-FILE\n";
        std::fs::write(&path, sentinel).unwrap();

        let mut journal = Journal::new(Some(path.clone()));
        assert!(!journal.is_durable());
        assert_eq!(journal.write_failures, 1);
        assert!(journal
            .durability_warning()
            .unwrap_or("")
            .contains("refusing to overwrite existing journal"));
        assert!(journal
            .entries()
            .iter()
            .any(|e| e.payload["event"] == "journal_init_failed"));

        journal.append(
            KIND_ENGINE,
            json!({"event": "should_not_reach_existing_file"}),
            0,
            "m",
            0,
            0,
            false,
            0.0,
            None,
            "",
            "",
        );
        assert!(!journal.is_durable());
        assert!(journal.write_failures >= 2);
        assert_eq!(std::fs::read(&path).unwrap(), sentinel);
    }

    #[test]
    fn allocate_run_journal_path_produces_distinct_paths_outside_worktree() {
        let tmp = tempfile::tempdir().unwrap();
        let worktree = tmp.path().join("worktree");
        std::fs::create_dir_all(&worktree).unwrap();
        let side = side_dir_for_worktree(&worktree).unwrap();
        assert!(!path_is_inside(&side, &worktree));

        let p1 = allocate_run_journal_path(&worktree, &side).unwrap();
        let p2 = allocate_run_journal_path(&worktree, &side).unwrap();
        assert_ne!(p1, p2);
        assert!(!path_is_inside(&p1, &worktree));
        assert!(!path_is_inside(&p2, &worktree));
        assert!(p1.starts_with(side.join("runs")));
        assert!(p2.starts_with(side.join("runs")));

        let mut j1 = Journal::create_new(p1.clone()).unwrap();
        let mut j2 = Journal::create_new(p2.clone()).unwrap();
        j1.append(KIND_ENGINE, json!({"event": "run1"}), 0, "m", 0, 0, false, 0.0, None, "", "");
        j2.append(KIND_ENGINE, json!({"event": "run2"}), 0, "m", 0, 0, false, 0.0, None, "", "");
        assert_eq!(Journal::read_entries(&p1).unwrap().len(), 1);
        assert_eq!(Journal::read_entries(&p2).unwrap().len(), 1);

        let dot_side = side_dir_for_worktree(Path::new(".")).unwrap();
        assert!(!path_is_inside(&dot_side, Path::new(".")));

        let inside_err = allocate_run_journal_path(&worktree, &worktree).unwrap_err();
        assert_eq!(inside_err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn read_entries_and_legacy_worktree_preserve_existing_bytes() {
        let tmp = tempfile::tempdir().unwrap();
        let worktree = tmp.path().join("legacy-wt");
        std::fs::create_dir_all(&worktree).unwrap();
        let legacy_path = legacy_journal_path(&worktree);
        assert_eq!(legacy_path, worktree.join("journal.jsonl"));

        let legacy_bytes = format!(
            "{}\n{}\n",
            serde_json::to_string(&JournalEntry {
                seq: 1,
                kind: KIND_CHECKPOINT.into(),
                payload: json!({"tree_sha": "abc", "label": "initial"}),
                workspace_epoch: 0,
                timestamp_ms: 1000,
                model_id: "mock".into(),
                prompt_tokens: 0,
                completion_tokens: 0,
                usage_estimated: false,
                tool_wall_seconds: 0.0,
                estimated_cost_usd: None,
                task_contract_hash: "c".into(),
                policy_hash: "p".into(),
            })
            .unwrap(),
            serde_json::to_string(&JournalEntry {
                seq: 2,
                kind: KIND_ENGINE.into(),
                payload: json!({"event": "legacy_ok"}),
                workspace_epoch: 0,
                timestamp_ms: 1001,
                model_id: "mock".into(),
                prompt_tokens: 1,
                completion_tokens: 2,
                usage_estimated: false,
                tool_wall_seconds: 0.1,
                estimated_cost_usd: None,
                task_contract_hash: "c".into(),
                policy_hash: "p".into(),
            })
            .unwrap()
        );
        std::fs::write(&legacy_path, legacy_bytes.as_bytes()).unwrap();

        let via_legacy = Journal::read_legacy_worktree(&worktree).unwrap();
        let via_path = Journal::read_entries(&legacy_path).unwrap();
        assert_eq!(via_legacy.len(), 2);
        assert_eq!(via_path.len(), 2);
        assert_eq!(via_legacy[0].seq, 1);
        assert_eq!(via_legacy[1].payload["event"], "legacy_ok");
        assert_eq!(std::fs::read(&legacy_path).unwrap(), legacy_bytes.as_bytes());
    }

    #[test]
    fn collided_journal_path_getter_returns_none() {
        let tmp = tempfile::tempdir().unwrap();
        let existing = tmp.path().join("existing.jsonl");
        std::fs::write(&existing, b"keep\n").unwrap();
        let j = Journal::new(Some(existing));
        assert!(!j.is_durable());
        assert!(
            j.path().is_none(),
            "collided uninitialized journal must not report foreign path"
        );
    }

    #[test]
    fn is_vb_agent_journal_file_distinguishes_real_journal_from_project_files() {
        let tmp = tempfile::tempdir().unwrap();
        let real_path = tmp.path().join("real.jsonl");
        let mut j = Journal::create_new(real_path.clone()).unwrap();
        j.append(
            KIND_ENGINE,
            json!({"event": "start"}),
            0,
            "mock",
            0,
            0,
            false,
            0.0,
            None,
            "c",
            "p",
        );
        assert!(is_vb_agent_journal_file(&real_path));

        // Plain text, empty files, arbitrary JSONL, trailing garbage, and seq gaps are rejected.
        for (name, content) in [
            ("text.jsonl", "event-1\n".to_string()),
            ("empty.jsonl", String::new()),
            ("app.jsonl", "{\"order\":1,\"item\":\"widget\"}\n".to_string()),
            (
                "trailing_garbage.jsonl",
                format!("{}\nnot-json\n", std::fs::read_to_string(&real_path).unwrap().trim_end()),
            ),
            (
                "seq_gap.jsonl",
                serde_json::to_string(&JournalEntry {
                    seq: 2,
                    kind: KIND_ENGINE.into(),
                    payload: json!({"event": "gap"}),
                    workspace_epoch: 0,
                    timestamp_ms: 1,
                    model_id: "m".into(),
                    prompt_tokens: 0,
                    completion_tokens: 0,
                    usage_estimated: false,
                    tool_wall_seconds: 0.0,
                    estimated_cost_usd: None,
                    task_contract_hash: "c".into(),
                    policy_hash: "p".into(),
                })
                .unwrap()
                    + "\n",
            ),
        ] {
            let p = tmp.path().join(name);
            std::fs::write(&p, content).unwrap();
            assert!(!is_vb_agent_journal_file(&p), "must reject {}", name);
        }
    }

    #[test]
    fn validate_run_id_and_explicit_allocation_fail_closed_on_invalid_or_collision() {
        for bad in ["", "../escape", "a/b", "bad space", "dot.name"] {
            assert_eq!(
                validate_run_id(bad).unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput,
                "must reject {:?}",
                bad
            );
        }
        assert_eq!(validate_run_id("run_alpha-1").unwrap(), "run_alpha-1");

        let tmp = tempfile::tempdir().unwrap();
        let wt = tmp.path().join("wt");
        std::fs::create_dir_all(&wt).unwrap();
        let side = side_dir_for_worktree(&wt).unwrap();

        let (rid, jp) =
            allocate_run_journal_path_with_id(&wt, &side, Some("run_alpha-1")).unwrap();
        assert_eq!(rid, "run_alpha-1");
        assert!(jp.ends_with(Path::new("runs").join("run_alpha-1").join("journal.jsonl")));

        let collision = allocate_run_journal_path_with_id(&wt, &side, Some("run_alpha-1"))
            .unwrap_err();
        assert_eq!(collision.kind(), std::io::ErrorKind::AlreadyExists);

        let meta_path = write_run_identity(&jp, &rid, "task-1", &wt, "cfg-h", "man-h").unwrap();
        let meta: Value =
            serde_json::from_str(&std::fs::read_to_string(&meta_path).unwrap()).unwrap();
        assert_eq!(meta["run_id"], "run_alpha-1");
        assert_eq!(meta["task_id"], "task-1");
        assert_eq!(meta["effective_config_sha256"], "cfg-h");
        assert_eq!(meta["resolved_manifest_sha256"], "man-h");
        assert_eq!(
            write_run_identity(&jp, &rid, "task-1", &wt, "cfg-h", "man-h")
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::AlreadyExists
        );
    }
}
