//! Spillover web artifact storage outside the candidate Git worktree (REV1 §1.3–§1.4).
//!
//! Artifacts live strictly under `<worktree>.vb-agent/web-artifacts/<run-id>/`
//! (resolved via `journal::side_dir_for_worktree`, which refuses any path inside
//! the worktree). Reads are served solely through `web_artifact_read` against the
//! run's registered manifest, keeping `ToolExecutor::read_file` worktree
//! confinement completely intact (`AP-1 R1.2`).

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::types::sha256_hex;

/// Maximum clean text bytes written to one spillover artifact (2 MiB).
pub const MAX_ARTIFACT_BYTES: usize = 2 * 1024 * 1024;
pub const DEFAULT_READ_LIMIT_LINES: usize = 200;
pub const MAX_READ_LIMIT_LINES: usize = 500;

#[derive(Debug, Clone)]
pub struct ArtifactEntry {
    pub artifact_id: String,
    pub path: PathBuf,
    pub sha256: String,
    pub bytes: usize,
    pub total_lines: usize,
    pub source_url: String,
    pub truncated_at_ceiling: bool,
}

pub struct ArtifactStore {
    worktree: PathBuf,
    run_dir: PathBuf,
    seq: u64,
    entries: HashMap<String, ArtifactEntry>,
}

impl ArtifactStore {
    /// Allocate a run-scoped artifact root strictly outside `worktree`:
    /// `<side_dir>/web-artifacts/<run_id>/`.
    pub fn new(worktree: &Path, run_id: &str) -> std::io::Result<Self> {
        let side_dir = crate::journal::side_dir_for_worktree(worktree)?;
        let valid_run_id = crate::journal::validate_run_id(run_id)?;
        let run_dir = side_dir.join("web-artifacts").join(valid_run_id);
        ensure_outside_worktree(&run_dir, worktree)?;
        Ok(Self {
            worktree: worktree.to_path_buf(),
            run_dir,
            seq: 0,
            entries: HashMap::new(),
        })
    }

    pub fn run_dir(&self) -> &Path {
        &self.run_dir
    }

    /// Atomically spill `content` (capped at 2 MiB) via symlink-safe exclusive
    /// file creation (`create_new(true)`).
    pub fn write_spillover(
        &mut self,
        ref_id: &str,
        source_url: &str,
        content: &str,
    ) -> std::io::Result<ArtifactEntry> {
        validate_id_component(ref_id)?;
        ensure_outside_worktree(&self.run_dir, &self.worktree)?;
        fs::create_dir_all(&self.run_dir)?;
        ensure_not_symlink(&self.run_dir)?;

        let (slice, truncated_at_ceiling) = clamp_utf8_bytes(content, MAX_ARTIFACT_BYTES);
        let bytes_data = slice.as_bytes();
        let digest = sha256_hex(bytes_data);
        let total_lines = if slice.is_empty() {
            0
        } else {
            slice.lines().count()
        };

        // Pick a collision-free artifact_id and filename via exclusive create_new.
        for _ in 0..64 {
            self.seq += 1;
            let artifact_id = if self.seq == 1 && !self.entries.contains_key(ref_id) {
                ref_id.to_string()
            } else {
                format!("{}_{}", ref_id, self.seq)
            };
            let file_path = self.run_dir.join(format!("{}.md", artifact_id));
            ensure_outside_worktree(&file_path, &self.worktree)?;
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&file_path)
            {
                Ok(mut f) => {
                    f.write_all(bytes_data)?;
                    f.sync_all()?;
                    let entry = ArtifactEntry {
                        artifact_id: artifact_id.clone(),
                        path: file_path,
                        sha256: digest,
                        bytes: bytes_data.len(),
                        total_lines,
                        source_url: source_url.to_string(),
                        truncated_at_ceiling,
                    };
                    self.entries.insert(artifact_id, entry.clone());
                    return Ok(entry);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique web artifact file",
        ))
    }

    /// Read lines `[offset_line .. offset_line + limit_lines)` (1-based) strictly
    /// from an artifact registered in THIS run's manifest. Rejects path traversal
    /// and foreign artifact IDs fail-closed.
    pub fn read_lines(
        &self,
        artifact_id: &str,
        offset_line: usize,
        limit_lines: usize,
    ) -> Result<ArtifactReadPage, String> {
        validate_id_component(artifact_id).map_err(|_| {
            format!(
                "WEB_ARTIFACT_DENIED: invalid artifact_id {:?} (path traversal or illegal characters)",
                artifact_id
            )
        })?;
        let entry = self.entries.get(artifact_id).ok_or_else(|| {
            format!(
                "WEB_ARTIFACT_NOT_FOUND: artifact_id {:?} is not registered in this run",
                artifact_id
            )
        })?;
        ensure_not_symlink(&entry.path).map_err(|e| format!("WEB_ARTIFACT_DENIED: {}", e))?;
        let raw = fs::read_to_string(&entry.path)
            .map_err(|e| format!("WEB_ARTIFACT_READ_ERROR: {}", e))?;
        let all_lines: Vec<&str> = raw.lines().collect();
        let total_lines = all_lines.len();
        let start_1based = offset_line.max(1);
        let limit = limit_lines.clamp(1, MAX_READ_LIMIT_LINES);
        if total_lines == 0 || start_1based > total_lines {
            return Ok(ArtifactReadPage {
                artifact_id: entry.artifact_id.clone(),
                source_url: entry.source_url.clone(),
                offset_line: start_1based,
                returned_lines: 0,
                total_lines,
                has_more: false,
                content: String::new(),
            });
        }
        let start_idx = start_1based - 1;
        let end_idx = (start_idx + limit).min(total_lines);
        let mut out = String::new();
        for (i, line) in all_lines[start_idx..end_idx].iter().enumerate() {
            let lineno = start_1based + i;
            out.push_str(&format!("{:>6}| {}\n", lineno, line));
        }
        Ok(ArtifactReadPage {
            artifact_id: entry.artifact_id.clone(),
            source_url: entry.source_url.clone(),
            offset_line: start_1based,
            returned_lines: end_idx - start_idx,
            total_lines,
            has_more: end_idx < total_lines,
            content: out,
        })
    }

    pub fn get(&self, artifact_id: &str) -> Option<&ArtifactEntry> {
        self.entries.get(artifact_id)
    }
}

#[derive(Debug, Clone)]
pub struct ArtifactReadPage {
    pub artifact_id: String,
    pub source_url: String,
    pub offset_line: usize,
    pub returned_lines: usize,
    pub total_lines: usize,
    pub has_more: bool,
    pub content: String,
}

fn validate_id_component(id: &str) -> std::io::Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid artifact id {:?}", id),
        ));
    }
    Ok(())
}

fn ensure_not_symlink(path: &Path) -> std::io::Result<()> {
    if path.exists() {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing symlinked artifact path {}", path.display()),
            ));
        }
    }
    Ok(())
}

fn ensure_outside_worktree(candidate: &Path, worktree: &Path) -> std::io::Result<()> {
    let wt_canon = fs::canonicalize(worktree).unwrap_or_else(|_| worktree.to_path_buf());
    let cand_canon = canonicalize_nearest(candidate);
    if cand_canon == wt_canon || cand_canon.starts_with(&wt_canon) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "refusing web artifact path {} inside candidate worktree {}",
                candidate.display(),
                worktree.display()
            ),
        ));
    }
    Ok(())
}

fn canonicalize_nearest(path: &Path) -> PathBuf {
    let mut cur = path.to_path_buf();
    let mut tail = Vec::new();
    loop {
        if cur.exists() {
            if let Ok(mut base) = fs::canonicalize(&cur) {
                for seg in tail.into_iter().rev() {
                    base.push(seg);
                }
                return base;
            }
            break;
        }
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
            if !cur.pop() {
                break;
            }
        } else {
            break;
        }
    }
    path.to_path_buf()
}

fn clamp_utf8_bytes(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}
