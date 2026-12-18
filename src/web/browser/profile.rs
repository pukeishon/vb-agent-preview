//! Isolated browser profile management, OS-native exclusive `profile.lock`,
//! engine pinning, download quarantine, and upload staging confinement
//! (Increment W4 — BASE-DESIGN §3.6.A–B).

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::sha256_hex;

pub const PROFILE_META_SCHEMA: &str = "vb-agent-browser-profile/1";
pub const PROFILE_LOCK_SCHEMA: &str = "vb-agent-browser-profile-lock/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileMetadata {
    pub schema: String,
    pub profile_id: String,
    pub kind: String,
    pub created_utc: String,
    pub engine: String,
    pub allowed_origins: Vec<String>,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileLockMetadata {
    pub schema: String,
    pub profile_id: String,
    pub pid: u32,
    pub run_id: String,
    pub session_id: String,
    pub backend: String,
    pub ownership: String,
    pub acquired_utc: String,
}

#[derive(Debug, Clone)]
pub struct StaleLockInfo {
    pub prior_pid: Option<u32>,
    pub prior_run_id: Option<String>,
    pub prior_session_id: Option<String>,
}

/// OS-kernel exclusive file lock (`LockFileEx` on Windows / `flock` on Unix)
/// held open for the entire lifetime of a browser session and dropped strictly
/// AFTER process-tree settlement completes (BASE-DESIGN §3.6.B).
pub struct BrowserProfileLock {
    file: Option<File>,
    pub lock_path: PathBuf,
    pub profile_dir: PathBuf,
    pub user_data_dir: PathBuf,
    pub stale_lock_recovered: bool,
    pub stale_lock_info: Option<StaleLockInfo>,
    released: bool,
}

impl BrowserProfileLock {
    /// Acquire a non-blocking OS-kernel exclusive lock on `<profile_dir>/profile.lock`,
    /// detect any stale lease left by a crashed holder, and write + `sync_all()` fresh
    /// lease metadata. Fails immediately with `WEB_BROWSER_PROFILE_LOCKED` on contention.
    #[allow(clippy::too_many_arguments)]
    pub fn acquire(
        profile_dir: &Path,
        profile_id: &str,
        run_id: &str,
        session_id: &str,
        backend: &str,
        ownership: &str,
        worktree: &Path,
    ) -> Result<Self, String> {
        ensure_path_outside_worktree_and_git(profile_dir, worktree, "browser profile_dir")?;
        fs::create_dir_all(profile_dir).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to create profile dir {}: {}",
                profile_dir.display(),
                e
            )
        })?;
        ensure_not_symlink(profile_dir, "browser profile_dir")?;

        let user_data_dir = profile_dir.join("user-data");
        fs::create_dir_all(&user_data_dir).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to create user-data dir {}: {}",
                user_data_dir.display(),
                e
            )
        })?;
        ensure_not_symlink(&user_data_dir, "browser user-data dir")?;

        let lock_path = profile_dir.join("profile.lock");
        ensure_not_symlink(&lock_path, "browser profile.lock")?;

        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(&lock_path)
            .map_err(|e| {
                format!(
                    "WEB_BROWSER_PROFILE_ERROR: failed to open {}: {}",
                    lock_path.display(),
                    e
                )
            })?;

        try_lock_exclusive(&file).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_LOCKED: profile {:?} lock {} is already held ({})",
                profile_id,
                lock_path.display(),
                e
            )
        })?;

        // Check for stale lock metadata left by a crashed prior holder.
        let mut prior_raw = String::new();
        let _ = file.seek(SeekFrom::Start(0));
        let _ = file.read_to_string(&mut prior_raw);
        let (stale_lock_recovered, stale_lock_info) = if !prior_raw.trim().is_empty() {
            let parsed = serde_json::from_str::<Value>(&prior_raw).ok();
            let info = StaleLockInfo {
                prior_pid: parsed
                    .as_ref()
                    .and_then(|v| v.get("pid"))
                    .and_then(Value::as_u64)
                    .map(|n| n as u32),
                prior_run_id: parsed
                    .as_ref()
                    .and_then(|v| v.get("run_id"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                prior_session_id: parsed
                    .as_ref()
                    .and_then(|v| v.get("session_id"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            };
            (true, Some(info))
        } else {
            (false, None)
        };

        let meta = ProfileLockMetadata {
            schema: PROFILE_LOCK_SCHEMA.to_string(),
            profile_id: profile_id.to_string(),
            pid: std::process::id(),
            run_id: run_id.to_string(),
            session_id: session_id.to_string(),
            backend: backend.to_string(),
            ownership: ownership.to_string(),
            acquired_utc: now_utc_rfc3339(),
        };
        let bytes = serde_json::to_vec_pretty(&meta).unwrap_or_default();
        file.set_len(0).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to truncate {}: {}",
                lock_path.display(),
                e
            )
        })?;
        file.seek(SeekFrom::Start(0)).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to seek {}: {}",
                lock_path.display(),
                e
            )
        })?;
        file.write_all(&bytes).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to write {}: {}",
                lock_path.display(),
                e
            )
        })?;
        file.sync_all().map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to sync {}: {}",
                lock_path.display(),
                e
            )
        })?;

        Ok(Self {
            file: Some(file),
            lock_path,
            profile_dir: profile_dir.to_path_buf(),
            user_data_dir,
            stale_lock_recovered,
            stale_lock_info,
            released: false,
        })
    }

    /// Explicitly clear lease metadata, unlock, and close handle.
    pub fn release(&mut self) -> bool {
        if self.released {
            return true;
        }
        if let Some(f) = self.file.take() {
            // Clear metadata on clean release so next acquisition is not treated as stale crash recovery.
            let _ = f.set_len(0);
            let _ = f.sync_all();
            let _ = unlock_exclusive(&f);
            drop(f);
            self.released = true;
        }
        self.released
    }
}

impl Drop for BrowserProfileLock {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.release();
        }
    }
}

/// Ensure named profile `profile.json` exists with pinned `engine`; refuse reuse
/// by a different browser engine (`WEB_BROWSER_PROFILE_ENGINE_MISMATCH`, BASE-DESIGN §3.6.A).
pub fn ensure_named_profile_metadata(
    profile_dir: &Path,
    profile_id: &str,
    engine: &str,
    allowed_origins: &[String],
) -> Result<ProfileMetadata, String> {
    let meta_path = profile_dir.join("profile.json");
    ensure_not_symlink(&meta_path, "browser profile.json")?;
    if meta_path.is_file() {
        let raw = fs::read_to_string(&meta_path).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to read {}: {}",
                meta_path.display(),
                e
            )
        })?;
        let existing: ProfileMetadata = serde_json::from_str(&raw).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: malformed {}: {}",
                meta_path.display(),
                e
            )
        })?;
        if existing.engine != engine {
            return Err(format!(
                "WEB_BROWSER_PROFILE_ENGINE_MISMATCH: profile {:?} is pinned to engine {:?}, refusing reuse by engine {:?}",
                profile_id, existing.engine, engine
            ));
        }
        return Ok(existing);
    }

    let meta = ProfileMetadata {
        schema: PROFILE_META_SCHEMA.to_string(),
        profile_id: profile_id.to_string(),
        kind: "named".to_string(),
        created_utc: now_utc_rfc3339(),
        engine: engine.to_string(),
        allowed_origins: allowed_origins.to_vec(),
        notes: format!("Isolated named browser profile {}", profile_id),
    };
    let bytes = serde_json::to_vec_pretty(&meta).unwrap_or_default();
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&meta_path)
        .map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to create {}: {}",
                meta_path.display(),
                e
            )
        })?;
    f.write_all(&bytes).map_err(|e| {
        format!(
            "WEB_BROWSER_PROFILE_ERROR: failed to write {}: {}",
            meta_path.display(),
            e
        )
    })?;
    f.sync_all().map_err(|e| {
        format!(
            "WEB_BROWSER_PROFILE_ERROR: failed to sync {}: {}",
            meta_path.display(),
            e
        )
    })?;
    Ok(meta)
}

/// Resolve host-owned profile directory strictly outside the candidate Git worktree.
pub fn resolve_profile_dir(
    worktree: &Path,
    profile_root: Option<&str>,
    profile_id: &str,
    is_ephemeral: bool,
    run_id: &str,
    session_id: &str,
) -> Result<PathBuf, String> {
    let base_root = if let Some(custom) = profile_root.map(str::trim).filter(|s| !s.is_empty()) {
        PathBuf::from(custom)
    } else {
        crate::journal::side_dir_for_worktree(worktree).map_err(|e| {
            format!(
                "WEB_BROWSER_PROFILE_ERROR: failed to derive state root outside worktree: {}",
                e
            )
        })?
    };
    let dir = if is_ephemeral {
        base_root
            .join("browser-ephemeral")
            .join(run_id)
            .join(session_id)
    } else {
        base_root.join("browser-profiles").join(profile_id)
    };
    ensure_path_outside_worktree_and_git(&dir, worktree, "browser profile_dir")?;
    Ok(dir)
}

/// Resolve run-scoped download quarantine directory outside the candidate Git worktree.
pub fn resolve_quarantine_dir(worktree: &Path, run_id: &str) -> Result<PathBuf, String> {
    let side = crate::journal::side_dir_for_worktree(worktree).map_err(|e| {
        format!(
            "WEB_BROWSER_PROFILE_ERROR: failed to derive quarantine dir outside worktree: {}",
            e
        )
    })?;
    let valid_run_id = crate::journal::validate_run_id(run_id).map_err(|e| e.to_string())?;
    let qdir = side.join("browser-quarantine").join(valid_run_id);
    ensure_path_outside_worktree_and_git(&qdir, worktree, "browser quarantine_dir")?;
    Ok(qdir)
}

/// Verify an upload file path is confined strictly within `upload_staging_dir`,
/// outside the candidate worktree and `.git/`, and is not a symlink or reparse point.
pub fn validate_upload_file(
    raw_path: &str,
    upload_staging_dir: &Path,
    worktree: &Path,
) -> Result<PathBuf, String> {
    ensure_path_outside_worktree_and_git(upload_staging_dir, worktree, "upload_staging_dir")?;
    ensure_not_symlink(upload_staging_dir, "upload_staging_dir")?;
    let staging_canon = fs::canonicalize(upload_staging_dir).map_err(|e| {
        format!(
            "WEB_BROWSER_UPLOAD_DENIED: upload_staging_dir {} is unreadable: {}",
            upload_staging_dir.display(),
            e
        )
    })?;

    let candidate = {
        let p = Path::new(raw_path);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            upload_staging_dir.join(p)
        }
    };
    // Reject any `..` traversal component before resolving
    for comp in candidate.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(format!(
                "WEB_BROWSER_UPLOAD_DENIED: upload path {:?} contains parent traversal",
                raw_path
            ));
        }
    }
    ensure_not_symlink_chain(&candidate, upload_staging_dir)?;
    let meta = fs::symlink_metadata(&candidate).map_err(|e| {
        format!(
            "WEB_BROWSER_UPLOAD_DENIED: upload file {:?} does not exist or is unreadable: {}",
            raw_path, e
        )
    })?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.is_file() {
        return Err(format!(
            "WEB_BROWSER_UPLOAD_DENIED: upload path {:?} must be a regular non-symlink file",
            raw_path
        ));
    }
    let canon = fs::canonicalize(&candidate).map_err(|e| {
        format!(
            "WEB_BROWSER_UPLOAD_DENIED: failed to canonicalize {:?}: {}",
            raw_path, e
        )
    })?;
    if !canon.starts_with(&staging_canon) {
        return Err(format!(
            "WEB_BROWSER_UPLOAD_DENIED: upload file {:?} escapes upload_staging_dir {}",
            raw_path,
            upload_staging_dir.display()
        ));
    }
    ensure_path_outside_worktree_and_git(&canon, worktree, "upload file")?;
    Ok(canon)
}

/// Verify a quarantined download written by the adapter resides strictly inside
/// `quarantine_dir`, is not a symlink, does not exceed `max_download_bytes`, and
/// return its verified `(sanitized_filename, canonical_path, bytes, sha256)`.
pub fn verify_quarantined_download(
    raw_path: &Path,
    quarantine_dir: &Path,
    worktree: &Path,
    max_download_bytes: usize,
) -> Result<(String, PathBuf, usize, String), String> {
    ensure_path_outside_worktree_and_git(quarantine_dir, worktree, "quarantine_dir")?;
    let q_canon = fs::canonicalize(quarantine_dir).map_err(|e| {
        format!(
            "WEB_BROWSER_DOWNLOAD_ERROR: quarantine_dir {} invalid: {}",
            quarantine_dir.display(),
            e
        )
    })?;
    let meta = fs::symlink_metadata(raw_path).map_err(|e| {
        format!(
            "WEB_BROWSER_DOWNLOAD_ERROR: quarantined file {} missing: {}",
            raw_path.display(),
            e
        )
    })?;
    if meta.file_type().is_symlink() || is_reparse_point(&meta) || !meta.is_file() {
        return Err(format!(
            "WEB_BROWSER_DOWNLOAD_ERROR: quarantined file {} must be a regular non-symlink file",
            raw_path.display()
        ));
    }
    let f_canon = fs::canonicalize(raw_path).map_err(|e| {
        format!(
            "WEB_BROWSER_DOWNLOAD_ERROR: failed to canonicalize {}: {}",
            raw_path.display(),
            e
        )
    })?;
    if !f_canon.starts_with(&q_canon) {
        return Err(format!(
            "WEB_BROWSER_DOWNLOAD_ERROR: download {} escaped quarantine_dir {}",
            raw_path.display(),
            quarantine_dir.display()
        ));
    }
    let bytes = fs::read(&f_canon).map_err(|e| {
        format!(
            "WEB_BROWSER_DOWNLOAD_ERROR: failed to read quarantined file {}: {}",
            f_canon.display(),
            e
        )
    })?;
    if bytes.len() > max_download_bytes {
        let _ = fs::remove_file(&f_canon);
        return Err(format!(
            "WEB_BROWSER_DOWNLOAD_BLOCKED: quarantined file exceeded max_download_bytes ({} > {})",
            bytes.len(),
            max_download_bytes
        ));
    }
    let filename = f_canon
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download.bin")
        .to_string();
    let digest = sha256_hex(&bytes);
    Ok((filename, f_canon, bytes.len(), digest))
}

/// Ensure `candidate` is neither equal to, inside, nor containing `worktree`,
/// and does not traverse `.git`.
pub fn ensure_path_outside_worktree_and_git(
    candidate: &Path,
    worktree: &Path,
    label: &str,
) -> Result<(), String> {
    for comp in candidate.components() {
        if let std::path::Component::Normal(s) = comp {
            if s.to_string_lossy().eq_ignore_ascii_case(".git") {
                return Err(format!(
                    "WEB_BROWSER_PROFILE_ERROR: {} ({}) must not be inside .git/",
                    label,
                    candidate.display()
                ));
            }
        }
    }
    let wt_canon = canonicalize_nearest(worktree);
    let cand_canon = canonicalize_nearest(candidate);
    if cand_canon == wt_canon
        || cand_canon.starts_with(&wt_canon)
        || wt_canon.starts_with(&cand_canon)
    {
        return Err(format!(
            "WEB_BROWSER_PROFILE_ERROR: {} ({}) must be strictly outside candidate Git worktree ({})",
            label,
            candidate.display(),
            worktree.display()
        ));
    }
    Ok(())
}

fn ensure_not_symlink(path: &Path, label: &str) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || is_reparse_point(&meta) {
            return Err(format!(
                "WEB_BROWSER_PROFILE_ERROR: refusing symlink/reparse point for {} ({})",
                label,
                path.display()
            ));
        }
    }
    Ok(())
}

fn ensure_not_symlink_chain(path: &Path, root: &Path) -> Result<(), String> {
    let mut cur = path.to_path_buf();
    loop {
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() || is_reparse_point(&meta) {
                return Err(format!(
                    "WEB_BROWSER_UPLOAD_DENIED: refusing symlink/reparse point component {}",
                    cur.display()
                ));
            }
        }
        if cur == root {
            break;
        }
        if !cur.pop() {
            break;
        }
    }
    Ok(())
}

#[cfg(windows)]
fn is_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

fn canonicalize_nearest(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut cur = abs.clone();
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
    abs
}

// ---------------------------------------------------------------------------
// OS-native non-blocking exclusive file lock (zero external crates)
// ---------------------------------------------------------------------------

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    const LOCKFILE_FAIL_IMMEDIATELY: u32 = 0x0000_0001;
    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;

    unsafe extern "system" {
        fn LockFileEx(
            h_file: *mut c_void,
            dw_flags: u32,
            dw_reserved: u32,
            n_number_of_bytes_to_lock_low: u32,
            n_number_of_bytes_to_lock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: std::ptr::null_mut(),
    };
    let ok = unsafe {
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut ov,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

#[cfg(windows)]
fn unlock_exclusive(file: &File) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        h_event: *mut c_void,
    }

    unsafe extern "system" {
        fn UnlockFileEx(
            h_file: *mut c_void,
            dw_reserved: u32,
            n_number_of_bytes_to_unlock_low: u32,
            n_number_of_bytes_to_unlock_high: u32,
            lp_overlapped: *mut Overlapped,
        ) -> i32;
    }

    let mut ov = Overlapped {
        internal: 0,
        internal_high: 0,
        offset: 0,
        offset_high: 0,
        h_event: std::ptr::null_mut(),
    };
    let ok = unsafe { UnlockFileEx(file.as_raw_handle(), 0, 1, 0, &mut ov) };
    if ok != 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

#[cfg(unix)]
fn unlock_exclusive(file: &File) -> Result<(), String> {
    use std::os::unix::io::AsRawFd;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().to_string())
    }
}

/// Format current UTC wall time as RFC 3339 `YYYY-MM-DDTHH:MM:SSZ` without external crates.
pub fn now_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    unix_secs_to_rfc3339(secs)
}

fn unix_secs_to_rfc3339(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}
