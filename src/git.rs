//! Git snapshot / restore with a temporary index; the user's index is untouched (spec §3a).

use std::path::{Path, PathBuf};
use std::process::Command;

/// Run git inside `worktree`. `index` sets GIT_INDEX_FILE when given.
pub fn git_run(worktree: &Path, args: &[&str], index: Option<&Path>) -> Result<String, String> {
    let out = run_git(worktree, args, index)?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Spawn git and normalize failures. Errors keep the stage (subcommand),
/// exit status and elapsed time; argv values and stderr are redacted so
/// private refs, paths and task text never reach journaled errors. Stderr
/// is retained (redacted, capped) because callers distinguish retryable
/// index-lock failures by its text.
fn run_git(
    worktree: &Path,
    args: &[&str],
    index: Option<&Path>,
) -> Result<std::process::Output, String> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(worktree);
    if let Some(idx) = index {
        cmd.env("GIT_INDEX_FILE", idx);
    }
    cmd.args(args);
    let started = std::time::Instant::now();
    let out = cmd
        .output()
        .map_err(|e| format!("git spawn failed: {}", e))?;
    if out.status.success() {
        return Ok(out);
    }
    Err(git_failure(worktree, args, &out, started.elapsed()))
}

fn git_failure(
    worktree: &Path,
    args: &[&str],
    out: &std::process::Output,
    elapsed: std::time::Duration,
) -> String {
    let stage = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .copied()
        .unwrap_or("git");
    let exit = out
        .status
        .code()
        .map(|c| c.to_string())
        .unwrap_or_else(|| "signal".into());
    let worktree = worktree.to_string_lossy();
    let mut stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    for arg in std::iter::once(worktree.as_ref()).chain(args.iter().copied()) {
        // Only identity-bearing tokens: replacing punctuation-only args
        // (".", "..") would mangle every stderr path.
        if arg.len() > 1 && arg.chars().any(|c| c.is_alphanumeric()) {
            stderr = stderr.replace(arg, "<arg>");
        }
    }
    let stderr: String = stderr.chars().take(300).collect();
    let head = format!(
        "git failed: stage={stage} exit={exit} elapsed_ms={}",
        elapsed.as_millis()
    );
    if stderr.is_empty() {
        head
    } else {
        format!("{head}: {stderr}")
    }
}

/// v1 refuses non-git repos (spec §3a edge).
pub fn ensure_git_repo(dir: &Path) -> Result<(), String> {
    let v = git_run(dir, &["rev-parse", "--is-inside-work-tree"], None)?;
    if v == "true" {
        Ok(())
    } else {
        Err("not inside a git work tree".into())
    }
}

/// Snapshot current worktree into a tree SHA using a temporary index.
pub fn snapshot(worktree: &Path, tmp_index: &Path) -> Result<String, String> {
    snapshot_excluding(worktree, tmp_index, &[], &[])
}

/// Existing bounded retry policy for the single-owner alternate index.
/// Non-lock failures propagate immediately. Snapshot metadata exclusion below
/// prevents self-capture of this index's lock; a lock error alone does not
/// establish AV interference or ownership of a concurrent writer's lock.
/// This helper is not cross-process mutual exclusion or a concurrency proof.
fn lock_retry<T>(index: &Path, mut f: impl FnMut() -> Result<T, String>) -> Result<T, String> {
    let mut attempt = 0u32;
    loop {
        match f() {
            Ok(v) => return Ok(v),
            Err(e) => {
                attempt += 1;
                if attempt > 20 || !e.contains(".lock") {
                    return Err(e);
                }
                let mut lock = index.as_os_str().to_os_string();
                lock.push(".lock");
                let _ = std::fs::remove_file(std::path::PathBuf::from(lock));
                std::thread::sleep(std::time::Duration::from_millis(50 * attempt as u64));
            }
        }
    }
}

/// Snapshot with one worktree-relative file kept out of the tree.
///
/// The journal lives inside the worktree (`journal.jsonl`). If it entered
/// snapshot trees, a checkpoint `restore` would overwrite the live journal
/// with its snapshot-time (near-empty) contents, erasing all pre-restart
/// events. Excluding it at snapshot time means restore never touches it.
///
/// Nothing else is excluded: candidate identity must cover candidate state
/// wherever it lives. Build-output churn is classified as non-candidate by
/// the runtime's reconciliation (artifact boundary), not by erasing paths
/// from trees.
pub fn snapshot_excluding(
    worktree: &Path,
    tmp_index: &Path,
    excludes: &[String],
    force_include: &[String],
) -> Result<String, String> {
    snapshot_observed(worktree, tmp_index, excludes, force_include).map(|s| s.tree)
}

/// One snapshot's immutable classification provenance. HEAD is resolved once
/// to an object before enumeration; the real index is enumerated once. The
/// very same observations seed snapshot coverage and runtime classification.
/// Requires quiescent writers; this is not a filesystem transaction.
pub(crate) struct Snapshot {
    pub tree: String,
    pub head: std::collections::HashSet<String>,
    pub tracked: std::collections::HashSet<String>,
}

pub(crate) fn snapshot_observed(
    worktree: &Path,
    tmp_index: &Path,
    excludes: &[String],
    force_include: &[String],
) -> Result<Snapshot, String> {
    lock_retry(tmp_index, || {
        snapshot_excluding_once(worktree, tmp_index, excludes, force_include)
    })
}

fn snapshot_excluding_once(
    worktree: &Path,
    tmp_index: &Path,
    excludes: &[String],
    force_include: &[String],
) -> Result<Snapshot, String> {
    if let Some(p) = tmp_index.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    // Resolve the reference first, then use immutable object names for every
    // later operation. A present-but-unreadable commit/tree is an error, not
    // the unborn-HEAD empty baseline.
    let head_ref = match git_run(worktree, &["rev-parse", "--verify", "HEAD"], None) {
        Ok(head) => Some(head),
        Err(error) => {
            // Only an explicitly missing symbolic reference is an unborn
            // HEAD. A corrupt ref/object, failed command or detached HEAD
            // lookup is UNKNOWN and cannot become an empty committed set.
            let branch = git_run(worktree, &["symbolic-ref", "--quiet", "HEAD"], None)
                .map_err(|_| error.clone())?;
            let exists = Command::new("git")
                .arg("-C")
                .arg(worktree)
                .args(["show-ref", "--exists", &branch])
                .output()
                .map_err(|e| format!("HEAD reference lookup failed: {e}"))?;
            if exists.status.code() == Some(2) {
                None
            } else {
                return Err(error);
            }
        }
    };
    let head_names: std::collections::HashSet<String> = match &head_ref {
        Some(head) => ls_tree_names(worktree, head)
            .ok_or("snapshot HEAD tree lookup failed")?
            .into_iter()
            .collect(),
        None => std::collections::HashSet::new(),
    };
    let tracked: std::collections::HashSet<String> =
        match git_run_z(worktree, &["ls-files", "-z"], None) {
            Ok(out) => out
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            Err(e) => return Err(format!("snapshot real index lookup failed: {e}")),
        };
    match &head_ref {
        Some(head) => git_run(worktree, &["read-tree", head], Some(tmp_index))?,
        None => git_run(worktree, &["read-tree", "--empty"], Some(tmp_index))?,
    };
    git_run(worktree, &["add", "-A"], Some(tmp_index))?;
    let staged_new = tracked.difference(&head_names).cloned();
    let mut extra: Vec<String> = force_include.to_vec();
    extra.extend(staged_new);
    extra.sort();
    extra.dedup();
    for path in &extra {
        if std::fs::symlink_metadata(worktree.join(path)).is_err() {
            continue;
        }
        git_run(
            worktree,
            &["add", "-f", "--", &format!(":(literal){}", path)],
            Some(tmp_index),
        )
        .map_err(|e| format!("snapshot force-include {}: {}", path, e))?;
    }
    // NOTE: no blanket target/ exclusion here (Sol re-verification P1).
    // Trees must contain candidate state wherever it lives — including
    // tracked or in-scope files under target/. The artifact boundary
    // (untracked, out-of-scope build paths are not candidate state) is
    // enforced by reconciliation filtering in the runtime, where scope
    // and tracked status are known — not by erasing paths from trees,
    // which would hide legitimate candidates from accounting, sealing,
    // and restore alike.
    // Harness metadata excluded from every tree: the journal (a restore
    // must never rewind it) AND the temp index itself (when it lives
    // inside the worktree, `add` would otherwise stage it). --ignore-
    // unmatch covers the missing-path case; other failures propagate.
    let mut excluded = excludes.to_vec();
    // The alternate index and its live lock are harness metadata, not
    // candidate files. During add -A Git can see its own active .lock;
    // restoring that entry later collides with the lock held by read-tree.
    let root = worktree
        .canonicalize()
        .map_err(|e| format!("snapshot root: {e}"))?;
    let index = if tmp_index.is_absolute() {
        tmp_index.to_path_buf()
    } else {
        worktree.join(tmp_index)
    };
    let parent = index
        .parent()
        .ok_or("snapshot index has no parent")?
        .canonicalize()
        .map_err(|e| format!("snapshot index parent: {e}"))?;
    let index = parent.join(index.file_name().ok_or("snapshot index has no filename")?);
    if let Ok(rel) = index.strip_prefix(&root) {
        let path = rel
            .components()
            .map(|c| c.as_os_str().to_str().ok_or("non-UTF8 index path"))
            .collect::<Result<Vec<_>, _>>()?
            .join("/");
        excluded.push(path.clone());
        excluded.push(format!("{path}.lock"));
    }
    for rel in &excluded {
        if !rel.is_empty() {
            git_run(
                worktree,
                &[
                    "rm",
                    "-r",
                    "-f",
                    "--cached",
                    "--ignore-unmatch",
                    "--",
                    &format!(":(literal){rel}"),
                ],
                Some(tmp_index),
            )?;
        }
    }
    let tree = git_run(worktree, &["write-tree"], Some(tmp_index))?;
    // Object boundary (Sol design §1): a superproject snapshot records
    // submodule gitlinks only. Dirty submodule working bytes are NOT
    // accounted — refuse rather than certify unexamined state.
    let entries = ls_tree_entries(worktree, &tree).ok_or_else(|| {
        format!(
            "snapshot tree {} is unreadable; submodule coverage unknown",
            tree
        )
    })?;
    for (mode, _, path) in &entries {
        if mode == "160000" {
            let dirty = git_run(
                &worktree.join(path),
                &["status", "--porcelain", "--untracked-files=no"],
                None,
            )
            .map(|out| !out.trim().is_empty())
            .unwrap_or(true); // unknown -> refuse (fail-closed)
            if dirty {
                return Err(format!(
                    "snapshot refuses dirty submodule working state (unsupported nested repository): {}",
                    path
                ));
            }
        }
    }
    Ok(Snapshot {
        tree,
        head: head_names,
        tracked,
    })
}

/// Paths changed between two tree SHAs, via `git diff --name-only`.
///
/// `-z` (NUL-delimited, unquoted) so path identities are exact —
/// Git's default quoting would corrupt non-ASCII paths and break
/// review-obligation identity (Sol re-verification P2).
pub fn changed_paths(worktree: &Path, old_sha: &str, new_sha: &str) -> Result<Vec<String>, String> {
    let out = git_run_z(worktree, &["diff", "--name-only", "-z", "--no-renames", old_sha, new_sha], None)?;
    Ok(out
        .split('\0')
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .collect())
}

/// Run git inside `worktree`. `index` sets GIT_INDEX_FILE when given.
///
/// Output is UNTRIMMED (raw stdout): NUL-delimited path listings
/// (-z) must not pass through whitespace trimming or lossy text
/// handling, which would corrupt exact path identities.
pub fn git_run_z(worktree: &Path, args: &[&str], index: Option<&Path>) -> Result<String, String> {
    let out = run_git(worktree, args, index)?;
    // Path identities must never silently collide through lossy
    // conversion: undecodable bytes fail closed.
    String::from_utf8(out.stdout).map_err(|e| format!("git output is not valid UTF-8: {}", e))
}

/// Names (paths) in a tree object, NUL-exact. `None` when the tree
/// cannot be listed (unknown provenance — callers fail closed).
pub fn ls_tree_names(worktree: &Path, sha: &str) -> Option<Vec<String>> {
    git_run_z(worktree, &["ls-tree", "-r", "--name-only", "-z", sha], None)
        .ok()
        .map(|out| {
            out.split('\0')
                .map(str::to_string)
                .filter(|s| !s.is_empty())
                .collect()
        })
}

/// Tree entries as (mode, object_sha, path), NUL-exact, for candidate
/// projections and gitlink (submodule) detection.
pub fn ls_tree_entries(worktree: &Path, sha: &str) -> Option<Vec<(String, String, String)>> {
    git_run_z(worktree, &["ls-tree", "-r", "-z", sha], None)
        .ok()
        .map(|out| {
            out.split('\0')
                .filter(|rec| !rec.is_empty())
                .filter_map(|rec| {
                    let (meta, path) = rec.split_once('\t')?;
                    let mut parts = meta.split_whitespace();
                    let mode = parts.next()?.to_string();
                    let _typ = parts.next()?;
                    let obj = parts.next()?.to_string();
                    Some((mode, obj, path.to_string()))
                })
                .collect()
        })
}

/// All tracked paths (real index; NUL-delimited, exact).
/// Used by the reconciliation artifact boundary to tell tracked
/// candidates from untracked build output. `None` on lookup failure —
/// callers must treat unknown trackedness as fail-closed (register
/// everything), never as "untracked" (Sol verification 2, P1).
pub fn ls_files_all(worktree: &Path) -> Option<Vec<String>> {
    git_run_z(worktree, &["ls-files", "-z"], None).ok().map(|out| {
        out.split('\0')
            .map(str::to_string)
            .filter(|s| !s.is_empty())
            .collect()
    })
}

/// `git status --porcelain -z` entries as (XY, path) pairs, exact.
/// Porcelain v1 with -z disables quoting; rename/copy records carry a
/// second NUL-terminated source path which is skipped here (the
/// destination precedes it).
pub fn status_z(worktree: &Path) -> Result<Vec<(String, String)>, String> {
    let out = git_run_z(worktree, &["status", "--porcelain", "-z"], None)?;
    let mut entries = Vec::new();
    let mut fields = out.split('\0').filter(|s| !s.is_empty()).peekable();
    while let Some(entry) = fields.next() {
        if entry.len() < 3 {
            continue;
        }
        let xy = entry[..2].to_string();
        let path = entry[3..].to_string();
        if xy.contains('R') || xy.contains('C') {
            let _ = fields.next(); // source path follows the destination
        }
        entries.push((xy, path));
    }
    Ok(entries)
}

/// Restore worktree files to a previously snapshotted tree SHA.
pub fn restore(worktree: &Path, tmp_index: &Path, tree_sha: &str) -> Result<(), String> {
    lock_retry(tmp_index, || {
        git_run(
            worktree,
            &["read-tree", "--reset", "-u", tree_sha],
            Some(tmp_index),
        )
    })?;
    Ok(())
}

/// Isolated worktree under the main repo for a task (user's checkout untouched).
/// `main_repo` must be the main repository root; the worktree is created as
/// `<main_repo>/wt-<task_id>`.
pub fn worktree_add(main_repo: &Path, task_id: &str, base_ref: &str) -> Result<PathBuf, String> {
    let wt = main_repo.join(format!("wt-{}", task_id));
    if wt.exists() {
        return Err(format!("worktree path already exists: {}", wt.display()));
    }
    git_run(
        main_repo,
        &["worktree", "add", "--detach", &wt.to_string_lossy(), base_ref],
        None,
    )?;
    Ok(wt)
}

pub fn worktree_remove(repo: &Path, wt: &Path) {
    let _ = git_run(
        repo,
        &["worktree", "remove", "--force", &wt.to_string_lossy()],
        None,
    );
}

pub fn status(worktree: &Path) -> Result<String, String> {
    git_run(worktree, &["status", "--short"], None)
}

pub fn diff(worktree: &Path) -> Result<String, String> {
    git_run(worktree, &["diff", "HEAD"], None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let out = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git spawn");
        assert!(out.status.success(), "git {:?}: {}", args, String::from_utf8_lossy(&out.stderr));
    }

    fn make_repo() -> tempfile::TempDir {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        std::fs::write(root.join("code.rs"), "fn main() {}\n").unwrap();
        git(root, &["init"]);
        git(root, &["config", "user.email", "t@t.t"]);
        git(root, &["config", "user.name", "t"]);
        git(root, &["add", "-A"]);
        git(root, &["commit", "-m", "init"]);
        d
    }

    /// Regression: the journal must not enter snapshot trees, so a checkpoint
    /// restore cannot rewind the event history (pre-fix, `restore` overwrote
    /// journal.jsonl with its near-empty snapshot-time contents).
    #[test]
    fn yield_git_failure_retains_status_and_stage_but_not_argv_or_stderr() {
        let repo = make_repo();
        // stderr from `ls-files --error-unmatch` echoes the missing pathspec,
        // so this witnesses the argument redaction (not just the argv-free header).
        for run in [git_run, git_run_z] {
            let error = run(repo.path(), &["ls-files", "--error-unmatch", "private-secret-path"], None).unwrap_err();
            assert!(error.contains("stage=ls-files") && error.contains("exit=1")
                && error.contains("elapsed_ms="), "{error}");
            assert!(!error.contains("private-secret-path"), "{error}");
            assert!(error.contains("<arg>"), "redacted argument placeholder: {error}");
            assert!(error.contains("pathspec") || error.contains("error:"), "stderr text retained: {error}");
        }
        // stderr that echoes the worktree path is redacted too.
        let fake = tempfile::TempDir::new().unwrap();
        std::fs::write(fake.path().join(".git"), "gitdir: nowhere\n").unwrap();
        let error = git_run(fake.path(), &["status"], None).unwrap_err();
        assert!(!error.contains(&fake.path().to_string_lossy().to_string()), "{error}");
        assert!(error.contains("fatal:"), "stderr text retained: {error}");
        let error = snapshot_excluding(repo.path(), &repo.path().join("tmp-index"), &[], &[]);
        assert!(error.is_ok(), "{error:?}");
    }

    #[test]
    fn snapshot_excluding_journal_survives_restore() {
        let repo = make_repo();
        let root = repo.path();
        let index = repo.path().join("tmp-index");
        let journal = root.join("journal.jsonl");
        std::fs::write(&journal, "event-1\nevent-2\n").unwrap();

        let tree = snapshot_excluding(root, &index, &["journal.jsonl".to_string()], &[]).unwrap();
        let ls = git_run(root, &["ls-tree", "-r", "--name-only", &tree], None).unwrap();
        assert!(!ls.contains("journal.jsonl"), "journal must not be in tree: {}", ls);
        assert!(ls.contains("code.rs"), "code in tree: {}", ls);

        // Simulate run progress, then a checkpoint restart.
        std::fs::write(&journal, "event-1\nevent-2\nevent-3\nevent-4\n").unwrap();
        std::fs::write(root.join("code.rs"), "fn main() { broken }\n").unwrap();
        restore(root, &index, &tree).unwrap();

        let after = std::fs::read_to_string(&journal).unwrap();
        assert_eq!(after, "event-1\nevent-2\nevent-3\nevent-4\n", "journal history preserved");
        let code = std::fs::read_to_string(root.join("code.rs")).unwrap();
        assert!(code.contains("fn main() {}") && !code.contains("broken"), "code restored to snapshot");
    }

    /// Without exclusion, the journal IS in the tree (documents the old
    /// behavior the fix opt-outs from; `snapshot` stays for tool use).
    #[test]
    fn plain_snapshot_includes_journal() {
        let repo = make_repo();
        let root = repo.path();
        let index = repo.path().join("tmp-index");
        std::fs::write(root.join("journal.jsonl"), "event-1\n").unwrap();
        let tree = snapshot(root, &index).unwrap();
        let ls = git_run(root, &["ls-tree", "-r", "--name-only", &tree], None).unwrap();
        assert!(ls.contains("journal.jsonl"), "plain snapshot includes journal: {}", ls);
    }

    /// Candidate identity covers target/ too (Sol re-verification P1):
    /// tracked/in-scope files there are candidate state. The artifact
    /// boundary is enforced by reconciliation filtering (untracked,
    /// out-of-scope build paths), not by tree exclusion.
    #[test]
    fn snapshot_includes_target_candidate_state() {
        let repo = make_repo();
        let root = repo.path();
        let index = repo.path().join("tmp-index");
        std::fs::create_dir_all(root.join("target/debug")).unwrap();
        std::fs::write(root.join("target/debug/artifact.bin"), "bytes").unwrap();
        let tree = snapshot_excluding(root, &index, &[], &[]).unwrap();
        let ls = git_run(root, &["ls-tree", "-r", "--name-only", &tree], None).unwrap();
        assert!(ls.contains("target/debug/artifact.bin"), "target bytes in tree: {}", ls);
        assert!(ls.contains("code.rs"), "code in tree: {}", ls);
    }

    /// Changed-path identities are exact (NUL-delimited): non-ASCII
    /// paths must not be Git-quoted (Sol re-verification P2).
    #[test]
    fn changed_paths_preserves_unicode_identity() {
        let repo = make_repo();
        let root = repo.path();
        let index = repo.path().join("tmp-index");
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/é.rs"), "v1\n").unwrap();
        let before = snapshot_excluding(root, &index, &[], &[]).unwrap();
        std::fs::write(root.join("src/é.rs"), "v2\n").unwrap();
        let after = snapshot_excluding(root, &index, &[], &[]).unwrap();
        let changed = changed_paths(root, &before, &after).unwrap();
        assert!(changed.iter().any(|p| p == "src/é.rs"), "exact identity: {:?}", changed);
    }

    /// A failed staged-new lookup must fail closed, not silently omit the
    /// staged candidate from the snapshot tree.
    #[test]
    fn snapshot_fails_closed_when_real_index_lookup_fails() {
        let repo = make_repo();
        let root = repo.path();
        let index = root.join("tmp-index");
        std::fs::create_dir_all(root.join("conf")).unwrap();
        std::fs::write(root.join("conf/ignored.rs"), "pub fn x() {}\n").unwrap();
        std::fs::write(root.join(".gitignore"), "conf/\n").unwrap();
        git(root, &["add", "-f", "conf/ignored.rs"]);
        std::fs::write(root.join(".git/index"), "corrupt-index").unwrap();
        let err = snapshot_excluding(root, &index, &[], &[]).unwrap_err();
        assert!(err.contains("staged-new") || err.contains("ls-files") || err.contains("real index"),
                "snapshot must fail closed: {err}");
    }

    /// Status entries are exact (no quoting): non-ASCII untracked paths
    /// come back byte-identical (Sol verification 2, P2).
    #[test]
    fn status_z_preserves_unicode_identity() {
        let repo = make_repo();
        let root = repo.path();
        std::fs::write(root.join("ü-untracked.txt"), "x\n").unwrap();
        let entries = status_z(root).unwrap();
        assert!(entries.iter().any(|(xy, p)| xy == "??" && p == "ü-untracked.txt"),
                "exact status identity: {:?}", entries);
    }
}
