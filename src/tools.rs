//! Tool execution: allowlist + epoch (spec §2). All tool results are data.

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::time::Instant;

use serde_json::Value;

use crate::git;
use crate::policy::{PolicyDecision, PolicyManifest};
use crate::process::{run_argv, ExecutionOutcome, RunOutput};
use crate::types::{CancellationToken, ToolCall, MAX_TOOL_OUTPUT_BYTES};

/// Maximum number of paths admitted in a single `read_files` batch call.
pub const MAX_READ_FILES_BATCH: usize = 16;
/// Per-tool output byte cap for `read_file` (64 KiB, well inside the 24 MiB
/// `compactor::MAX_MESSAGE_BYTES` and 32 MiB `compactor::MAX_LOG_LINE_BYTES`
/// downstream persistence bounds).
pub const MAX_READ_FILE_OUTPUT_BYTES: usize = 64 * 1024;
/// Per-tool combined output byte cap for `read_files` (128 KiB, well inside
/// downstream message/session/journal bounds).
pub const MAX_READ_FILES_OUTPUT_BYTES: usize = 128 * 1024;

/// One concise tool-use policy shared by every system-prompt prefix
/// (prepared context and the plain builder). Keeping it in one constant is
/// what stops the two prefixes from drifting into different advice.
pub(crate) const TOOL_USE_POLICY: &str = "Batch independent calls: read_files for multiple files, literal search_files patterns, and list_files together. Prefer coarse windows over many small slices; reserve synthesis for closing material gaps.";

pub struct ToolResult {
    pub ok: bool,
    pub output: String,
    /// True only when the byte cap (`clip`) cut the delivered output.
    /// Paging (a read window that ends before EOF) and result caps are
    /// separate from this flag; see `coverage_complete`.
    pub truncated: bool,
    /// True only when the delivered output carries complete review
    /// coverage: for `read_file`, the whole file from line 1 with no byte
    /// clipping; for other tools, no clipping/capping. The runtime gates
    /// review clearing on this plus actual delivery to the model.
    /// For `read_file` this is a single-read fast path only; paged reads
    /// report `read_window` for cumulative coverage (item 2 Q2).
    pub coverage_complete: bool,
    /// Delivered line range for `read_file` as
    /// `(first_line_1based, last_line_1based, total_lines)`; `None` for
    /// other tools. Empty file: `(1, 0, 0)`. Clipped reads still report
    /// the requested window but the runtime does not count them.
    pub read_window: Option<(usize, usize, usize)>,
    pub tool_wall_seconds: f64,
    pub policy: String,
    /// Present only when a built-in command reached the process runner.
    pub command_status: Option<CommandStatus>,
}

#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct CommandStatus {
    pub outcome: ExecutionOutcome,
    /// Only a normal exit has a real exit code; runner sentinels are not codes.
    pub exit_code: Option<i32>,
}

impl ToolResult {
    pub(crate) fn from_command(out: RunOutput, start: Instant) -> Self {
        let ok = out.outcome == ExecutionOutcome::Normal;
        let mut output = format!(
            "exit_code={}\nstdout:\n{}\nstderr:\n{}\nduration_ms={}",
            out.exit_code, out.stdout, out.stderr, out.duration_ms
        );
        match out.outcome {
            ExecutionOutcome::Cancelled => output.push_str("\ncancelled"),
            ExecutionOutcome::TimedOut => output.push_str("\ntimed_out"),
            ExecutionOutcome::Abnormal => output.push_str("\nabnormal_termination"),
            ExecutionOutcome::SettlementUnknown => output.push_str("\nsettlement_unknown"),
            _ => {}
        }
        if let Some(resolved) = &out.resolved_exe {
            output.push_str(&format!("\nresolved_exe={resolved}"));
        }
        output.push_str(&format!("\nstdout_bytes_seen={}\nstderr_bytes_seen={}", out.stdout_bytes_seen, out.stderr_bytes_seen));
        Self {
            ok,
            output,
            truncated: out.truncated,
            coverage_complete: ok && !out.truncated,
            read_window: None,
            tool_wall_seconds: start.elapsed().as_secs_f64(),
            policy: "ADMITTED".into(),
            command_status: Some(CommandStatus {
                outcome: out.outcome,
                exit_code: ok.then_some(out.exit_code),
            }),
        }
    }
}

pub struct ToolExecutor {
    pub worktree: PathBuf,
    pub scope_paths: Vec<String>,
    pub policy: PolicyManifest,
    pub(crate) secret_envs: Vec<String>,
    pub index_path: PathBuf,
    /// Pinned review reference for `git_diff` (a baseline tree SHA the
    /// runtime owns). When set, git_diff shows the full candidate delta
    /// against this reference (HEAD moves cannot hide it). Falls back
    /// to HEAD semantics when None (direct executor use).
    pub diff_base: Option<String>,
    pub(crate) command_settlement_probe: crate::process::SettlementProbe,
    /// Persistent pipe sessions (PA-2 Phase 3), run-scoped.
    pub(crate) terminal_sessions: crate::terminal::SessionRegistry,
    #[cfg(test)]
    pub(crate) command_runner: CommandRunner,
    epoch: AtomicU64,
}

#[cfg(test)]
type CommandRunner =
    fn(&[String], &Path, &[(String, String)], Duration, &CancellationToken, usize) -> RunOutput;

type ToolRes = Result<(String, bool, bool, Option<(usize, usize, usize)>, String), String>;

/// Bounded backstop (design v2 §4.2): if a run ends without an explicit
/// reap (panic, abandoned executor), remaining sessions are terminated
/// immediately — no grace — rather than leaking processes. Explicit
/// finish-path reaping is the primary mechanism; this only fires when
/// the registry is still non-empty at drop.
impl Drop for ToolExecutor {
    fn drop(&mut self) {
        if !self.terminal_sessions.is_empty() {
            let _ = self.terminal_sessions.close_all(Duration::ZERO);
        }
    }
}

impl ToolExecutor {
    pub fn new(
        worktree: PathBuf,
        scope_paths: Vec<String>,
        policy: PolicyManifest,
        index_path: PathBuf,
    ) -> Self {
        Self {
            worktree,
            scope_paths,
            policy,
            secret_envs: Vec::new(),
            index_path,
            diff_base: None,
            command_settlement_probe: crate::process::SettlementProbe::Real,
            terminal_sessions: crate::terminal::SessionRegistry::new(),
            #[cfg(test)]
            command_runner: run_argv,
            epoch: AtomicU64::new(0),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Advance the workspace epoch (used after a successful checkpoint
    /// restore so later journal entries carry the post-restore epoch).
    pub fn bump_epoch(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn execute(&self, call: &ToolCall, cancel: &CancellationToken) -> ToolResult {
        self.execute_with_remaining(call, cancel, None)
    }

    /// Execute with optional remaining wall-time (seconds) so a single
    /// `run_command` never consumes the whole task budget. `None` = use
    /// policy cap only.
    pub fn execute_with_remaining(
        &self,
        call: &ToolCall,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
    ) -> ToolResult {
        let start = Instant::now();
        let res: ToolRes = match call.name.as_str() {
            "read_file" => self.read_file(call),
            "read_files" => self.read_files(call),
            "write_file" => self.write_file(call),
            "apply_patch" => self.apply_patch(call),
            "apply_patch_v4a" => self.apply_patch_v4a(call),
            "list_files" => self.list_files(call),
            "search_files" => self.search_files(call, |p| std::fs::read(p)),
            "run_command" | "run_tests" | "run_lint" => {
                match self.run_command(call, cancel, remaining_seconds) {
                    Ok(out) => return ToolResult::from_command(out, start),
                    Err(e) => Err(e),
                }
            }
            "git_status" => self.git_op(&["status", "--short"]),
            "git_diff" => self.git_diff_review(),
            "git_snapshot" => self.git_snapshot(),
            "terminal_start" => self.terminal_start(call),
            "terminal_write" => self.terminal_write(call),
            "terminal_read" => self.terminal_read(call, cancel, remaining_seconds),
            "terminal_exec" => self.terminal_exec(call, cancel, remaining_seconds),
            "terminal_kill" => self.terminal_kill(call),
            "terminal_list" => self.terminal_list(),
            "terminal_resize" => self.terminal_resize(call),
            other => Err(format!("TOOL_UNKNOWN: {}", other)),
        };
        Self::tool_result(start, res)
    }

    fn tool_result(start: Instant, res: ToolRes) -> ToolResult {
        let wall = start.elapsed().as_secs_f64();
        match res {
            Ok((out, trunc, complete, window, policy)) => ToolResult {
                ok: true,
                output: out,
                truncated: trunc,
                coverage_complete: complete,
                read_window: window,
                tool_wall_seconds: wall,
                policy,
                command_status: None,
            },
            Err(e) => ToolResult {
                ok: false,
                output: e,
                truncated: false,
                coverage_complete: false,
                read_window: None,
                tool_wall_seconds: wall,
                policy: "ERROR".into(),
                command_status: None,
            },
        }
    }

    /// A separate dispatch path: no Git, review witnesses or general executor call.
    pub(crate) fn inspect_for_planning(
        &self,
        call: &ToolCall,
        cancel: &CancellationToken,
    ) -> ToolResult {
        let start = Instant::now();
        let result = (|| {
            let path = match call.args.get("path") {
                Some(v) => v
                    .as_str()
                    .ok_or("PLAN_TOOL_DENIED: path must be a string")?,
                None => ".",
            };
            let root = self.worktree.canonicalize().map_err(|e| e.to_string())?;
            let resolved = if matches!(path, "." | "./") {
                root.clone()
            } else {
                if path.len() > 1024 || path.contains(':') || path.chars().any(char::is_control) {
                    return Err("PLAN_TOOL_DENIED: invalid workspace path".into());
                }
                let path = self
                    .resolve(path)?
                    .canonicalize()
                    .map_err(|e| e.to_string())?;
                let relative = path
                    .strip_prefix(&root)
                    .map_err(|_| "PLAN_TOOL_DENIED: path escaped worktree")?;
                if is_excluded_rel(relative) || !path.is_file() && !path.is_dir() {
                    return Err(
                        "PLAN_TOOL_DENIED: not an admitted workspace file or directory".into(),
                    );
                }
                path
            };
            if cancel.is_cancelled() {
                return Err("PLAN_TOOL_DENIED: planning cancelled".into());
            }
            match call.name.as_str() {
                "read_file" if resolved.is_file() => {
                    let bytes = planning_read_bytes(&resolved).map_err(|e| e.to_string())?;
                    let text =
                        String::from_utf8(bytes).map_err(|_| "not a UTF-8 workspace file")?;
                    let (output, truncated, _, _) = crate::review::render_read(&text, call)?;
                    Ok((output, truncated, false, None, "PLANNING".into()))
                }
                "list_files" if resolved.is_dir() => self.list_files(call),
                "search_files" => self.search_files(call, |p| {
                    if cancel.is_cancelled() {
                        return Err(std::io::Error::other("planning cancelled"));
                    }
                    planning_read_bytes(p)
                }),
                _ => Err("PLAN_TOOL_DENIED: not an admitted workspace read".into()),
            }
        })();
        Self::tool_result(start, result)
    }

    /// Resolve a caller-supplied relative path inside the worktree.
    /// Lexically blocks `..` escapes; canonicalizes the nearest existing
    /// ancestor (which also catches symlinked intermediates like
    /// `src/link/new/file` where `new` does not yet exist) and the final
    /// component when it exists, rejecting anything resolving outside the
    /// worktree. Limitation: check-then-open is not race-resistant; a
    /// concurrently swapped symlink after this call can still redirect the
    /// later open (TOCTOU).
    pub fn resolve(&self, rel: &str) -> Result<PathBuf, String> {
        let relp = lexical_rel(rel)?;
        let full = self.worktree.join(&relp);
        let root = self
            .worktree
            .canonicalize()
            .map_err(|e| format!("worktree canonicalize failed: {}", e))?;
        // Nearest existing ancestor (or the full path if it exists).
        if let Some(ancestor) = existing_ancestor(&full) {
            let canon = ancestor
                .canonicalize()
                .map_err(|e| format!("canonicalize failed: {}", e))?;
            if !canon.starts_with(&root) {
                return Err(format!(
                    "ESCAPE: path resolves outside worktree: {}",
                    rel
                ));
            }
        }
        Ok(full)
    }

    /// Scope check on resolved authority: the canonical nearest existing
    /// ancestor must be in scope. This blocks in-worktree symlinks from an
    /// allowed directory to an out-of-scope directory (lexical check passes
    /// but resolved authority is out of scope).
    fn check_scope_resolved(&self, full: &Path) -> Result<(), String> {
        let root = self
            .worktree
            .canonicalize()
            .map_err(|e| format!("worktree canonicalize failed: {}", e))?;
        if let Some(ancestor) = existing_ancestor(full) {
            let canon = ancestor
                .canonicalize()
                .map_err(|e| format!("canonicalize failed: {}", e))?;
            if canon.starts_with(&root) {
                let rel = canon
                    .strip_prefix(&root)
                    .map_err(|_| "ESCAPE: resolved path outside worktree".to_string())?;
                if !in_scope(rel, &self.scope_paths) {
                    return Err(format!(
                        "OUT_OF_SCOPE: path resolves to '{}' which is outside scope",
                        rel.to_string_lossy()
                    ));
                }
            } else {
                return Err("ESCAPE: path resolves outside worktree".into());
            }
        }
        Ok(())
    }

    /// Codex V4A patch backend (`apply_patch_v4a`).
    ///
    /// Parses the upstream Codex freeform patch grammar
    /// (codex-rs/core/assets/tools/apply_patch.lark, Apache-2.0):
    /// `*** Begin Patch` / `*** End Patch` framing, `*** Add File:` /
    /// `*** Delete File:` / `*** Update File:` (optional `*** Move to:`)
    /// hunks with `@@` context markers and +/-/space change lines.
    /// Semantics mirror Codex's ApplyPatchAction: add requires absence,
    /// delete requires presence, update hunks are context-verified and
    /// applied in order, move renames after update. Every path goes
    /// through the same lexical/scope/resolved checks as write_file.
    fn apply_patch_v4a(&self, call: &ToolCall) -> ToolRes {
        let patch = str_arg(&call.args, "patch")
            .or_else(|| str_arg(&call.args, "diff"))
            .ok_or("missing patch")?;
        let changes = parse_v4a_patch(&patch).map_err(|e| format!("PATCH_ERROR: {}", e))?;
        if changes.is_empty() {
            return Err("PATCH_ERROR: no file changes in V4A patch".into());
        }
        let mut summaries: Vec<String> = Vec::new();
        for change in &changes {
            match change {
                V4aChange::Add { path, content } => {
                    let rel = lexical_rel(path)?;
                    if !in_scope(&rel, &self.scope_paths) {
                        return Err(format!("OUT_OF_SCOPE: {}", path));
                    }
                    let full = self.resolve(path)?;
                    self.check_scope_resolved(&full)?;
                    if full.exists() {
                        return Err(format!("PATCH_ERROR: add target exists: {}", path));
                    }
                    if let Some(par) = full.parent() {
                        std::fs::create_dir_all(par)
                            .map_err(|e| format!("mkdir failed: {}", e))?;
                    }
                    std::fs::write(&full, content)
                        .map_err(|e| format!("write failed: {}", e))?;
                    summaries.push(format!("added {}", path));
                }
                V4aChange::Delete { path } => {
                    let rel = lexical_rel(path)?;
                    if !in_scope(&rel, &self.scope_paths) {
                        return Err(format!("OUT_OF_SCOPE: {}", path));
                    }
                    let full = self.resolve(path)?;
                    self.check_scope_resolved(&full)?;
                    std::fs::remove_file(&full)
                        .map_err(|e| format!("delete failed: {}", e))?;
                    summaries.push(format!("deleted {}", path));
                }
                V4aChange::Update { path, move_to, hunks } => {
                    let rel = lexical_rel(path)?;
                    if !in_scope(&rel, &self.scope_paths) {
                        return Err(format!("OUT_OF_SCOPE: {}", path));
                    }
                    let full = self.resolve(path)?;
                    self.check_scope_resolved(&full)?;
                    let orig = std::fs::read_to_string(&full)
                        .map_err(|e| format!("read failed: {}", e))?;
                    let patched = apply_v4a_hunks(&orig, hunks)
                        .map_err(|e| format!("PATCH_ERROR: {}", e))?;
                    let target = match move_to {
                        Some(new_path) => {
                            let nrel = lexical_rel(new_path)?;
                            if !in_scope(&nrel, &self.scope_paths) {
                                return Err(format!("OUT_OF_SCOPE: {}", new_path));
                            }
                            let nfull = self.resolve(new_path)?;
                            self.check_scope_resolved(&nfull)?;
                            nfull
                        }
                        None => full.clone(),
                    };
                    // Move safety (Sol consolidation): a case-only move
                    // (src/a.rs -> src/A.rs) resolves to the same file on
                    // case-insensitive filesystems — writing then removing
                    // the "different" source would delete the result.
                    // Conversely, moving onto an existing different file
                    // must be rejected, never silently overwritten.
                    let same_file = match (std::fs::canonicalize(&full), std::fs::canonicalize(&target)) {
                        (Ok(a), Ok(b)) => a == b,
                        _ => target == full,
                    };
                    if !same_file && target.exists() {
                        return Err(format!(
                            "PATCH_ERROR: move target exists: {}",
                            move_to.as_deref().unwrap_or(path)
                        ));
                    }
                    if let Some(par) = target.parent() {
                        std::fs::create_dir_all(par)
                            .map_err(|e| format!("mkdir failed: {}", e))?;
                    }
                    std::fs::write(&target, &patched)
                        .map_err(|e| format!("write failed: {}", e))?;
                    if same_file {
                        summaries.push(format!("updated {}", path));
                    } else {
                        std::fs::remove_file(&full)
                            .map_err(|e| format!("move cleanup failed: {}", e))?;
                        summaries.push(format!("moved {} -> {}", path, move_to.as_ref().unwrap()));
                    }
                }
            }
        }
        let ep = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        Ok((
            format!("V4A patch applied ({}), epoch {}", summaries.join("; "), ep),
            false,
            true,
            None,
            "ADMITTED".into(),
        ))
    }

    fn read_file(&self, call: &ToolCall) -> ToolRes {
        let path = str_arg(&call.args, "path").ok_or("missing path")?;
        let full = self.resolve(&path)?;
        let text = std::fs::read_to_string(&full)
            .map_err(|e| format!("read failed: {}", e))?;
        let (output, truncated, complete, window) =
            crate::review::render_read_with_limit(&text, call, MAX_READ_FILE_OUTPUT_BYTES)?;
        Ok((output, truncated, complete, Some(window), "ADMITTED".into()))
    }

    fn read_files(&self, call: &ToolCall) -> ToolRes {
        let items = call
            .args
            .get("paths")
            .and_then(Value::as_array)
            .ok_or("missing paths array")?;
        if items.is_empty() {
            return Err("paths must be a non-empty array of file paths".into());
        }
        if items.len() > MAX_READ_FILES_BATCH {
            return Err(format!(
                "read_files supports at most {} paths per call, got {}",
                MAX_READ_FILES_BATCH,
                items.len()
            ));
        }
        // Reserve headers and continuation records up front. A large first file
        // must not silently erase the remaining paths from the response.
        let mut windows = Vec::with_capacity(items.len());
        let mut available = MAX_READ_FILES_OUTPUT_BYTES;
        for item in items {
            let path = item
                .as_str()
                .or_else(|| item.get("path").and_then(Value::as_str))
                .filter(|s| !s.trim().is_empty())
                .ok_or("each paths entry needs a non-empty path")?;
            let full = self.resolve(path)?;
            let number = |key: &str, default| match item.get(key).or_else(|| call.args.get(key)) {
                Some(n) => n.as_u64().and_then(|n| usize::try_from(n).ok())
                    .ok_or_else(|| format!("invalid read_files {key}")),
                None => Ok(default),
            };
            let first = number("offset", 1)?;
            if first == 0 { return Err("offset must be one-based".into()); }
            let limit = number("limit", crate::review::DEFAULT_READ_LINE_LIMIT)?
                .min(crate::review::MAX_READ_LINE_LIMIT);
            available = available.checked_sub(path.len() + 192).ok_or("batch headers too large")?;
            windows.push((path, full, first, limit));
        }
        let mut combined = String::new();
        let mut any_truncated = false;
        for (path, full, first, limit) in windows {
            let text = std::fs::read_to_string(full)
                .map_err(|e| format!("read failed for '{}': {}", path, e))?;
            let total = text.lines().count();
            let mut next = first;
            let mut body = String::new();
            let mut truncated = false;
            for line in text.lines().skip(first - 1).take(limit) {
                let prefix = format!("{next}|");
                let bytes = prefix.len() + line.len() + 1;
                if bytes > available {
                    truncated = true;
                    break;
                }
                body.push_str(&prefix);
                body.push_str(line);
                body.push('\n');
                available -= bytes;
                next += 1;
            }
            if first == next {
                combined.push_str(&format!("=== {} (empty range of {} lines) ===\n", path, total));
            } else {
                combined.push_str(&format!("=== {} (lines {}..={} of {}) ===\n", path, first, next - 1, total));
            }
            combined.push_str(&body);
            let continuation = if next > total { "EOF".to_string() } else { next.to_string() };
            combined.push_str(&format!("[truncated={truncated} next_offset={continuation}]\n"));
            any_truncated |= truncated;
        }
        Ok((
            combined,
            any_truncated,
            false,
            None,
            "ADMITTED".into(),
        ))
    }

    fn write_file(&self, call: &ToolCall) -> ToolRes {
        let path = str_arg(&call.args, "path").ok_or("missing path")?;
        let content = str_arg(&call.args, "content").ok_or("missing content")?;
        let rel = lexical_rel(&path)?;
        if !in_scope(&rel, &self.scope_paths) {
            return Err(format!("OUT_OF_SCOPE: {}", path));
        }
        let full = self.resolve(&path)?;
        self.check_scope_resolved(&full)?;
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).map_err(|e| format!("mkdir failed: {}", e))?;
        }
        std::fs::write(&full, &content).map_err(|e| format!("write failed: {}", e))?;
        let ep = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        Ok((
            format!("wrote {} ({} bytes), epoch {}", path, content.len(), ep),
            false,
            true,
            None,
            "ADMITTED".into(),
        ))
    }

    fn apply_patch(&self, call: &ToolCall) -> ToolRes {
        let path = str_arg(&call.args, "path").ok_or("missing path")?;
        let patch = str_arg(&call.args, "patch")
            .or_else(|| str_arg(&call.args, "diff"))
            .ok_or("missing patch")?;
        let rel = lexical_rel(&path)?;
        if !in_scope(&rel, &self.scope_paths) {
            return Err(format!("OUT_OF_SCOPE: {}", path));
        }
        let full = self.resolve(&path)?;
        self.check_scope_resolved(&full)?;
        let orig =
            std::fs::read_to_string(&full).map_err(|e| format!("read failed: {}", e))?;
        let patched =
            apply_unified_diff(&orig, &patch).map_err(|e| format!("PATCH_ERROR: {}", e))?;
        std::fs::write(&full, &patched).map_err(|e| format!("write failed: {}", e))?;
        let ep = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        Ok((
            format!("patch applied to {}, epoch {}", path, ep),
            false,
            true,
            None,
            "ADMITTED".into(),
        ))
    }

    fn run_command(
        &self,
        call: &ToolCall,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
    ) -> Result<RunOutput, String> {
        if self.policy.command_mode.is_some() {
            return Err("POLICY_DENIED: mode-based command execution requires Runtime admission".into());
        }
        let argv = Self::command_argv(call)?;
        let cwd = Self::command_cwd_arg(call, &self.worktree)?;
        let stdin = Self::command_stdin_arg(call, &self.secret_envs)?;
        self.launch_command(&argv, &cwd, stdin.as_deref(), cancel, remaining_seconds)
    }

    pub(crate) fn command_argv(call: &ToolCall) -> Result<Vec<String>, String> {
        parse_argv_arg(&call.args, "argv")
            .or_else(|e| {
                if call.args.get("command").is_some() {
                    parse_argv_arg(&call.args, "command")
                } else {
                    Err(e)
                }
            })
    }

    pub(crate) const MAX_COMMAND_STDIN_BYTES: usize = 64 * 1024;

    /// Optional model-supplied cwd: worktree-relative subdirectory,
    /// confined by lexical + canonical containment (same pattern as
    /// list_files/search_files). Empty/`.` means the worktree root.
    pub(crate) fn command_cwd_arg(call: &ToolCall, worktree: &Path) -> Result<PathBuf, String> {
        let raw = match call.args.get("cwd") {
            None | Some(serde_json::Value::Null) => String::new(),
            Some(v) => v
                .as_str()
                .ok_or_else(|| "cwd must be a string".to_string())?
                .to_string(),
        };
        if raw.is_empty() || raw == "." || raw == "./" {
            return Ok(worktree.to_path_buf());
        }
        let root = worktree
            .canonicalize()
            .map_err(|e| format!("worktree canonicalize failed: {e}"))?;
        let rel = lexical_rel(&raw)?;
        let full = worktree.join(&rel);
        if !full.exists() {
            return Err(format!("cwd: path does not exist: {raw}"));
        }
        let canon = full
            .canonicalize()
            .map_err(|e| format!("cwd canonicalize failed: {e}"))?;
        if !canon.starts_with(&root) {
            return Err(format!("ESCAPE: cwd resolves outside worktree: {raw}"));
        }
        if !canon.is_dir() {
            return Err(format!("cwd is not a directory: {raw}"));
        }
        Ok(canon)
    }

    /// Optional model-supplied stdin text, capped. Bytes are written to the
    /// child's stdin then EOF; content is not returned or journalled here.
    pub(crate) fn command_stdin_arg(call: &ToolCall, secret_envs: &[String]) -> Result<Option<Vec<u8>>, String> {
        match call.args.get("stdin") {
            None => Ok(None),
            Some(v) => {
                let s = v
                    .as_str()
                    .ok_or_else(|| "stdin must be a string".to_string())?;
                if s.len() > Self::MAX_COMMAND_STDIN_BYTES {
                    return Err(format!(
                        "stdin exceeds {} byte cap ({} bytes)",
                        Self::MAX_COMMAND_STDIN_BYTES,
                        s.len()
                    ));
                }
                if crate::policy::contains_credential(s, secret_envs) {
                    return Err("stdin: credential-like content refused".to_string());
                }
                Ok(Some(s.as_bytes().to_vec()))
            }
        }
    }

    pub(crate) fn launch_command(&self, argv: &[String], cwd: &Path, stdin: Option<&[u8]>, cancel: &CancellationToken, remaining_seconds: Option<f64>) -> Result<RunOutput, String> {
        match self.policy.check(argv) {
            PolicyDecision::Denied(r) => Err(format!("POLICY_DENIED: {}", r)),
            PolicyDecision::Admitted(ac) => {
                if let Some(r) = remaining_seconds {
                    if r < 5.0 {
                        return Err(format!(
                            "insufficient wall time remaining for run_command: {:.1}s left (need >=5s); do not start a new test run",
                            r
                        ));
                    }
                }
                let env = self
                    .policy
                    .build_env_without(std::env::vars().collect(), &self.secret_envs);
                let timeout: Duration = ac.timeout_clamped(remaining_seconds);
                // Best-effort journal aid: resolved against the host PATH,
                // not the child env built above, so a policy manifest that
                // overrides PATH may journal a path the child would not use.
                let resolved_exe = crate::policy::resolve_executable(
                    &argv[0],
                    &std::env::var("PATH").unwrap_or_default(),
                )
                .map(|p| p.to_string_lossy().replace('\\', "/"));
                // Stdin-bearing launches always use the real settlement
                // probe: the injected test runner has no stdin channel.
                let mut out = if let Some(bytes) = stdin {
                    crate::process::run_argv_with_stdin(argv, cwd, &env, timeout, cancel, ac.max_bytes(), bytes)
                } else if self.command_settlement_probe != crate::process::SettlementProbe::Real {
                    crate::process::run_argv_with_probe(
                        argv,
                        cwd,
                        &env,
                        timeout,
                        cancel,
                        ac.max_bytes(),
                        self.command_settlement_probe,
                    )
                } else {
                    #[cfg(test)]
                    let run_argv = self.command_runner;
                    run_argv(argv, cwd, &env, timeout, cancel, ac.max_bytes())
                };
                out.resolved_exe = resolved_exe;
                Ok(out)
            }
        }
    }

    // ---- PA-2 Phase 3: persistent pipe sessions ----
    //
    // Handlers parse/validate tool args, apply the same admission,
    // confinement, env-building, and credential-screening boundaries as
    // one-shot commands, then delegate lifecycle to the session
    // registry. Tool outputs never contain written input (counts and
    // session output only), matching the journal contract.

    fn terminal_session_id(call: &ToolCall) -> Result<String, String> {
        call.args
            .get("session_id")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| "INVALID_ARGS: session_id must be a string".to_string())
    }

    fn terminal_opt_u64(call: &ToolCall, key: &str) -> Option<u64> {
        match call.args.get(key) {
            Some(Value::Number(n)) => n.as_u64(),
            Some(Value::String(s)) => s.trim().parse().ok(),
            _ => None,
        }
    }

    fn terminal_dim_arg(call: &ToolCall, key: &str, default: Option<u16>) -> Result<u16, String> {
        match call.args.get(key) {
            None | Some(Value::Null) => default
                .ok_or_else(|| format!("INVALID_ARGS: {key} must be an integer in 1..=4096")),
            Some(Value::Number(n)) => {
                let Some(v) = n.as_u64() else {
                    return Err(format!("INVALID_ARGS: {key} must be an integer in 1..=4096"));
                };
                if (1..=4096).contains(&v) {
                    Ok(v as u16)
                } else {
                    Err(format!(
                        "INVALID_ARGS: {key} must be in 1..=4096 (got {v})"
                    ))
                }
            }
            Some(_) => Err(format!("INVALID_ARGS: {key} must be an integer in 1..=4096")),
        }
    }

    /// Reap every live terminal session (two-phase with 2s grace).
    /// Called by the runtime on every finish path; the executor Drop
    /// impl is the bounded backstop.
    pub(crate) fn close_terminal_sessions(&self) -> Vec<crate::terminal::ReapedInfo> {
        self.terminal_sessions.close_all(Duration::from_secs(2))
    }

    fn terminal_start(&self, call: &ToolCall) -> ToolRes {
        let pty = match call.args.get("pty") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("INVALID_ARGS: pty must be a boolean".into()),
        };
        #[cfg(not(windows))]
        if pty {
            return Err(
                "PTY_NOT_AVAILABLE: PTY sessions are only supported on Windows (ConPTY)".into(),
            );
        }
        let cols = Self::terminal_dim_arg(call, "cols", Some(80))?;
        let rows = Self::terminal_dim_arg(call, "rows", Some(24))?;
        if matches!(
            self.policy.command_mode,
            Some(crate::policy::CommandMode::Ask | crate::policy::CommandMode::Smart)
        ) {
            return Err(
                "TERMINAL_MODE_APPROVAL_REQUIRED: terminal sessions are not available under Ask/Smart command policies; use Full or a legacy preset policy"
                    .into(),
            );
        }
        let argv = Self::command_argv(call)?;
        match self.policy.check(&argv) {
            crate::policy::PolicyDecision::Admitted(_) => {}
            crate::policy::PolicyDecision::Denied(reason) => {
                return Err(format!("POLICY_DENIED: {reason}"));
            }
        }
        let cwd = Self::command_cwd_arg(call, &self.worktree)?;
        let root_canon = self.worktree.canonicalize().unwrap_or_else(|_| self.worktree.clone());
        let cwd_canon = cwd.canonicalize().unwrap_or_else(|_| cwd.clone());
        let cwd_display = match cwd_canon.strip_prefix(&root_canon) {
            Ok(rel) if rel.as_os_str().is_empty() => ".".to_string(),
            Ok(rel) => rel.to_string_lossy().replace('\\', "/"),
            Err(_) => ".".to_string(),
        };
        let env = self.policy.build_env_without(std::env::vars().collect(), &self.secret_envs);
        let resolved_exe = crate::policy::resolve_executable(
            &argv[0],
            &std::env::var("PATH").unwrap_or_default(),
        )
        .map(|p| p.to_string_lossy().replace('\\', "/"));
        let info = self.terminal_sessions.start(crate::terminal::SessionSpec {
            argv,
            cwd,
            cwd_display,
            env,
            manifest_hash: self.policy.hash(),
            resolved_exe,
            pty,
            cols,
            rows,
        })?;
        let mut out = format!(
            "session_id={}\nstate={}\nmanifest_hash={}\ncwd={}\nenv_count={}",
            info.session_id,
            info.state.as_str(),
            info.manifest_hash,
            info.cwd_display,
            info.env_count
        );
        if let Some(r) = &info.resolved_exe {
            out.push_str(&format!("\nresolved_exe={r}"));
        }
        if info.kind == crate::terminal::SessionKind::Pty {
            out.push_str(&format!(
                "\nkind=pty\ncols={}\nrows={}",
                info.cols.unwrap_or(cols),
                info.rows.unwrap_or(rows)
            ));
        }
        Ok((out, false, false, None, "TERMINAL".into()))
    }

    fn terminal_write(&self, call: &ToolCall) -> ToolRes {
        let sid = Self::terminal_session_id(call)?;
        let data: Vec<u8> = match (call.args.get("data_b64"), call.args.get("data")) {
            (Some(v), None) => {
                use base64::Engine as _;
                let s = v.as_str().ok_or("INVALID_ARGS: data_b64 must be a string")?;
                base64::engine::general_purpose::STANDARD
                    .decode(s.trim())
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()))
                    .map_err(|e| format!("INVALID_DATA_B64: {e}"))?
            }
            (None, Some(v)) => v
                .as_str()
                .ok_or("INVALID_ARGS: data must be a string")?
                .as_bytes()
                .to_vec(),
            (Some(_), Some(_)) => {
                return Err("INVALID_ARGS: provide only one of data/data_b64".into());
            }
            (None, None) => {
                return Err("INVALID_ARGS: data or data_b64 is required".into());
            }
        };
        if data.len() > crate::terminal::MAX_WRITE_BYTES {
            return Err(format!(
                "TERMINAL_WRITE_TOO_LARGE: exceeds {} byte cap ({} bytes)",
                crate::terminal::MAX_WRITE_BYTES,
                data.len()
            ));
        }
        if crate::policy::contains_credential(&String::from_utf8_lossy(&data), &self.secret_envs) {
            return Err("TERMINAL_CREDENTIAL_REFUSED: credential-like content refused".into());
        }
        let info = self.terminal_sessions.write(&sid, &data, &self.policy.hash())?;
        Ok((
            format!(
                "session_id={}\nbytes_written={}\nstate={}",
                info.session_id,
                info.bytes_written,
                info.state.as_str()
            ),
            false,
            false,
            None,
            "TERMINAL".into(),
        ))
    }

    fn terminal_read(&self, call: &ToolCall, cancel: &CancellationToken, remaining_seconds: Option<f64>) -> ToolRes {
        let sid = Self::terminal_session_id(call)?;
        let since_out = Self::terminal_opt_u64(call, "since_stdout_seq")
            .or_else(|| Self::terminal_opt_u64(call, "since_seq"));
        let since_err = Self::terminal_opt_u64(call, "since_stderr_seq")
            .or_else(|| Self::terminal_opt_u64(call, "since_seq"));
        let max_bytes = Self::terminal_opt_u64(call, "max_bytes")
            .map(|v| (v as usize).min(crate::terminal::STREAM_CAP_BYTES))
            .unwrap_or(64 * 1024);
        let cap_ms = (remaining_seconds.unwrap_or(60.).clamp(0., 60.) * 1000.) as u64;
        let wait_ms = Self::terminal_opt_u64(call, "wait_ms").unwrap_or(0).min(cap_ms);
        let info = self.terminal_sessions.read(
            &sid,
            since_out,
            since_err,
            max_bytes,
            Duration::from_millis(wait_ms),
            cancel,
        )?;
        let out = format!(
            "session_id={}\nstate={}\nexit_code={}\nstdout={}\nstderr={}\nnext_stdout_seq={}\nnext_stderr_seq={}\nstdout_bytes_seen={}\nstderr_bytes_seen={}\nstdout_dropped_before={}\nstderr_dropped_before={}\ngap_stdout={}\ngap_stderr={}",
            info.session_id,
            info.state.as_str(),
            info.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "none".into()),
            String::from_utf8_lossy(&info.stdout.bytes),
            String::from_utf8_lossy(&info.stderr.bytes),
            info.stdout.next_cursor,
            info.stderr.next_cursor,
            info.stdout.total,
            info.stderr.total,
            info.stdout.dropped,
            info.stderr.dropped,
            info.stdout.gap,
            info.stderr.gap
        );
        Ok((out, false, false, None, "TERMINAL".into()))
    }

    fn terminal_exec(
        &self,
        call: &ToolCall,
        cancel: &CancellationToken,
        remaining_seconds: Option<f64>,
    ) -> ToolRes {
        let sid = Self::terminal_session_id(call)?;
        let command = call
            .args
            .get("command")
            .and_then(|v| v.as_str())
            .ok_or("INVALID_ARGS: command must be a string")?;
        if command.len() > crate::terminal::MAX_WRITE_BYTES {
            return Err(format!(
                "TERMINAL_WRITE_TOO_LARGE: exceeds {} byte cap ({} bytes)",
                crate::terminal::MAX_WRITE_BYTES,
                command.len()
            ));
        }
        if crate::policy::contains_credential(command, &self.secret_envs) {
            return Err("TERMINAL_CREDENTIAL_REFUSED: credential-like content refused".into());
        }
        let requested_ms = Self::terminal_opt_u64(call, "timeout_ms").unwrap_or(30_000);
        let cap_ms = remaining_seconds
            .map(|r| (r.max(0.0) * 1000.0) as u64)
            .unwrap_or(u64::MAX)
            .min(120_000);
        let timeout = Duration::from_millis(requested_ms.min(cap_ms));
        let info = self.terminal_sessions.exec(&sid, command, timeout, &self.policy.hash(), cancel)?;
        let out = format!(
            "session_id={}\ncompleted={}\nstate={}\nexit_code={}\nstdout={}\nstderr={}\nnext_stdout_seq={}\nnext_stderr_seq={}\nstdout_bytes_seen={}\nstderr_bytes_seen={}",
            info.session_id,
            info.completed,
            info.state.as_str(),
            info.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "none".into()),
            String::from_utf8_lossy(&info.stdout),
            String::from_utf8_lossy(&info.stderr),
            info.next_stdout_seq,
            info.next_stderr_seq,
            info.stdout_seen,
            info.stderr_seen
        );
        Ok((out, false, false, None, "TERMINAL".into()))
    }

    fn terminal_kill(&self, call: &ToolCall) -> ToolRes {
        let sid = Self::terminal_session_id(call)?;
        let info = self.terminal_sessions.kill(&sid)?;
        Ok((
            format!(
                "session_id={}\nstate={}\nsettled={}\nexit_code={}",
                info.session_id,
                info.state.as_str(),
                info.settled,
                info.exit_code.map(|c| c.to_string()).unwrap_or_else(|| "none".into())
            ),
            false,
            false,
            None,
            "TERMINAL".into(),
        ))
    }

    fn terminal_resize(&self, call: &ToolCall) -> ToolRes {
        let sid = Self::terminal_session_id(call)?;
        let cols = Self::terminal_dim_arg(call, "cols", None)?;
        let rows = Self::terminal_dim_arg(call, "rows", None)?;
        let info = self
            .terminal_sessions
            .resize(&sid, cols, rows, &self.policy.hash())?;
        Ok((
            format!(
                "session_id={}\ncols={}\nrows={}\nstate={}",
                info.session_id,
                info.cols,
                info.rows,
                info.state.as_str()
            ),
            false,
            false,
            None,
            "TERMINAL".into(),
        ))
    }

    fn terminal_list(&self) -> ToolRes {
        let sessions = self.terminal_sessions.list();
        let mut out = format!("sessions={}", sessions.len());
        for s in &sessions {
            out.push_str(&format!(
                "\n{} argv0={} state={} stdout_bytes_seen={} stderr_bytes_seen={} age_secs={}",
                s.session_id,
                s.argv0,
                s.state.as_str(),
                s.stdout_seen,
                s.stderr_seen,
                s.age_secs
            ));
            if s.kind == crate::terminal::SessionKind::Pty {
                out.push_str(&format!(
                    " kind=pty cols={} rows={}",
                    s.cols.unwrap_or(80),
                    s.rows.unwrap_or(24)
                ));
            }
            if let Some(code) = s.exit_code {
                out.push_str(&format!(" exit_code={code}"));
            }
        }
        Ok((out, false, false, None, "TERMINAL".into()))
    }

    fn list_files(&self, call: &ToolCall) -> ToolRes {
        let max = int_arg(&call.args, "max").unwrap_or(200).clamp(1, 500) as usize;
        let raw_path = str_arg(&call.args, "path").unwrap_or_else(|| ".".to_string());
        let pattern = str_arg(&call.args, "pattern");
        let root = self.worktree.canonicalize().map_err(|e| format!("worktree canonicalize failed: {}", e))?;
        // Empty/"." means worktree root. Defend against lexical escape.
        let search_root = if raw_path == "." || raw_path == "./" || raw_path.is_empty() {
            root.clone()
        } else {
            let rel = lexical_rel(&raw_path)?;
            let full = self.worktree.join(&rel);
            if !full.exists() { return Err(format!("list_files: path does not exist: {}", raw_path)); }
            let canon = full.canonicalize().map_err(|e| format!("canonicalize failed: {}", e))?;
            if !canon.starts_with(&root) { return Err(format!("ESCAPE: path resolves outside worktree: {}", raw_path)); }
            canon
        };
        let mut files = Vec::new();
        collect_files(&search_root, &root, &mut files, 0);
        files.sort();
        // Apply glob filter against forward-slash relpath.
        if let Some(pat) = pattern.as_deref() {
            files.retain(|f| {
                let s = f.strip_prefix(&root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| f.to_string_lossy().replace('\\', "/"));
                glob_match(&s, pat)
            });
        }
        let truncated_total = files.len() > max;
        files.truncate(max);
        // Render relative to canonical root for stable output.
        let mut out = String::new();
        for f in &files {
            if let Ok(rel) = f.strip_prefix(&root) {
                out.push_str(&format!("{}\n", rel.to_string_lossy().replace('\\', "/")));
            }
        }
        let (s, trunc) = clip(&out);
        let capped = trunc || truncated_total;
        Ok((s, capped, !capped, None, "ADMITTED".into()))
    }

    fn search_files(
        &self,
        call: &ToolCall,
        read: impl Fn(&Path) -> std::io::Result<Vec<u8>>,
    ) -> ToolRes {
        let pattern = str_arg(&call.args, "pattern").ok_or("missing pattern: expected literal substring, e.g. {\"pattern\":\"TooFewValues\"}")?;
        if pattern.is_empty() { return Err("empty pattern".into()); }
        let context = |key: &str| match call.args.get(key) {
            None => Ok(0),
            Some(v) => v.as_u64().filter(|&n| n <= 20).map(|n| n as usize)
                .ok_or_else(|| format!("{key} must be an integer from 0 to 20")),
        };
        let (before, after) = (context("before")?, context("after")?);
        let max = int_arg(&call.args, "max").unwrap_or(100).clamp(1, 500) as usize;
        let root = self.worktree.canonicalize().map_err(|e| format!("worktree canonicalize failed: {}", e))?;
        let raw_path = str_arg(&call.args, "path");
        let search_root = match raw_path.as_deref() {
            None | Some(".") | Some("./") | Some("") => root.clone(),
            Some(p) => {
                let rel = lexical_rel(p)?;
                let full = self.worktree.join(&rel);
                if !full.exists() { return Err(format!("search_files: path does not exist: {}", p)); }
                let canon = full.canonicalize().map_err(|e| format!("canonicalize failed: {}", e))?;
                if !canon.starts_with(&root) { return Err(format!("ESCAPE: path resolves outside worktree: {}", p)); }
                canon
            }
        };
        let mut files = Vec::new();
        // If search_root is a file, search just it.
        if search_root.is_file() {
            if is_confined_file(&search_root, &root) { files.push(search_root.clone()); }
        } else {
            collect_files(&search_root, &root, &mut files, 0);
        }
        files.sort();
        let mut out = String::new();
        let mut hits = 0;
        let mut truncated_total = false;
        'files: for f in &files {
            if hits >= max { truncated_total = true; break; }
            let bytes = match read(f) {
                Ok(b) => b,
                Err(_) => continue,
            };
            if bytes.contains(&0) { continue; } // skip binary
            let text = match String::from_utf8(bytes) { Ok(t) => t, Err(_) => continue };
            let rel = f.strip_prefix(&root).map(|r| r.to_string_lossy().replace('\\', "/")).unwrap_or_else(|_| f.to_string_lossy().replace('\\', "/"));
            // Keep at most the requested preceding lines; trailing context is
            // emitted as we go. Each line is emitted once even on overlap.
            let mut pending = std::collections::VecDeque::<(usize, &str)>::with_capacity(before);
            let mut through = 0;
            for (i, line) in text.lines().enumerate() {
                let number = i + 1;
                let hit = hits < max && line.contains(&pattern);
                if hit {
                    hits += 1;
                    through = number + after;
                } else if hits >= max {
                    truncated_total = true;
                    if number > through { break; }
                }
                if number > through && before == 0 { continue; }
                let snippet = line[..line.floor_char_boundary(line.len().min(200))].trim_end();
                let sep = if hit { ':' } else { '-' };
                if number <= through {
                    for (n, row) in pending.drain(..) { out.push_str(&format!("{rel}:{n}-{row}\n")); }
                    out.push_str(&format!("{rel}:{number}{sep}{snippet}\n"));
                    if out.len() > MAX_TOOL_OUTPUT_BYTES { break 'files; }
                } else if before > 0 {
                    if pending.len() == before { pending.pop_front(); }
                    pending.push_back((number, snippet));
                }
            }
        }
        let (s, trunc) = clip(&out);
        let capped = trunc || truncated_total;
        Ok((s, capped, !capped, None, "ADMITTED".into()))
    }

    fn git_op(&self, args: &[&str]) -> ToolRes {
        match git::git_run(&self.worktree, args, None) {
            Ok(s) => {
                let (clipped, trunc) = clip(&s);
                Ok((clipped, trunc, !trunc, None, "ADMITTED".into()))
            }
            Err(e) => Err(e),
        }
    }

    /// `git_diff` against the pinned review reference when the runtime
    /// owns one (Sol invariants §1): HEAD moves (agent commits) cannot
    /// hide the candidate delta, and staged deletions stay visible.
    /// Falls back to plain `git diff HEAD` when no base is set (direct
    /// executor use).
    fn git_diff_review(&self) -> ToolRes {
        let args: Vec<&str> = match &self.diff_base {
            Some(base) => vec!["diff", base],
            None => vec!["diff", "HEAD"],
        };
        match git::git_run(&self.worktree, &args, None) {
            Ok(s) => {
                let (clipped, trunc) = clip(&s);
                Ok((clipped, trunc, !trunc, None, "ADMITTED".into()))
            }
            Err(e) => Err(e),
        }
    }

    fn git_snapshot(&self) -> ToolRes {
        // Keep the live journal out of model-visible snapshot trees so a
        // later checkpoint restore cannot rewind journal history. The
        // journal's conventional location is the worktree root; the
        // runtime's own snapshots exclude the exact journal path.
        match git::snapshot_excluding(
            &self.worktree,
            &self.index_path,
            &["journal.jsonl".to_string()],
            &crate::tools::normalize_scopes(&self.scope_paths),
        ) {
            Ok(sha) => Ok((format!("tree_sha={}", sha), false, true, None, "ADMITTED".into())),
            Err(e) => Err(e),
        }
    }
}

/// OpenAI function-tool schemas advertised to real models (Phase 3).
/// `run_command` covers the `run_tests`/`run_lint` executor aliases.
pub fn tool_schemas() -> Vec<Value> {
    serde_json::json!([
        {"type": "function", "function": {
            "name": "read_file",
            "description": "Read a UTF-8 file in the worktree root with line numbers. Prefer one coherent window (default 1000 lines, max 2000; up to 64 KiB). Batch independent windows with read_files. For post-edit review use read_file with gap-free, unclipped pages. Do not prefix with source/.",
            "parameters": {"type": "object", "properties": {
                "path": {"type": "string", "description": "Path relative to the worktree root. Do not prefix with source/."},
                "offset": {"type": "integer", "description": "First line (1-based, default 1)."},
                "limit": {"type": "integer", "description": "Max lines to return (default 1000, max 2000; output is byte-clipped at 64 KiB). Omit for whole-file or coarse reads."}
            }, "required": ["path"]}
        }},
        {"type": "function", "function": {
            "name": "read_files",
            "description": "Batch independent UTF-8 worktree reads. Use strings or {path, offset, limit} overrides. 128 KiB total; each item reports byte truncation and next_offset (first undelivered line or EOF). Not a post-edit review witness.",
            "parameters": {"type": "object", "properties": {
                "paths": {"type": "array", "minItems":1, "maxItems":16, "items": {"anyOf":[
                    {"type":"string"}, {"type":"object", "properties":{
                        "path":{"type":"string"}, "offset":{"type":"integer","minimum":1},
                        "limit":{"type":"integer","minimum":0,"maximum":2000}
                    }, "required":["path"]}
                ]}, "description": "Worktree-relative file paths or windows. Do not prefix with source/."},
                "offset": {"type": "integer", "description": "Optional shared 1-based first line for each file (default 1)."},
                "limit": {"type": "integer", "description": "Optional shared max lines per file (default 1000, max 2000; combined output is byte-clipped at 128 KiB)."}
            }, "required": ["paths"]}
        }},
        {"type": "function", "function": {
            "name": "write_file",
            "description": "Use write_file only to create a new file or intentionally replace an entire file inside the worktree. For existing files, prefer apply_patch for targeted, semantics-preserving repairs. Scope-confined. Path is relative to the worktree root; Do not prefix with source/.",
            "parameters": {"type": "object", "properties": {
                "path": {"type": "string", "description": "Path relative to the worktree root. Do not prefix with source/."},
                "content": {"type": "string", "description": "Complete new file content."}
            }, "required": ["path", "content"]}
        }},
        {"type": "function", "function": {
            "name": "apply_patch",
            "description": "Prefer apply_patch for targeted, semantics-preserving repairs on existing files. Path is relative to the worktree root; Do not prefix with source/. Apply a single-file unified diff to an existing file. Use standard unified diff: @@ -oldStart,oldCount +newStart,newCount @@, with ' ' context lines, '-' old lines, '+' new lines. Example: \"@@ -1,3 +1,3 @@\\n pub fn f() {\\n-    0\\n+    1\\n }\\n\". Line numbers may be approximate; exact context is verified.",
            "parameters": {"type": "object", "properties": {
                "path": {"type": "string", "description": "Path relative to the worktree root. Do not prefix with source/."},
                "patch": {"type": "string", "description": "Unified diff with @@ hunks."}
            }, "required": ["path", "patch"]}
        }},
        {"type": "function", "function": {
            "name": "apply_patch_v4a",
            "description": "Codex V4A freeform patch backend. Apply a patch in Codex V4A format (** Begin/End Patch, *** Add/Delete/Update File, @@ context, +/-/space lines) to worktree files. Path is relative to the worktree root; scope-confined, context-verified, applied in order.",
            "parameters": {"type": "object", "properties": {
                "patch": {"type": "string", "description": "Complete V4A patch text."}
            }, "required": ["patch"]}
        }},
        {"type": "function", "function": {
            "name": "terminal_start",
            "description": "Start a persistent terminal session (pipe by default; pty=true uses ConPTY on Windows with merged output on stdout and empty stderr, or returns PTY_NOT_AVAILABLE on non-Windows). Admission is governed by the active policy preset. Returns session_id; read output back with terminal_read by cursor. Sessions end on terminal_kill or at run end.",
            "parameters": {"type": "object", "properties": {
                "argv": {"type": "array", "items": {"type": "string"}, "description": "Bare program name plus arguments (no paths)."},
                "cwd": {"type": "string", "description": "Optional worktree-relative subdirectory."},
                "pty": {"type": "boolean", "description": "Optional; default false (pipes). When true on Windows, spawns a ConPTY session (merged stdout, empty stderr); on non-Windows returns PTY_NOT_AVAILABLE."},
                "cols": {"type": "integer", "description": "Optional PTY width in columns (1..=4096, default 80)."},
                "rows": {"type": "integer", "description": "Optional PTY height in rows (1..=4096, default 24)."}
            }, "required": ["argv"]}
        }},
        {"type": "function", "function": {
            "name": "terminal_write",
            "description": "Write input to a terminal session stdin (data UTF-8 or data_b64). Input is credential-screened, capped at 64KiB, and never journalled; only the byte count returns.",
            "parameters": {"type": "object", "properties": {
                "session_id": {"type": "string"},
                "data": {"type": "string"},
                "data_b64": {"type": "string"}
            }, "required": ["session_id"]}
        }},
        {"type": "function", "function": {
            "name": "terminal_read",
            "description": "Read buffered output from a terminal session since absolute per-stream byte cursors. Non-consuming: pass next_*_seq back as since_*_seq. wait_ms polls for new output (max 60000).",
            "parameters": {"type": "object", "properties": {
                "session_id": {"type": "string"},
                "since_stdout_seq": {"type": "integer"},
                "since_stderr_seq": {"type": "integer"},
                "since_seq": {"type": "integer", "description": "Fallback cursor applied to both streams."},
                "max_bytes": {"type": "integer"},
                "wait_ms": {"type": "integer"}
            }, "required": ["session_id"]}
        }},
        {"type": "function", "function": {
            "name": "terminal_exec",
            "description": "Pipe shell sessions only: run one command and wait for its sentinel marker (bounded by timeout_ms and remaining run budget). completed=false means the command is still running in the session. PTY sessions return SESSION_PTY_EXEC_UNSUPPORTED; use terminal_write/terminal_read.",
            "parameters": {"type": "object", "properties": {
                "session_id": {"type": "string"},
                "command": {"type": "string"},
                "timeout_ms": {"type": "integer"}
            }, "required": ["session_id", "command"]}
        }},
        {"type": "function", "function": {
            "name": "terminal_kill",
            "description": "Terminate a terminal session: pipe closes stdin; PTY sends best-effort ETX (0x03), brief grace, then terminates the process tree with a settlement poll. Idempotent for finished sessions.",
            "parameters": {"type": "object", "properties": {
                "session_id": {"type": "string"}
            }, "required": ["session_id"]}
        }},
        {"type": "function", "function": {
            "name": "terminal_list",
            "description": "List live terminal sessions with state and per-stream byte counters.",
            "parameters": {"type": "object", "properties": {}}
        }},
        {"type": "function", "function": {
            "name": "terminal_resize",
            "description": "Resize a running PTY session (cols and rows in 1..=4096). On pipe sessions returns a typed PTY_REQUIRED error.",
            "parameters": {"type": "object", "properties": {
                "session_id": {"type": "string"},
                "cols": {"type": "integer"},
                "rows": {"type": "integer"}
            }, "required": ["session_id", "cols", "rows"]}
        }},
        {"type": "function", "function": {
            "name": "run_command",
            "description": "Run an allowlisted command (admission is governed by the active policy preset; argv is executed directly, never shell-interpreted) inside the worktree. argv must be a JSON array of strings, never a shell string: e.g. [\"cargo\",\"test\"], [\"cargo\",\"test\",\"--workspace\"], [\"cargo\",\"test\",\"-p\",\"clap_builder\",\"--\",\"filter\"], [\"cargo\",\"clippy\",\"--\",\"-D\",\"warnings\"]. Use git_status for git status, list_files/search_files to explore the repo.",
            "parameters": {"type": "object", "properties": {
                "argv": {"type": "array", "items": {"type": "string"}, "description": "Command and args as JSON array of strings, e.g. [\"cargo\", \"test\", \"--workspace\"]. Do not pass a string like \"[\\\"cargo\\\",\\\"test\\\"]\" or shell text like \"cargo test\"."},
                "cwd": {"type": "string", "description": "Optional worktree-relative subdirectory to run in (confined to the worktree). Omit for the worktree root."},
                "stdin": {"type": "string", "description": "Optional text written to the child's stdin, then EOF (64 KiB cap). Omit for no stdin."}
            }, "required": ["argv"]}
        }},
        {"type": "function", "function": {
            "name": "list_files",
            "description": "List files in the worktree (read-only, sorted). Use this to explore repository structure before guessing paths. Excludes .git, target, tasks-private, node_modules and journal.jsonl; never follows symlinks. Path is relative to the worktree root; Do not prefix with source/.",
            "parameters": {"type": "object", "properties": {
                "path": {"type": "string", "description": "Directory to list, relative to the worktree root. Omit for root."},
                "pattern": {"type": "string", "description": "Optional glob filter, e.g. \"*.rs\", \"src/*.rs\", \"**/*.rs\"."},
                "max": {"type": "integer", "description": "Max entries (default 200, max 500)."}
            }}
        }},
        {"type": "function", "function": {
            "name": "search_files",
            "description": "Search literal text across worktree files (e.g. TooFewValues). Returns file:line:hit with optional merged file:line-context. Skips binary files and .git/target/tasks-private. Do not prefix with source/.",
            "parameters": {"type": "object", "properties": {
                "pattern": {"type": "string", "description": "Literal substring to find (case-sensitive)."},
                "before": {"type":"integer", "minimum":0, "maximum":20, "description":"Lines before each hit (default 0)."},
                "after": {"type":"integer", "minimum":0, "maximum":20, "description":"Lines after each hit (default 0)."},
                "path": {"type": "string", "description": "Optional file or directory to restrict search. Omit for whole worktree."},
                "max": {"type": "integer", "description": "Max matches (default 100, max 500)."}
            }, "required": ["pattern"]}
        }},
        {"type": "function", "function": {
            "name": "git_status",
            "description": "git status --short in the worktree.",
            "parameters": {"type": "object", "properties": {}}
        }},
        {"type": "function", "function": {
            "name": "git_diff",
            "description": "Show the worktree diff against HEAD. Run this after editing and before completion to review the changed files; passing tests alone are not enough.",
            "parameters": {"type": "object", "properties": {}}
        }},
        {"type": "function", "function": {
            "name": "git_snapshot",
            "description": "Snapshot the worktree into the temp git index; returns the tree SHA.",
            "parameters": {"type": "object", "properties": {}}
        }}
    ])
    .as_array()
    .cloned()
    .unwrap_or_default()
}

fn planning_read_bytes(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    const MAX_READ: u64 = 1024 * 1024;
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_READ {
        return Err(std::io::Error::other(
            "planning requires a regular file of at most 1 MiB",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_READ + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_READ {
        return Err(std::io::Error::other("file exceeded planning read limit"));
    }
    Ok(bytes)
}

/// Normalize a caller path to a worktree-relative path, rejecting escapes.
pub fn lexical_rel(p: &str) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for comp in Path::new(p).components() {
        match comp {
            Component::Normal(s) => out.push(s),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return Err(format!("ESCAPE: {} leaves the worktree", p));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!("absolute path not allowed: {}", p));
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err("empty path".into());
    }
    Ok(out)
}

/// One scope normalizer, shared by admission, snapshot force-include,
/// and reconciliation classification (Sol invariants design §3).
/// Returns the canonical entry, or `None` for an invalid entry (which
/// matches nothing). Preserved semantics: empty/`.` entries are ROOT
/// (allow-all); empty scope LIST denies all. Declared migration:
/// a leading `./` before a real component now matches; `"./"` alone
/// matches nothing.
pub(crate) fn normalize_scope_entry(s: &str) -> Option<String> {
    let raw = s.trim();
    if raw.is_empty() || raw == "." {
        return Some(String::new()); // typed ROOT
    }
    // Validate the ORIGINAL entry before dropping anything: escapes,
    // roots, and platform prefixes are rejected outright.
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(raw).components() {
        if let Component::Normal(c) = comp {
            parts.push(c.to_string_lossy().into_owned());
        }
    }
    if parts.is_empty() {
        return None; // e.g. "./" — null scope, not root
    }
    Some(parts.join("/"))
}

/// Normalized scope list for force-include and classification.
pub(crate) fn normalize_scopes(scopes: &[String]) -> Vec<String> {
    scopes.iter().filter_map(|s| normalize_scope_entry(s)).collect()
}

/// Parsed generated roots: (normalized base, subtree?) — a trailing `/`
/// marks a subtree selector; otherwise an exact-file selector. Invalid
/// entries (escapes, absolute, drive/UNC) are dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeneratedRoot {
    pub base: String,
    pub subtree: bool,
}

pub(crate) fn parse_generated_roots(roots: &[String]) -> Vec<GeneratedRoot> {
    let mut out = Vec::new();
    for raw in roots {
        let trimmed = raw.trim();
        let subtree = trimmed.ends_with('/');
        let stripped = if subtree { trimmed.trim_end_matches('/') } else { trimmed };
        // Validate as a scope-like path, keep the kind bit.
        match normalize_scope_entry(if subtree { trimmed } else { stripped }) {
            Some(base) if !base.is_empty() => out.push(GeneratedRoot { base, subtree }),
            _ => {}
        }
    }
    out
}

/// True when `path` (forward-slash relative) is under a generated root.
pub(crate) fn generated_match(path: &str, roots: &[GeneratedRoot]) -> Option<String> {
    for r in roots {
        if r.subtree {
            if path == r.base || path.starts_with(&format!("{}/", r.base)) {
                return Some(r.base.clone());
            }
        } else if path == r.base {
            return Some(r.base.clone());
        }
    }
    None
}

pub(crate) fn in_scope(rel: &Path, scopes: &[String]) -> bool {
    // Compare in normalized form so admission and
    // snapshot/reconciliation classification always agree.
    for s in normalize_scopes(scopes) {
        if s.is_empty() {
            return true; // typed ROOT
        }
        let sp = Path::new(&s);
        if rel == sp || rel.starts_with(sp) {
            return true;
        }
    }
    // Empty scope_paths = fail closed (deny all writes).
    false
}

fn existing_ancestor(full: &Path) -> Option<PathBuf> {
    let mut cur = Some(full);
    while let Some(p) = cur {
        if p.symlink_metadata().is_ok() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

fn str_arg(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string())
}

fn int_arg(v: &Value, k: &str) -> Option<i64> {
    v.get(k).and_then(|x| x.as_i64())
}

fn parse_argv_arg(v: &Value, k: &str) -> Result<Vec<String>, String> {
    let hint = "argv must be a JSON array of strings, e.g. [\"cargo\",\"test\",\"--workspace\"], never a shell string";
    let val = v.get(k).ok_or_else(|| format!("missing {}: {}", k, hint))?;
    if let Some(arr) = val.as_array() {
        let mut out = Vec::new();
        for (i, item) in arr.iter().enumerate() {
            match item.as_str() {
                Some(s) => out.push(s.to_string()),
                None => return Err(format!("{}: item {} is not a string: {}; {}", k, i, item, hint)),
            }
        }
        if out.is_empty() {
            return Err(format!("empty {}: {}", k, hint));
        }
        return Ok(out);
    }
    if let Some(s) = val.as_str() {
        // Accept a stringified JSON array (model formatting error) but reject
        // arbitrary shell strings like "cargo test" or "cargo test | grep".
        let trimmed = s.trim();
        if trimmed.starts_with('[') {
            match serde_json::from_str::<Vec<String>>(trimmed) {
                Ok(v) if !v.is_empty() => return Ok(v),
                Ok(_) => return Err(format!("empty {}: {}", k, hint)),
                Err(_) => return Err(format!("{}: string is not a valid JSON array of strings: {}; {}", k, &s[..s.len().min(120)], hint)),
            }
        }
        return Err(format!("{}: shell strings are not allowed, got {:?}; {}", k, &s[..s.len().min(120)], hint));
    }
    Err(format!("{} must be a JSON array of strings: {}", k, hint))
}

/// Backwards-compatible helper kept for older callers/tests.
fn argv_arg(v: &Value, k: &str) -> Option<Vec<String>> {
    parse_argv_arg(v, k).ok()
}

fn is_excluded_name(name: &str) -> bool {
    matches!(name, ".git" | "target" | "tasks-private" | "node_modules" | "__pycache__" | ".venv" | "venv")
}

fn is_excluded_rel(rel: &Path) -> bool {
    for comp in rel.components() {
        if let Component::Normal(s) = comp {
            if is_excluded_name(&s.to_string_lossy()) { return true; }
        }
    }
    if rel.file_name().map(|n| n == "journal.jsonl").unwrap_or(false) { return true; }
    false
}

fn is_confined_file(path: &Path, root: &Path) -> bool {
    if let Ok(canon) = path.canonicalize() {
        if !canon.starts_with(root) { return false; }
        if let Ok(rel) = canon.strip_prefix(root) {
            if is_excluded_rel(rel) { return false; }
        }
        // Never treat a symlink itself as a search target.
        if std::fs::symlink_metadata(path).map(|m| m.file_type().is_symlink()).unwrap_or(false) { return false; }
        true
    } else { false }
}

fn collect_files(dir: &Path, root: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    const MAX_DEPTH: usize = 12;
    if depth > MAX_DEPTH { return; }
    let entries = match std::fs::read_dir(dir) { Ok(e) => e, Err(_) => return };
    let mut dirs = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        // Never follow symlinks.
        let meta = match std::fs::symlink_metadata(&p) { Ok(m) => m, Err(_) => continue };
        if meta.file_type().is_symlink() { continue; }
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if is_excluded_name(&name) { continue; }
        if meta.is_dir() { dirs.push(p); }
        else if meta.is_file() {
            if name == "journal.jsonl" { continue; }
            // Verify canonical confinement before including.
            if let Ok(canon) = p.canonicalize() {
                let root_c = match root.canonicalize() { Ok(r) => r, Err(_) => continue };
                if !canon.starts_with(&root_c) { continue; }
                if let Ok(rel) = canon.strip_prefix(&root_c) { if is_excluded_rel(rel) { continue; } }
                out.push(canon);
            }
        }
    }
    dirs.sort();
    for d in dirs { collect_files(&d, root, out, depth + 1); }
}

fn glob_match(path: &str, pattern: &str) -> bool {
    // Bare names like "*.rs" match the basename at any depth (gitignore-style).
    if !pattern.contains('/') {
        let base = path.rsplit('/').next().unwrap_or(path);
        return seg_match(base, pattern);
    }
    let p_segs: Vec<&str> = pattern.split('/').collect();
    let s_segs: Vec<&str> = path.split('/').collect();
    glob_match_segs(&s_segs, &p_segs)
}

fn glob_match_segs(s: &[&str], p: &[&str]) -> bool {
    if p.is_empty() { return s.is_empty(); }
    if p[0] == "**" {
        // "**" matches zero or more segments.
        for i in 0..=s.len() {
            if glob_match_segs(&s[i..], &p[1..]) { return true; }
        }
        return false;
    }
    if s.is_empty() { return false; }
    if !seg_match(s[0], p[0]) { return false; }
    glob_match_segs(&s[1..], &p[1..])
}

fn seg_match(s: &str, p: &str) -> bool {
    // "*" matches any run, "?" matches one char. No [] or {} support.
    // Classic two-pointer wildcard.
    let sc: Vec<char> = s.chars().collect();
    let pc: Vec<char> = p.chars().collect();
    let (mut si, mut pi) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while si < sc.len() {
        if pi < pc.len() && (pc[pi] == '?' || pc[pi] == sc[si]) {
            si += 1; pi += 1;
        } else if pi < pc.len() && pc[pi] == '*' {
            star = Some(pi); mark = si; pi += 1;
        } else if let Some(star_idx) = star {
            pi = star_idx + 1; mark += 1; si = mark;
        } else {
            return false;
        }
    }
    while pi < pc.len() && pc[pi] == '*' { pi += 1; }
    pi == pc.len()
}

pub(crate) fn clip(s: &str) -> (String, bool) {
    clip_with_limit(s, MAX_TOOL_OUTPUT_BYTES)
}

pub(crate) fn clip_with_limit(s: &str, max_bytes: usize) -> (String, bool) {
    let bytes = s.as_bytes();
    if bytes.len() <= max_bytes {
        (s.to_string(), false)
    } else {
        let mut t = String::from_utf8_lossy(&bytes[..max_bytes]).into_owned();
        t.push_str("\n…truncated");
        (t, true)
    }
}

struct Hunk {
    old_start: usize,
    old: Vec<String>,
    new: Vec<String>,
}

/// Parsed V4A (Codex freeform) patch change.
enum V4aChange {
    Add { path: String, content: String },
    Delete { path: String },
    Update { path: String, move_to: Option<String>, hunks: Vec<V4aHunk> },
}

struct V4aHunk {
    /// old sequence (context + deletions), new sequence (context + additions)
    old: Vec<String>,
    new: Vec<String>,
    /// `@@` anchor text (enclosing-context hint). When non-empty it
    /// constrains hunk selection: the match must follow a line
    /// containing the anchor (Sol consolidation).
    anchor: String,
}

/// Parse the upstream Codex V4A freeform patch grammar
/// (apply_patch.lark): Begin/End framing, Add/Delete/Update files,
/// optional Move, @@ context markers, +/-/space change lines, and the
/// optional `*** End of File` marker. Counts are not part of V4A.
fn parse_v4a_patch(patch: &str) -> Result<Vec<V4aChange>, String> {
    let lines: Vec<&str> = patch.lines().collect();
    let mut i = 0usize;
    let skip_blank = |mut i: usize| -> usize {
        while i < lines.len() && lines[i].is_empty() {
            i += 1;
        }
        i
    };
    i = skip_blank(i);
    if i >= lines.len() || lines[i].trim() != "*** Begin Patch" {
        return Err("V4A patch must start with '*** Begin Patch'".into());
    }
    i += 1;
    let mut changes: Vec<V4aChange> = Vec::new();
    loop {
        i = skip_blank(i);
        if i >= lines.len() {
            return Err("V4A patch missing '*** End Patch'".into());
        }
        let line = lines[i].trim();
        if line == "*** End Patch" {
            i += 1;
            break;
        }
        if let Some(path) = line.strip_prefix("*** Add File:") {
            let path = path.trim().to_string();
            i += 1;
            let mut content_lines: Vec<String> = Vec::new();
            while i < lines.len() && lines[i].starts_with('+') {
                content_lines.push(lines[i][1..].to_string());
                i += 1;
            }
            if content_lines.is_empty() {
                return Err(format!("V4A add file has no content lines: {}", path));
            }
            let mut content = content_lines.join("\n");
            content.push('\n');
            changes.push(V4aChange::Add { path, content });
        } else if let Some(path) = line.strip_prefix("*** Delete File:") {
            changes.push(V4aChange::Delete { path: path.trim().to_string() });
            i += 1;
        } else if let Some(path) = line.strip_prefix("*** Update File:") {
            let path = path.trim().to_string();
            i += 1;
            let mut move_to: Option<String> = None;
            if i < lines.len() {
                if let Some(npath) = lines[i].trim().strip_prefix("*** Move to:") {
                    move_to = Some(npath.trim().to_string());
                    i += 1;
                }
            }
            let mut hunks: Vec<V4aHunk> = Vec::new();
            let mut cur: Option<V4aHunk> = None;
            while i < lines.len() {
                let l = lines[i];
                let trimmed = l.trim();
                if trimmed == "*** End of File" {
                    // Tolerated marker (previously intercepted as the
                    // start of the next change and rejected).
                    i += 1;
                    continue;
                }
                if trimmed.starts_with("*** ") {
                    break;
                }
                if trimmed == "@@" || trimmed.starts_with("@@ ") {
                    if let Some(h) = cur.take() {
                        hunks.push(h);
                    }
                    let anchor = trimmed.trim_start_matches('@').trim().to_string();
                    cur = Some(V4aHunk { old: Vec::new(), new: Vec::new(), anchor });
                    i += 1;
                    continue;
                }
                if let Some(h) = cur.as_mut() {
                    if l.starts_with(' ') {
                        // Context line; a single-space line is a valid
                        // blank context line (previously rejected).
                        h.old.push(l[1..].to_string());
                        h.new.push(l[1..].to_string());
                    } else if let Some(rest) = l.strip_prefix('-') {
                        h.old.push(rest.to_string());
                    } else if let Some(rest) = l.strip_prefix('+') {
                        h.new.push(rest.to_string());
                    } else if l.is_empty() {
                        // tolerate blank separator lines
                    } else {
                        return Err(format!("bad V4A change line: {}", l));
                    }
                } else if !l.is_empty() {
                    return Err(format!("V4A update line outside hunk: {}", l));
                }
                i += 1;
            }
            if let Some(h) = cur.take() {
                hunks.push(h);
            }
            if hunks.is_empty() {
                return Err(format!("V4A update has no hunks: {}", path));
            }
            changes.push(V4aChange::Update { path, move_to, hunks });
        } else {
            return Err(format!("bad V4A line: {}", line));
        }
    }
    let _ = i;
    Ok(changes)
}

/// Apply V4A hunks (context-verified, sequential, unique match required),
/// mirroring apply_unified_diff's strictness without line numbers.
fn apply_v4a_hunks(orig: &str, hunks: &[V4aHunk]) -> Result<String, String> {
    let orig_lines: Vec<&str> = orig.lines().collect();
    let mut out: Vec<String> = orig_lines.iter().map(|s| s.to_string()).collect();
    let mut cursor = 0usize;
    for h in hunks {
        if h.old.is_empty() {
            return Err("V4A hunk has no context/deletion lines".into());
        }
        let matches_at = |idx: usize| -> bool {
            idx + h.old.len() <= out.len() && out[idx..idx + h.old.len()] == h.old[..]
        };
        let mut found: Vec<usize> = (cursor..=out.len().saturating_sub(h.old.len()))
            .filter(|&i| matches_at(i))
            .collect();
        // Anchor constrains selection (Sol consolidation): when the
        // @@ line names an enclosing context, only matches following
        // a line containing the anchor are candidates.
        if !h.anchor.is_empty() {
            found.retain(|&i| i > 0 && out[i - 1].contains(&h.anchor));
            if found.is_empty() {
                return Err(format!(
                    "V4A hunk context not found under anchor {:?}",
                    h.anchor
                ));
            }
        }
        if found.is_empty() {
            return Err(format!(
                "V4A hunk context not found: {:?}",
                h.old.first().cloned().unwrap_or_default()
            ));
        }
        if found.len() > 1 {
            return Err(format!(
                "V4A hunk context ambiguous ({} matches)",
                found.len()
            ));
        }
        let idx = found[0];
        let old_len = h.old.len();
        let new_len = h.new.len();
        out.splice(idx..idx + old_len, h.new.iter().cloned());
        cursor = idx + new_len;
    }
    let mut s = out.join("\n");
    if orig.ends_with('\n') {
        s.push('\n');
    }
    Ok(s)
}

/// Apply a single-file unified diff with strict context verification.
pub fn apply_unified_diff(orig: &str, patch: &str) -> Result<String, String> {
    let orig_lines: Vec<&str> = orig.lines().collect();
    let mut hunks: Vec<Hunk> = Vec::new();
    let mut cur: Option<Hunk> = None;
    for line in patch.lines() {
        if line.starts_with("@@") {
            if let Some(h) = cur.take() {
                hunks.push(h);
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            let bad_header = "bad hunk header; expected @@ -oldStart,oldCount +newStart,newCount @@";
            let old_range = parts.get(1).ok_or(bad_header)?.trim_start_matches('-');
            let old_start: usize = old_range
                .split(',')
                .next()
                .unwrap_or("0")
                .parse()
                .map_err(|_| bad_header)?;
            cur = Some(Hunk {
                old_start,
                old: Vec::new(),
                new: Vec::new(),
            });
        } else if let Some(h) = cur.as_mut() {
            if line.starts_with(' ') {
                let s = line[1..].to_string();
                h.old.push(s.clone());
                h.new.push(s);
            } else if let Some(rest) = line.strip_prefix('-') {
                h.old.push(rest.to_string());
            } else if let Some(rest) = line.strip_prefix('+') {
                h.new.push(rest.to_string());
            } else if line.starts_with('\\') {
                // "\ No newline at end of file" — tolerated.
            } else if line.is_empty() {
                // Tolerate blank separator lines.
            } else {
                return Err(format!("bad patch line: {}", line));
            }
        }
    }
    if let Some(h) = cur.take() {
        hunks.push(h);
    }
    if hunks.is_empty() {
        return Err("no hunks found".into());
    }
    let mut out: Vec<String> = orig_lines.iter().map(|s| s.to_string()).collect();
    let mut offset: i64 = 0;
    for h in &hunks {
        if h.old.is_empty() {
            // Pure insertion: there is no context to search, so the header
            // position is authoritative (with old_start == 0 meaning line 1).
            let idx = if h.old_start == 0 {
                0
            } else {
                (h.old_start as i64 - 1 + offset) as usize
            };
            if idx > out.len() {
                return Err("hunk out of range".into());
            }
            out.splice(idx..idx, h.new.iter().cloned());
            offset += h.new.len() as i64;
            continue;
        }
        let preferred = if h.old_start == 0 {
            0i64
        } else {
            h.old_start as i64 - 1 + offset
        };
        let matches_at = |idx: usize| -> bool {
            idx + h.old.len() <= out.len()
                && out[idx..idx + h.old.len()] == h.old[..]
        };
        let idx = if preferred >= 0 && matches_at(preferred as usize) {
            preferred as usize
        } else {
            // Standard patch tools search for the hunk context when line
            // numbers are stale. Only apply when the match is unique.
            let found: Vec<usize> = (0..=out.len().saturating_sub(h.old.len()))
                .filter(|&i| matches_at(i))
                .collect();
            match found.len() {
                1 => {
                    let actual = found[0] as i64;
                    // Rebase subsequent hunks from their header coordinates.
                    offset = actual - (h.old_start as i64 - 1);
                    found[0]
                }
                0 => {
                    return Err(format!(
                        "hunk context not found near line {}: expected {:?}; re-read the file and use exact context/current line numbers",
                        h.old_start,
                        h.old.first().cloned().unwrap_or_default()
                    ));
                }
                n => {
                    return Err(format!(
                        "hunk context ambiguous ({} matches); include more context lines or correct line numbers",
                        n
                    ));
                }
            }
        };
        let old_len = h.old.len();
        let new_len = h.new.len();
        out.splice(idx..idx + old_len, h.new.iter().cloned());
        offset += new_len as i64 - old_len as i64;
    }
    let mut s = out.join("\n");
    if orig.ends_with('\n') {
        s.push('\n');
    }
    Ok(s)
}

#[cfg(test)]
mod v4a_tests {
    use super::*;

    #[test]
    fn v4a_update_context_verified() {
        let orig = "fn f() {\n    0\n}\n";
        let patch = "*** Begin Patch\n*** Update File: src/lib.rs\n@@ fn f\n-    0\n+    1\n*** End Patch\n";
        let changes = parse_v4a_patch(patch).unwrap();
        assert_eq!(changes.len(), 1);
        let out = match &changes[0] {
            V4aChange::Update { hunks, .. } => apply_v4a_hunks(orig, hunks).unwrap(),
            _ => panic!("expected update"),
        };
        assert_eq!(out, "fn f() {\n    1\n}\n");
    }

    #[test]
    fn v4a_add_and_delete_parse() {
        let patch = "*** Begin Patch\n*** Add File: src/new.txt\n+hello\n+world\n*** Delete File: src/old.txt\n*** End Patch\n";
        let changes = parse_v4a_patch(patch).unwrap();
        assert_eq!(changes.len(), 2);
        match &changes[0] {
            V4aChange::Add { path, content } => {
                assert_eq!(path, "src/new.txt");
                assert_eq!(content, "hello\nworld\n");
            }
            _ => panic!("expected add"),
        }
        match &changes[1] {
            V4aChange::Delete { path } => assert_eq!(path, "src/old.txt"),
            _ => panic!("expected delete"),
        }
    }

    #[test]
    fn v4a_rejects_bad_context() {
        let orig = "fn f() {\n    0\n}\n";
        let patch = "*** Begin Patch\n*** Update File: src/lib.rs\n@@\n-    9\n+    1\n*** End Patch\n";
        let changes = parse_v4a_patch(patch).unwrap();
        match &changes[0] {
            V4aChange::Update { hunks, .. } => {
                assert!(apply_v4a_hunks(orig, hunks).is_err());
            }
            _ => panic!("expected update"),
        }
    }

    #[test]
    fn v4a_rejects_missing_end() {
        assert!(parse_v4a_patch("*** Begin Patch\n*** Add File: a.txt\n+x\n").is_err());
    }

    /// Sol consolidation: a single-space blank context line is a valid
    /// blank context line (this exact shape failed in a pilot run).
    #[test]
    fn v4a_blank_context_line_is_valid() {
        let orig = "fn f() {\n\n    0\n}\n";
        let patch = "*** Begin Patch\n*** Update File: src/lib.rs\n@@ fn f\n \n-    0\n+    1\n*** End Patch\n";
        let changes = parse_v4a_patch(patch).unwrap();
        let out = match &changes[0] {
            V4aChange::Update { hunks, .. } => apply_v4a_hunks(orig, hunks).unwrap(),
            _ => panic!("expected update"),
        };
        assert_eq!(out, "fn f() {\n\n    1\n}\n");
    }

    /// Sol consolidation: `*** End of File` inside an update is a
    /// tolerated marker, not a rejected change line.
    #[test]
    fn v4a_end_of_file_marker_tolerated() {
        let orig = "fn f() {\n    0\n}\n";
        let patch = "*** Begin Patch\n*** Update File: src/lib.rs\n@@ fn f\n-    0\n+    1\n*** End of File\n*** End Patch\n";
        let changes = parse_v4a_patch(patch).unwrap();
        let out = match &changes[0] {
            V4aChange::Update { hunks, .. } => apply_v4a_hunks(orig, hunks).unwrap(),
            _ => panic!("expected update"),
        };
        assert_eq!(out, "fn f() {\n    1\n}\n");
    }

    /// Sol consolidation: the @@ anchor constrains hunk selection. With
    /// two identical context blocks, the anchor must select the one
    /// under the named enclosing context.
    #[test]
    fn v4a_anchor_disambiguates_identical_context() {
        let orig = "fn a() {\n    0\n}\nfn b() {\n    0\n}\n";
        let patch = "*** Begin Patch\n*** Update File: src/lib.rs\n@@ fn b\n-    0\n+    1\n*** End Patch\n";
        let changes = parse_v4a_patch(patch).unwrap();
        let out = match &changes[0] {
            V4aChange::Update { hunks, .. } => apply_v4a_hunks(orig, hunks).unwrap(),
            _ => panic!("expected update"),
        };
        assert_eq!(out, "fn a() {\n    0\n}\nfn b() {\n    1\n}\n");
    }

    /// Executor-level V4A path safety (Sol consolidation): a case-only
    /// move must not delete the result on case-insensitive filesystems.
    #[test]
    fn v4a_case_only_move_preserves_content() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("src/a.rs"), "fn main() {}\n").unwrap();
        let exec = ToolExecutor::new(
            tmp.path().into(),
            vec!["src".into()],
            crate::policy::default_policy(),
            tmp.path().join("idx.tmp"),
        );
        let patch = "*** Begin Patch\n*** Update File: src/a.rs\n*** Move to: src/A.rs\n@@\n-fn main() {}\n+fn main() { let _ = 1; }\n*** End Patch\n";
        let tr = exec.execute(
            &ToolCall { extra_content: None, id: "1".into(), name: "apply_patch_v4a".into(), args: serde_json::json!({"patch": patch}), args_raw: String::new() },
            &crate::types::CancellationToken::new(),
        );
        assert!(tr.ok, "move failed: {}", tr.output);
        let content = std::fs::read_to_string(tmp.path().join("src/A.rs")).unwrap();
        assert!(content.contains("let _ = 1"), "moved content lost: {content}");
    }

    /// Executor-level V4A path safety: moving onto an existing,
    /// different file must be rejected, not silently overwritten.
    #[test]
    fn v4a_move_onto_existing_file_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("src/a.rs"), "old a\n").unwrap();
        std::fs::write(tmp.path().join("src/b.rs"), "old b\n").unwrap();
        let exec = ToolExecutor::new(
            tmp.path().into(),
            vec!["src".into()],
            crate::policy::default_policy(),
            tmp.path().join("idx.tmp"),
        );
        let patch = "*** Begin Patch\n*** Update File: src/a.rs\n*** Move to: src/b.rs\n@@\n-old a\n+new a\n*** End Patch\n";
        let tr = exec.execute(
            &ToolCall { extra_content: None, id: "1".into(), name: "apply_patch_v4a".into(), args: serde_json::json!({"patch": patch}), args_raw: String::new() },
            &crate::types::CancellationToken::new(),
        );
        assert!(!tr.ok, "move onto existing file must fail: {}", tr.output);
        assert_eq!(std::fs::read_to_string(tmp.path().join("src/b.rs")).unwrap(), "old b\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patch_finds_hunk_with_stale_line_numbers() {
        let orig = "a\nb\nc\nd\n";
        // Context actually starts at line 2, header says line 3 (off by one).
        let patch = "@@ -3,3 +3,3 @@\n b\n-c\n+c2\n d\n";
        let out = apply_unified_diff(orig, patch).unwrap();
        assert_eq!(out, "a\nb\nc2\nd\n");
    }

    #[test]
    fn patch_rejects_ambiguous_context() {
        let orig = "x\ny\nx\ny\n";
        let patch = "@@ -4,2 +4,2 @@\n x\n-y\n+z\n";
        let err = apply_unified_diff(orig, patch).unwrap_err();
        assert!(err.contains("ambiguous"), "err: {}", err);
    }

    #[test]
    fn bad_hunk_header_names_canonical_header() {
        let err = apply_unified_diff("a\nb\n", "@@\n a\n-b\n+c\n").unwrap_err();
        assert!(
            err.contains("@@ -oldStart,oldCount +newStart,newCount @@"),
            "err: {}",
            err
        );
    }

    #[test]
    fn apply_patch_schema_shows_canonical_unified_diff() {
        let schemas = tool_schemas();
        let apply = schemas
            .iter()
            .find(|s| s["function"]["name"] == "apply_patch")
            .expect("apply_patch schema");
        let desc = apply["function"]["description"].as_str().unwrap_or("");
        assert!(
            desc.contains("@@ -oldStart,oldCount +newStart,newCount @@"),
            "desc: {}",
            desc
        );
    }

    #[test]
    fn write_and_diff_schemas_bias_toward_targeted_repairs_and_review() {
        let schemas = tool_schemas();
        let find = |name: &str| {
            schemas
                .iter()
                .find(|s| s["function"]["name"] == name)
                .unwrap_or_else(|| panic!("{} schema", name))
        };
        let apply_desc = find("apply_patch")["function"]["description"]
            .as_str()
            .unwrap_or("");
        let write_desc = find("write_file")["function"]["description"]
            .as_str()
            .unwrap_or("");
        let diff_desc = find("git_diff")["function"]["description"]
            .as_str()
            .unwrap_or("");

        assert!(
            apply_desc.contains("Prefer apply_patch for targeted, semantics-preserving repairs"),
            "apply_patch should be the default for existing files: {}",
            apply_desc
        );
        assert!(
            write_desc.contains("Use write_file only to create a new file or intentionally replace an entire file"),
            "write_file should be reserved for new files/full rewrites: {}",
            write_desc
        );
        assert!(
            diff_desc.contains("before completion"),
            "git_diff should be framed as a required post-edit review: {}",
            diff_desc
        );
    }
}
// Worktree-root path contract (regression for t03/t10/t14 source/ confusion).
#[cfg(test)]
mod path_contract_tests {
    use super::*;
    #[test]
    fn schemas_state_worktree_root_and_forbid_source_prefix() {
        for s in tool_schemas() {
            if let Some(d) = s["function"]["description"].as_str() {
                let name = s["function"]["name"].as_str().unwrap_or("");
                if ["read_file", "write_file", "apply_patch"].contains(&name) {
                    assert!(d.contains("worktree root") && d.contains("Do not prefix with source/"), "{}: {}", name, d);
                }
            }
        }
    }
    #[test]
    fn lexical_rel_keeps_source_under_worktree_without_rewriting() {
        // No ambiguous rewriting: source/src/x is a literal subpath, not src/x.
        assert_eq!(lexical_rel("src/lib.rs").unwrap().components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>(), vec!["src","lib.rs"]);
        assert_eq!(lexical_rel("./src/lib.rs").unwrap().components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>(), vec!["src","lib.rs"]);
        assert_eq!(lexical_rel("source/src/lib.rs").unwrap().components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>(), vec!["source","src","lib.rs"]);
        assert!(lexical_rel("../outside.rs").is_err());
    }
}
#[cfg(test)]
mod policy_denial_tests {
    use crate::policy::{default_policy, PolicyDecision};
    #[test]
    fn denied_command_lists_allowed_prefixes() {
        let p = default_policy();
        match p.check(&["ls".to_string(), "-R".to_string()]) {
            PolicyDecision::Denied(msg) => {
                assert!(msg.contains("Allowed commands"), "{}", msg);
                assert!(msg.contains("cargo test"), "{}", msg);
            }
            _ => panic!("expected denial"),
        }
    }
}
#[cfg(test)]
mod argv_parsing_tests {
    use super::*;
    fn args(v: Value) -> Value { v }
    #[test]
    fn accepts_array() {
        assert_eq!(parse_argv_arg(&args(serde_json::json!({"argv": ["cargo","test"]})), "argv").unwrap(), vec!["cargo","test"]);
    }
    #[test]
    fn accepts_stringified_json_array() {
        assert_eq!(parse_argv_arg(&args(serde_json::json!({"argv": "[\"cargo\", \"test\", \"-p\", \"clap\"]"})), "argv").unwrap(), vec!["cargo","test","-p","clap"]);
    }
    #[test]
    fn rejects_shell_string_with_hint() {
        let e = parse_argv_arg(&args(serde_json::json!({"argv": "cargo test"})), "argv").unwrap_err();
        assert!(e.contains("shell strings are not allowed") && e.contains("JSON array"), "{}", e);
    }
    #[test]
    fn rejects_pipe_shell_string() {
        let e = parse_argv_arg(&args(serde_json::json!({"argv": "cargo test | grep x"})), "argv").unwrap_err();
        assert!(e.contains("shell strings are not allowed"), "{}", e);
    }
    #[test]
    fn rejects_non_string_item() {
        let e = parse_argv_arg(&args(serde_json::json!({"argv": ["cargo", 42]})), "argv").unwrap_err();
        assert!(e.contains("item 1 is not a string"), "{}", e);
    }
    #[test]
    fn missing_argv_has_hint() {
        let e = parse_argv_arg(&args(serde_json::json!({})), "argv").unwrap_err();
        assert!(e.contains("missing argv") && e.contains("JSON array"), "{}", e);
    }
    #[test]
    fn empty_array_rejected() {
        assert!(parse_argv_arg(&args(serde_json::json!({"argv": []})), "argv").is_err());
    }
}
#[cfg(test)]
mod exploration_tool_tests {
    use super::*;
    use crate::policy::default_policy;
    use crate::types::{CancellationToken, ToolCall};
    fn executor(tmp: &tempfile::TempDir) -> ToolExecutor {
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("src").join("lib.rs"), "pub fn f() { TooFewValues }\n").unwrap();
        std::fs::write(tmp.path().join("src").join("other.rs"), "hello\n").unwrap();
        std::fs::create_dir_all(tmp.path().join("target")).unwrap();
        std::fs::write(tmp.path().join("target").join("big.txt"), "TooFewValues target\n").unwrap();
        std::fs::create_dir_all(tmp.path().join(".git")).unwrap();
        std::fs::write(tmp.path().join(".git").join("x"), "TooFewValues git\n").unwrap();
        ToolExecutor::new(tmp.path().to_path_buf(), vec!["src".into()], default_policy(), tmp.path().join("idx.tmp"))
    }
    fn call(name: &str, args: Value) -> ToolCall { ToolCall { extra_content: None, id: "1".into(), name: name.into(), args, args_raw: String::new() } }
    #[test]
    fn list_files_root_excludes_git_target() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute(&call("list_files", serde_json::json!({"max": 50})), &CancellationToken::new());
        assert!(tr.ok, "{}", tr.output);
        assert!(tr.output.contains("src/lib.rs"), "{}", tr.output);
        assert!(!tr.output.contains("target/") && !tr.output.contains(".git/"), "{}", tr.output);
    }
    #[test]
    fn list_files_glob_and_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute(&call("list_files", serde_json::json!({"pattern": "*.rs", "max": 50})), &CancellationToken::new());
        assert!(tr.ok && tr.output.contains("lib.rs") && tr.output.contains("other.rs"), "{}", tr.output);
        let tr2 = ex.execute(&call("list_files", serde_json::json!({"path": "../outside"})), &CancellationToken::new());
        assert!(!tr2.ok && tr2.output.contains("ESCAPE"), "{}", tr2.output);
    }
    #[test]
    fn search_files_finds_literal_skips_excluded() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute(&call("search_files", serde_json::json!({"pattern": "TooFewValues"})), &CancellationToken::new());
        assert!(tr.ok, "{}", tr.output);
        assert!(tr.output.contains("src/lib.rs:1:"), "{}", tr.output);
        assert!(!tr.output.contains("target/") && !tr.output.contains(".git/"), "{}", tr.output);
    }
    #[test]
    fn yield_search_context_merges_windows_without_charging_context_as_hits() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        std::fs::write(tmp.path().join("notes"), "abc\npre\nhit1\ngap\nhit2\npost\ntail\nhit3\n").unwrap();
        let search = |before: i64| ex.execute(&call("search_files", serde_json::json!({
            "path":"notes", "pattern":"hit", "before":before, "after":1, "max":2
        })), &CancellationToken::new());
        let tr = search(1);
        assert!(tr.ok && tr.truncated);
        assert_eq!(tr.output, "notes:2-pre\nnotes:3:hit1\nnotes:4-gap\nnotes:5:hit2\nnotes:6-post\n");
        assert!(!search(-1).ok && !search(21).ok);
        let schemas = tool_schemas();
        let schema = schemas.iter().find(|t| t["function"]["name"] == "search_files").unwrap();
        for key in ["before", "after"] {
            assert_eq!(schema["function"]["parameters"]["properties"][key]["maximum"], 20);
        }
    }

    #[test]
    fn yield_mixed_read_windows_continue_at_first_undelivered_line() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        std::fs::write(tmp.path().join("notes"), "one\ntwo\nthree\nfour\n").unwrap();
        let batch = |paths: Value| ex.execute(&call("read_files", serde_json::json!({
            "paths":paths, "offset":2, "limit":1
        })), &CancellationToken::new());
        let tr = batch(serde_json::json!(["notes", {"path":"notes", "offset":3, "limit":2}]));
        assert!(tr.ok && !tr.truncated && !tr.coverage_complete, "{}", tr.output);
        assert!(tr.output.contains("2|two\n") && !tr.output.contains("1|one"));
        assert!(tr.output.contains("3|three\n4|four\n"));
        assert!(tr.output.contains("truncated=false next_offset=3"));
        assert!(tr.output.contains("truncated=false next_offset=EOF"));
        for bad in [serde_json::json!({"path":"../escape"}), serde_json::json!({"path":"notes", "limit":-1}),
                    serde_json::json!({"path":"notes", "offset":"3"})] {
            assert!(!batch(serde_json::json!(["notes", bad])).ok);
        }
        let schemas = tool_schemas();
        let schema = schemas.iter().find(|t| t["function"]["name"] == "read_files").unwrap();
        assert!(schema["function"]["parameters"]["properties"]["paths"]["items"]["anyOf"].is_array());
    }

    #[test]
    fn yield_batch_byte_clip_preserves_all_markers_and_utf8() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        std::fs::write(tmp.path().join("big"), format!("{}\n", "é".repeat(100)).repeat(2000)).unwrap();
        let tr = ex.execute(&call("read_files", serde_json::json!({"paths":["big", "src/other.rs"]})), &CancellationToken::new());
        assert!(tr.ok && tr.truncated && !tr.coverage_complete);
        assert!(tr.output.len() <= MAX_READ_FILES_OUTPUT_BYTES && !tr.output.contains('�'));
        assert_eq!(tr.output.matches("next_offset=").count(), 2);
        let rows = tr.output.lines().filter(|s| s.contains('|') && s.contains('é')).count();
        assert!(rows > 0 && tr.output.contains(&format!("truncated=true next_offset={}", rows+1)));
        assert!(tr.output.contains("src/other.rs"));
    }

    #[test]
    fn search_files_escape_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute(&call("search_files", serde_json::json!({"pattern": "x", "path": "../outside"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("ESCAPE"), "{}", tr.output);
    }
    #[test]
    fn run_command_workspace_admitted_stringified_recovers_git_denied() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        // Valid stringified JSON array should be recovered (not missing argv).
        // It will then run cargo — but in a temp dir without Cargo.toml it errors
        // as a command failure, not a parse failure. Check not "missing argv".
        let tr = ex.execute(&call("run_command", serde_json::json!({"argv": "[\"cargo\", \"test\", \"--workspace\"]"})), &CancellationToken::new());
        assert!(!tr.output.contains("missing argv") && !tr.output.contains("shell strings"), "{}", tr.output);
        // git via run_command must still be denied (allowlist unchanged).
        let tr2 = ex.execute(&call("run_command", serde_json::json!({"argv": ["git", "status"]})), &CancellationToken::new());
        assert!(!tr2.ok && tr2.output.contains("POLICY_DENIED") && tr2.output.contains("Allowed commands"), "{}", tr2.output);
    }
    #[test]
    fn run_command_shell_string_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute(&call("run_command", serde_json::json!({"argv": "cargo test | grep x"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("shell strings"), "{}", tr.output);
    }
    #[test]
    fn run_command_cwd_nonexistent_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute(&call("run_command", serde_json::json!({"argv": ["cargo", "test"], "cwd": "missing-dir"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("does not exist"), "{}", tr.output);
    }
    #[test]
    fn run_command_cwd_absolute_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let abs = tmp.path().to_string_lossy().replace('\\', "/");
        let tr = ex.execute(&call("run_command", serde_json::json!({"argv": ["cargo", "test"], "cwd": abs})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("absolute path not allowed"), "{}", tr.output);
    }
    #[test]
    fn run_command_cwd_nonstring_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute(&call("run_command", serde_json::json!({"argv": ["cargo", "test"], "cwd": 42})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("cwd must be a string"), "{}", tr.output);
    }
    #[test]
    fn run_command_stdin_at_cap_admitted() {
        let c = call("run_command", serde_json::json!({"argv": ["cargo", "test"], "stdin": "x".repeat(ToolExecutor::MAX_COMMAND_STDIN_BYTES)}));
        let got = ToolExecutor::command_stdin_arg(&c, &[]).unwrap();
        assert_eq!(got.map(|b| b.len()), Some(ToolExecutor::MAX_COMMAND_STDIN_BYTES));
    }
    #[test]
    fn run_command_stdin_credential_refused() {
        // Serialized: contains_credential reads process env values, so this
        // test mutates shared env state; the lock keeps it atomic w.r.t.
        // itself under parallel test runs. The name is deliberately NOT
        // credential-like, so only the explicit secret list can match.
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("PA2PLAINVAR", "pa2testvalue123");
        let c = call("run_command", serde_json::json!({"argv": ["cargo", "test"], "stdin": "prefix pa2testvalue123 suffix"}));
        let names = vec!["PA2PLAINVAR".to_string()];
        let r = ToolExecutor::command_stdin_arg(&c, &names);
        std::env::remove_var("PA2PLAINVAR");
        assert!(r.is_err() && r.unwrap_err().contains("credential"));
    }
    #[test]
    fn from_command_journals_resolved_exe() {
        let out = RunOutput {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            stdout_bytes_seen: 0,
            stderr_bytes_seen: 0,
            duration_ms: 1,
            cancelled: false,
            timed_out: false,
            outcome: ExecutionOutcome::Normal,
            resolved_exe: Some("C:/tools/pa2tool.exe".to_string()),
        };
        let tr = ToolResult::from_command(out, Instant::now());
        assert!(tr.output.contains("resolved_exe=C:/tools/pa2tool.exe"), "{}", tr.output);
    }
    #[test]
    fn from_command_reports_per_stream_byte_counts() {
        // PA-2 Phase 2: per-stream drained-byte counters are surfaced in
        // the journalled tool output, including bytes discarded past the
        // retention cap (seen, not just retained).
        let out = RunOutput {
            exit_code: 0,
            stdout: "x".repeat(1500),
            stderr: "1234567".into(),
            truncated: true,
            stdout_bytes_seen: 1500,
            stderr_bytes_seen: 7,
            duration_ms: 1,
            cancelled: false,
            timed_out: false,
            outcome: ExecutionOutcome::Normal,
            resolved_exe: None,
        };
        let tr = ToolResult::from_command(out, Instant::now());
        assert!(tr.output.contains("stdout_bytes_seen=1500"), "{}", tr.output);
        assert!(tr.output.contains("stderr_bytes_seen=7"), "{}", tr.output);
    }
    #[test]
    fn tool_schemas_have_no_false_cargo_worktree_claim() {
        // PA-2 Phase 2 (D-6): advertised tool descriptions must not claim
        // the worktree root contains Cargo.toml/src/ (false outside Rust
        // coding runs, including General/web/docs routes).
        let s = serde_json::to_string(&tool_schemas()).unwrap();
        assert!(!s.contains("Cargo.toml"), "false worktree claim in tool schemas: {s}");
    }
    // ---- PA-2 Phase 3: persistent pipe sessions (terminal.rs) ----

    const PY_REPL_LOOP: &str = "import sys\nfor line in sys.stdin:\n    try:\n        exec(line, {})\n    except Exception as e:\n        print(type(e).__name__ + ': ' + str(e), flush=True)\n";

    fn executor_dev(tmp: &tempfile::TempDir) -> ToolExecutor {
        let mut ex = executor(tmp);
        ex.policy = crate::policy::workspace_dev_policy();
        ex
    }

    fn parse_field<'a>(out: &'a str, key: &str) -> Option<&'a str> {
        out.lines().find_map(|l| l.strip_prefix(key))
    }

    fn wait_pid_dead(pid: u32) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && crate::process::is_alive(pid) {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(!crate::process::is_alive(pid), "pid {pid} survived");
    }

    fn term_start(ex: &ToolExecutor, args: Value) -> (String, ToolResult) {
        let tr = ex.execute(&call("terminal_start", args), &CancellationToken::new());
        assert!(tr.ok, "terminal_start: {}", tr.output);
        let sid = parse_field(&tr.output, "session_id=").expect("session_id in start output").trim().to_string();
        (sid, tr)
    }

    #[test]
    fn pace_terminal_read_respects_remaining_wall() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor_dev(&tmp);
        let (sid, _) = term_start(&ex, serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP]}));
        let tr = ex.execute_with_remaining(
            &call("terminal_read", serde_json::json!({"session_id": sid, "wait_ms": 2000})),
            &CancellationToken::new(), Some(0.05),
        );
        assert!(tr.ok && tr.output.contains("state=running"), "{}", tr.output);
        assert!(tr.tool_wall_seconds < 1., "{}", tr.tool_wall_seconds);
        assert!(ex.close_terminal_sessions()[0].settled);
    }

    #[test]
    fn terminal_repl_round_trip_across_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor_dev(&tmp);
        let (sid, _tr) = term_start(&ex, serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP]}));
        assert_eq!(sid, "term-1");
        let tr = ex.execute(&call("terminal_write", serde_json::json!({"session_id": sid, "data": "import os; print(os.getpid())\n"})), &CancellationToken::new());
        assert!(tr.ok && !tr.output.contains("import os"), "write must not echo input: {}", tr.output);
        let tr = ex.execute(&call("terminal_read", serde_json::json!({"session_id": sid, "wait_ms": 5000})), &CancellationToken::new());
        assert!(tr.ok, "read: {}", tr.output);
        let pid: u32 = parse_field(&tr.output, "stdout=").expect("pid stdout").trim().parse().expect("pid parses");
        assert!(crate::process::is_alive(pid));
        let after_pid: u64 = parse_field(&tr.output, "next_stdout_seq=").expect("next seq after pid").trim().parse().unwrap();
        let tr = ex.execute(&call("terminal_write", serde_json::json!({"session_id": sid, "data_b64": "cHJpbnQoNio3KQo="})), &CancellationToken::new());
        assert!(tr.ok, "b64 write: {}", tr.output);
        let tr = ex.execute(&call("terminal_read", serde_json::json!({"session_id": sid, "since_stdout_seq": after_pid, "wait_ms": 5000})), &CancellationToken::new());
        assert!(tr.ok && tr.output.contains("42"), "first delta: {}", tr.output);
        let next: u64 = parse_field(&tr.output, "next_stdout_seq=").expect("next seq").trim().parse().unwrap();
        assert!(next > 0);
        let tr = ex.execute(&call("terminal_write", serde_json::json!({"session_id": sid, "data": "print(20+22)\n"})), &CancellationToken::new());
        assert!(tr.ok, "write2: {}", tr.output);
        let tr = ex.execute(&call("terminal_read", serde_json::json!({"session_id": sid, "since_stdout_seq": next, "wait_ms": 5000})), &CancellationToken::new());
        assert!(tr.ok && tr.output.contains("42"), "second delta: {}", tr.output);
        let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": sid})), &CancellationToken::new());
        assert!(tr.ok && (tr.output.contains("state=killed") || tr.output.contains("state=exited")), "kill: {}", tr.output);
        wait_pid_dead(pid);
        let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": sid})), &CancellationToken::new());
        assert!(tr.ok, "kill must be idempotent: {}", tr.output);
    }

    #[test]
    fn terminal_shell_sentinel_exec_and_busy_fence() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ex = executor(&tmp);
        ex.policy = crate::policy::shell_policy();
        let (sid, _tr) = term_start(&ex, serde_json::json!({"argv": ["sh"]}));
        let tr = ex.execute(&call("terminal_exec", serde_json::json!({"session_id": sid, "command": "echo MYPID=$$", "timeout_ms": 10000})), &CancellationToken::new());
        assert!(tr.ok && tr.output.contains("completed=true"), "exec pid: {}", tr.output);
        assert!(!tr.output.contains("__VB_TERM_"), "sentinel must not surface: {}", tr.output);
        let pid: u32 = tr.output.split("MYPID=").nth(1).expect("pid in delta").chars().take_while(|c| c.is_ascii_digit()).collect::<String>().parse().expect("pid parses");
        let tr = ex.execute(&call("terminal_exec", serde_json::json!({"session_id": sid, "command": "sleep 2", "timeout_ms": 250})), &CancellationToken::new());
        assert!(tr.ok && tr.output.contains("completed=false"), "sleep exec must time out incomplete: {}", tr.output);
        let sleep_out = tr.output.clone();
        let tr = ex.execute(&call("terminal_exec", serde_json::json!({"session_id": sid, "command": "echo should-not-run"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("TERMINAL_BUSY"), "second exec while busy must fence: {}", tr.output);
        let tr = ex.execute(&call("terminal_read", serde_json::json!({"session_id": sid, "since_stdout_seq": parse_field(&sleep_out, "next_stdout_seq=").expect("sleep next seq").trim().parse::<u64>().unwrap(), "wait_ms": 5000})), &CancellationToken::new());
        assert!(tr.ok, "read to completion: {}", tr.output);
        let tr = ex.execute(&call("terminal_exec", serde_json::json!({"session_id": sid, "command": "echo hello-$((6*7))", "timeout_ms": 10000})), &CancellationToken::new());
        assert!(tr.ok && tr.output.contains("completed=true") && tr.output.contains("hello-42"), "exec after completion: {}", tr.output);
        let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": sid})), &CancellationToken::new());
        assert!(tr.ok, "kill: {}", tr.output);
        wait_pid_dead(pid);
    }

    #[test]
    fn terminal_read_gap_beyond_retention() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor_dev(&tmp);
        let (sid, _tr) = term_start(&ex, serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP]}));
        let tr = ex.execute(&call("terminal_write", serde_json::json!({"session_id": sid, "data": "print('x'*400000)\n"})), &CancellationToken::new());
        assert!(tr.ok, "write: {}", tr.output);
        // Poll by cursor until the full output has drained: an early
        // read returns on the first chunk while seen keeps growing.
        let mut seen: u64 = 0;
        let mut gap = false;
        let mut last = String::new();
        for _ in 0..40 {
            let tr = ex.execute(&call("terminal_read", serde_json::json!({"session_id": sid, "since_stdout_seq": 0, "wait_ms": 2000})), &CancellationToken::new());
            assert!(tr.ok, "read: {}", tr.output);
            gap = tr.output.contains("gap_stdout=true");
            seen = parse_field(&tr.output, "stdout_bytes_seen=").expect("seen counter").trim().parse().unwrap();
            last = tr.output;
            if seen >= 400_000 {
                break;
            }
        }
        assert!(gap, "gap must be reported: {last}");
        assert!(seen >= 400_000, "seen={seen}");
        assert!(!last.contains(&"x".repeat(400_000)), "retained delta must stay bounded");
        let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": sid})), &CancellationToken::new());
        assert!(tr.ok, "kill: {}", tr.output);
    }

    #[test]
    fn terminal_reuse_fence_after_policy_change() {
        let tmp = tempfile::tempdir().unwrap();
        let mut ex = executor_dev(&tmp);
        let (sid, _tr) = term_start(&ex, serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP]}));
        ex.policy = crate::policy::default_policy();
        let tr = ex.execute(&call("terminal_write", serde_json::json!({"session_id": sid, "data": "print(1)\n"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("SESSION_POLICY_CHANGED"), "write after narrowing must fence: {}", tr.output);
        let tr = ex.execute(&call("terminal_read", serde_json::json!({"session_id": sid})), &CancellationToken::new());
        assert!(tr.ok, "read stays unfenced: {}", tr.output);
        let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": sid})), &CancellationToken::new());
        assert!(tr.ok, "kill stays unfenced: {}", tr.output);
    }

    #[test]
    fn terminal_unknown_id_and_pty_typed_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor_dev(&tmp);
        let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": "term-999"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("SESSION_NOT_FOUND"), "unknown kill: {}", tr.output);
        let tr = ex.execute(&call("terminal_read", serde_json::json!({"session_id": "term-999"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("SESSION_NOT_FOUND"), "unknown read: {}", tr.output);
        let tr = ex.execute(&call("terminal_resize", serde_json::json!({"session_id": "term-999", "cols": 80, "rows": 24})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("SESSION_NOT_FOUND"), "unknown resize: {}", tr.output);
        #[cfg(not(windows))]
        {
            let tr = ex.execute(&call("terminal_start", serde_json::json!({"argv": ["python3"], "pty": true})), &CancellationToken::new());
            assert!(!tr.ok && tr.output.contains("PTY_NOT_AVAILABLE"), "pty non-windows: {}", tr.output);
        }
        #[cfg(windows)]
        {
            let (pty_sid, pty_tr) = term_start(&ex, serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP], "pty": true}));
            assert!(pty_tr.output.contains("kind=pty"), "pty start kind: {}", pty_tr.output);
            let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": pty_sid})), &CancellationToken::new());
            assert!(tr.ok, "pty kill: {}", tr.output);
        }
        let (sid, _tr) = term_start(&ex, serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP]}));
        let tr = ex.execute(&call("terminal_resize", serde_json::json!({"session_id": sid, "cols": 80, "rows": 24})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("PTY_REQUIRED"), "resize on pipe: {}", tr.output);
        let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": sid})), &CancellationToken::new());
        assert!(tr.ok, "kill: {}", tr.output);
    }

    #[test]
    fn terminal_write_credential_refused() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        struct EnvGuard(&'static str);
        impl Drop for EnvGuard {
            fn drop(&mut self) { std::env::remove_var(self.0); }
        }
        let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("PA3TERMVAR", "termvalue456");
        let _env_guard = EnvGuard("PA3TERMVAR");
        let tmp = tempfile::tempdir().unwrap();
        let mut ex = executor_dev(&tmp);
        ex.secret_envs = vec!["PA3TERMVAR".to_string()];
        let (sid, _tr) = term_start(&ex, serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP]}));
        let tr = ex.execute(&call("terminal_write", serde_json::json!({"session_id": sid, "data": "prefix termvalue456 suffix\n"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("TERMINAL_CREDENTIAL_REFUSED"), "credential write must refuse: {}", tr.output);
        let tr = ex.execute(&call("terminal_kill", serde_json::json!({"session_id": sid})), &CancellationToken::new());
        assert!(tr.ok, "kill: {}", tr.output);
    }

    #[test]
    fn terminal_forgotten_session_reaped_on_drop() {
        let pid: u32 = {
            let tmp = tempfile::tempdir().unwrap();
            let ex = executor_dev(&tmp);
            let (sid, _tr) = term_start(&ex, serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP]}));
            let tr = ex.execute(&call("terminal_write", serde_json::json!({"session_id": sid, "data": "import os; print(os.getpid())\n"})), &CancellationToken::new());
            assert!(tr.ok, "write: {}", tr.output);
            let tr = ex.execute(&call("terminal_read", serde_json::json!({"session_id": sid, "wait_ms": 5000})), &CancellationToken::new());
            assert!(tr.ok, "read: {}", tr.output);
            parse_field(&tr.output, "stdout=").expect("pid stdout").trim().parse().expect("pid parses")
            // ex (and its sessions) drop here: Drop backstop must reap.
        };
        wait_pid_dead(pid);
    }

    #[test]
    fn terminal_start_refused_under_ask_and_smart_modes() {
        // Sessions bypass per-command approval by design; under Ask/Smart
        // command policies they are refused outright instead of silently
        // inheriting executor-path admission (Full and legacy presets
        // remain available).
        for mode in [crate::policy::CommandMode::Ask, crate::policy::CommandMode::Smart] {
            let tmp = tempfile::tempdir().unwrap();
            let mut ex = executor(&tmp);
            ex.policy = crate::policy::PolicyManifest::for_mode(mode);
            let tr = ex.execute(&call("terminal_start", serde_json::json!({"argv": ["python3", "-u"]})), &CancellationToken::new());
            assert!(!tr.ok && tr.output.contains("TERMINAL_MODE_APPROVAL_REQUIRED"), "mode {mode:?}: {}", tr.output);
        }
    }

    // ---- PA-2 Phase 4: PTY sessions (ConPTY, Windows) ----

    #[cfg(windows)]
    fn executor_shell(tmp: &tempfile::TempDir) -> ToolExecutor {
        let mut ex = executor(tmp);
        ex.policy = crate::policy::shell_policy();
        ex
    }

    // Serial-lane fixtures: the five pwsh PTY tests below spawn the
    // WindowsApps packaged-alias pwsh under Job-list creation, which
    // intermittently fails with ERROR_ACCESS_DENIED when test threads
    // spawn aliases concurrently. They require the serial lane
    // (`cargo test -- --test-threads=1`, as in the CI Windows lane);
    // do not "fix" failures here by widening concurrency or retries.
    #[cfg(windows)]
    fn require_pwsh() {
        let path = std::env::var("PATH").unwrap_or_default();
        assert!(
            crate::policy::resolve_executable("pwsh", &path).is_some(),
            "pwsh fixture required on PATH for PA-2 Phase 4 PTY tests"
        );
    }

    #[cfg(windows)]
    fn extract_read_stdout(out: &str) -> &str {
        let after = out.split_once("\nstdout=").map(|(_, rest)| rest).unwrap_or("");
        after.split_once("\nstderr=").map(|(s, _)| s).unwrap_or(after)
    }

    #[cfg(windows)]
    fn strip_ansi(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == 0x1b && i + 1 < bytes.len() {
                match bytes[i + 1] {
                    b'[' => {
                        i += 2;
                        while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                            i += 1;
                        }
                        if i < bytes.len() {
                            i += 1;
                        }
                        continue;
                    }
                    b']' => {
                        i += 2;
                        while i < bytes.len() {
                            if bytes[i] == 0x07 {
                                i += 1;
                                break;
                            }
                            if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'\\' {
                                i += 2;
                                break;
                            }
                            i += 1;
                        }
                        continue;
                    }
                    b'(' | b')' => {
                        i = (i + 3).min(bytes.len());
                        continue;
                    }
                    _ => {
                        i += 2;
                        continue;
                    }
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// ConPTY sessions are process-heavy: each fixture spawns real shells,
    /// and concurrent fixtures push each other past settlement and read
    /// bounds on loaded runners. Tests that start PTY sessions hold this
    /// lane; the assertions inside each test are unchanged.
    #[cfg(windows)]
    static PTY_LANE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[cfg(windows)]
    fn pty_lane() -> std::sync::MutexGuard<'static, ()> {
        PTY_LANE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(windows)]
    fn pty_read_until(
        ex: &ToolExecutor,
        sid: &str,
        mut cursor: u64,
        needle: &str,
        timeout: Duration,
    ) -> (String, u64) {
        let deadline = Instant::now() + timeout;
        let mut acc = String::new();
        while Instant::now() < deadline {
            let tr = ex.execute(
                &call(
                    "terminal_read",
                    serde_json::json!({
                        "session_id": sid,
                        "since_stdout_seq": cursor,
                        "wait_ms": 1500
                    }),
                ),
                &CancellationToken::new(),
            );
            assert!(tr.ok, "pty terminal_read: {}", tr.output);
            assert!(
                tr.output.contains("stderr_bytes_seen=0"),
                "PTY stderr must stay empty (0 bytes): {}",
                tr.output
            );
            let next: u64 = parse_field(&tr.output, "next_stdout_seq=")
                .expect("next_stdout_seq")
                .trim()
                .parse()
                .unwrap();
            acc.push_str(extract_read_stdout(&tr.output));
            cursor = next;
            let clean = strip_ansi(&acc);
            if clean.contains(needle) {
                return (clean, cursor);
            }
        }
        let list = ex.execute(&call("terminal_list", serde_json::json!({})), &CancellationToken::new());
        panic!(
            "timed out waiting for {:?} in PTY output; session list:\n{}\ngot:\n{}",
            needle,
            list.output,
            strip_ansi(&acc)
        );
    }

    #[cfg(windows)]
    fn parse_token_u32(text: &str, prefix: &str) -> u32 {
        text.split(prefix)
            .nth(1)
            .unwrap_or_else(|| panic!("missing {prefix} in:\n{text}"))
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse::<u32>()
            .unwrap_or_else(|e| panic!("bad u32 after {prefix}: {e} in:\n{text}"))
    }

    // Serial-lane fixture: see require_pwsh (packaged-alias spawn).
    #[cfg(windows)]
    #[test]
    fn terminal_pty_pwsh_echo_round_trip() {
        let _lane = pty_lane();
        require_pwsh();
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor_shell(&tmp);
        let (sid, start_tr) = term_start(
            &ex,
            serde_json::json!({"argv": ["pwsh", "-NoLogo", "-NoProfile"], "pty": true}),
        );
        assert!(start_tr.output.contains("kind=pty"), "{}", start_tr.output);
        assert!(start_tr.output.contains("cols=80"), "{}", start_tr.output);
        assert!(start_tr.output.contains("rows=24"), "{}", start_tr.output);

        // Wait for first prompt (implicitly proves CPR ESC[6n] responder answered).
        let (_boot, cursor) = pty_read_until(&ex, &sid, 0, "PS ", Duration::from_secs(20));

        // First command via separate tool call (computed marker cannot match echoed input).
        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid,
                    "data": "Write-Output ('VBAG_PTY_' + (21 * 2))\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write1: {}", tr.output);
        let (_out1, cursor) = pty_read_until(&ex, &sid, cursor, "VBAG_PTY_42", Duration::from_secs(15));

        // Second command via cursor continuation across separate tool calls.
        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid,
                    "data": "Write-Output ('VBAG_NEXT_' + (33 * 3))\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write2: {}", tr.output);
        let (_out2, _cursor) = pty_read_until(&ex, &sid, cursor, "VBAG_NEXT_99", Duration::from_secs(15));

        let tr = ex.execute(
            &call("terminal_kill", serde_json::json!({"session_id": sid})),
            &CancellationToken::new(),
        );
        assert!(tr.ok && tr.output.contains("settled=true"), "kill: {}", tr.output);
    }

    // Serial-lane fixture: see require_pwsh (packaged-alias spawn).
    #[cfg(windows)]
    #[test]
    fn terminal_pty_resize_updates_console_width() {
        let _lane = pty_lane();
        require_pwsh();
        let tmp = tempfile::tempdir().unwrap();
        let mut ex = executor_shell(&tmp);
        let (sid, start_tr) = term_start(
            &ex,
            serde_json::json!({
                "argv": ["pwsh", "-NoLogo", "-NoProfile"],
                "pty": true,
                "cols": 80,
                "rows": 24
            }),
        );
        assert!(start_tr.output.contains("cols=80"), "{}", start_tr.output);
        let (_boot, cursor) = pty_read_until(&ex, &sid, 0, "PS ", Duration::from_secs(20));

        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid,
                    "data": "Write-Output ('W0=' + [Console]::WindowWidth)\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write w0: {}", tr.output);
        let (_out0, cursor) = pty_read_until(&ex, &sid, cursor, "W0=80", Duration::from_secs(15));

        // Invalid bounds rejected.
        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": sid, "cols": 0, "rows": 24})),
            &CancellationToken::new(),
        );
        assert!(!tr.ok && tr.output.contains("INVALID_ARGS"), "cols=0: {}", tr.output);
        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": sid, "cols": 80, "rows": 5000})),
            &CancellationToken::new(),
        );
        assert!(!tr.ok && tr.output.contains("INVALID_ARGS"), "rows=5000: {}", tr.output);

        // Resize to 123x40.
        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": sid, "cols": 123, "rows": 40})),
            &CancellationToken::new(),
        );
        assert!(
            tr.ok && tr.output.contains("cols=123") && tr.output.contains("rows=40"),
            "resize: {}",
            tr.output
        );

        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid,
                    "data": "Write-Output ('W1=' + [Console]::WindowWidth)\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write w1: {}", tr.output);
        let (_out1, _cursor) = pty_read_until(&ex, &sid, cursor, "W1=123", Duration::from_secs(15));

        // Policy-change fence on resize.
        ex.policy = crate::policy::default_policy();
        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": sid, "cols": 90, "rows": 30})),
            &CancellationToken::new(),
        );
        assert!(
            !tr.ok && tr.output.contains("SESSION_POLICY_CHANGED"),
            "resize fence: {}",
            tr.output
        );

        let tr = ex.execute(
            &call("terminal_kill", serde_json::json!({"session_id": sid})),
            &CancellationToken::new(),
        );
        assert!(tr.ok && tr.output.contains("settled=true"), "kill: {}", tr.output);
    }

    // Serial-lane fixture: see require_pwsh (packaged-alias spawn).
    #[cfg(windows)]
    #[test]
    fn terminal_pty_grandchild_kill_and_settle() {
        let _lane = pty_lane();
        require_pwsh();
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor_shell(&tmp);
        let (sid, _tr) = term_start(
            &ex,
            serde_json::json!({"argv": ["pwsh", "-NoLogo", "-NoProfile"], "pty": true}),
        );
        let (_boot, cursor) = pty_read_until(&ex, &sid, 0, "PS ", Duration::from_secs(20));

        let cmd = "$exe=(Get-Process -Id $PID).Path; $p=Start-Process -FilePath $exe -ArgumentList '-NoLogo','-NoProfile','-Command','Start-Sleep 60' -WindowStyle Hidden -PassThru; Write-Output ('ROOT' + 'PID=' + $PID + ' GC' + 'PID=' + $p.Id + ' DONE_' + (7 * 6))\r\n";
        let tr = ex.execute(
            &call("terminal_write", serde_json::json!({"session_id": sid, "data": cmd})),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write gc: {}", tr.output);
        let (out, _cursor) = pty_read_until(&ex, &sid, cursor, "DONE_42", Duration::from_secs(20));
        let root_pid = parse_token_u32(&out, "ROOTPID=");
        let gc_pid = parse_token_u32(&out, "GCPID=");
        let root_id = crate::process::capture_process_identity(root_pid)
            .unwrap_or_else(|| panic!("root {root_pid} must be alive pre-kill"));
        let gc_id = crate::process::capture_process_identity(gc_pid)
            .unwrap_or_else(|| panic!("grandchild {gc_pid} must be alive pre-kill"));

        let tr = ex.execute(
            &call("terminal_kill", serde_json::json!({"session_id": sid})),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "kill: {}", tr.output);
        assert!(tr.output.contains("settled=true"), "must settle: {}", tr.output);
        assert!(!crate::process::is_identity_alive(gc_id), "grandchild {gc_pid} survived kill");
        assert!(!crate::process::is_identity_alive(root_id), "root {root_pid} survived kill");
    }

    // Serial-lane fixture: see require_pwsh (packaged-alias spawn).
    #[cfg(windows)]
    #[test]
    fn terminal_pty_close_all_reaps_and_settles() {
        let _lane = pty_lane();
        require_pwsh();
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor_shell(&tmp);
        let (sid, _tr) = term_start(
            &ex,
            serde_json::json!({"argv": ["pwsh", "-NoLogo", "-NoProfile"], "pty": true}),
        );
        let (_boot, cursor) = pty_read_until(&ex, &sid, 0, "PS ", Duration::from_secs(20));

        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid,
                    "data": "Write-Output ('CLOSE' + 'PID=' + $PID + ' DONE_' + (7 * 6))\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write pid: {}", tr.output);
        let (out, _cursor) = pty_read_until(&ex, &sid, cursor, "DONE_42", Duration::from_secs(15));
        let root_pid = parse_token_u32(&out, "CLOSEPID=");
        let root_id = crate::process::capture_process_identity(root_pid)
            .unwrap_or_else(|| panic!("root {root_pid} must be alive pre-close_all"));

        let reaped = ex.close_terminal_sessions();
        assert_eq!(reaped.len(), 1, "expected 1 reaped session: {reaped:?}");
        assert!(reaped[0].settled, "reaped PTY session must be settled: {reaped:?}");
        assert!(!crate::process::is_identity_alive(root_id), "root {root_pid} survived close_all");
    }

    // Serial-lane fixture: see require_pwsh (packaged-alias spawn).
    #[cfg(windows)]
    #[test]
    fn terminal_pty_exec_unsupported_and_pipe_resize_required() {
        let _lane = pty_lane();
        require_pwsh();
        let tmp = tempfile::tempdir().unwrap();
        let ex_shell = executor_shell(&tmp);
        let (pty_sid, _tr) = term_start(
            &ex_shell,
            serde_json::json!({"argv": ["pwsh", "-NoLogo", "-NoProfile"], "pty": true}),
        );
        let tr = ex_shell.execute(
            &call(
                "terminal_exec",
                serde_json::json!({"session_id": pty_sid, "command": "Write-Output hi"}),
            ),
            &CancellationToken::new(),
        );
        assert!(
            !tr.ok && tr.output.contains("SESSION_PTY_EXEC_UNSUPPORTED"),
            "exec on PTY shell must return SESSION_PTY_EXEC_UNSUPPORTED: {}",
            tr.output
        );
        let tr = ex_shell.execute(
            &call("terminal_kill", serde_json::json!({"session_id": pty_sid})),
            &CancellationToken::new(),
        );
        assert!(tr.ok && tr.output.contains("settled=true"), "kill pty shell: {}", tr.output);

        // Non-shell PTY still hits TERMINAL_NOT_SHELL first (C5 ordering).
        let ex_dev = executor_dev(&tmp);
        let (py_pty, _tr) = term_start(
            &ex_dev,
            serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP], "pty": true}),
        );
        let tr = ex_dev.execute(
            &call(
                "terminal_exec",
                serde_json::json!({"session_id": py_pty, "command": "print(1)"}),
            ),
            &CancellationToken::new(),
        );
        assert!(
            !tr.ok && tr.output.contains("TERMINAL_NOT_SHELL"),
            "exec on non-shell PTY must still hit TERMINAL_NOT_SHELL first: {}",
            tr.output
        );
        let tr = ex_dev.execute(
            &call("terminal_kill", serde_json::json!({"session_id": py_pty})),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "kill py pty: {}", tr.output);

        // Pipe session resize returns PTY_REQUIRED.
        let (pipe_sid, _tr) = term_start(
            &ex_dev,
            serde_json::json!({"argv": ["python3", "-u", "-c", PY_REPL_LOOP]}),
        );
        let tr = ex_dev.execute(
            &call("terminal_resize", serde_json::json!({"session_id": pipe_sid, "cols": 80, "rows": 24})),
            &CancellationToken::new(),
        );
        assert!(
            !tr.ok && tr.output.contains("PTY_REQUIRED"),
            "resize on pipe: {}",
            tr.output
        );
        let tr = ex_dev.execute(
            &call("terminal_kill", serde_json::json!({"session_id": pipe_sid})),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "kill pipe: {}", tr.output);
    }

    #[cfg(windows)]
    #[test]
    fn terminal_pty_powershell_conpty_e2e_lifecycle() {
        let _lane = pty_lane();
        // Exercises the full ConPTY stack against inbox Windows PowerShell
        // (`powershell.exe`, admitted by `shell_policy()` and executable inside
        // restricted sandboxes where MSIX App Execution Aliases return error 1920):
        // start -> CPR -> echo round-trip -> resize -> exec refusal -> grandchild
        // tree-kill settlement -> close_all finish-path reap.
        let path = std::env::var("PATH").unwrap_or_default();
        assert!(
            crate::policy::resolve_executable("powershell", &path).is_some(),
            "powershell.exe required on PATH"
        );
        let tmp = tempfile::tempdir().unwrap();
        let mut ex = executor_shell(&tmp);
        let (sid, start_tr) = term_start(
            &ex,
            serde_json::json!({
                "argv": ["powershell", "-NoLogo", "-NoProfile"],
                "pty": true,
                "cols": 80,
                "rows": 24
            }),
        );
        assert!(start_tr.output.contains("kind=pty"), "{}", start_tr.output);
        assert!(start_tr.output.contains("cols=80"), "{}", start_tr.output);
        assert!(start_tr.output.contains("rows=24"), "{}", start_tr.output);

        // Wait for first prompt (proves CPR responder answered ESC[6n]).
        let (_boot, cursor) = pty_read_until(&ex, &sid, 0, "PS ", Duration::from_secs(20));

        // 1. Echo round-trip across separate cursor reads.
        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid,
                    "data": "Write-Output ('VBAG_PS_' + (21 * 2))\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write1: {}", tr.output);
        let (_out1, cursor) = pty_read_until(&ex, &sid, cursor, "VBAG_PS_42", Duration::from_secs(15));

        // 2. Resize reflected in [Console]::WindowWidth and terminal_list.
        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid,
                    "data": "Write-Output ('W0' + '=' + [Console]::WindowWidth)\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write w0: {}", tr.output);
        let (_w0, cursor) = pty_read_until(&ex, &sid, cursor, "W0=80", Duration::from_secs(15));

        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": sid, "cols": 123, "rows": 40})),
            &CancellationToken::new(),
        );
        assert!(
            tr.ok && tr.output.contains("cols=123") && tr.output.contains("rows=40"),
            "resize: {}",
            tr.output
        );
        let list_tr = ex.execute(&call("terminal_list", serde_json::json!({})), &CancellationToken::new());
        assert!(
            list_tr.ok && list_tr.output.contains("kind=pty cols=123 rows=40"),
            "list after resize: {}",
            list_tr.output
        );

        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid,
                    "data": "Write-Output ('W1' + '=' + [Console]::WindowWidth)\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write w1: {}", tr.output);
        let (_w1, cursor) = pty_read_until(&ex, &sid, cursor, "W1=123", Duration::from_secs(15));

        // 3. terminal_exec on PTY shell returns SESSION_PTY_EXEC_UNSUPPORTED.
        let tr = ex.execute(
            &call(
                "terminal_exec",
                serde_json::json!({"session_id": sid, "command": "Write-Output hi"}),
            ),
            &CancellationToken::new(),
        );
        assert!(
            !tr.ok && tr.output.contains("SESSION_PTY_EXEC_UNSUPPORTED"),
            "exec on PTY: {}",
            tr.output
        );

        // 4. Grandchild spawn + tree-kill settlement.
        let cmd = "$exe=(Get-Process -Id $PID).Path; $p=Start-Process -FilePath $exe -ArgumentList '-NoLogo','-NoProfile','-Command','Start-Sleep 60' -WindowStyle Hidden -PassThru; Write-Output ('ROOT' + 'PID=' + $PID + ' GC' + 'PID=' + $p.Id + ' DONE_' + (7 * 6))\r\n";
        let tr = ex.execute(
            &call("terminal_write", serde_json::json!({"session_id": sid, "data": cmd})),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write gc: {}", tr.output);
        let (out, _cursor) = pty_read_until(&ex, &sid, cursor, "DONE_42", Duration::from_secs(20));
        let root_pid = parse_token_u32(&out, "ROOTPID=");
        let gc_pid = parse_token_u32(&out, "GCPID=");
        let root_id = crate::process::capture_process_identity(root_pid)
            .unwrap_or_else(|| panic!("root {root_pid} alive pre-kill"));
        let gc_id = crate::process::capture_process_identity(gc_pid)
            .unwrap_or_else(|| panic!("gc {gc_pid} alive pre-kill"));

        // Policy-change fence on resize before kill.
        let saved_policy = ex.policy.clone();
        ex.policy = crate::policy::default_policy();
        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": sid, "cols": 90, "rows": 30})),
            &CancellationToken::new(),
        );
        assert!(!tr.ok && tr.output.contains("SESSION_POLICY_CHANGED"), "fence: {}", tr.output);
        ex.policy = saved_policy;

        let tr = ex.execute(
            &call("terminal_kill", serde_json::json!({"session_id": sid})),
            &CancellationToken::new(),
        );
        assert!(tr.ok && tr.output.contains("settled=true"), "kill: {}", tr.output);
        assert!(!crate::process::is_identity_alive(gc_id), "gc {gc_pid} survived kill");
        assert!(!crate::process::is_identity_alive(root_id), "root {root_pid} survived kill");

        // 5. Pipe session resize returns PTY_REQUIRED.
        let (pipe_sid, pipe_tr) = term_start(
            &ex,
            serde_json::json!({"argv": ["powershell", "-NoLogo", "-NoProfile", "-Command", "Start-Sleep 30"]}),
        );
        assert!(!pipe_tr.output.contains("kind=pty"), "pipe output unchanged: {}", pipe_tr.output);
        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": pipe_sid, "cols": 80, "rows": 24})),
            &CancellationToken::new(),
        );
        assert!(!tr.ok && tr.output.contains("PTY_REQUIRED"), "pipe resize: {}", tr.output);
        let tr = ex.execute(
            &call("terminal_kill", serde_json::json!({"session_id": pipe_sid})),
            &CancellationToken::new(),
        );
        assert!(tr.ok && tr.output.contains("settled=true"), "pipe kill: {}", tr.output);

        // 6. Finish-path close_all reaps and settles a live PTY session.
        let (sid2, _tr) = term_start(
            &ex,
            serde_json::json!({"argv": ["powershell", "-NoLogo", "-NoProfile"], "pty": true}),
        );
        let (_boot2, cursor2) = pty_read_until(&ex, &sid2, 0, "PS ", Duration::from_secs(20));
        let tr = ex.execute(
            &call(
                "terminal_write",
                serde_json::json!({
                    "session_id": sid2,
                    "data": "Write-Output ('CLOSE' + 'PID=' + $PID + ' DONE_' + (7 * 6))\r\n"
                }),
            ),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "write close pid: {}", tr.output);
        let (out2, _cursor2) = pty_read_until(&ex, &sid2, cursor2, "DONE_42", Duration::from_secs(15));
        let pid2 = parse_token_u32(&out2, "CLOSEPID=");
        let id2 = crate::process::capture_process_identity(pid2)
            .unwrap_or_else(|| panic!("root2 {pid2} alive pre-close_all"));

        let reaped = ex.close_terminal_sessions();
        assert_eq!(reaped.len(), 3, "expected all 3 sessions reaped: {reaped:?}");
        assert!(reaped.iter().all(|r| r.settled), "all reaped sessions must be settled: {reaped:?}");
        assert!(!crate::process::is_identity_alive(id2), "root2 {pid2} survived close_all");
    }

    #[cfg(windows)]
    #[test]
    fn ptyfix_concurrent_pty_spawns_and_grandchild_settle() {
        let _lane = pty_lane();
        // Exercises concurrent native System32 `powershell.exe` PTY spawns and
        // grandchild kill/settlement across 6 parallel threads in one process.
        // Does not exercise WindowsApps packaged-alias (`pwsh`) contention; the
        // five `pwsh` tests remain serial-lane fixtures (see `require_pwsh`).
        let handles: Vec<_> = (0..6)
            .map(|idx| {
                std::thread::spawn(move || {
                    let tmp = tempfile::tempdir().unwrap();
                    let ex = executor_shell(&tmp);
                    let (sid, _tr) = term_start(
                        &ex,
                        serde_json::json!({"argv": ["powershell", "-NoLogo", "-NoProfile"], "pty": true}),
                    );
                    let (_boot, cursor) = pty_read_until(&ex, &sid, 0, "PS ", Duration::from_secs(30));
                    let cmd = "$exe=(Get-Process -Id $PID).Path; $p=Start-Process -FilePath $exe -ArgumentList '-NoLogo','-NoProfile','-Command','Start-Sleep 60' -WindowStyle Hidden -PassThru; Write-Output ('ROOT' + 'PID=' + $PID + ' GC' + 'PID=' + $p.Id + ' DONE_' + (7 * 6))\r\n";
                    let tr = ex.execute(
                        &call("terminal_write", serde_json::json!({"session_id": sid, "data": cmd})),
                        &CancellationToken::new(),
                    );
                    assert!(tr.ok, "thread {idx} write: {}", tr.output);
                    let (out, _cursor) = pty_read_until(&ex, &sid, cursor, "DONE_42", Duration::from_secs(30));
                    let root_pid = parse_token_u32(&out, "ROOTPID=");
                    let gc_pid = parse_token_u32(&out, "GCPID=");
                    let root_id = crate::process::capture_process_identity(root_pid)
                        .unwrap_or_else(|| panic!("thread {idx} root {root_pid} alive pre-kill"));
                    let gc_id = crate::process::capture_process_identity(gc_pid)
                        .unwrap_or_else(|| panic!("thread {idx} gc {gc_pid} alive pre-kill"));
                    let tr = ex.execute(
                        &call("terminal_kill", serde_json::json!({"session_id": sid})),
                        &CancellationToken::new(),
                    );
                    assert!(tr.ok && tr.output.contains("settled=true"), "thread {idx} kill: {}", tr.output);
                    assert!(!crate::process::is_identity_alive(gc_id), "thread {idx} gc {gc_pid} survived kill");
                    assert!(!crate::process::is_identity_alive(root_id), "thread {idx} root {root_pid} survived kill");
                })
            })
            .collect();
        for h in handles {
            h.join().expect("concurrent PTY worker panicked");
        }
    }

    #[cfg(windows)]
    #[test]
    fn terminal_pty_validation_and_natural_exit() {
        let _lane = pty_lane();
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor_shell(&tmp);

        // Start arg validation (cols/rows 1..=4096, pty bool).
        let tr = ex.execute(
            &call("terminal_start", serde_json::json!({"argv": ["powershell"], "pty": true, "cols": 0})),
            &CancellationToken::new(),
        );
        assert!(!tr.ok && tr.output.contains("INVALID_ARGS"), "cols=0: {}", tr.output);
        let tr = ex.execute(
            &call("terminal_start", serde_json::json!({"argv": ["powershell"], "pty": true, "rows": 4097})),
            &CancellationToken::new(),
        );
        assert!(!tr.ok && tr.output.contains("INVALID_ARGS"), "rows=4097: {}", tr.output);
        let tr = ex.execute(
            &call("terminal_start", serde_json::json!({"argv": ["powershell"], "pty": "true"})),
            &CancellationToken::new(),
        );
        assert!(!tr.ok && tr.output.contains("INVALID_ARGS"), "pty str: {}", tr.output);

        // Unknown session resize -> SESSION_NOT_FOUND.
        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": "term-999", "cols": 80, "rows": 24})),
            &CancellationToken::new(),
        );
        assert!(!tr.ok && tr.output.contains("SESSION_NOT_FOUND"), "unknown resize: {}", tr.output);

        // Natural exit of a PTY session, followed by settled kill, idempotent kill, and resize refusal.
        let (sid, _tr) = term_start(
            &ex,
            serde_json::json!({
                "argv": ["powershell", "-NoLogo", "-NoProfile", "-Command", "Write-Output 'BYE_PTY'; exit 0"],
                "pty": true
            }),
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut exited = false;
        let mut last = String::new();
        while Instant::now() < deadline {
            let tr = ex.execute(
                &call("terminal_read", serde_json::json!({"session_id": sid, "wait_ms": 500})),
                &CancellationToken::new(),
            );
            assert!(tr.ok, "read natural exit: {}", tr.output);
            if tr.output.contains("state=exited") && tr.output.contains("exit_code=0") {
                exited = true;
                break;
            }
            last = tr.output;
        }
        assert!(exited, "PTY session did not record natural exit 0; last read:\n{last}");

        let tr = ex.execute(
            &call("terminal_kill", serde_json::json!({"session_id": sid})),
            &CancellationToken::new(),
        );
        assert!(
            tr.ok && tr.output.contains("state=exited") && tr.output.contains("settled=true"),
            "kill after natural exit must settle: {}",
            tr.output
        );
        let tr = ex.execute(
            &call("terminal_kill", serde_json::json!({"session_id": sid})),
            &CancellationToken::new(),
        );
        assert!(tr.ok && tr.output.contains("settled=true"), "second kill idempotent: {}", tr.output);

        let tr = ex.execute(
            &call("terminal_resize", serde_json::json!({"session_id": sid, "cols": 100, "rows": 30})),
            &CancellationToken::new(),
        );
        assert!(
            !tr.ok && tr.output.contains("SESSION_NOT_RUNNING"),
            "resize after exit: {}",
            tr.output
        );
    }

    #[test]
    fn run_command_cwd_escape_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute(&call("run_command", serde_json::json!({"argv": ["cargo", "test"], "cwd": "../outside"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("ESCAPE"), "{}", tr.output);
    }
    #[test]
    fn run_command_stdin_over_cap_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let big = "x".repeat(70_000);
        let tr = ex.execute(&call("run_command", serde_json::json!({"argv": ["cargo", "test"], "stdin": big})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("stdin"), "{}", tr.output);
    }
    #[test]
    fn run_command_subdir_cwd_resolves() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("sub")).unwrap();
        let c = call("run_command", serde_json::json!({"argv": ["cargo", "test"], "cwd": "sub"}));
        let cwd = ToolExecutor::command_cwd_arg(&c, tmp.path()).unwrap();
        assert!(cwd.ends_with("sub"), "{cwd:?}");
    }
    #[test]
    fn run_argv_with_stdin_echoes_python() {
        let tmp = tempfile::tempdir().unwrap();
        let env: Vec<(String, String)> = vec![("PATH".into(), std::env::var("PATH").unwrap_or_default())];
        let out = crate::process::run_argv_with_stdin(
            &[
                "python3".to_string(),
                "-c".to_string(),
                "import sys; print(sys.stdin.read())".to_string(),
            ],
            tmp.path(),
            &env,
            std::time::Duration::from_secs(30),
            &CancellationToken::new(),
            64 * 1024,
            b"hello-stdin",
        );
        assert_eq!(out.outcome, crate::process::ExecutionOutcome::Normal, "{}", out.stderr);
        assert!(out.stdout.contains("hello-stdin"), "{}", out.stdout);
    }
    #[test]
    fn run_command_respects_tiny_remaining() {
        let tmp = tempfile::tempdir().unwrap();
        let ex = executor(&tmp);
        let tr = ex.execute_with_remaining(&call("run_command", serde_json::json!({"argv": ["cargo", "test"]})), &CancellationToken::new(), Some(2.0));
        assert!(!tr.ok && tr.output.contains("insufficient wall time"), "{}", tr.output);
    }
    #[test]
    fn glob_match_patterns() {
        assert!(glob_match("src/lib.rs", "*.rs"));
        assert!(glob_match("src/sub/a.rs", "**/*.rs"));
        assert!(glob_match("src/lib.rs", "src/*.rs"));
        assert!(!glob_match("src/a.txt", "**/*.rs"));
        assert!(glob_match("a/b/c.txt", "a/**/c.txt"));
    }
    #[test]
    fn schemas_include_exploration_and_workspace_example() {
        let schemas = tool_schemas();
        let find = |n: &str| schemas.iter().find(|s| s["function"]["name"] == n).expect(n).clone();
        let run = find("run_command");
        let rd = run["function"]["description"].as_str().unwrap_or("");
        assert!(rd.contains("--workspace") && rd.contains("git_status") && rd.contains("JSON array"), "{}", rd);
        assert!(find("list_files")["function"]["description"].as_str().unwrap_or("").contains(".git"));
        assert!(find("search_files")["function"]["description"].as_str().unwrap_or("").contains("TooFewValues"));
    }
    #[test]
    fn policy_workspace_and_exe_suffix() {
        use crate::policy::{default_policy, PolicyDecision};
        let p = default_policy();
        // Workspace/package forms admitted.
        assert!(matches!(p.check(&["cargo".into(), "test".into(), "--workspace".into()]), PolicyDecision::Admitted(_)));
        assert!(matches!(p.check(&["cargo".into(), "test".into(), "-p".into(), "clap_builder".into(), "--".into(), "f".into()]), PolicyDecision::Admitted(_)));
        assert!(matches!(p.check(&["cargo".into(), "clippy".into(), "--".into(), "-D".into(), "warnings".into()]), PolicyDecision::Admitted(_)));
        // Windows suffix stripped.
        assert!(matches!(p.check(&["cargo.exe".into(), "test".into()]), PolicyDecision::Admitted(_)));
        // grep / cargo run still denied.
        assert!(matches!(p.check(&["grep".into(), "-rn".into(), "x".into()]), PolicyDecision::Denied(_)));
        assert!(matches!(p.check(&["cargo".into(), "run".into()]), PolicyDecision::Denied(_)));
        // New cap: 64KB, 180s via timeout_clamped.
        let ac = match p.check(&["cargo".into(), "test".into()]) { PolicyDecision::Admitted(a) => a, _ => panic!("admitted") };
        assert_eq!(ac.max_bytes(), 64 * 1024);
        assert_eq!(ac.timeout_clamped(None).as_millis(), 180_000);
        assert_eq!(ac.timeout_clamped(Some(10.0)).as_millis(), 10_000);
        assert_eq!(ac.timeout_clamped(Some(999.0)).as_millis(), 180_000);
    }
    #[test]
    fn policy_path_bypass_denied_bare_name_admitted() {
        use crate::policy::{default_policy, PolicyDecision};
        let p = default_policy();
        // Bare names admitted (legitimate Cargo workflows).
        assert!(matches!(p.check(&["cargo".into(), "test".into()]), PolicyDecision::Admitted(_)));
        assert!(matches!(p.check(&["cargo.exe".into(), "test".into()]), PolicyDecision::Admitted(_)));
        // Explicit attacker paths with an allowed basename denied.
        assert!(matches!(p.check(&["/untrusted/cargo".into(), "test".into()]), PolicyDecision::Denied(_)));
        assert!(matches!(p.check(&["C:\\untrusted\\cargo.exe".into(), "test".into()]), PolicyDecision::Denied(_)));
        assert!(matches!(p.check(&["./cargo".into(), "test".into()]), PolicyDecision::Denied(_)));
        assert!(matches!(p.check(&["../cargo".into(), "test".into()]), PolicyDecision::Denied(_)));
        assert!(matches!(p.check(&["subdir\\cargo".into(), "test".into()]), PolicyDecision::Denied(_)));
    }
    #[test]
    fn symlink_escape_rejected_read_and_write() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), "SECRET\n").unwrap();
        let ex = executor(&tmp);
        // Final-component symlink to an outside file.
        #[cfg(unix)]
        let link_ok = std::os::unix::fs::symlink(outside.path().join("secret.txt"), tmp.path().join("src/link.rs")).is_ok();
        #[cfg(windows)]
        let link_ok = std::os::windows::fs::symlink_file(outside.path().join("secret.txt"), tmp.path().join("src/link.rs")).is_ok();
        #[cfg(not(any(unix, windows)))]
        let link_ok = false;
        if !link_ok {
            // Cannot create symlinks in this environment (privileges); skip.
            return;
        }
        let tr = ex.execute(&call("read_file", serde_json::json!({"path": "src/link.rs"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("ESCAPE"), "read escape: {}", tr.output);
        // Missing-intermediate write through a symlinked directory.
        #[cfg(unix)]
        let dir_ok = std::os::unix::fs::symlink(outside.path(), tmp.path().join("src/linkdir")).is_ok();
        #[cfg(windows)]
        let dir_ok = std::os::windows::fs::symlink_dir(outside.path(), tmp.path().join("src/linkdir")).is_ok();
        #[cfg(not(any(unix, windows)))]
        let dir_ok = false;
        if !dir_ok {
            return;
        }
        let tr2 = ex.execute(&call("write_file", serde_json::json!({"path": "src/linkdir/new/file.txt", "content": "evil"})), &CancellationToken::new());
        assert!(!tr2.ok && (tr2.output.contains("ESCAPE") || tr2.output.contains("OUT_OF_SCOPE")), "write escape: {}", tr2.output);
        assert!(!outside.path().join("new/file.txt").exists(), "outside tree untouched");
    }
    #[test]
    fn symlink_scope_bypass_rejected() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::create_dir_all(tmp.path().join("other")).unwrap();
        std::fs::write(tmp.path().join("other/keep.txt"), "KEEP\n").unwrap();
        let ex = ToolExecutor::new(
            tmp.path().to_path_buf(),
            vec!["src".into()],
            default_policy(),
            tmp.path().join("idx.tmp"),
        );
        #[cfg(unix)]
        let link_ok = std::os::unix::fs::symlink(tmp.path().join("other"), tmp.path().join("src/l")).is_ok();
        #[cfg(windows)]
        let link_ok = std::os::windows::fs::symlink_dir(tmp.path().join("other"), tmp.path().join("src/l")).is_ok();
        #[cfg(not(any(unix, windows)))]
        let link_ok = false;
        if !link_ok {
            return;
        }
        let tr = ex.execute(&call("write_file", serde_json::json!({"path": "src/l/new.txt", "content": "evil"})), &CancellationToken::new());
        assert!(!tr.ok && tr.output.contains("OUT_OF_SCOPE"), "scope bypass: {}", tr.output);
        assert!(!tmp.path().join("other/new.txt").exists(), "out-of-scope dir untouched");
    }

    #[test]
    fn p0_2_read_file_default_window_is_coarse_not_200_lines() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        let body: String = (1..=600).map(|i| format!("fn f_{i}() {{}}\n")).collect();
        std::fs::write(tmp.path().join("src/big.rs"), &body).unwrap();
        let ex = ToolExecutor::new(
            tmp.path().to_path_buf(),
            vec!["src".into()],
            default_policy(),
            tmp.path().join("idx.tmp"),
        );
        let tr = ex.execute(
            &call("read_file", serde_json::json!({"path": "src/big.rs"})),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "read_file must succeed: {}", tr.output);
        assert!(
            tr.coverage_complete && tr.read_window == Some((1, 600, 600)),
            "600-line file under 16 KiB must be covered in one default read, got coverage_complete={} window={:?}",
            tr.coverage_complete,
            tr.read_window
        );
    }

    #[test]
    fn p0_2_read_files_batched_dispatch_and_schema() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("src/a.rs"), "pub fn alpha() {}\n").unwrap();
        std::fs::write(tmp.path().join("src/b.rs"), "pub fn beta() {}\n").unwrap();
        let ex = ToolExecutor::new(
            tmp.path().to_path_buf(),
            vec!["src".into()],
            default_policy(),
            tmp.path().join("idx.tmp"),
        );
        let tr = ex.execute(
            &call("read_files", serde_json::json!({"paths": ["src/a.rs", "src/b.rs"]})),
            &CancellationToken::new(),
        );
        assert!(tr.ok, "read_files must execute cleanly, got: {}", tr.output);
        assert!(
            tr.output.contains("src/a.rs")
                && tr.output.contains("src/b.rs")
                && tr.output.contains("alpha")
                && tr.output.contains("beta"),
            "read_files must return both files: {}",
            tr.output
        );
        let schemas = tool_schemas();
        assert!(
            schemas.iter().any(|s| s["function"]["name"] == "read_files"),
            "tool_schemas must advertise read_files"
        );
    }

    #[test]
    fn p0_2_adversarial_huge_file_offset_past_eof_non_utf8_and_batch_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(outside.path().join("secret.txt"), "top secret\n").unwrap();

        // 1. Huge single file (> 64 KiB, 3000 lines): read_file clips at MAX_READ_FILE_OUTPUT_BYTES
        //    (64 KiB), and oversized limit clamps to MAX_READ_LINE_LIMIT (2000).
        let huge: String = (1..=3000)
            .map(|i| format!("let line_{i:04} = \"{}\";\n", "a".repeat(40)))
            .collect();
        std::fs::write(tmp.path().join("src/huge.rs"), &huge).unwrap();
        std::fs::write(tmp.path().join("src/huge2.rs"), &huge).unwrap();
        std::fs::write(tmp.path().join("src/huge3.rs"), &huge).unwrap();
        std::fs::write(tmp.path().join("src/short.rs"), "line1\nline2\nline3\n").unwrap();
        std::fs::write(tmp.path().join("src/bin.dat"), [0xffu8, 0xfe, 0x00, 0x80]).unwrap();

        let ex = ToolExecutor::new(
            tmp.path().to_path_buf(),
            vec!["src".into()],
            default_policy(),
            tmp.path().join("idx.tmp"),
        );
        let cancel = CancellationToken::new();

        let tr_huge = ex.execute(
            &call("read_file", serde_json::json!({"path": "src/huge.rs", "limit": 999_999})),
            &cancel,
        );
        assert!(tr_huge.ok);
        assert!(tr_huge.truncated, "huge file must clip at MAX_READ_FILE_OUTPUT_BYTES");
        assert!(
            tr_huge.output.len() > MAX_TOOL_OUTPUT_BYTES && tr_huge.output.len() <= MAX_READ_FILE_OUTPUT_BYTES + 64,
            "read_file must clip at 64 KiB (not 16 KiB), got {} bytes",
            tr_huge.output.len()
        );
        assert!(!tr_huge.coverage_complete, "clipped read cannot claim complete coverage");
        assert_eq!(
            tr_huge.read_window,
            Some((1, crate::review::MAX_READ_LINE_LIMIT, 3000)),
            "limit must clamp to MAX_READ_LINE_LIMIT"
        );

        // 2. Offset past EOF on nonempty file: empty interval, not full coverage.
        let tr_eof = ex.execute(
            &call("read_file", serde_json::json!({"path": "src/short.rs", "offset": 50})),
            &cancel,
        );
        assert!(tr_eof.ok);
        assert!(tr_eof.output.is_empty(), "offset past EOF must return empty content");
        assert!(!tr_eof.coverage_complete, "offset past EOF must not claim coverage_complete");
        assert_eq!(tr_eof.read_window, Some((50, 3, 3)));

        let tr_batch_eof = ex.execute(
            &call("read_files", serde_json::json!({"paths": ["src/short.rs"], "offset": 50})),
            &cancel,
        );
        assert!(tr_batch_eof.ok);
        assert!(tr_batch_eof.output.contains("empty range of 3 lines"), "{}", tr_batch_eof.output);

        // 3. Non-UTF8 file fails closed on both read_file and read_files.
        let tr_bin = ex.execute(
            &call("read_file", serde_json::json!({"path": "src/bin.dat"})),
            &cancel,
        );
        assert!(!tr_bin.ok, "non-UTF8 read_file must fail closed");
        let tr_batch_bin = ex.execute(
            &call("read_files", serde_json::json!({"paths": ["src/short.rs", "src/bin.dat"]})),
            &cancel,
        );
        assert!(!tr_batch_bin.ok, "non-UTF8 read_files must fail closed");

        // 4. Shared offset/limit, combined 128 KiB byte clipping, escape rejection, and batch cap.
        let tr_window = ex.execute(
            &call("read_files", serde_json::json!({"paths": ["src/short.rs", "src/huge.rs"], "offset": 2, "limit": 2})),
            &cancel,
        );
        assert!(tr_window.ok, "{}", tr_window.output);
        assert!(tr_window.output.contains("2|line2") && !tr_window.output.contains("1|line1"));
        assert!(tr_window.output.contains("2|let line_0002") && !tr_window.output.contains("4|let line_0004"));

        let tr_batch_clip = ex.execute(
            &call("read_files", serde_json::json!({"paths": ["src/huge.rs", "src/huge2.rs", "src/huge3.rs"]})),
            &cancel,
        );
        assert!(tr_batch_clip.ok && tr_batch_clip.truncated);
        assert!(
            tr_batch_clip.output.len() > MAX_READ_FILE_OUTPUT_BYTES
                && tr_batch_clip.output.len() <= MAX_READ_FILES_OUTPUT_BYTES + 64,
            "read_files must clip at 128 KiB, got {} bytes",
            tr_batch_clip.output.len()
        );

        let tr_escape = ex.execute(
            &call("read_files", serde_json::json!({"paths": ["src/short.rs", "../secret.txt"]})),
            &cancel,
        );
        assert!(!tr_escape.ok && tr_escape.output.contains("ESCAPE"), "{}", tr_escape.output);

        let tr_empty = ex.execute(&call("read_files", serde_json::json!({"paths": []})), &cancel);
        assert!(!tr_empty.ok);

        let too_many: Vec<String> = (0..=MAX_READ_FILES_BATCH).map(|_| "src/short.rs".into()).collect();
        let tr_many = ex.execute(&call("read_files", serde_json::json!({"paths": too_many})), &cancel);
        assert!(!tr_many.ok);

        // 5. Schema documents coarse default & max, 64 KiB / 128 KiB caps, and steers away from micro-paging.
        let schemas = tool_schemas();
        let rf = schemas.iter().find(|s| s["function"]["name"] == "read_file").unwrap();
        let desc = rf["function"]["description"].as_str().unwrap();
        assert!(
            desc.contains("1000") && desc.contains("2000") && desc.contains("64 KiB") && desc.contains("read_files"),
            "read_file schema must document coarse default/max, 64 KiB cap, and read_files: {desc}"
        );
        let rfs = schemas.iter().find(|s| s["function"]["name"] == "read_files").unwrap();
        let rfs_desc = rfs["function"]["description"].as_str().unwrap();
        assert!(
            rfs_desc.contains("128 KiB"),
            "read_files schema must document 128 KiB combined cap: {rfs_desc}"
        );
    }

    #[test]
    fn p0_2_per_tool_read_output_caps_and_16k_review_preservation() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();

        // ~1000-line file with ~55-char lines (~60 KB rendered with `N|` prefixes, < 64 KiB):
        // must be returned in full by read_file without truncation.
        let thousand: String = (1..=1000)
            .map(|i| format!("let entry_{i:04} = \"{}\"; // ok\n", "x".repeat(30)))
            .collect();
        assert!(
            thousand.len() > 50 * 1024 && thousand.len() < MAX_READ_FILE_OUTPUT_BYTES,
            "fixture size sanity: {} bytes",
            thousand.len()
        );
        std::fs::write(tmp.path().join("src/thousand.rs"), &thousand).unwrap();

        // Three ~30 KB files (~90 KB total: > 16 KiB, > 64 KiB, < 128 KiB):
        // read_files must return all three unclipped.
        let part: String = (1..=500)
            .map(|i| format!("let part_{i:04} = \"{}\";\n", "y".repeat(38)))
            .collect();
        std::fs::write(tmp.path().join("src/p1.rs"), &part).unwrap();
        std::fs::write(tmp.path().join("src/p2.rs"), &part).unwrap();
        std::fs::write(tmp.path().join("src/p3.rs"), &part).unwrap();

        let ex = ToolExecutor::new(
            tmp.path().to_path_buf(),
            vec!["src".into()],
            default_policy(),
            tmp.path().join("idx.tmp"),
        );
        let cancel = CancellationToken::new();

        // 1. read_file returns the full ~60 KB 1000-line file unclipped.
        let tr_full = ex.execute(
            &call("read_file", serde_json::json!({"path": "src/thousand.rs"})),
            &cancel,
        );
        assert!(tr_full.ok, "read_file failed: {}", tr_full.output);
        assert!(
            !tr_full.truncated && tr_full.coverage_complete,
            "~60 KB 1000-line file must not be clipped by read_file (len={})",
            tr_full.output.len()
        );
        assert_eq!(tr_full.read_window, Some((1, 1000, 1000)));
        assert!(tr_full.output.contains("1|let entry_0001") && tr_full.output.contains("1000|let entry_1000"));

        // 2. read_files returns ~90 KB across 3 files unclipped (neither 16 KiB nor 64 KiB clips it).
        let tr_batch = ex.execute(
            &call("read_files", serde_json::json!({"paths": ["src/p1.rs", "src/p2.rs", "src/p3.rs"]})),
            &cancel,
        );
        assert!(tr_batch.ok, "read_files failed: {}", tr_batch.output);
        assert!(
            !tr_batch.truncated,
            "~90 KB batch must fit unclipped under 128 KiB cap (len={})",
            tr_batch.output.len()
        );
        assert!(tr_batch.output.len() > MAX_READ_FILE_OUTPUT_BYTES);
        assert!(
            tr_batch.output.contains("=== src/p1.rs")
                && tr_batch.output.contains("=== src/p2.rs")
                && tr_batch.output.contains("=== src/p3.rs")
                && tr_batch.output.contains("500|let part_0500")
        );

        // 3. Review/planning/default clip paths MUST still clip strictly at 16 KiB (MAX_TOOL_OUTPUT_BYTES).
        assert_eq!(MAX_TOOL_OUTPUT_BYTES, 16 * 1024);
        let (review_out, review_trunc, review_complete, _) =
            crate::review::render_read(&thousand, &call("read_file", serde_json::json!({"path": "src/thousand.rs"})))
                .unwrap();
        assert!(review_trunc && !review_complete, "review::render_read must preserve 16 KiB cap");
        assert!(review_out.len() <= MAX_TOOL_OUTPUT_BYTES + 32);

        let plan_tr = ex.inspect_for_planning(
            &call("read_file", serde_json::json!({"path": "src/thousand.rs"})),
            &cancel,
        );
        assert!(plan_tr.ok && plan_tr.truncated, "inspect_for_planning must preserve 16 KiB cap");
        assert!(plan_tr.output.len() <= MAX_TOOL_OUTPUT_BYTES + 32);

        let (clipped, was_clipped) = clip(&thousand);
        assert!(was_clipped && clipped.len() <= MAX_TOOL_OUTPUT_BYTES + 32, "global clip() must remain 16 KiB");
    }
}
