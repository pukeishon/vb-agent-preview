//! Host-owned review observations from immutable Git objects.
//!
//! Identity is supplied by NUL-exact tree/delta channels, never inferred
//! from human-readable patch headers. Rendering and coverage use the same
//! frozen objects. Plugins/transcripts cannot manufacture this metadata.
use crate::{
    git,
    tools::{ToolExecutor, ToolResult},
    types::{ToolCall, MAX_TOOL_OUTPUT_BYTES},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    time::Instant,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct EntryVersion {
    pub mode: String,
    pub oid: String,
}
/// None is a witnessed deletion, not an unknown lookup or a sentinel oid.
pub(crate) type Version = Option<EntryVersion>;
pub(crate) type Versions = HashMap<String, EntryVersion>;

pub(crate) fn versions(entries: &[(String, String, String)]) -> Versions {
    entries
        .iter()
        .map(|(p, m, o)| {
            (
                p.clone(),
                EntryVersion {
                    mode: m.clone(),
                    oid: o.clone(),
                },
            )
        })
        .collect()
}

pub(crate) struct Observation {
    pub result: ToolResult,
    pub covered: HashMap<String, Version>,
}

pub(crate) fn observe(
    ex: &ToolExecutor,
    call: &ToolCall,
    base: &str,
    tree: &str,
    current: &Versions,
    tracked: &HashSet<String>,
) -> Result<Observation, String> {
    let start = Instant::now();
    let mut covered = HashMap::new();
    let (output, truncated, coverage_complete, read_window) = match call.name.as_str() {
        "read_file" => {
            let raw = call
                .args
                .get("path")
                .and_then(|v| v.as_str())
                .ok_or("missing path")?;
            // Retain lexical and canonical containment checks even though blob
            // reads cannot follow a worktree symlink outside the repository.
            ex.resolve(raw)?;
            let path = crate::runtime::tool_path_arg(call).ok_or("invalid read path")?;
            let path = canonical_case(&path, current)?;
            let version = current
                .get(&path)
                .ok_or("read path absent from frozen snapshot")?;
            // A symlink's blob is its link text, not its referent. Do not
            // silently use referent bytes to acknowledge the link's version.
            if version.mode != "100644" && version.mode != "100755" {
                return Err(
                    "read_file review requires a regular file; inspect the link/gitlink diff"
                        .into(),
                );
            }
            let text = git::git_run_z(&ex.worktree, &["cat-file", "blob", &version.oid], None)?;
            let (body, body_truncated, complete, window) = render_read(&text, call)?;
            // The delivered witness names the exact object AND mode; a
            // content-only read cannot silently acknowledge a chmod.
            let header = format!(
                "[review path={} mode={} blob={} tree={}]\n",
                serde_json::to_string(&path).map_err(|e| e.to_string())?,
                version.mode,
                version.oid,
                tree
            );
            let (output, header_truncated) = crate::tools::clip(&format!("{header}{body}"));
            let truncated = body_truncated || header_truncated;
            if !truncated {
                covered.insert(path, Some(version.clone()));
            }
            (output, truncated, complete && !truncated, Some(window))
        }
        "git_diff" => {
            let mut output = String::new();
            let base_names: HashSet<_> = git::ls_tree_names(&ex.worktree, base)
                .ok_or("review base tree unreadable")?
                .into_iter()
                .collect();
            for path in git::changed_paths(&ex.worktree, base, tree)? {
                // Preserve pinned Git-diff visibility: new untracked files
                // require reads, and empty-delta promotions expose no bytes.
                if !base_names.contains(&path) && !tracked.contains(&path) {
                    continue;
                }
                let patch = git::git_run_z(
                    &ex.worktree,
                    &[
                        "diff",
                        "--patch",
                        "--no-ext-diff",
                        "--no-textconv",
                        "--no-color",
                        "--no-renames",
                        "--no-relative",
                        "--full-index",
                        "--unified=3",
                        "--src-prefix=a/",
                        "--dst-prefix=b/",
                        "--ignore-submodules=none",
                        base,
                        tree,
                        "--",
                        &format!(":(literal){path}"),
                    ],
                    None,
                )?;
                // This is ONE known exact path's patch, not parsed identity.
                // Summary-only binary/mode changes and empty deltas prove no
                // content coverage. Deleted endpoints are explicitly absent.
                if patch.lines().any(|l| l.starts_with("@@ ")) {
                    let version = current.get(&path).cloned();
                    covered.insert(path, version);
                }
                output.push_str(&patch);
                if output.len() > MAX_TOOL_OUTPUT_BYTES {
                    break;
                }
            }
            let (output, truncated) = crate::tools::clip(&output);
            if truncated {
                covered.clear();
            }
            (output, truncated, !truncated, None)
        }
        _ => return Err("not a review observation".into()),
    };
    Ok(Observation {
        result: ToolResult {
            ok: true,
            output,
            truncated,
            coverage_complete,
            command_status: None,
            read_window,
            tool_wall_seconds: start.elapsed().as_secs_f64(),
            policy: "ADMITTED".into(),
        },
        covered,
    })
}

fn canonical_case(path: &str, versions: &Versions) -> Result<String, String> {
    if versions.contains_key(path) {
        return Ok(path.into());
    }
    #[cfg(windows)]
    {
        let mut matches = versions.keys().filter(|p| p.eq_ignore_ascii_case(path));
        if let Some(found) = matches.next() {
            if matches.next().is_some() {
                return Err("ambiguous case alias in frozen tree".into());
            }
            return Ok(found.clone());
        }
    }
    Err(format!("read path {path:?} absent from frozen snapshot"))
}

/// Default line window for `read_file` / `read_files` so medium and large
/// files are covered in a handful of coarse reads instead of 200-line micro-pages.
pub const DEFAULT_READ_LINE_LIMIT: usize = 1000;
/// Maximum per-call line window for `read_file` / `read_files`; rendered bytes
/// remain strictly bounded by the caller's byte cap (`MAX_TOOL_OUTPUT_BYTES`
/// for review/planning, `MAX_READ_FILE_OUTPUT_BYTES` / `MAX_READ_FILES_OUTPUT_BYTES`
/// for direct read tools).
pub const MAX_READ_LINE_LIMIT: usize = 2000;

/// Shared renderer defaulting to the review/global 16 KiB byte cap
/// (`MAX_TOOL_OUTPUT_BYTES`). Line windows refer to exactly this byte string.
/// A read outside EOF is an empty interval, never full coverage of a nonempty file.
pub(crate) fn render_read(
    text: &str,
    call: &ToolCall,
) -> Result<(String, bool, bool, (usize, usize, usize)), String> {
    render_read_with_limit(text, call, MAX_TOOL_OUTPUT_BYTES)
}

/// Shared renderer with an explicit caller-supplied output byte cap.
/// Preserves exact line-window and coverage semantics while allowing `read_file`
/// (64 KiB) and `read_files` (128 KiB) to return coarse windows without weakening
/// `MAX_TOOL_OUTPUT_BYTES` on review or non-read tools.
pub(crate) fn render_read_with_limit(
    text: &str,
    call: &ToolCall,
    max_output_bytes: usize,
) -> Result<(String, bool, bool, (usize, usize, usize)), String> {
    let offset = call
        .args
        .get("offset")
        .and_then(|v| v.as_i64())
        .unwrap_or(1);
    let raw_limit = call
        .args
        .get("limit")
        .and_then(|v| v.as_i64())
        .unwrap_or(DEFAULT_READ_LINE_LIMIT as i64);
    if raw_limit < 0 {
        return Err("read limit must be non-negative".into());
    }
    let limit = usize::try_from(raw_limit)
        .unwrap_or(MAX_READ_LINE_LIMIT)
        .min(MAX_READ_LINE_LIMIT);
    let lines: Vec<_> = text.lines().collect();
    let start = if offset <= 1 {
        0
    } else {
        usize::try_from(offset - 1).map_err(|_| "read offset overflow")?
    };
    let end = start.saturating_add(limit).min(lines.len());
    let mut output = String::new();
    for (i, line) in lines.iter().enumerate().take(end).skip(start) {
        output.push_str(&format!("{}|{}\n", i + 1, line));
    }
    let (mut output, truncated) = crate::tools::clip_with_limit(&output, max_output_bytes);
    let more = lines.len() > end;
    if more {
        output.push_str(&format!("…{} more lines", lines.len() - end));
    }
    Ok((
        output,
        truncated,
        start == 0 && !more && !truncated,
        (start.saturating_add(1), end, lines.len()),
    ))
}
