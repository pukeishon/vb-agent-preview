//! Shared test helpers for binaries built in the active Cargo target directory.

use std::path::PathBuf;

/// Resolve the `vb-agent` binary Cargo built for this integration-test target.
///
/// `CARGO_BIN_EXE_<name>` is set by Cargo for integration tests and points at the
/// real binary under the active target directory, whether that is the default
/// `<manifest>/target/debug` or a scoped `CARGO_TARGET_DIR`. This avoids hardcoding
/// a target layout and avoids copying executables.
pub fn vb_agent_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_vb-agent"))
}

/// Locate the single pretty-printed JSON document the CLI prints on stdout.
///
/// Human-mode stdout is: the final-answer block (when the run produced one),
/// then the receipt/outcome object as `serde_json::to_string_pretty` prints it
/// (top-level braces at column 0), then the `journal:`/`worktree:`/`config:`
/// trailers. The document is located by its column-0 braces - the last column-0
/// `}` and the last column-0 `{` before it - and returned verbatim for a strict
/// parse by the caller. Nothing here repairs, truncates or relaxes the JSON.
pub fn cli_json_document(stdout: &str) -> String {
    let lines: Vec<&str> = stdout.lines().collect();
    let end = lines.iter().rposition(|line| *line == "}").unwrap_or_else(|| {
        panic!("CLI stdout holds no JSON document (no column-0 '}}'):\n{stdout}")
    });
    let start = lines[..end].iter().rposition(|line| *line == "{").unwrap_or_else(|| {
        panic!("CLI stdout holds no JSON document (no column-0 '{{' before its closing brace):\n{stdout}")
    });
    lines[start..=end].join("\n")
}
