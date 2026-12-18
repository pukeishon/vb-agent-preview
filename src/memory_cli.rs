//! Public CLI adapter for `vb-agent memory <verb>` (Increment M1).
//!
//! Model-free, offline owner lifecycle and explicit recall over the host-governed
//! `NativeMemoryStore` (`MemoryPort`). Never constructs a provider, loads weights,
//! touches the network, or performs memory-specific inference.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use vb_agent::memory::native::NativeMemoryStore;
use vb_agent::memory::{
    reject_store_dir_inside_worktree, ContentPayload, EnrollRequest, GovernedMemoryPort,
    MemoryError, MutationFault, OpenSelector, PortableBundle, RecordKind, SupersedeRequest,
    TransitionKind, TransitionRequest, DEFAULT_SEARCH_LIMIT,
};

const MEMORY_USAGE: &str = "Usage:
  vb-agent memory enroll --store-dir <dir> --scope <scope> --key <key> --kind <kind> (--body <text> | --source-file <rel-path> --worktree <dir> --summary <text>) --source-locator <loc> --occurrence-id <occ> --op-id <op> [--json]
  vb-agent memory inspect --store-dir <dir> --scope <scope> --id <id> [--json]
  vb-agent memory search --store-dir <dir> --scope <scope> [--query <text>] [--key <key>] [--limit <n>] [--json]
  vb-agent memory open --store-dir <dir> --scope <scope> (--id <id> | --key <key>) [--worktree <dir>] [--json]
  vb-agent memory correct --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] (--body <text> | --source-file <rel-path> --worktree <dir> --occurrence-id <occ> --summary <text>) --op-id <op> [--json]
  vb-agent memory confirm --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] [--worktree <dir>] --op-id <op> [--json]
  vb-agent memory supersede --store-dir <dir> --scope <scope> --id <old-id> --expected-revision <rev> --key <new-key> --kind <kind> (--body <text> | --source-file <rel-path> --worktree <dir> --summary <text>) --source-locator <loc> --occurrence-id <occ> --op-id <op> [--json]
  vb-agent memory archive --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] --op-id <op> [--json]
  vb-agent memory suppress --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] --op-id <op> [--json]
  vb-agent memory restore --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] --op-id <op> [--json]
  vb-agent memory retire --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] --op-id <op> [--json]
  vb-agent memory export --store-dir <dir> --scope <scope> [--bundle-file <path>] [--json]
  vb-agent memory import --store-dir <dir> --scope <scope> --bundle-file <path> --op-id <op> [--json]
  vb-agent memory reconcile --store-dir <dir> --scope <scope> --op-id <op> --fingerprint <sha> [--json]";

struct MemFlags<'a> {
    values: HashMap<&'a str, &'a str>,
    bools: HashSet<&'a str>,
}

impl<'a> MemFlags<'a> {
    fn parse(args: &'a [String]) -> Result<Self, String> {
        let mut values = HashMap::new();
        let mut bools = HashSet::new();
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "--json" || arg == "--help" || arg == "-h" {
                bools.insert(arg);
                i += 1;
                continue;
            }
            let valid_value_flag = matches!(
                arg,
                "--store-dir"
                    | "--scope"
                    | "--worktree"
                    | "--id"
                    | "--key"
                    | "--kind"
                    | "--body"
                    | "--source-file"
                    | "--source-locator"
                    | "--occurrence-id"
                    | "--summary"
                    | "--origin"
                    | "--expected-revision"
                    | "--expected-digest"
                    | "--op-id"
                    | "--query"
                    | "--limit"
                    | "--bundle-file"
                    | "--fingerprint"
            );
            if !valid_value_flag {
                return Err(format!("unknown flag {:?}", arg));
            }
            i += 1;
            let val = args
                .get(i)
                .ok_or_else(|| format!("{} requires a value", arg))?;
            if values.insert(arg, val.as_str()).is_some() {
                return Err(format!("duplicate flag {}", arg));
            }
            i += 1;
        }
        Ok(Self { values, bools })
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        self.values.get(name).copied()
    }

    fn req(&self, name: &str) -> Result<&'a str, String> {
        self.get(name)
            .filter(|v| !v.trim().is_empty())
            .ok_or_else(|| format!("missing required flag {}", name))
    }

    fn has(&self, name: &str) -> bool {
        self.bools.contains(name)
    }
}

fn emit_ok(json_mode: bool, value: Value, human: &str) -> i32 {
    if json_mode {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("{human}");
    }
    0
}

fn emit_arg_err(json_mode: bool, msg: &str) -> i32 {
    if json_mode {
        eprintln!(
            "{}",
            json!({
                "ok": false,
                "code": "MEMORY_INVALID_INPUT",
                "error": msg,
            })
        );
    } else {
        eprintln!("error: MEMORY_INVALID_INPUT: {}", msg);
    }
    2
}

fn emit_mem_err(json_mode: bool, err: &MemoryError) -> i32 {
    let code = match err {
        MemoryError::InvalidInput(_) | MemoryError::ScopeDenied(_) => 2,
        _ => 1,
    };
    if json_mode {
        eprintln!(
            "{}",
            json!({
                "ok": false,
                "code": err.code(),
                "error": err.to_string(),
            })
        );
    } else {
        eprintln!("error: {}", err);
    }
    code
}

fn parse_revision(raw: &str) -> Result<u64, String> {
    let n: u64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid --expected-revision {:?}", raw))?;
    if n == 0 {
        return Err("--expected-revision must be >= 1".into());
    }
    Ok(n)
}

fn open_port(
    store_dir: &Path,
    scope: &str,
    worktree: Option<PathBuf>,
    create_if_missing: bool,
) -> Result<GovernedMemoryPort, MemoryError> {
    if let Some(ref wt) = worktree {
        reject_store_dir_inside_worktree(store_dir, wt).map_err(MemoryError::ScopeDenied)?;
    }
    let store = if create_if_missing {
        NativeMemoryStore::open_or_create(store_dir)?
    } else {
        NativeMemoryStore::open_existing(store_dir)?
    };
    GovernedMemoryPort::new(Box::new(store), scope.to_string(), worktree)
}

fn build_payload(
    port: &GovernedMemoryPort,
    flags: &MemFlags<'_>,
    occurrence_id: &str,
) -> Result<ContentPayload, MemoryError> {
    match (flags.get("--body"), flags.get("--source-file")) {
        (Some(body), None) => ContentPayload::inline_note(body),
        (None, Some(rel_path)) => {
            let summary = flags
                .get("--summary")
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    MemoryError::InvalidInput(
                        "--summary is required when using --source-file".into(),
                    )
                })?;
            port.build_source_pointer_payload(rel_path, occurrence_id, summary)
        }
        (Some(_), Some(_)) => Err(MemoryError::InvalidInput(
            "provide either --body or --source-file, not both".into(),
        )),
        (None, None) => Err(MemoryError::InvalidInput(
            "provide either --body or --source-file".into(),
        )),
    }
}

pub fn dispatch(args: &[String]) -> i32 {
    let Some(verb) = args.first().map(String::as_str) else {
        println!("{MEMORY_USAGE}");
        return 2;
    };
    if verb == "--help" || verb == "-h" || verb == "help" {
        println!("{MEMORY_USAGE}");
        return 0;
    }
    let rest = &args[1..];
    let flags = match MemFlags::parse(rest) {
        Ok(f) => f,
        Err(msg) => {
            let json_mode = rest.iter().any(|a| a == "--json");
            return emit_arg_err(json_mode, &msg);
        }
    };
    if flags.has("--help") || flags.has("-h") {
        println!("{MEMORY_USAGE}");
        return 0;
    }
    let json_mode = flags.has("--json");

    let store_dir_s = match flags.req("--store-dir") {
        Ok(v) => v,
        Err(m) => return emit_arg_err(json_mode, &m),
    };
    let scope = match flags.req("--scope") {
        Ok(v) => v,
        Err(m) => return emit_arg_err(json_mode, &m),
    };
    let store_dir = PathBuf::from(store_dir_s);
    let worktree = flags.get("--worktree").map(PathBuf::from);

    match verb {
        "enroll" => {
            let key = match flags.req("--key") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let kind_s = match flags.req("--kind") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let kind = match RecordKind::parse(kind_s) {
                Ok(k) => k,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let source_locator = match flags.req("--source-locator") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let occurrence_id = match flags.req("--occurrence-id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let op_id = match flags.req("--op-id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let origin = flags.get("--origin").unwrap_or("owner_cli").to_string();

            let mut port = match open_port(&store_dir, scope, worktree, true) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let payload = match build_payload(&port, &flags, occurrence_id) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let req = EnrollRequest {
                operation_id: op_id.to_string(),
                scope: scope.to_string(),
                key: key.to_string(),
                kind,
                payload,
                source_locator: source_locator.to_string(),
                occurrence_id: occurrence_id.to_string(),
                origin,
            };
            match port.enroll(&req, MutationFault::None) {
                Ok(record) => {
                    let msg = format!(
                        "enrolled {} (key={}, rev={}, sha256={})",
                        record.id, record.key, record.revision, record.record_sha256
                    );
                    emit_ok(
                        json_mode,
                        json!({"ok": true, "backend": port.backend_id(), "record": record}),
                        &msg,
                    )
                }
                Err(e) => emit_mem_err(json_mode, &e),
            }
        }
        "inspect" => {
            let id = match flags.req("--id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let port = match open_port(&store_dir, scope, worktree, false) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            match port.inspect(id) {
                Ok(record) => {
                    let msg = format!(
                        "{} key={} status={:?} rev={} sha256={}",
                        record.id, record.key, record.status, record.revision, record.record_sha256
                    );
                    emit_ok(
                        json_mode,
                        json!({"ok": true, "backend": port.backend_id(), "record": record}),
                        &msg,
                    )
                }
                Err(e) => emit_mem_err(json_mode, &e),
            }
        }
        "search" => {
            let query = flags.get("--query").unwrap_or("");
            let key = flags.get("--key").filter(|s| !s.trim().is_empty());
            if query.trim().is_empty() && key.is_none() {
                return emit_arg_err(json_mode, "provide --query or --key");
            }
            let limit = match flags.get("--limit") {
                Some(raw) => match raw.trim().parse::<usize>() {
                    Ok(n) if n >= 1 => n,
                    _ => return emit_arg_err(json_mode, &format!("invalid --limit {:?}", raw)),
                },
                None => DEFAULT_SEARCH_LIMIT,
            };
            let port = match open_port(&store_dir, scope, worktree, false) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            match port.search(query, key, limit) {
                Ok(hits) => {
                    let msg = format!("{} hit(s) in scope {}", hits.len(), scope);
                    emit_ok(
                        json_mode,
                        json!({"ok": true, "backend": port.backend_id(), "scope": scope, "hits": hits}),
                        &msg,
                    )
                }
                Err(e) => emit_mem_err(json_mode, &e),
            }
        }
        "open" => {
            let selector = match (flags.get("--id"), flags.get("--key")) {
                (Some(id), None) => OpenSelector::Id(id.to_string()),
                (None, Some(key)) => OpenSelector::Key(key.to_string()),
                _ => {
                    return emit_arg_err(
                        json_mode,
                        "provide either --id or --key, not both",
                    );
                }
            };
            let port = match open_port(&store_dir, scope, worktree, false) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            match port.open_verified(&selector) {
                Ok(opened) => {
                    let msg = format!(
                        "{} (rev={}, content_sha256={})\n{}",
                        opened.record.id,
                        opened.record.revision,
                        opened.content_sha256,
                        opened.content
                    );
                    emit_ok(
                        json_mode,
                        json!({
                            "ok": true,
                            "backend": port.backend_id(),
                            "record": opened.record,
                            "content": opened.content,
                            "content_sha256": opened.content_sha256,
                            "verified_local_source": opened.verified_local_source,
                        }),
                        &msg,
                    )
                }
                Err(e) => emit_mem_err(json_mode, &e),
            }
        }
        "correct" | "confirm" | "archive" | "suppress" | "restore" | "retire" => {
            let id = match flags.req("--id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let rev_s = match flags.req("--expected-revision") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let expected_revision = match parse_revision(rev_s) {
                Ok(r) => r,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let op_id = match flags.req("--op-id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let expected_digest = flags.get("--expected-digest").map(str::to_string);

            let mut port = match open_port(&store_dir, scope, worktree, false) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let kind = match verb {
                "correct" => {
                    let occ = flags.get("--occurrence-id").unwrap_or("corrected");
                    let payload = match build_payload(&port, &flags, occ) {
                        Ok(p) => p,
                        Err(e) => return emit_mem_err(json_mode, &e),
                    };
                    TransitionKind::Correct {
                        new_payload: payload,
                    }
                }
                "confirm" => TransitionKind::Confirm,
                "archive" => TransitionKind::Archive,
                "suppress" => TransitionKind::Suppress,
                "restore" => TransitionKind::Restore,
                "retire" => TransitionKind::Retire,
                _ => unreachable!(),
            };
            let req = TransitionRequest {
                operation_id: op_id.to_string(),
                scope: scope.to_string(),
                id: id.to_string(),
                expected_revision,
                expected_digest,
                kind,
            };
            match port.transition(&req, MutationFault::None) {
                Ok(record) => {
                    let msg = format!(
                        "{} {} (rev={}, status={:?})",
                        verb, record.id, record.revision, record.status
                    );
                    emit_ok(
                        json_mode,
                        json!({"ok": true, "backend": port.backend_id(), "record": record}),
                        &msg,
                    )
                }
                Err(e) => emit_mem_err(json_mode, &e),
            }
        }
        "supersede" => {
            let old_id = match flags.req("--id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let rev_s = match flags.req("--expected-revision") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let expected_revision = match parse_revision(rev_s) {
                Ok(r) => r,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let new_key = match flags.req("--key") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let kind_s = match flags.req("--kind") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let new_kind = match RecordKind::parse(kind_s) {
                Ok(k) => k,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let source_locator = match flags.req("--source-locator") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let occurrence_id = match flags.req("--occurrence-id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let op_id = match flags.req("--op-id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let origin = flags.get("--origin").unwrap_or("owner_cli").to_string();

            let mut port = match open_port(&store_dir, scope, worktree, false) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let new_payload = match build_payload(&port, &flags, occurrence_id) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let req = SupersedeRequest {
                operation_id: op_id.to_string(),
                scope: scope.to_string(),
                old_id: old_id.to_string(),
                expected_revision,
                new_key: new_key.to_string(),
                new_kind,
                new_payload,
                source_locator: source_locator.to_string(),
                occurrence_id: occurrence_id.to_string(),
                origin,
            };
            match port.supersede(&req, MutationFault::None) {
                Ok(res) => {
                    let msg = format!(
                        "superseded {} (rev={}) -> {} (rev={})",
                        res.superseded.id,
                        res.superseded.revision,
                        res.successor.id,
                        res.successor.revision
                    );
                    emit_ok(
                        json_mode,
                        json!({
                            "ok": true,
                            "backend": port.backend_id(),
                            "superseded": res.superseded,
                            "successor": res.successor,
                        }),
                        &msg,
                    )
                }
                Err(e) => emit_mem_err(json_mode, &e),
            }
        }
        "export" => {
            let port = match open_port(&store_dir, scope, worktree, false) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let bundle = match port.export_bundle() {
                Ok(b) => b,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            let bundle_text = serde_json::to_string_pretty(&bundle).unwrap_or_else(|_| "{}".into());
            if let Some(path_s) = flags.get("--bundle-file") {
                if let Err(e) = fs::write(path_s, &bundle_text) {
                    return emit_mem_err(
                        json_mode,
                        &MemoryError::Unavailable(format!("write bundle {:?}: {}", path_s, e)),
                    );
                }
            }
            let msg = format!(
                "exported {} record(s) (sha256={})",
                bundle.records.len(),
                bundle.bundle_sha256
            );
            emit_ok(
                json_mode,
                json!({"ok": true, "backend": port.backend_id(), "bundle": bundle}),
                &msg,
            )
        }
        "import" => {
            let bundle_path = match flags.req("--bundle-file") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let op_id = match flags.req("--op-id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let raw = match fs::read_to_string(bundle_path) {
                Ok(s) => s,
                Err(e) => {
                    return emit_mem_err(
                        json_mode,
                        &MemoryError::Unavailable(format!(
                            "read bundle {:?}: {}",
                            bundle_path, e
                        )),
                    );
                }
            };
            let bundle: PortableBundle = match serde_json::from_str(&raw) {
                Ok(b) => b,
                Err(e) => {
                    return emit_mem_err(
                        json_mode,
                        &MemoryError::CorruptStore(format!("parse bundle: {}", e)),
                    );
                }
            };
            let mut port = match open_port(&store_dir, scope, worktree, true) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            match port.import_bundle(&bundle, op_id) {
                Ok(report) => {
                    let msg = format!(
                        "imported={}, skipped_revoked={}, skipped_existing={}, revocations_applied={}",
                        report.imported,
                        report.skipped_revoked,
                        report.skipped_existing,
                        report.revocations_applied
                    );
                    emit_ok(
                        json_mode,
                        json!({"ok": true, "backend": port.backend_id(), "report": report}),
                        &msg,
                    )
                }
                Err(e) => emit_mem_err(json_mode, &e),
            }
        }
        "reconcile" => {
            let op_id = match flags.req("--op-id") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let fp = match flags.req("--fingerprint") {
                Ok(v) => v,
                Err(m) => return emit_arg_err(json_mode, &m),
            };
            let mut port = match open_port(&store_dir, scope, worktree, false) {
                Ok(p) => p,
                Err(e) => return emit_mem_err(json_mode, &e),
            };
            match port.reconcile(op_id, fp) {
                Ok(outcome) => {
                    let msg = format!("reconciled operation {}: {:?}", op_id, outcome);
                    emit_ok(
                        json_mode,
                        json!({"ok": true, "backend": port.backend_id(), "reconcile": outcome}),
                        &msg,
                    )
                }
                Err(e) => emit_mem_err(json_mode, &e),
            }
        }
        other => emit_arg_err(
            json_mode,
            &format!("unknown memory subcommand {:?}; see vb-agent memory --help", other),
        ),
    }
}
