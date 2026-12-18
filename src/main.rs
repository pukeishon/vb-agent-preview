//! vb-agent CLI: task admission and dispatch to the existing Engine.
//!
//! Selector validation, precedence and the effective-configuration snapshot
//! live in [`vb_agent::config`]. Invalid selectors, missing values and
//! unreadable manifests are rejected with a clean error (exit 2) — never a
//! panic and never a silent substitution (OM-1.V).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;

use vb_agent::config::{self, AuthKind, CliInput, ConfigError, ProviderSelector, SessionMode, Snapshot};
use vb_agent::engine::{Engine, EngineConfig};
use vb_agent::provider::{MockProvider, ModelProvider, OpenAiCompatProvider};
use vb_agent::runtime::default_generated_roots;
use vb_agent::types::{
    Budget, CancellationToken, TaskContract, VerificationPlan, VerificationStep,
};

mod interactive_cli;
mod memory_cli;
mod plan_cli;
mod task_cli;

const BROKEN: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    0\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n";
const FIXED: &str = "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn add_works() {\n        assert_eq!(crate::add(1, 2), 3);\n    }\n}\n";

const USAGE: &str = "Usage:
  vb-agent run --worktree <dir> --goal <text> [options] --verify -- <command> [args...]
  vb-agent run --worktree <dir> --prompt-stdin [options] --verify -- <command> [args...]
  vb-agent run --manifest <file> --worktree <dir> --authorize-verification yes [options]
  vb-agent ask --worktree <dir> \"<prompt>\" [options]
  vb-agent ask --worktree <dir> --prompt-stdin [options]
  vb-agent ask --manifest <file> --worktree <dir> [options]
  vb-agent chat [--worktree <dir>] [configuration/session/budget options]
  vb-agent chat --help
  vb-agent demo [options]
  vb-agent doctor [--worktree <dir>] [--config <file>]
  vb-agent show <run-dir | receipt.json | journal.jsonl>
  vb-agent plan --help
  vb-agent task --help
  vb-agent memory --help
  vb-agent auth siwc sign-in | status | sign-out [--account <id>]
  vb-agent plugin check <id> [--plugin-dir <dir>] [--role loop|tool|compactor|web_search|web_extract|web_browser|all] [--json]
  vb-agent --list-models [--config <file>] [--profile <name>] [--provider openai]
  vb-agent --help | help

Run/ask options include --loop react|focus|single|plugin:<id> (default: react), --approval-mode full|smart|ask (default: ask), --headless (single-JSON stdout; requires full|smart and real provider or --allow-mock), --allow-mock, --prompt-stdin (bounded UTF-8 stdin prompt, max 16 MiB), --json (single-JSON stdout), --no-session, --no-checklist (run), --resume|--session <id>, --continue, --session-dir <dir>, and --compactor truncate|trace-fold|progressive-summary|plugin:<id> (progressive-summary requires a durable session).
Ask (General) exits 0 only for an answered, durably delivered, uncancelled outcome; it never implies certified task success.";

fn write(p: &Path, content: &str) {
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .expect("git spawn");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn demo_dir() -> PathBuf {
    let pid = std::process::id();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("vbag-demo-{}-{}", pid, now))
}

fn build_fixture(root: &Path) {
    let _ = fs::remove_dir_all(root);
    write(
        &root.join("Cargo.toml"),
        "[package]\nname = \"fixture-task\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    );
    write(&root.join("src/lib.rs"), BROKEN);
    write(&root.join(".gitignore"), "/target\n");
    git(root, &["init"]);
    git(root, &["config", "core.autocrlf", "false"]);
    git(root, &["config", "user.email", "demo@demo.demo"]);
    git(root, &["config", "user.name", "demo"]);
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", "init"]);
}

const VERIFY_SYNTAX: &str = "--verify -- <command> [args...]";
const TASK_FLAGS: &[&str] = &[
    "--goal",
    "--task-id",
    "--scope",
    "--base-ref",
    "--max-steps",
    "--max-wall-seconds",
    "--max-tool-seconds",
    "--max-output-tokens",
];

#[derive(Default)]
struct Flags<'a> {
    values: HashMap<&'a str, Vec<&'a str>>,
    bools: HashSet<&'a str>,
    verify: Option<&'a [String]>,
    /// Single positional prompt for `ask` (design §5.7/N-5).
    prompt: Option<&'a str>,
}

impl<'a> Flags<'a> {
    fn parse(args: &'a [String], mode: Mode) -> Result<Self, ConfigError> {
        let mut flags = Self::default();
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            if arg == "--verify" && mode == Mode::Run {
                let missing = || ConfigError::MissingValue {
                    name: "--verify command".into(),
                    expected: VERIFY_SYNTAX.into(),
                };
                if iter.next().map(String::as_str) != Some("--") {
                    return Err(missing());
                }
                let tail = iter.as_slice();
                if !tail
                    .first()
                    .is_some_and(|exe| !exe.trim().is_empty() && !exe.starts_with('-'))
                {
                    return Err(missing());
                }
                flags.verify = Some(tail);
                break;
            }

            if mode == Mode::General && !arg.starts_with('-') {
                if flags.prompt.is_some() {
                    return Err(ConfigError::InvalidValue {
                        name: "prompt".into(),
                        value: arg.clone(),
                        expected: "a single positional prompt for ask".into(),
                    });
                }
                flags.prompt = Some(arg.as_str());
                continue;
            }

            if arg == "--help" || arg == "-h" {
                println!("{}", mode_usage(mode));
                std::process::exit(0);
            }

            if arg == "--no-session"
                || ((arg == "--continue" || arg == "--continue-active") && mode != Mode::Demo)
                || (arg == "--no-checklist" && mode == Mode::Run)
                || (arg == "--list-models" && mode == Mode::Legacy)
                || (matches!(
                    arg.as_str(),
                    "--json" | "--headless" | "--prompt-stdin" | "--allow-mock"
                ) && (mode == Mode::Run || mode == Mode::General))
            {
                if !flags.bools.insert(arg.as_str()) {
                    return Err(ConfigError::InvalidValue {
                        name: arg.clone(),
                        value: "multiple occurrences".into(),
                        expected: "one occurrence".into(),
                    });
                }
                continue;
            }

            let (name, inline) = match arg.strip_prefix("--compactor=") {
                Some(value) => ("--compactor", Some(value)),
                None => match arg.strip_prefix("--strategy-policy=") {
                    Some(value) => ("--strategy-policy", Some(value)),
                    None if (mode == Mode::Run || mode == Mode::General) && arg == "--session" => {
                        ("--resume", None)
                    }
                    None => (arg.as_str(), None),
                },
            };
            let allowed = match name {
                "--loop"
                | "--provider"
                | "--model"
                | "--compactor"
                | "--plugin-dir"
                | "--tool-plugin"
                | "--config"
                | "--profile"
                | "--capability-policy"
                | "--strategy-policy"
                | "--run-id"
                | "--session-dir" => true,
                "--manifest" | "--worktree" | "--resume" => mode != Mode::Demo,
                "--approval-mode" => mode == Mode::Run || mode == Mode::General,
                "--authorize-verification" => mode == Mode::Run,
                _ => (mode == Mode::Run || mode == Mode::General) && TASK_FLAGS.contains(&name),
            };
            if !allowed {
                return Err(ConfigError::InvalidValue {
                    name: "argument (unknown flag or positional argument)".into(),
                    value: arg.clone(),
                    expected: "an option for this command; see vb-agent --help".into(),
                });
            }
            let value = inline
                .or_else(|| {
                    iter.next()
                        .map(String::as_str)
                        .filter(|v| !v.starts_with("--"))
                })
                .ok_or_else(|| ConfigError::MissingValue {
                    name: name.into(),
                    expected: format!("{name} <value>"),
                })?;
            let values = flags.values.entry(name).or_default();
            if !values.is_empty()
                && !matches!(name, "--tool-plugin" | "--scope")
                && (mode != Mode::Legacy
                    || matches!(
                        name,
                        "--compactor" | "--resume" | "--session-dir" | "--strategy-policy"
                    ))
            {
                return Err(ConfigError::InvalidValue {
                    name: name.into(),
                    value: "multiple values".into(),
                    expected: "one occurrence".into(),
                });
            }
            values.push(value);
        }
        if flags.values.contains_key("--manifest")
            && (flags.verify.is_some()
                || flags.has("--prompt-stdin")
                || TASK_FLAGS
                    .iter()
                    .any(|name| flags.values.contains_key(name)))
        {
            return Err(ConfigError::InvalidManifest(
                "--manifest cannot be combined with task-building flags or --prompt-stdin".into(),
            ));
        }
        Ok(flags)
    }

    fn one(&self, name: &str) -> Option<String> {
        self.values.get(name).map(|values| values[0].to_owned())
    }

    fn has(&self, name: &str) -> bool {
        self.bools.contains(name)
    }

    fn many(&self, name: &str) -> Vec<String> {
        self.values
            .get(name)
            .into_iter()
            .flatten()
            .map(|v| (*v).to_owned())
            .collect()
    }
}

/// Publish a content-addressed artifact without replacing prior evidence.
/// An existing path is accepted only when its bytes hash to the expected
/// value; otherwise publication fails rather than overwriting. New paths are
/// created exclusively, so a concurrent publisher cannot be clobbered.
fn publish_immutable(path: &Path, bytes: &[u8], expected_hash: &str) -> Result<(), ConfigError> {
    fn io_err(e: std::io::Error) -> ConfigError {
        ConfigError::SnapshotWrite(e.to_string())
    }
    fn verify(path: &Path, expected_hash: &str) -> Result<(), ConfigError> {
        let existing = fs::read(path).map_err(io_err)?;
        let existing_hash = vb_agent::types::sha256_hex(&existing);
        if existing_hash != expected_hash {
            return Err(ConfigError::SnapshotWrite(format!(
                "refusing to replace prior artifact {}: expected sha256 {}, found {}",
                path.display(),
                expected_hash,
                existing_hash
            )));
        }
        Ok(())
    }
    if path.exists() {
        return verify(path, expected_hash);
    }
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(mut file) => file.write_all(bytes).map_err(io_err),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => verify(path, expected_hash),
        Err(e) => Err(io_err(e)),
    }
}

fn main() {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("error: CLI arguments must be valid Unicode");
        std::process::exit(2);
    };
    if args.first().map(String::as_str) == Some("__internal-pdf-worker") {
        std::process::exit(vb_agent::web::pdf::run_worker_cli(&args[1..]));
    }
    if matches!(&args[..], [arg] if arg == "--help" || arg == "help") {
        println!("{USAGE}");
        return;
    }
    let result = match args.first().map(String::as_str) {
        Some(command @ ("plan" | "/superplan")) => {
            let code = plan_cli::emit(plan_cli::run(&args[1..], command == "/superplan"));
            if code != 0 {
                std::process::exit(code);
            }
            return;
        }
        Some("plugin") => std::process::exit(plugin_check_main(&args[1..])),
        Some("memory") => std::process::exit(memory_cli::dispatch(&args[1..])),
        Some("doctor") => std::process::exit(doctor_cli(&args[1..])),
        Some("show") => std::process::exit(show_cli(&args[1..])),
        Some("auth") => std::process::exit(auth_cli(&args[1..])),
        Some("task") => task_cli::dispatch(&args[1..]),
        Some("chat") => interactive_cli::run(&args[1..]),
        Some("run") => run(&args[1..], Mode::Run),
        Some("ask") => run(&args[1..], Mode::General),
        Some("demo") => run(&args[1..], Mode::Demo),
        Some(flag) if !flag.starts_with('-') => {
            eprintln!("error: unknown command {flag:?}; see vb-agent --help");
            std::process::exit(2);
        }
        _ => run(&args, Mode::Legacy),
    };
    if let Err(e) = result {
        eprintln!("error: {}", e);
        std::process::exit(2);
    }
}

/// Read-only environment and configuration diagnostics. Never prints secret
/// values (only presence), never writes files, never calls the network.
fn doctor_cli(args: &[String]) -> i32 {
    const USAGE: &str = "Usage: vb-agent doctor [--worktree <dir>] [--config <file>]";
    if matches!(args.first().map(String::as_str), Some("--help") | Some("help")) {
        println!("{USAGE}");
        return 0;
    }
    let mut worktree: Option<String> = None;
    let mut config: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--worktree" => worktree = it.next().cloned(),
            "--config" => config = it.next().cloned(),
            other => {
                eprintln!("error: unknown argument {other:?}\n{USAGE}");
                return 2;
            }
        }
    }

    let version = |cmd: &str, arg: &str| -> Option<String> {
        std::process::Command::new(cmd)
            .arg(arg)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string()
            })
    };

    let mut essential_ok = true;
    let mut line = |label: &str, ok: bool, detail: String, essential: bool| {
        if essential && !ok {
            essential_ok = false;
        }
        println!(
            "{:<18} {} {}",
            format!("{label}:"),
            if ok { "ok  " } else if essential { "FAIL" } else { "info" },
            detail
        );
    };

    println!("vb-agent {} (doctor)", env!("CARGO_PKG_VERSION"));
    println!("{:<18} {}", "host:", format!("{} {}", std::env::consts::OS, std::env::consts::ARCH));

    for (label, cmd, arg, essential) in [
        ("rustc", "rustc", "--version", true),
        ("cargo", "cargo", "--version", true),
        ("git", "git", "--version", true),
    ] {
        match version(cmd, arg) {
            Some(v) => line(label, true, v, essential),
            None => line(label, false, format!("`{cmd}` not found on PATH"), essential),
        }
    }

    if let Some(wt) = &worktree {
        match validate_worktree(Path::new(wt)) {
            Ok(()) => line("worktree", true, wt.clone(), true),
            Err(e) => line("worktree", false, format!("{wt}: {e}"), true),
        }
    } else {
        line("worktree", true, "not given (pass --worktree <dir> to check one)".into(), false);
    }

    if let Some(cfg) = &config {
        match std::fs::metadata(cfg) {
            Ok(m) => line("config", true, format!("{cfg} ({} bytes)", m.len()), true),
            Err(e) => line("config", false, format!("{cfg}: {e}"), true),
        }
    } else {
        line("config", true, "not given (defaults + environment apply)".into(), false);
    }

    for name in ["SUBQ_API_KEY", "OPENROUTER_API_KEY", "OPENAI_API_KEY", "VB_CONTEXT_BUDGET", "VB_POLICY", "VB_COMPACTOR"] {
        let present = std::env::var(name).map(|v| !v.trim().is_empty()).unwrap_or(false);
        line(name, present, if present { "set".into() } else { "not set".into() }, false);
    }
    line(
        "default budget",
        true,
        format!("{} tokens (VB_CONTEXT_BUDGET or config `context_budget` overrides)", vb_agent::DEFAULT_CONTEXT_BUDGET_TOKENS),
        false,
    );

    if essential_ok {
        println!("\nno blocking problem found");
        0
    } else {
        println!("\nblocking problem found (see FAIL above)");
        1
    }
}

/// Inspect a finished run: a receipt (the JSON printed by `run --json`), a run
/// directory containing one, or a journal file. Read-only.
fn show_cli(args: &[String]) -> i32 {
    const USAGE: &str = "Usage: vb-agent show <run-dir | receipt.json | journal.jsonl>";
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "help") {
        println!("{USAGE}");
        return if args.is_empty() { 2 } else { 0 };
    }
    let mut path = std::path::PathBuf::from(&args[0]);
    if path.is_dir() {
        let mut found = false;
        for candidate in ["run.out", "receipt.json", "journal.jsonl"] {
            let p = path.join(candidate);
            if p.is_file() {
                path = p;
                found = true;
                break;
            }
        }
        if !found {
            eprintln!("error: no run.out, receipt.json or journal.jsonl in {}", path.display());
            return 1;
        }
    }
    if path.extension().map(|e| e == "jsonl").unwrap_or(false) {
        return match journal_summary(&path) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("error: {}: {e}", path.display());
                1
            }
        };
    }
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {}: {e}", path.display());
            return 1;
        }
    };
    let receipt: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {} is not a receipt: {e}", path.display());
            return 1;
        }
    };
    println!("receipt:      {}", path.display());
    for key in ["verdict", "task_id", "schema_version"] {
        if let Some(v) = receipt.get(key).and_then(|v| v.as_str()) {
            println!("{:<15}{}", format!("{key}:"), v);
        }
    }
    let budget = &receipt["used_budget"];
    let num = |key: &str| budget.get(key).and_then(|v| v.as_f64());
    if let Some(steps) = num("steps_used") {
        println!("{:<14}{}", "steps:", steps as u64);
    }
    for (label, key, unit) in [
        ("wall:", "wall_seconds", "s"),
        ("tools:", "tool_seconds", "s"),
        ("verify:", "verification_seconds", "s"),
        ("setup:", "setup_seconds", "s"),
        ("out tokens:", "output_tokens", ""),
    ] {
        if let Some(v) = num(key) {
            if unit.is_empty() {
                println!("{:<14}{}", label, v as u64);
            } else {
                println!("{:<14}{:.1}{unit}", label, v);
            }
        }
    }
    if let Some(cost) = receipt.get("cost_ledger_total_usd").and_then(|v| v.as_f64()) {
        println!("{:<14}${cost:.4}", "cost:");
    }
    for key in ["diff_sha", "journal_durable", "cleanup_unknown", "cleanup_failed"] {
        if let Some(v) = receipt.get(key).filter(|v| !v.is_null()) {
            println!("{:<14}{}", format!("{key}:"), v);
        }
    }
    if let Some(answer) = receipt.get("final_answer").and_then(|v| v.as_str()) {
        println!("\nfinal answer:\n{answer}");
    }
    if let Some(journal) = receipt.get("journal_path").and_then(|v| v.as_str()) {
        println!();
        if let Err(e) = journal_summary(Path::new(journal)) {
            println!("journal:      {journal} (unavailable: {e})");
        }
    }
    0
}

/// Summarize an append-only run journal without trusting its schema beyond the
/// fields every event carries (seq, kind, token counters).
fn journal_summary(path: &Path) -> std::io::Result<()> {
    use std::collections::BTreeMap;
    let text = std::fs::read_to_string(path)?;
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    let (mut events, mut prompt, mut completion, mut cache) = (0usize, 0u64, 0u64, 0u64);
    let mut last = String::new();
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        events += 1;
        last = v["kind"].as_str().unwrap_or("?").to_string();
        *kinds.entry(last.clone()).or_default() += 1;
        prompt += v["prompt_tokens"].as_u64().unwrap_or(0);
        completion += v["completion_tokens"].as_u64().unwrap_or(0);
        cache += v["payload"]["cache_read_tokens"].as_u64().unwrap_or(0);
    }
    println!("journal:      {}", path.display());
    println!("events:       {events} (last kind: {last})");
    let hist: Vec<String> = kinds.iter().map(|(k, n)| format!("{k} {n}")).collect();
    println!("kinds:        {}", hist.join(", "));
    println!("tokens:       prompt {prompt}, completion {completion}, cache read {cache}");
    Ok(())
}

fn auth_cli(args: &[String]) -> i32 {
    const AUTH_USAGE: &str = "Usage:\n  vb-agent auth siwc sign-in [--account <id>]\n  vb-agent auth siwc status [--account <id>]\n  vb-agent auth siwc sign-out [--account <id>]";
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "help") {
        println!("{AUTH_USAGE}");
        return 0;
    }
    if args[0] != "siwc" {
        eprintln!("error: unknown auth provider {:?}; supported: siwc", args[0]);
        eprintln!("{AUTH_USAGE}");
        return 2;
    }
    let rest = &args[1..];
    if rest.is_empty() || matches!(rest[0].as_str(), "--help" | "help") {
        println!("{AUTH_USAGE}");
        return 0;
    }
    let verb = rest[0].as_str();
    let mut account: Option<String> = None;
    let mut i = 1usize;
    while i < rest.len() {
        match rest[i].as_str() {
            "--account" => {
                i += 1;
                match rest.get(i).filter(|v| !v.trim().is_empty()) {
                    Some(v) => account = Some(v.clone()),
                    None => {
                        eprintln!("error: --account requires a non-empty value");
                        return 2;
                    }
                }
            }
            "--help" | "help" => {
                println!("{AUTH_USAGE}");
                return 0;
            }
            other => {
                eprintln!("error: unexpected argument {:?}; {AUTH_USAGE}", other);
                return 2;
            }
        }
        i += 1;
    }
    let client = match vb_agent::siwc::SiwcClient::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    match verb {
        "sign-in" => {
            let opener = vb_agent::siwc::PlatformBrowserOpener;
            let opts = vb_agent::siwc::SignInOptions {
                account,
                ..Default::default()
            };
            match client.sign_in(&opener, opts, &mut std::io::stderr()) {
                Ok(res) => {
                    println!(
                        "Signed in: auth=siwc account={} client_id={} plan_usage={}",
                        res.account_fingerprint,
                        res.client_id,
                        if res.plan_usage_enabled {
                            "enabled"
                        } else {
                            "disabled"
                        }
                    );
                    0
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "status" => match client.status(account.as_deref()) {
            Ok(st) => {
                println!("auth: siwc");
                println!("account: {}", st.account_fingerprint);
                println!("client_id: {}", st.client_id);
                println!("status: {}", st.status.as_str());
                println!(
                    "plan_usage: {}",
                    if st.plan_usage_enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
                println!("scopes: {}", st.scopes.join(" "));
                match st.expires_at_epoch_secs {
                    Some(exp) => println!("expires_at: {exp}"),
                    None => println!("expires_at: none"),
                }
                0
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        "sign-out" => match client.sign_out(account.as_deref()) {
            Ok(res) => {
                println!("{}", res.message);
                0
            }
            Err(e) => {
                eprintln!("error: {e}");
                1
            }
        },
        other => {
            eprintln!("error: unknown auth siwc command {other:?}; {AUTH_USAGE}");
            2
        }
    }
}

fn plugin_check_main(args: &[String]) -> i32 {
    if args.first().map(|s| s.as_str()) != Some("check") {
        eprintln!("usage: vb-agent plugin check <id> [--plugin-dir <dir>] [--role loop|tool|compactor|web_search|web_extract|web_browser|all] [--json]");
        return 2;
    }
    let rest = &args[1..];
    let mut id: Option<String> = None;
    let mut plugin_dir: Option<String> = None;
    let mut role = vb_agent::plugin::RoleFilter::All;
    let mut json = false;
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--plugin-dir" => {
                i += 1;
                plugin_dir = match rest.get(i) {
                    Some(v) => Some(v.clone()),
                    None => {
                        eprintln!("error: --plugin-dir requires a path");
                        return 2;
                    }
                };
            }
            "--role" => {
                i += 1;
                role = match rest.get(i).map(|s| s.as_str()) {
                    Some("loop") => vb_agent::plugin::RoleFilter::Loop,
                    Some("tool") => vb_agent::plugin::RoleFilter::Tool,
                    Some("compactor") => vb_agent::plugin::RoleFilter::Compactor,
                    Some("web_search") => vb_agent::plugin::RoleFilter::WebSearch,
                    Some("web_extract") => vb_agent::plugin::RoleFilter::WebExtract,
                    Some("web_browser") => vb_agent::plugin::RoleFilter::WebBrowser,
                    Some("all") => vb_agent::plugin::RoleFilter::All,
                    _ => {
                        eprintln!("error: --role must be loop, tool, compactor, web_search, web_extract, web_browser, or all");
                        return 2;
                    }
                };
            }
            "--json" => json = true,
            other => {
                if id.is_none() {
                    id = Some(other.to_string());
                } else {
                    eprintln!("error: unexpected argument {:?}", other);
                    return 2;
                }
            }
        }
        i += 1;
    }
    let Some(id) = id else {
        eprintln!("usage: vb-agent plugin check <id> [--plugin-dir <dir>] [--role loop|tool|compactor|web_search|web_extract|web_browser|all] [--json]");
        return 2;
    };
    let secret_envs: Vec<String> = vb_agent::plugin::DEFAULT_SECRET_ENVS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let report = vb_agent::plugin::check_plugin(
        &id,
        plugin_dir.as_deref().map(Path::new),
        role,
        &secret_envs,
    );
    if json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        print_check_report(&report);
    }
    if report.passed {
        0
    } else {
        1
    }
}

fn print_check_report(report: &vb_agent::plugin::CheckReport) {
    println!("plugin check: {}", report.plugin_id);
    let m = &report.manifest;
    if m.passed {
        println!(
            "  manifest: PASS  id={} version={} roles={:?} protocol={} backend={}",
            fmt_opt(&m.id),
            fmt_opt(&m.version),
            m.roles,
            fmt_opt(&m.protocol_version),
            fmt_opt(&m.backend)
        );
    } else {
        println!("  manifest: FAIL");
    }
    for d in &m.diagnostics {
        print_diagnostic("manifest", d);
    }
    for r in &report.roles {
        if r.passed {
            println!("  {}: PASS  {}", r.role, r.observations.join(" "));
        } else {
            println!("  {}: FAIL", r.role);
        }
        for d in &r.diagnostics {
            print_diagnostic(&r.role, d);
        }
    }
    println!("  result: {}", if report.passed { "PASS" } else { "FAIL" });
}

fn fmt_opt(v: &Option<String>) -> String {
    match v {
        Some(s) => s.clone(),
        None => "-".into(),
    }
}

fn print_diagnostic(phase: &str, d: &vb_agent::plugin::Diagnostic) {
    let sev = match d.severity {
        vb_agent::plugin::Severity::Error => "ERROR",
        vb_agent::plugin::Severity::Warning => "WARN",
        vb_agent::plugin::Severity::Info => "INFO",
    };
    println!("    {} [{}] {}", sev, phase, d.message);
    if let Some(h) = &d.help {
        println!("      help: {}", h);
    }
}

fn print_general_outcome(outcome: &vb_agent::GeneralOutcome, json_only: bool) {
    if !json_only {
        if let Some(answer) = &outcome.answer {
            println!("{}", answer);
        }
    }
    println!("{}", serde_json::to_string_pretty(outcome).unwrap());
}

fn print_receipt(engine: &Engine, receipt: &vb_agent::Receipt, snapshot_hash: &str, json_only: bool) {
    if !json_only {
        if let Some(answer) = &receipt.final_answer {
            println!("{}", answer);
        }
    }
    if let Some(mut evidence) = engine.compactor_receipt_evidence() {
        evidence["effective_config_sha256"] = json!(snapshot_hash);
        #[derive(serde::Serialize)]
        struct OptInReceipt<'a> {
            #[serde(flatten)]
            receipt: &'a vb_agent::Receipt,
            compactor: serde_json::Value,
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&OptInReceipt {
                receipt,
                compactor: evidence
            })
            .unwrap()
        );
    } else {
        println!("{}", serde_json::to_string_pretty(receipt).unwrap());
    }
}

fn required(value: Option<String>, flag: &str, expected: &str) -> Result<String, ConfigError> {
    value
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| ConfigError::MissingValue {
            name: flag.into(),
            expected: expected.into(),
        })
}

const MAX_STDIN_PROMPT_BYTES: usize = 16 * 1024 * 1024;

/// Bounded stdin prompt reader (design §4.2): reads at most 16 MiB + 1 byte
/// via `Read::take`, rejects oversize or invalid UTF-8 without echoing stdin
/// content. Downstream context-budget and credential checks apply unchanged.
fn read_prompt_stdin_from<R: Read>(reader: R) -> Result<String, ConfigError> {
    let mut buf = Vec::new();
    reader
        .take((MAX_STDIN_PROMPT_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| ConfigError::InvalidValue {
            name: "--prompt-stdin".into(),
            value: "stdin read error".into(),
            expected: format!("readable UTF-8 prompt on stdin ({e})"),
        })?;
    if buf.len() > MAX_STDIN_PROMPT_BYTES {
        return Err(ConfigError::InvalidValue {
            name: "--prompt-stdin".into(),
            value: format!(">{MAX_STDIN_PROMPT_BYTES} bytes"),
            expected: format!("at most {MAX_STDIN_PROMPT_BYTES} bytes (16 MiB) of UTF-8 text"),
        });
    }
    String::from_utf8(buf).map_err(|_| ConfigError::InvalidValue {
        name: "--prompt-stdin".into(),
        value: "non-UTF-8 bytes".into(),
        expected: "valid UTF-8 text on stdin".into(),
    })
}

fn read_prompt_stdin() -> Result<String, ConfigError> {
    read_prompt_stdin_from(std::io::stdin().lock())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Run,
    General,
    Demo,
    Legacy,
}

/// Per-command usage, so `vb-agent <command> --help` never dead-ends in an
/// "unknown flag" error. Kept short: the global help remains the index.
fn mode_usage(mode: Mode) -> &'static str {
    match mode {
        Mode::Run => "usage: vb-agent run --worktree <dir> --goal <text> --verify -- <command> [args...]\n\
                      \n\
                      options: --approval-mode full|smart|ask   --headless   --json   --prompt-stdin   --allow-mock\n\
                      \x20         --loop react|focus|single|plugin:<id>   --plugin-dir <dir>   --tool-plugin <id>\n\
                      \x20         --compactor truncate|trace-fold|progressive-summary|plugin:<id>\n\
                      \x20         --session-dir <dir>   --resume <id>   --continue   --continue-active   --no-session   --no-checklist\n\
                      \x20         --config <file>   --profile <name>   --provider <name>   --model <slug>\n\
                      \x20         --scope <path>   --max-steps <n>   --max-wall-seconds <n>\n\
                      \x20         --max-tool-seconds <n>   --max-output-tokens <n>   --run-id <id>\n\
                      \n\
                      The host owns verification and the completion seal. See vb-agent --help for the command index.",
        Mode::General => "usage: vb-agent ask --worktree <dir> \"<prompt>\"\n\
                           \x20      vb-agent ask --worktree <dir> --prompt-stdin\n\
                           \n\
                           options: --approval-mode full|smart|ask   --headless   --json   --allow-mock\n\
                           \x20         --loop react|focus|single|plugin:<id>   --plugin-dir <dir>   --compactor <policy>\n\
                           \x20         --session-dir <dir>   --resume <id>   --continue   --continue-active   --no-session\n\
                           \x20         --config <file>   --profile <name>   --provider <name>   --model <slug>\n\
                           \n\
                           Ask never certifies task success; it exits 0 only for an answered, delivered outcome.",
        Mode::Demo => "usage: vb-agent demo [--allow-mock] [--json]\n\
                       \n\
                       Runs the self-contained demonstration against a mock provider.",
        Mode::Legacy => "usage: vb-agent [--list-models] [--config <file>] [--profile <name>] [--provider <name>]\n\
                         \n\
                         No command given. See vb-agent --help for the full command index.",
    }
}

fn validate_worktree(path: &Path) -> Result<(), ConfigError> {
    let invalid = || ConfigError::InvalidValue {
        name: "--worktree".into(),
        value: path.display().to_string(),
        expected: "an existing Git worktree root with a HEAD commit".into(),
    };
    if !path.is_dir() {
        return Err(invalid());
    }
    let root = vb_agent::git::git_run(path, &["rev-parse", "--show-toplevel"], None)
        .map_err(|_| invalid())?;
    if Path::new(&root).canonicalize().map_err(|_| invalid())?
        != path.canonicalize().map_err(|_| invalid())?
    {
        return Err(invalid());
    }
    vb_agent::git::git_run(path, &["rev-parse", "--verify", "HEAD^{commit}"], None)
        .map_err(|_| invalid())?;
    Ok(())
}

const DEFAULT_BUDGET: Budget = Budget {
    max_steps: 96,
    max_wall_seconds: Budget::MAX_RUN_SECONDS,
    max_tool_seconds: 120.0,
    max_output_tokens: 100_000,
};

fn number_override<T: std::str::FromStr>(
    flags: &Flags<'_>,
    name: &str,
    fallback: T,
    valid: impl FnOnce(&T) -> bool,
    expected: &str,
) -> Result<T, ConfigError> {
    let value = flags.one(name);
    let parsed = match &value {
        None => Some(fallback),
        Some(raw) => raw.parse().ok(),
    };
    parsed
        .filter(valid)
        .ok_or_else(|| ConfigError::InvalidValue {
            name: name.into(),
            value: value.unwrap_or_else(|| "from config budget".into()),
            expected: expected.into(),
        })
}

fn valid_seconds(seconds: &f64) -> bool {
    std::time::Duration::try_from_secs_f64(*seconds).is_ok_and(|duration| {
        !duration.is_zero() && std::time::Instant::now().checked_add(duration).is_some()
    })
}

// A clean relative selector may name a not-yet-created path, but its existing
// prefix must not escape via a symlink/junction. Runtime still owns enforcement.
fn validate_scope(root: &Path, scope: &str) -> Result<(), ConfigError> {
    let invalid = || ConfigError::InvalidValue {
        name: "--scope".into(),
        value: scope.into(),
        expected: "a worktree-relative path without parent traversal or an escaping link".into(),
    };
    if scope == "." {
        return Ok(());
    }
    if scope != scope.trim()
        || scope.is_empty()
        || scope.contains([':', '\\'])
        || Path::new(scope).components().any(|c| match c {
            std::path::Component::Normal(part) => part.eq_ignore_ascii_case(".git"),
            std::path::Component::CurDir => false,
            _ => true,
        })
    {
        return Err(invalid());
    }
    let rel = vb_agent::tools::lexical_rel(scope).map_err(|_| invalid())?;
    let root = root.canonicalize().map_err(|_| invalid())?;
    for prefix in rel.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        let path = root.join(prefix);
        match path.symlink_metadata() {
            Ok(_)
                if path.canonicalize().is_ok_and(|resolved| {
                    resolved.starts_with(&root) && !resolved.starts_with(root.join(".git"))
                }) =>
            {
                return Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            _ => return Err(invalid()),
        }
    }
    Ok(())
}

fn task_from_flags(
    flags: &Flags<'_>,
    resolved: &config::ResolvedConfig,
    stdin_prompt: Option<String>,
) -> Result<(TaskContract, PathBuf), ConfigError> {
    let worktree = PathBuf::from(required(
        flags.one("--worktree"),
        "--worktree",
        "a worktree directory",
    )?);
    if stdin_prompt.is_some() && flags.one("--goal").is_some() {
        return Err(ConfigError::InvalidValue {
            name: "--prompt-stdin".into(),
            value: "combined with --goal".into(),
            expected: "specify either --prompt-stdin or --goal, not both".into(),
        });
    }
    let goal = match stdin_prompt {
        Some(text) => required(Some(text), "--prompt-stdin", "non-empty task text on stdin")?,
        None => match flags.one("--goal") {
            Some(g) => required(Some(g), "--goal", "non-empty task text")?,
            None if flags.has("--continue-active") => String::new(),
            None => required(None, "--goal", "non-empty task text")?,
        },
    };
    let argv = flags.verify.ok_or_else(|| ConfigError::MissingValue {
        name: "--verify".into(),
        expected: VERIFY_SYNTAX.into(),
    })?;
    validate_worktree(&worktree)?;
    let scopes = flags.many("--scope");
    let scope_paths = if scopes.is_empty() {
        resolved.scope_paths.clone().unwrap_or_default()
    } else {
        scopes
    };
    for scope in &scope_paths {
        validate_scope(&worktree, scope)?;
    }
    if let vb_agent::policy::PolicyDecision::Denied(reason) = resolved.policy.check(argv) {
        return Err(ConfigError::InvalidValue {
            name: "--verify".into(),
            value: argv[0].clone(),
            expected: format!("an argv allowed by the effective command policy ({reason})"),
        });
    }
    let b = resolved.budget.as_ref().unwrap_or(&DEFAULT_BUDGET);
    let positive = |n: &usize| *n > 0;
    let count = "a positive integer";
    let seconds = "positive seconds representable as a deadline";
    let max_budget = Budget {
        max_steps: number_override(flags, "--max-steps", b.max_steps, positive, count)?,
        max_wall_seconds: number_override(
            flags,
            "--max-wall-seconds",
            b.max_wall_seconds,
            valid_seconds,
            seconds,
        )?,
        max_tool_seconds: number_override(
            flags,
            "--max-tool-seconds",
            b.max_tool_seconds,
            valid_seconds,
            seconds,
        )?,
        max_output_tokens: number_override(
            flags,
            "--max-output-tokens",
            b.max_output_tokens,
            positive,
            count,
        )?,
    };
    let task_id = required(
        Some(flags.one("--task-id").unwrap_or_else(|| "run".into())),
        "--task-id",
        "a non-empty task identifier",
    )?;
    let base_ref = required(
        Some(flags.one("--base-ref").unwrap_or_else(|| "HEAD".into())),
        "--base-ref",
        "a non-empty reference",
    )?;
    if flags.values.contains_key("--base-ref") {
        vb_agent::git::git_run(
            &worktree,
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{base_ref}^{{commit}}"),
            ],
            None,
        )
        .map_err(|_| ConfigError::InvalidValue {
            name: "--base-ref".into(),
            value: base_ref.clone(),
            expected: "a Git revision resolving to a commit".into(),
        })?;
    }
    Ok((
        TaskContract {
            task_id,
            goal,
            scope_paths,
            test_command: argv.to_vec(),
            verification: Some(VerificationPlan {
                steps: vec![VerificationStep {
                    id: "verify".into(),
                    command: argv.to_vec(),
                    expect: "exit_0".into(),
                    discriminating: true,
                }],
                baseline_capture: vec!["verify".into()],
                all_must_pass: true,
                // Ordinary coding runs observe improvement but do not require
                // it: a green baseline with a correct fix produces no
                // red-to-green transition, and demanding one turned the
                // experimental discriminator into an obstacle to delivery.
                // Strict manifests still request it explicitly.
                at_least_one_discriminating_improves: false,
            }),
            max_budget,
            base_ref,
        },
        worktree,
    ))
}

/// Build the General contract for `ask` without `--manifest` (design
/// §5.7): the single positional prompt becomes `contract.goal` with
/// `verification: None`. `--goal` is admitted as an alternative spelling;
/// specifying both is a config error (N-5 precedence decision).
fn general_contract_from_flags(
    flags: &Flags<'_>,
    resolved: &config::ResolvedConfig,
    stdin_prompt: Option<String>,
) -> Result<(TaskContract, PathBuf), ConfigError> {
    if flags.one("--goal").is_some() && flags.prompt.is_some() {
        return Err(ConfigError::InvalidValue {
            name: "prompt".into(),
            value: flags.prompt.unwrap_or_default().into(),
            expected: "specify either a positional prompt or --goal, not both".into(),
        });
    }
    if stdin_prompt.is_some() && (flags.one("--goal").is_some() || flags.prompt.is_some()) {
        return Err(ConfigError::InvalidValue {
            name: "--prompt-stdin".into(),
            value: "multiple prompt sources".into(),
            expected: "specify only one of positional prompt, --goal, or --prompt-stdin".into(),
        });
    }
    let from_stdin = stdin_prompt.is_some();
    let goal = match stdin_prompt {
        Some(text) => text,
        None => match flags.prompt {
            Some(p) => p.to_string(),
            None => flags.one("--goal").unwrap_or_default(),
        },
    };
    if goal.trim().is_empty() && !(flags.has("--continue-active") && !from_stdin) {
        return Err(ConfigError::MissingValue {
            name: if from_stdin { "--prompt-stdin" } else { "prompt" }.into(),
            expected: "a non-empty prompt: vb-agent ask --worktree <dir> \"<prompt>\"".into(),
        });
    }
    let worktree = PathBuf::from(flags.one("--worktree").ok_or(ConfigError::MissingValue {
        name: "--worktree".into(),
        expected: "--worktree <dir> required for ask; v1 General requires a worktree (design §8 limitation)".into(),
    })?);
    validate_worktree(&worktree)?;
    let scopes = flags.many("--scope");
    let scope_paths = if scopes.is_empty() {
        resolved.scope_paths.clone().unwrap_or_default()
    } else {
        scopes
    };
    for scope in &scope_paths {
        validate_scope(&worktree, scope)?;
    }
    let b = resolved.budget.as_ref().unwrap_or(&DEFAULT_BUDGET);
    let positive = |n: &usize| *n > 0;
    let count = "a positive integer";
    let seconds = "positive seconds representable as a deadline";
    let max_budget = Budget {
        max_steps: number_override(flags, "--max-steps", b.max_steps, positive, count)?,
        max_wall_seconds: number_override(
            flags,
            "--max-wall-seconds",
            b.max_wall_seconds,
            valid_seconds,
            seconds,
        )?,
        max_tool_seconds: number_override(
            flags,
            "--max-tool-seconds",
            b.max_tool_seconds,
            valid_seconds,
            seconds,
        )?,
        max_output_tokens: number_override(
            flags,
            "--max-output-tokens",
            b.max_output_tokens,
            positive,
            count,
        )?,
    };
    let task_id = required(
        Some(flags.one("--task-id").unwrap_or_else(|| "ask".into())),
        "--task-id",
        "a non-empty task identifier",
    )?;
    let base_ref = required(
        Some(flags.one("--base-ref").unwrap_or_else(|| "HEAD".into())),
        "--base-ref",
        "a non-empty reference",
    )?;
    if flags.values.contains_key("--base-ref") {
        vb_agent::git::git_run(
            &worktree,
            &[
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{base_ref}^{{commit}}"),
            ],
            None,
        )
        .map_err(|_| ConfigError::InvalidValue {
            name: "--base-ref".into(),
            value: base_ref.clone(),
            expected: "a Git revision resolving to a commit".into(),
        })?;
    }
    Ok((
        TaskContract {
            task_id,
            goal,
            scope_paths,
            test_command: vec![],
            verification: None,
            max_budget,
            base_ref,
        },
        worktree,
    ))
}

fn run(args: &[String], mode: Mode) -> Result<(), ConfigError> {
    run_inner(args, mode, None)
}

fn run_inner(
    args: &[String],
    mode: Mode,
    managed: Option<task_cli::ManagedRequest<'_>>,
) -> Result<(), ConfigError> {
    run_with_ui(args, mode, managed, None)
}

fn run_with_ui(
    args: &[String],
    mode: Mode,
    managed: Option<task_cli::ManagedRequest<'_>>,
    mut ui: Option<&mut interactive_cli::Turn>,
) -> Result<(), ConfigError> {
    let task_entry = std::time::Instant::now();
    let flags = Flags::parse(args, mode)?;
    let session_selection = config::resolve_session_selection(
        flags.has("--no-session"),
        flags.one("--resume").as_deref(),
        flags.has("--continue"),
        flags.one("--session-dir").as_deref(),
    )?;
    if flags.has("--continue-active")
        && !matches!(
            session_selection.mode,
            SessionMode::Resume(_) | SessionMode::Continue
        )
    {
        return Err(ConfigError::InvalidValue {
            name: "--continue-active".into(),
            value: "without --resume or --continue".into(),
            expected: "--continue-active requires --resume <id> or --continue".into(),
        });
    }
    let manifest = flags.one("--manifest");
    if mode == Mode::General && flags.prompt.is_some() && manifest.is_some() {
        return Err(ConfigError::InvalidManifest(
            "ask positional prompt cannot be combined with --manifest".into(),
        ));
    }
    if mode == Mode::General && flags.one("--goal").is_some() && manifest.is_some() {
        return Err(ConfigError::InvalidManifest(
            "ask --goal cannot be combined with --manifest".into(),
        ));
    }
    if flags.has("--prompt-stdin") && flags.one("--goal").is_some() {
        return Err(ConfigError::InvalidValue {
            name: "--prompt-stdin".into(),
            value: "combined with --goal".into(),
            expected: "specify either --prompt-stdin or --goal, not both".into(),
        });
    }
    if mode == Mode::General && flags.has("--prompt-stdin") && flags.prompt.is_some() {
        return Err(ConfigError::InvalidValue {
            name: "--prompt-stdin".into(),
            value: "combined with positional prompt".into(),
            expected: "specify either --prompt-stdin or a positional prompt, not both".into(),
        });
    }
    let generated = mode == Mode::Run && manifest.is_none();

    // --- E1: resolve the effective configuration (CLI > env > config > default)
    let cli = CliInput {
        loop_: flags.one("--loop"),
        compactor: flags.one("--compactor"),
        provider: flags.one("--provider"),
        model: flags.one("--model"),
        plugin_dir: flags.one("--plugin-dir"),
        tool_plugins: flags.many("--tool-plugin"),
        profile: flags.one("--profile"),
        capability_policy: flags.one("--capability-policy"),
        strategy_policy: flags.one("--strategy-policy"),
    };
    let config_path = flags.one("--config");
    let cli_run_id = flags.one("--run-id");
    let explicit_run_id =
        cli_run_id.or_else(|| std::env::var("VB_RUN_ID").ok().filter(|s| !s.is_empty()));
    if let Some(ref id) = explicit_run_id {
        if vb_agent::journal::validate_run_id(id).is_err() {
            return Err(ConfigError::InvalidValue {
                name: "--run-id".into(),
                value: id.clone(),
                expected: "1..=128 ASCII letters, digits, '-' or '_'".into(),
            });
        }
    }
    let (config_file, config_file_sha256) = match &config_path {
        Some(p) => {
            let (file, hash) = config::load_file_with_hash(Path::new(p))?;
            (Some(file), Some(hash))
        }
        None => (None, None),
    };
    let mut resolved = config::resolve(&cli, config_file.as_ref(), |name| {
        if name == "VB_POLICY" {
            if let Some(selected) = flags.one("--approval-mode") { return Some(selected); }
        }
        match std::env::var(name) {
            Ok(value) => Some(value),
            // An undecodable selector is present and invalid, not absent.
            Err(std::env::VarError::NotUnicode(_)) if matches!(name, "VB_COMPACTOR" | "VB_POLICY") => Some(String::new()),
            Err(std::env::VarError::NotUnicode(_)) if name == "VB_STRATEGY_POLICY" => {
                Some("\0invalid-utf8".into())
            }
            Err(_) => None,
        }
    })?;
    // Interactive Chat opts into the existing Chat SSE path only. Responses
    // API-key and SIWC Responses retain their buffered presentation paths.
    // Headless/programmatic defaults are untouched.
    if ui.is_some() && resolved.provider == ProviderSelector::OpenAi
        && resolved.auth != AuthKind::Siwc && resolved.wire == vb_agent::provider::WireApi::Chat {
        resolved.stream = true;
    }
    resolved.config_file = config_path.clone();
    resolved.config_file_sha256 = config_file_sha256;
    if resolved.context_policy == vb_agent::ContextPolicy::ProgressiveSummary
        && (flags.has("--list-models")
            || !matches!(mode, Mode::Run | Mode::General)
            || session_selection.mode == SessionMode::Disabled)
    {
        return Err(ConfigError::InvalidValue {
            name: "compactor selector".into(),
            value: "progressive-summary".into(),
            expected: "available only in an execution mode with a durable session".into(),
        });
    }
    if flags.has("--list-models") {
        if manifest.is_some()
            || flags.one("--worktree").is_some()
            || flags.one("--resume").is_some()
            || flags.has("--continue")
            || flags.has("--continue-active")
            || flags.one("--session-dir").is_some()
            || flags.has("--no-session")
            || flags.one("--run-id").is_some()
            || flags.one("--loop").is_some()
            || flags.one("--compactor").is_some()
            || flags.one("--plugin-dir").is_some()
            || !flags.many("--tool-plugin").is_empty()
            || flags.one("--capability-policy").is_some()
            || flags.one("--strategy-policy").is_some()
        {
            return Err(ConfigError::InvalidValue {
                name: "--list-models".into(),
                value: "combined with run/session options".into(),
                expected: "--list-models with optional --config, --profile, --provider, and --model".into(),
            });
        }
        if resolved.provider == ProviderSelector::Mock && resolved.provider_explicit {
            return Err(ConfigError::Provider(
                "--list-models requires an OpenAI-compatible provider, not mock".into(),
            ));
        }
        if resolved.auth == AuthKind::Siwc {
            let siwc_client = vb_agent::siwc::SiwcClient::from_env()
                .map_err(|e| ConfigError::Provider(e.to_string()))?;
            let siwc_status = siwc_client
                .status(resolved.account.as_deref())
                .map_err(|e| ConfigError::Provider(e.to_string()))?;
            let siwc_ts = siwc_client
                .token_source(resolved.account.as_deref())
                .map_err(|e| ConfigError::Provider(e.to_string()))?;
            let base_url = resolved
                .base_url
                .clone()
                .unwrap_or_else(|| siwc_client.policy().api_base_url.clone());
            let mut list_resolved = resolved.clone();
            list_resolved.provider = ProviderSelector::OpenAi;
            eprintln!(
                "{}",
                Snapshot::from_resolved(&list_resolved, false, "")
                    .with_siwc_identity(siwc_status.account_fingerprint, siwc_status.client_id)
                    .provider_banner()
            );
            let mut provider = OpenAiCompatProvider::from_siwc(
                &base_url,
                "",
                std::sync::Arc::new(siwc_ts),
            )
            .map_err(|e| ConfigError::Provider(e.to_string()))?;
            if let Some(secs) = resolved.timeout_secs {
                provider = provider.with_timeout(std::time::Duration::from_secs(secs));
            }
            match provider.list_models() {
                Ok(ids) => {
                    for id in &ids {
                        println!("{}", id);
                    }
                }
                Err(e) => {
                    eprintln!("list-models failed: {}", e);
                    std::process::exit(1);
                }
            }
            return Ok(());
        }
        for (k, v) in &resolved.env {
            std::env::set_var(k, v);
        }
        let mut list_resolved = resolved.clone();
        list_resolved.provider = ProviderSelector::OpenAi;
        let api_key_present = std::env::var(&list_resolved.api_key_env)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        eprintln!(
            "{}",
            Snapshot::from_resolved(&list_resolved, api_key_present, "").provider_banner()
        );
        let provider = OpenAiCompatProvider::from_env_with_key_name(&resolved.api_key_env)
            .map_err(|e| ConfigError::Provider(e.to_string()))?
            .with_wire_api(resolved.wire);
        match provider.list_models() {
            Ok(ids) => {
                for id in &ids {
                    println!("{}", id);
                }
            }
            Err(e) => {
                eprintln!("list-models failed: {}", e);
                std::process::exit(1);
            }
        }
        return Ok(());
    }
    if let Some(value) = flags.one("--approval-mode") {
        if resolved.policy.command_mode.is_none() {
            return Err(ConfigError::InvalidValue { name: "--approval-mode".into(), value, expected: "full, smart, or ask".into() });
        }
    }
    if (mode == Mode::Run || mode == Mode::General) && resolved.policy.command_mode.is_none() {
        if resolved.policy_explicit {
            return Err(ConfigError::InvalidValue { name: "command policy for run".into(), value: resolved.policy_name,
                expected: "full, smart, or ask; legacy policies are for demo and legacy replay".into() });
        }
        let prev_web = resolved.policy.web.take();
        let prev_memory = resolved.policy.memory.take();
        resolved.policy = vb_agent::policy::PolicyManifest::for_mode(vb_agent::policy::CommandMode::Ask);
        resolved.policy.web = prev_web;
        resolved.policy.memory = prev_memory;
        resolved.policy_name = "ask".into();
    }
    if mode != Mode::Run && mode != Mode::General && resolved.policy.command_mode.is_some() {
        return Err(ConfigError::InvalidValue { name: "command policy for demo or legacy replay".into(), value: resolved.policy_name,
            expected: "default or shell; use vb-agent run or ask for approval modes".into() });
    }
    let headless = flags.has("--headless");
    if headless {
        match resolved.policy.command_mode {
            Some(vb_agent::policy::CommandMode::Full | vb_agent::policy::CommandMode::Smart) => {}
            _ => {
                return Err(ConfigError::InvalidValue {
                    name: "--headless command policy".into(),
                    value: resolved.policy_name,
                    expected: "--approval-mode full|smart (ask mode is refused under --headless)"
                        .into(),
                });
            }
        }
        if resolved.provider == ProviderSelector::Mock && !flags.has("--allow-mock") {
            return Err(ConfigError::InvalidValue {
                name: "--headless provider".into(),
                value: "mock".into(),
                expected: "a real provider (--provider openai or a profile with kind: openai), or pass --allow-mock to run the deterministic mock under --headless".into(),
            });
        }
    }
    {
        match std::env::var("VB_DENY_PROGRAMS") {
            Ok(value) => {
                let denied: Vec<String> = serde_json::from_str(&value).map_err(|_| ConfigError::InvalidManifest("VB_DENY_PROGRAMS must be a JSON array of executable basenames".into()))?;
                if denied.iter().any(|name| name.trim() != name || name.is_empty() || name.contains(['/', '\\', '\0', ':', '*', '?']) || name.chars().any(char::is_control)) {
                    return Err(ConfigError::InvalidManifest("VB_DENY_PROGRAMS contains an invalid executable basename".into()));
                }
                resolved.policy.deny_programs = denied;
            }
            Err(std::env::VarError::NotPresent) => {},
            Err(_) => return Err(ConfigError::InvalidManifest("VB_DENY_PROGRAMS must be UTF-8".into())),
        }
    }
    if let Some(value) = flags.one("--authorize-verification") {
        if generated || value != "yes" {
            return Err(ConfigError::InvalidValue { name: "--authorize-verification".into(), value,
                expected: "yes, only with run --manifest".into() });
        }
    }
    if mode != Mode::General && !generated && resolved.policy.command_mode.is_some()
        && flags.one("--authorize-verification").as_deref() != Some("yes")
    {
        return Err(ConfigError::InvalidManifest("mode-based runs with --manifest require --authorize-verification yes".into()));
    }
    if mode == Mode::Run || mode == Mode::General {
        if let Some(model) = &resolved.model {
            if resolved.provider != ProviderSelector::OpenAi {
                return Err(ConfigError::ModelRequiresOpenAi);
            }
            if model.trim().is_empty() {
                return Err(ConfigError::MissingValue {
                    name: "--model".into(),
                    expected: "a non-empty model ID".into(),
                });
            }
        } else if resolved.auth == AuthKind::Siwc {
            return Err(ConfigError::MissingValue {
                name: "--model".into(),
                expected: "an explicit model slug is required when provider.auth=siwc (run `vb-agent --list-models` to list available slugs)".into(),
            });
        }
    }
    // C7: for auth=siwc, validate stored credentials BEFORE provider construction,
    // snapshot publication, worktree side-dir, or session/journal allocation.
    // run/ask NEVER open a browser and NEVER fall back to OPENAI_API_KEY or mock.
    let siwc_ready = if resolved.auth == AuthKind::Siwc {
        let client = vb_agent::siwc::SiwcClient::from_env()
            .map_err(|e| ConfigError::Provider(e.to_string()))?;
        let status = client
            .status(resolved.account.as_deref())
            .map_err(|e| ConfigError::Provider(e.to_string()))?;
        let ts = client
            .token_source(resolved.account.as_deref())
            .map_err(|e| ConfigError::Provider(e.to_string()))?;
        Some((client, status, ts))
    } else {
        None
    };
    if mode == Mode::Legacy && manifest.is_none() {
        return Err(ConfigError::MissingValue {
            name: "command".into(),
            expected: "run, demo or plugin check; see vb-agent --help".into(),
        });
    }

    if managed.is_some() && resolved.strategy_policy.is_some() {
        return Err(ConfigError::Session(
            "managed execution requires built-in ReAct and does not admit strategy_policy".into(),
        ));
    }
    if mode == Mode::Demo && resolved.strategy_policy.is_some() {
        return Err(ConfigError::InvalidManifest(
            "strategy policy applies only to standard Execute (run) and General (ask) dispatch, not demo"
                .into(),
        ));
    }
    if managed.is_some()
        && (resolved.loop_kind != vb_agent::LoopKind::React
            || resolved.compactor_plugin.is_some()
            || resolved.prompt.is_some()
            || resolved.capability_policy.is_some()
            || resolved.plugin_dir.is_some()
            || !resolved.tool_plugins.is_empty())
    {
        return Err(ConfigError::Session(
            "managed runs do not admit plugin or auxiliary prompt configuration".into(),
        ));
    }
    let bind_compactor = |resolved: &config::ResolvedConfig| {
        resolved
            .compactor_plugin
            .as_deref()
            .map(|id| {
                vb_agent::compactor::BoundCompactorV1::load_plugin(
                    id,
                    resolved.plugin_dir.as_deref().map(Path::new),
                    resolved.context_budget,
                )
                .map_err(|e| {
                    ConfigError::InvalidManifest(format!("compactor admission refused: {e}"))
                })
            })
            .transpose()
    };
    // The legacy replay invocation historically admitted compactor descriptors
    // before reading the manifest. This only reads/hashes local plugin files.
    // Capacity-aware bindings also need the manifest output reserve.
    let early_bind = mode == Mode::Legacy && resolved.context_capacity().is_none();
    let legacy_compactor = if early_bind {
        bind_compactor(&resolved)?
    } else {
        None
    };

    let stdin_prompt = if let Some(turn) = ui.as_ref() {
        Some(turn.prompt.clone())
    } else if flags.has("--prompt-stdin") {
        Some(read_prompt_stdin()?)
    } else {
        None
    };

    // --- Manifest and worktree (source manifest is never mutated)
    let generated_ask = mode == Mode::General && manifest.is_none();
    let (mut contract, worktree) = if generated {
        task_from_flags(&flags, &resolved, stdin_prompt)?
    } else if mode == Mode::General && manifest.is_none() {
        general_contract_from_flags(&flags, &resolved, stdin_prompt)?
    } else if let Some(manifest_path) = manifest {
        if !Path::new(&manifest_path).is_file() {
            return Err(ConfigError::MissingFile(manifest_path));
        }
        let worktree_path = required(
            flags.one("--worktree"),
            "--worktree",
            "--worktree <dir> required with --manifest",
        )?;
        let json = fs::read_to_string(&manifest_path)
            .map_err(|e| ConfigError::InvalidManifest(e.to_string()))?;
        let c: TaskContract =
            serde_json::from_str(&json).map_err(|e| ConfigError::InvalidManifest(e.to_string()))?;
        let path = PathBuf::from(worktree_path);
        if mode == Mode::General && c.verification.is_some() {
            return Err(ConfigError::InvalidManifest(
                "general mode (ask) requires verification: None; plan-bearing manifest rejected".into(),
            ));
        }
        if mode == Mode::Run || mode == Mode::General {
            validate_worktree(&path)?;
        }
        (c, path)
    } else {
        // Built-in synthetic demo: broken `add` in a throwaway fixture repo.
        let dir = demo_dir();

        let c: TaskContract = serde_json::from_value(json!({
            "task_id": "demo-fix-add",
            "goal": "Fix add(a, b) so add(1,2) == 3; run cargo test to verify.",
            "scope_paths": ["src"],
            "test_command": ["cargo", "test"],
            "verification": {
                "steps": [
                    {"id": "tests", "command": ["cargo", "test"], "expect": "exit_0", "discriminating": true}
                ],
                "baseline_capture": ["tests"],
                "all_must_pass": true,
                "at_least_one_discriminating_improves": true
            },
            "max_budget": {"max_steps": 8, "max_wall_seconds": 300.0, "max_tool_seconds": 120.0, "max_output_tokens": 100000},
            "base_ref": "HEAD"
        }))
        .expect("demo contract");
        (c, dir)
    };

    // Apply the config's manifest patches in memory (budget, scope).
    if generated {
        // Capture the effective values (not a profile patch superseded by CLI).
        resolved.budget = Some(contract.max_budget.clone());
        resolved.scope_paths = Some(contract.scope_paths.clone());
    } else {
        // Do not overwrite --max-output-tokens (or other explicit ask limits)
        // with profile defaults a second time after parsing flags.
        if generated_ask {
            resolved.budget = Some(contract.max_budget.clone());
        } else if let Some(b) = &resolved.budget {
            contract.max_budget = b.clone();
        }
        if let Some(s) = &resolved.scope_paths {
            contract.scope_paths = s.clone();
        }
        if mode == Mode::Run {
            if contract.goal.trim().is_empty() {
                return Err(ConfigError::InvalidManifest(
                    "goal must not be blank".into(),
                ));
            }
            let plan = contract
                .verification
                .as_ref()
                .filter(|p| !p.steps.is_empty())
                .ok_or_else(|| {
                    ConfigError::InvalidManifest("a non-empty verification plan is required".into())
                })?;
            for step in &plan.steps {
                if step.command.iter().any(|arg| arg.contains('\0'))
                    || matches!(
                        resolved.policy.check(&step.command),
                        vb_agent::policy::PolicyDecision::Denied(_)
                    )
                {
                    return Err(ConfigError::InvalidManifest(format!(
                        "invalid verification argv for step {:?}",
                        step.id
                    )));
                }
            }
            for scope in &contract.scope_paths {
                // Preserve the existing manifest's ROOT spelling and Windows separators.
                let scope = scope.trim();
                if !scope.is_empty() {
                    let native = if cfg!(windows) {
                        scope.replace('\\', "/")
                    } else {
                        scope.to_owned()
                    };
                    validate_scope(&worktree, &native)?;
                }
            }
            let budget = &contract.max_budget;
            if budget.max_steps == 0
                || budget.max_output_tokens == 0
                || !valid_seconds(&budget.max_wall_seconds)
                || !valid_seconds(&budget.max_tool_seconds)
            {
                return Err(ConfigError::InvalidManifest(
                    "budget limits must be positive and time limits representable".into(),
                ));
            }
        } else if mode == Mode::General {
            // Inverse of the Run plan requirement (design §5.2/§5.7):
            // verification must be None (prompt-built by construction;
            // manifest checked at load), goal non-blank, budget positive.
            if contract.verification.is_some() {
                return Err(ConfigError::InvalidManifest(
                    "general mode (ask) requires verification: None; plan-bearing manifest rejected".into(),
                ));
            }
            if contract.goal.trim().is_empty() {
                return Err(ConfigError::InvalidManifest(
                    "goal must not be blank".into(),
                ));
            }
            for scope in &contract.scope_paths {
                let scope = scope.trim();
                if !scope.is_empty() {
                    let native = if cfg!(windows) {
                        scope.replace('\\', "/")
                    } else {
                        scope.to_owned()
                    };
                    validate_scope(&worktree, &native)?;
                }
            }
            let budget = &contract.max_budget;
            if budget.max_steps == 0
                || budget.max_output_tokens == 0
                || !valid_seconds(&budget.max_wall_seconds)
                || !valid_seconds(&budget.max_tool_seconds)
            {
                return Err(ConfigError::InvalidManifest(
                    "budget limits must be positive and time limits representable".into(),
                ));
            }
        }
    }

    resolved.bind_context(contract.max_budget.max_output_tokens)?;

    // --- E2: snapshot, created after resolution and before execution.
    let resolved_manifest_json = serde_json::to_string_pretty(&contract)
        .map_err(|e| ConfigError::InvalidManifest(e.to_string()))?;
    let resolved_manifest_sha256 = vb_agent::types::sha256_hex(resolved_manifest_json.as_bytes());
    let cred_check_names: &[String] = if resolved.auth == AuthKind::Siwc {
        &[]
    } else {
        std::slice::from_ref(&resolved.api_key_env)
    };
    if resolved.policy.command_mode.is_some()
        && vb_agent::policy::contains_credential(&resolved_manifest_json, cred_check_names)
    {
        return Err(ConfigError::InvalidManifest("configured credential literal in task data".into()));
    }
    let approval_model_selector = std::env::var("VB_APPROVAL_MODEL");
    let review_model = if resolved.policy.command_mode == Some(vb_agent::policy::CommandMode::Smart) {
        match approval_model_selector.clone() {
            Ok(model) if !model.trim().is_empty() && resolved.provider == ProviderSelector::OpenAi => Some(model.trim().to_string()),
            Err(std::env::VarError::NotPresent) => None,
            _ => return Err(ConfigError::InvalidManifest("VB_APPROVAL_MODEL requires a nonblank model and the openai provider".into())),
        }
    } else {
        if !matches!(approval_model_selector, Err(std::env::VarError::NotPresent)) {
            return Err(ConfigError::InvalidValue { name: "VB_APPROVAL_MODEL".into(), value: "set".into(),
                expected: "only with --approval-mode smart".into() });
        }
        None
    };
    // Validate policy bytes before publishing run identity or spawning any plugin.
    // Keep these exact bytes bound to the snapshot and install the parsed value;
    // a second file read would permit an unrecorded policy switch.
    let (cap_policy, cap_policy_sha256) = match &resolved.capability_policy {
        Some(path) => {
            let bytes = fs::read(path).map_err(|e| {
                ConfigError::InvalidManifest(format!("capability policy refused: {}", e))
            })?;
            let text = std::str::from_utf8(&bytes).map_err(|e| {
                ConfigError::InvalidManifest(format!("capability policy refused: {}", e))
            })?;
            let policy = vb_agent::broker::AuthorizationPolicy::from_json(text).map_err(|e| {
                ConfigError::InvalidManifest(format!("capability policy refused: {}", e))
            })?;
            (Some(policy), Some(vb_agent::types::sha256_hex(&bytes)))
        }
        None => (None, None),
    };
    let secret_envs = if resolved.auth == AuthKind::Siwc {
        Vec::new()
    } else {
        let mut s = vec![resolved.api_key_env.clone()];
        if resolved.policy.command_mode.is_some()
            && !resolved.api_key_env.eq_ignore_ascii_case("OPENAI_API_KEY")
        {
            s.push("OPENAI_API_KEY".into());
        }
        s
    };
    // PC-6a C1/C2/C3: resolve the effective loop binding exactly once from
    // host-owned policy bytes outside the worktree before snapshot publication
    // and plugin registration.
    let strategy_decision = match resolved.strategy_policy.as_deref() {
        Some(raw_path) => {
            let registry = vb_agent::strategy::StrategyRegistry::v1_builtin();
            let available_capabilities = std::collections::BTreeSet::new();
            let decision = registry
                .bind_host_policy(
                    Path::new(raw_path),
                    &worktree,
                    &secret_envs,
                    &available_capabilities,
                )
                .map_err(|err| {
                    let value =
                        if err == vb_agent::strategy::HostPolicyPathError::ContainsCredential {
                            "<redacted>".to_string()
                        } else {
                            raw_path.to_string()
                        };
                    ConfigError::InvalidValue {
                        name: "strategy_policy".into(),
                        value,
                        expected: err.to_string(),
                    }
                })?;
            Some(decision)
        }
        None => None,
    };
    let effective_loop_kind = strategy_decision
        .as_ref()
        .map(|d| d.loop_kind.clone())
        .unwrap_or_else(|| resolved.loop_kind.clone());
    let prompt_context = match (&resolved.prompt, &config_path) {
        (Some(settings), Some(path)) if mode != Mode::Demo => {
            let dir = Path::new(path).parent().unwrap_or(Path::new("."));
            vb_agent::prompt_context::PreparedContext::prepare(
                settings, dir, &worktree, &secret_envs,
            ).map_err(ConfigError::InvalidManifest)?
        }
        (Some(_), _) => return Err(ConfigError::InvalidManifest("prompt configuration requires an explicit worktree (use run)".into())),
        _ => None,
    };
    // Input validation precedes provider construction, plugin loading and evidence publication.
    let _interactive_environment = ui.as_ref().map(|_| interactive_cli::EnvironmentRestore::capture(&resolved.env));
    for (k, v) in &resolved.env {
        std::env::set_var(k, v);
    }
    let api_key_present = if resolved.auth == AuthKind::Siwc {
        false
    } else {
        std::env::var(&resolved.api_key_env)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    };
    let external_compactor = if early_bind {
        legacy_compactor
    } else {
        bind_compactor(&resolved)?
    };
    let mut snapshot =
        Snapshot::from_resolved(&resolved, api_key_present, &resolved_manifest_sha256)
            .with_capability_policy_hash(cap_policy_sha256);
    if let Some(ref decision) = strategy_decision {
        snapshot = snapshot.with_strategy_binding(decision);
    }
    if let Some((_, ref st, _)) = siwc_ready {
        snapshot = snapshot.with_siwc_identity(st.account_fingerprint.clone(), st.client_id.clone());
    }
    snapshot.approval_model = review_model.clone();
    if mode == Mode::General {
        snapshot.intent = Some("general".into());
    }
    snapshot.prompt_context = prompt_context.as_ref().map(|ctx| ctx.evidence());
    if let Some(binding) = &external_compactor {
        snapshot.compactor = binding.evidence();
    }
    let bound_compactor = external_compactor.or_else(|| resolved.summary_binding());
    if let Some(request) = &managed {
        if resolved.provider != ProviderSelector::OpenAi
            || resolved.provider_order.is_some()
            || resolved.provider_strict
            || resolved.base_url.as_deref().is_none_or(|url| {
                reqwest::Url::parse(url).ok().is_none_or(|u| {
                    !matches!(u.scheme(), "http" | "https")
                        || u.host_str().is_none()
                        || !u.username().is_empty()
                        || u.password().is_some()
                        || u.query().is_some()
                        || u.fragment().is_some()
                })
            })
            || resolved
                .model
                .as_deref()
                .is_none_or(|m| m.trim().is_empty())
            || !api_key_present
        {
            return Err(ConfigError::Session("managed runs require an explicit OpenAI route/model and no auxiliary configuration".into()));
        }
        let mut manager = vb_agent::session::SessionStore::open_for_resume(
            request.dir,
            request.manager,
            &worktree,
        )
        .map_err(|e| ConfigError::Session(e.to_string()))?;
        let effective: serde_json::Value = serde_json::from_str(&snapshot.to_json())
            .map_err(|e| ConfigError::Session(e.to_string()))?;
        let cfg = EngineConfig {
            model_id: resolved.model.clone().unwrap(),
            worktree,
            index_path: PathBuf::new(),
            journal_path: PathBuf::new(),
            policy: resolved.policy,
            scope_paths: contract.scope_paths.clone(),
            context_budget_tokens: resolved.context_budget,
            context_policy: resolved.context_policy,
            generated_roots: resolved
                .generated_roots
                .unwrap_or_else(default_generated_roots),
            candidate_overrides: resolved.candidate_overrides.unwrap_or_default(),
            loop_kind: resolved.loop_kind,
            plugin_dir: resolved.plugin_dir.map(PathBuf::from),
            tool_plugins: resolved.tool_plugins,
        };
        let output = if matches!(request.verb, "bind" | "goal-bind") {
            let digest = if let Some(policy) = &request.goal_policy {
                Engine::bind_goal_task(
                    &mut manager,
                    request.id,
                    contract,
                    &cfg,
                    &effective,
                    &secret_envs,
                    policy.clone(),
                )
            } else {
                Engine::bind_managed_task(
                    &mut manager,
                    request.id,
                    contract,
                    &cfg,
                    &effective,
                    &secret_envs,
                )
            }
            .map_err(ConfigError::Session)?;
            json!({"spec_digest":digest, "execution_authorized":false})
        } else {
            eprintln!("{}", snapshot.provider_banner());
            let provider = OpenAiCompatProvider::from_env_with_key_name(&resolved.api_key_env)
                .map_err(|e| ConfigError::Provider(e.to_string()))?
                .with_wire_api(resolved.wire)
                .with_model(&cfg.model_id)
                .with_thinking_disabled(resolved.disable_thinking)
                .with_provider_profile(&resolved.profile)
                .with_cache_capability_opt(resolved.cache_capability.clone())
                .with_retries(0);
            let run = if request.verb.starts_with("goal-") {
                Engine::run_goal_task
            } else {
                Engine::run_managed_task
            };
            let receipt = run(
                &mut manager,
                request.id,
                request.digest.unwrap(),
                matches!(request.verb, "resume" | "goal-resume"),
                &contract,
                cfg,
                &effective,
                secret_envs,
                &provider,
                &CancellationToken::new(),
            )
            .map_err(ConfigError::Session)?;
            json!({"receipt":receipt, "task":manager.task_board(Some(request.id)).map_err(|e| ConfigError::Session(e.to_string()))?})
        };
        println!("{output}");
        return Ok(());
    }
    let pid = std::process::id();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let index_path = std::env::temp_dir().join(format!("vbag-index-{}-{}.tmp", pid, now));

    // Provider selection: `--provider openai` builds the real provider from the
    // (now effective) environment (or SIWC TokenSource when auth=siwc); the demo
    // path uses the deterministic mock.
    if ui.is_none() { eprintln!("{}", snapshot.provider_banner()); }
    let siwc_reviewer_client = siwc_ready.as_ref().map(|(c, _, _)| c.clone());
    let openai_provider: Option<OpenAiCompatProvider> = match (resolved.provider, siwc_ready) {
        (ProviderSelector::OpenAi, Some((client, _, ts))) => {
            let base_url = resolved
                .base_url
                .clone()
                .unwrap_or_else(|| client.policy().api_base_url.clone());
            let model = resolved
                .model
                .as_deref()
                .filter(|m| !m.trim().is_empty())
                .ok_or_else(|| ConfigError::MissingValue {
                    name: "--model".into(),
                    expected: "an explicit model slug is required when provider.auth=siwc".into(),
                })?;
            let mut p = OpenAiCompatProvider::from_siwc(
                &base_url,
                model,
                std::sync::Arc::new(ts),
            )
            .map_err(|e| ConfigError::Provider(e.to_string()))?
            .with_pricing_opt(resolved.pricing)
            .with_provider_profile(&resolved.profile)
            .with_cache_capability_opt(resolved.cache_capability.clone());
            if let Some(secs) = resolved.timeout_secs {
                p = p.with_timeout(std::time::Duration::from_secs(secs));
            }
            Some(p)
        }
        (ProviderSelector::OpenAi, None) => {
            let p = OpenAiCompatProvider::from_env_with_key_name(&resolved.api_key_env)
                .map_err(|e| ConfigError::Provider(e.to_string()))?
                .with_wire_api(resolved.wire);
            let p = match &resolved.model {
                Some(m) => p.with_model(m),
                None => p,
            };
            // PA-1b: Chat-wire streaming opt-in (config-resolved; default off).
            // Auxiliary reviewer and SIWC constructions deliberately exclude it.
            let p = p
                .with_stream_chat(resolved.stream)
                .with_thinking_disabled(resolved.disable_thinking)
                .with_provider_profile(&resolved.profile)
                .with_cache_capability_opt(resolved.cache_capability.clone());
            Some(p)
        }
        (ProviderSelector::Mock, _) => None,
    };
    let mock_provider = if ui.is_some() {
        // Chat mock is deliberately non-mutating, unlike the demo fixture.
        MockProvider::new(vec![MockProvider::text("Mock reply (no provider request made).")])
    } else if generated && cli.provider.as_deref() != Some("mock") {
        // Default mock selection must not overwrite an arbitrary user's source.
        MockProvider::new(vec![MockProvider::text("no live provider selected")])
    } else {
        let mut script = vec![MockProvider::tool_call(
            "1",
            "write_file",
            json!({"path": "src/lib.rs", "content": FIXED}),
        )];
        if generated {
            // The explicitly selected mock is a fixture driver: exercise the
            // same post-edit review step as a real run, without bypassing it.
            script.push(MockProvider::tool_call("2", "git_diff", json!({})));
        }
        script.push(MockProvider::text("fixed add; verification should pass"));
        MockProvider::new(script)
    };
    let model_id = match &openai_provider {
        Some(p) => p.model().to_string(),
        None => "mock".into(),
    };
    let provider: &dyn ModelProvider = match &openai_provider {
        Some(p) => p,
        None => &mock_provider,
    };

    // Publish the immutable, content-addressed snapshot and resolved manifest
    // beside the worktree BEFORE allocating a run journal or constructing the
    // engine. `Engine::new` creates the per-run journal exclusively and spawns
    // tool plugins, so a publication failure must be detected before either
    // side effect (fail closed).
    let effective_session_dir = match (&session_selection.mode, &session_selection.session_dir) {
        (SessionMode::Disabled, _) => None,
        (_, Some(dir)) => Some(dir.clone()),
        (_, None) => Some(
            vb_agent::session::default_session_dir()
                .map_err(|e| ConfigError::Session(e.to_string()))?,
        ),
    };
    if mode == Mode::Demo {
        build_fixture(&worktree);
    }
    // Finding 7: reject any session root that resolves inside the target worktree
    // BEFORE creating any files, snapshots, or journals (including default profile dir).
    if let Some(ref dir) = effective_session_dir {
        vb_agent::session::reject_session_dir_inside_worktree(dir, &worktree)
            .map_err(|e| ConfigError::Session(e.to_string()))?;
    }
    if let Some(ref mp) = resolved.policy.memory {
        mp.validate_against_worktree(&worktree).map_err(|msg| {
            ConfigError::InvalidValue {
                name: "memory.store_dir".into(),
                value: mp.store_dir.clone(),
                expected: msg,
            }
        })?;
    }
    // Finding 7 (cwd scope): `--continue` is cwd-scoped; verify the process's canonical
    // cwd matches the canonical target worktree before attaching a session.
    if session_selection.mode == SessionMode::Continue {
        let cwd = std::env::current_dir().map_err(|e| {
            ConfigError::Session(format!(
                "cannot resolve current working directory for --continue: {e}"
            ))
        })?;
        let canon_cwd = vb_agent::session::canonical_workspace_root(&cwd)
            .map_err(|e| ConfigError::Session(e.to_string()))?;
        let canon_wt = vb_agent::session::canonical_workspace_root(&worktree)
            .map_err(|e| ConfigError::Session(e.to_string()))?;
        let matches = if cfg!(windows) {
            canon_cwd.eq_ignore_ascii_case(&canon_wt)
        } else {
            canon_cwd == canon_wt
        };
        if !matches {
            return Err(ConfigError::Session(format!(
                "--continue is cwd-scoped: current working directory {} does not match target worktree {}",
                canon_cwd, canon_wt
            )));
        }
    }
    // Validate and lock resumed/continued sessions before publishing snapshots or
    // allocating a run journal so refused resumes leave zero side effects.
    let mut session_store = match (&session_selection.mode, &effective_session_dir) {
        (SessionMode::Resume(id), Some(dir)) => Some(
            vb_agent::session::SessionStore::open_for_resume(dir, id, &worktree)
                .map_err(|e| ConfigError::Session(e.to_string()))?,
        ),
        (SessionMode::Continue, Some(dir)) => Some(
            vb_agent::session::SessionStore::open_latest_for_workspace(dir, &worktree)
                .map_err(|e| ConfigError::Session(e.to_string()))?,
        ),
        _ => None,
    };
    if let Some(reason) = session_store
        .as_ref()
        .and_then(vb_agent::session::SessionStore::execution_refusal)
    {
        return Err(ConfigError::Session(reason.into()));
    }
    if flags.has("--continue-active")
        && session_store
            .as_ref()
            .and_then(|s| s.resumed())
            .is_none_or(|r| r.pinned_prefix.is_none())
    {
        return Err(ConfigError::Session(
            "--continue-active requires an existing unfinished request in the resumed session"
                .into(),
        ));
    }
    let checklist_enabled = mode == Mode::Run && !flags.has("--no-checklist")
        && session_store.as_ref().map_or(session_selection.mode == SessionMode::CreateNew,
            vb_agent::session::SessionStore::supports_checklist);
    snapshot.durable_checklist = checklist_enabled.then_some(true);
    let snapshot_json = snapshot.to_json();
    let side_dir = vb_agent::journal::side_dir_for_worktree(&worktree)
        .map_err(|e| ConfigError::SnapshotWrite(e.to_string()))?;
    fs::create_dir_all(&side_dir).map_err(|e| ConfigError::SnapshotWrite(e.to_string()))?;
    let snapshot_hash = snapshot.hash();
    let snapshot_path = side_dir.join(format!("effective-config-{}.json", snapshot_hash));
    publish_immutable(&snapshot_path, snapshot_json.as_bytes(), &snapshot_hash)?;
    let manifest_path = side_dir.join(format!(
        "resolved-manifest-{}.json",
        resolved_manifest_sha256
    ));
    publish_immutable(
        &manifest_path,
        resolved_manifest_json.as_bytes(),
        &resolved_manifest_sha256,
    )?;
    let published_snapshot =
        fs::read(&snapshot_path).map_err(|e| ConfigError::SnapshotWrite(e.to_string()))?;
    let published_snapshot_hash = vb_agent::types::sha256_hex(&published_snapshot);
    if published_snapshot_hash != snapshot_hash {
        return Err(ConfigError::SnapshotWrite(format!(
            "snapshot read-back hash mismatch: expected {}, got {}",
            snapshot_hash, published_snapshot_hash
        )));
    }
    let published_manifest =
        fs::read(&manifest_path).map_err(|e| ConfigError::SnapshotWrite(e.to_string()))?;
    let published_manifest_hash = vb_agent::types::sha256_hex(&published_manifest);
    if published_manifest_hash != resolved_manifest_sha256 {
        return Err(ConfigError::SnapshotWrite(format!(
            "resolved manifest read-back hash mismatch: expected {}, got {}",
            resolved_manifest_sha256, published_manifest_hash
        )));
    }

    if session_store.is_none() {
        if let (SessionMode::CreateNew, Some(dir)) =
            (&session_selection.mode, &effective_session_dir)
        {
            let store = if checklist_enabled {
                vb_agent::session::SessionStore::create_with_checklist(dir, &worktree)
            } else {
                vb_agent::session::SessionStore::create(dir, &worktree)
            };
            session_store = Some(store.map_err(|e| ConfigError::Session(e.to_string()))?);
        }
    }
    let session_info = session_store
        .as_ref()
        .map(|s| (s.session_id().to_string(), s.jsonl_path().to_path_buf()));
    if let Some(turn) = ui.as_deref_mut() {
        turn.session_id = session_info.as_ref().map(|(id, _)| id.clone());
        turn.model = Some(model_id.clone());
        let presentation = if resolved.auth == AuthKind::Siwc || resolved.wire == vb_agent::provider::WireApi::Responses {
            "buffered Responses presentation"
        } else if resolved.provider == ProviderSelector::Mock { "offline mock" } else { "streaming Chat" };
        let _ = turn.events.send(vb_agent::interaction::RuntimeEvent::Notice(format!(
            "session: {} | model: {} | {}", turn.session_id.as_deref().unwrap_or("none"), model_id, presentation,
        )));
    }

    let (run_id, journal_path) = vb_agent::journal::allocate_run_journal_path_with_id(
        &worktree,
        &side_dir,
        explicit_run_id.as_deref(),
    )
    .map_err(|e| ConfigError::SnapshotWrite(format!("journal path allocation failed: {}", e)))?;

    let mode_based = resolved.policy.command_mode.is_some();
    let cfg = EngineConfig {
        model_id,
        worktree: worktree.clone(),
        index_path,
        journal_path,
        policy: resolved.policy,
        scope_paths: contract.scope_paths.clone(),
        context_budget_tokens: resolved.context_budget,
        context_policy: resolved.context_policy,
        generated_roots: resolved
            .generated_roots
            .unwrap_or_else(default_generated_roots),
        candidate_overrides: resolved.candidate_overrides.unwrap_or_default(),
        loop_kind: effective_loop_kind,
        plugin_dir: resolved.plugin_dir.map(PathBuf::from),
        tool_plugins: resolved.tool_plugins,
    };
    // Execute-mode CLI crash recovery heuristic: when resuming a nonterminal
    // session in Execute mode (`run` / legacy) with a `--goal` identical to the
    // authoritative active durable request (tracked independently of replaceable
    // projections via `ReconstructedSession::active_request_goal`), opt into
    // `ResumeMode::ContinueActiveRequest`. General mode (`ask`) and any
    // mismatched goal stay on strict `ResumeMode::NewRequest`.
    let auto_continue_active = mode != Mode::General
        && session_store.as_ref().and_then(|s| s.resumed()).is_some_and(|r| {
            if r.pinned_prefix.is_none() || r.ends_at_terminal_boundary() {
                return false;
            }
            r.active_request_goal() == Some(contract.goal.as_str())
        });
    let mut engine = if mode == Mode::General {
        Engine::new_general(cfg, secret_envs, bound_compactor, prompt_context, session_store)
            .map_err(ConfigError::InvalidManifest)?
    } else {
        Engine::with_bound_context_and_session(
            cfg,
            secret_envs,
            bound_compactor,
            prompt_context,
            session_store,
        )
    };
    engine.set_task_entry(task_entry);
    if let Some(turn) = ui.as_ref() { engine.set_presentation(turn.events.clone()); }
    if flags.has("--continue-active")
        || auto_continue_active
        || ui.as_ref().is_some_and(|turn| turn.continue_active)
    {
        engine.set_resume_mode(vb_agent::runtime::ResumeMode::ContinueActiveRequest);
    }
    engine.set_provider_profile(&resolved.profile);
    if !checklist_enabled {
        engine.disable_checklist();
    }
    if mode_based {
        if mode == Mode::General {
            // General never calls authorize_verification (design §5.2);
            // command approval installation below still runs.
        } else {
            let plan = contract.verification.as_ref().ok_or_else(|| ConfigError::InvalidManifest("verification plan required".into()))?;
            engine.authorize_verification(plan).map_err(ConfigError::InvalidManifest)?;
        }
        engine.set_command_approval(Box::new(vb_agent::command_approval::ConsoleApproval::default()));
        if let Some(model) = review_model {
            // The reviewer is its own route: sharing the main model's provider
            // pin or pricing would misprice it or fail a healthy review.
            let reviewer = if let Some(ref client) = siwc_reviewer_client {
                let ts = client
                    .token_source(resolved.account.as_deref())
                    .map_err(|e| ConfigError::Provider(e.to_string()))?;
                let base_url = resolved
                    .base_url
                    .clone()
                    .unwrap_or_else(|| client.policy().api_base_url.clone());
                OpenAiCompatProvider::from_siwc(&base_url, &model, std::sync::Arc::new(ts))
                    .map_err(|e| ConfigError::Provider(e.to_string()))?
                    .with_retries(0)
                    .with_timeout(std::time::Duration::from_secs(20))
            } else {
                OpenAiCompatProvider::auxiliary_from_env(&resolved.api_key_env, &model)
                    .map_err(|e| ConfigError::Provider(e.to_string()))?
                    .with_wire_api(resolved.wire)
                    .with_retries(0)
                    .with_timeout(std::time::Duration::from_secs(20))
            };
            engine.set_command_reviewer(model, Box::new(reviewer));
        }
    }
    // Host-owned capability authorization was parsed from the snapshotted bytes.
    if let Some(policy) = cap_policy {
        engine.set_capability_policy(policy.entries());
    }
    if let Some(decision) = strategy_decision {
        engine
            .set_strategy_decision(decision)
            .map_err(ConfigError::InvalidManifest)?;
    }
    if let Some(active_journal) = engine.get_journal().path() {
        vb_agent::journal::write_run_identity(
            active_journal,
            &run_id,
            &contract.task_id,
            &worktree,
            &snapshot_hash,
            &resolved_manifest_sha256,
        )
        .map_err(|e| {
            ConfigError::SnapshotWrite(format!("run identity publication failed: {}", e))
        })?;
        let mut run_identity = json!({
            "schema_version": "1",
            "run_id": run_id,
            "task_id": contract.task_id,
            "worktree": worktree.to_string_lossy(),
            "journal_path": active_journal.to_string_lossy(),
            "effective_config_sha256": snapshot_hash,
            "resolved_manifest_sha256": resolved_manifest_sha256,
        });
        if mode == Mode::General {
            run_identity["intent"] = json!("general");
        }
        if headless {
            run_identity["headless"] = json!(true);
        }
        if let Some((ref sid, ref spath)) = session_info {
            run_identity["session_id"] = json!(sid);
            run_identity["session_path"] = json!(spath.to_string_lossy());
        }
        if ui.is_none() {
            let _ = writeln!(std::io::stderr(), "vb-agent-run: {}", run_identity);
            let _ = std::io::stderr().flush();
        }
    }
    let cancel = ui.as_ref().map(|turn| turn.cancel.clone()).unwrap_or_default();
    if headless {
        vb_agent::process::install_cancellation_watcher(cancel.clone());
    }
    let json_output = flags.has("--json") || headless;
    if let Some(e) = engine.startup_error().filter(|_| ui.is_none()).map(str::to_string) {
        if mode == Mode::General {
            let outcome = engine.run_general(&contract, provider, &cancel);
            for warning in engine.session_warnings() {
                eprintln!("{}", warning);
            }
            print_general_outcome(&outcome, json_output);
            eprintln!("startup refused: {}", e);
            std::process::exit(outcome.exit_code());
        }
        // Keep CLI and library paths consistent (C4-R4.5): run() journals
        // `startup_refused` (with `rollback_outcome` if any hosts rolled back)
        // and builds the incomplete receipt without invoking the provider.
        let receipt = engine.run(&contract, provider, &cancel);
        for warning in engine.session_warnings() {
            eprintln!("{}", warning);
        }
        print_receipt(&engine, &receipt, &snapshot_hash, json_output);
        if !json_output {
            println!("journal: {}", receipt.journal_path);
            println!("worktree: {}", worktree.display());
            println!(
                "config: {} (sha256 {})",
                snapshot_path.display(),
                snapshot_hash
            );
        }
        if e.starts_with("journal initialization failed:") {
            eprintln!("startup refused: {}", e);
        } else {
            eprintln!("tool plugin startup refused: {}", e);
        }
        std::process::exit(2);
    }

    if mode == Mode::General {
        let outcome = engine.run_general(&contract, provider, &cancel);
        for warning in engine.session_warnings() {
            if ui.is_some() { eprintln!("{}", vb_agent::interaction::terminal_text(warning)); }
            else { eprintln!("{}", warning); }
        }
        if let Some(turn) = ui.as_deref_mut() {
            turn.outcome = Some(outcome);
            return Ok(());
        }
        print_general_outcome(&outcome, json_output);
        let code = outcome.exit_code();
        if code != 0 {
            std::process::exit(code);
        }
        return Ok(());
    }
    let receipt = engine.run(&contract, provider, &cancel);
    for warning in engine.session_warnings() {
        eprintln!("{}", warning);
    }
    print_receipt(&engine, &receipt, &snapshot_hash, json_output);
    if !receipt.journal_durable {
        eprintln!(
            "journal durability warning: {} failure(s){}",
            receipt.journal_write_failures,
            receipt
                .journal_warning
                .as_deref()
                .map(|w| format!(": {}", w))
                .unwrap_or_default()
        );
    }
    if !json_output {
        println!("journal: {}", receipt.journal_path);
        println!("worktree: {}", worktree.display());
        println!(
            "config: {} (sha256 {})",
            snapshot_path.display(),
            snapshot_hash
        );
        if let Some((ref sid, ref spath)) = session_info {
            println!("session: {} ({})", sid, spath.display());
        }
    }
    if receipt.verdict != vb_agent::types::Verdict::Complete {
        std::process::exit(1);
    }
    Ok(())
}

#[cfg(test)]
mod ask_tests {
    use super::*;

    #[test]
    fn pace_default_allows_normal_review() {
        assert_eq!(DEFAULT_BUDGET.max_wall_seconds, 1800.0);
        assert!(DEFAULT_BUDGET.max_steps > 8);
    }

    #[test]
    fn ask_admits_prompt_task_flags_approval_mode_and_session_alias() {
        let args: Vec<String> = vec![
            "--worktree".into(), "w".into(),
            "--approval-mode".into(), "ask".into(),
            "--max-steps".into(), "3".into(),
            "--session".into(), "s1".into(),
            "hello world".into(),
        ];
        let f = Flags::parse(&args, Mode::General).unwrap();
        assert_eq!(f.prompt, Some("hello world"));
        assert_eq!(f.one("--resume").as_deref(), Some("s1"));
        assert_eq!(f.one("--max-steps").as_deref(), Some("3"));
        assert_eq!(f.one("--approval-mode").as_deref(), Some("ask"));
    }

    #[test]
    fn ask_rejects_authorize_verification_and_verify() {
        let args: Vec<String> = vec!["--authorize-verification".into(), "yes".into(), "hi".into()];
        assert!(Flags::parse(&args, Mode::General).is_err());
        let args: Vec<String> = vec!["--verify".into(), "--".into(), "true".into(), "hi".into()];
        assert!(Flags::parse(&args, Mode::General).is_err());
    }

    #[test]
    fn ask_rejects_second_positional() {
        let args: Vec<String> = vec!["hello".into(), "again".into()];
        assert!(Flags::parse(&args, Mode::General).is_err());
    }

    #[test]
    fn ask_json_bool_admitted() {
        let args: Vec<String> = vec!["--json".into(), "hi".into()];
        let f = Flags::parse(&args, Mode::General).unwrap();
        assert!(f.has("--json"));
        assert_eq!(f.prompt, Some("hi"));
    }

    #[test]
    fn run_positional_still_rejected() {
        let args: Vec<String> = vec!["hello".into()];
        assert!(Flags::parse(&args, Mode::Run).is_err());
    }

    #[test]
    fn headless_prompt_stdin_and_json_admitted_only_for_run_and_ask() {
        for mode in [Mode::Run, Mode::General] {
            let args: Vec<String> = vec![
                "--headless".into(),
                "--prompt-stdin".into(),
                "--json".into(),
            ];
            let f = Flags::parse(&args, mode).unwrap();
            assert!(f.has("--headless"));
            assert!(f.has("--prompt-stdin"));
            assert!(f.has("--json"));
        }
        for mode in [Mode::Demo, Mode::Legacy] {
            for flag in ["--headless", "--prompt-stdin", "--json"] {
                let args: Vec<String> = vec![flag.into()];
                assert!(Flags::parse(&args, mode).is_err());
            }
        }
    }

    #[test]
    fn duplicate_headless_prompt_stdin_and_json_rejected() {
        for flag in ["--headless", "--prompt-stdin", "--json"] {
            let args: Vec<String> = vec![flag.into(), flag.into()];
            assert!(Flags::parse(&args, Mode::Run).is_err());
            assert!(Flags::parse(&args, Mode::General).is_err());
        }
    }

    #[test]
    fn manifest_and_prompt_stdin_conflict_rejected_in_parse() {
        let args: Vec<String> = vec![
            "--manifest".into(),
            "m.json".into(),
            "--prompt-stdin".into(),
        ];
        assert!(Flags::parse(&args, Mode::Run).is_err());
        assert!(Flags::parse(&args, Mode::General).is_err());
    }

    #[test]
    fn bounded_stdin_reader_enforces_exact_16mib_limit_and_utf8() {
        // Exact 16 MiB boundary succeeds.
        let exact = vec![b'x'; MAX_STDIN_PROMPT_BYTES];
        let s = read_prompt_stdin_from(std::io::Cursor::new(exact)).unwrap();
        assert_eq!(s.len(), MAX_STDIN_PROMPT_BYTES);

        // 16 MiB + 1 byte is rejected without unbounded allocation.
        let over = std::io::repeat(b'x');
        let err = read_prompt_stdin_from(over).unwrap_err();
        assert!(err.to_string().contains("16 MiB"), "{err}");

        // Invalid UTF-8 rejected without echoing input bytes.
        let bad = vec![0xff, 0xfe, b'S', b'E', b'C', b'R', b'E', b'T'];
        let err = read_prompt_stdin_from(std::io::Cursor::new(bad)).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("UTF-8"), "{msg}");
        assert!(!msg.contains("SECRET"), "{msg}");
    }

    #[test]
    fn allow_mock_and_list_models_flag_admission() {
        for mode in [Mode::Run, Mode::General] {
            let allow_mock_args = ["--allow-mock".to_string()];
            let f = Flags::parse(&allow_mock_args, mode).unwrap();
            assert!(f.has("--allow-mock"));
            assert!(Flags::parse(&["--allow-mock".into(), "--allow-mock".into()], mode).is_err());
            assert!(Flags::parse(&["--list-models".into()], mode).is_err());
        }
        for mode in [Mode::Demo, Mode::Legacy] {
            assert!(Flags::parse(&["--allow-mock".into()], mode).is_err());
        }
        let list_models_args = [
            "--list-models".to_string(),
            "--config".to_string(),
            "p.yaml".to_string(),
            "--profile".to_string(),
            "subq".to_string(),
        ];
        let f = Flags::parse(&list_models_args, Mode::Legacy).unwrap();
        assert!(f.has("--list-models"));
        assert_eq!(f.one("--config").as_deref(), Some("p.yaml"));
        assert_eq!(f.one("--profile").as_deref(), Some("subq"));
        assert!(Flags::parse(&["--list-models".into(), "--list-models".into()], Mode::Legacy).is_err());
    }

    #[test]
    fn continue_active_flag_parsing_and_validation() {
        for mode in [Mode::Run, Mode::General, Mode::Legacy] {
            let args = ["--resume".to_string(), "sess-1".into(), "--continue-active".into()];
            let f = Flags::parse(&args, mode).unwrap();
            assert!(f.has("--continue-active"));
            assert!(Flags::parse(
                &["--continue-active".into(), "--continue-active".into()],
                mode
            )
            .is_err());
        }
        assert!(Flags::parse(&["--continue-active".into()], Mode::Demo).is_err());

        // `ask --continue-active` admits an omitted prompt (so huge interrupted prompts
        // need not be re-piped); `ask` without `--continue-active` still rejects empty prompt.
        let tmp = tempfile::tempdir().unwrap();
        let repo = tmp.path();
        assert!(std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(repo)
            .status()
            .unwrap()
            .success());
        std::fs::write(repo.join("a.txt"), "hi\n").unwrap();
        assert!(std::process::Command::new("git")
            .args(["add", "."])
            .current_dir(repo)
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new("git")
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@e",
                "commit",
                "-q",
                "-m",
                "init",
            ])
            .current_dir(repo)
            .status()
            .unwrap()
            .success());

        let wt = repo.to_string_lossy().to_string();
        let resolved = config::resolve(&CliInput::default(), None, |_| None).unwrap();
        let ask_continue_args = [
            "--worktree".to_string(),
            wt.clone(),
            "--resume".into(),
            "sess-1".into(),
            "--continue-active".into(),
        ];
        let f_ok = Flags::parse(&ask_continue_args, Mode::General).unwrap();
        let (contract, _) = general_contract_from_flags(&f_ok, &resolved, None).unwrap();
        assert!(contract.goal.is_empty());

        let ask_plain_args = ["--worktree".to_string(), wt, "--resume".into(), "sess-1".into()];
        let f_plain = Flags::parse(&ask_plain_args, Mode::General).unwrap();
        assert!(general_contract_from_flags(&f_plain, &resolved, None).is_err());
    }
}
