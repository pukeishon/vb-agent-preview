//! Policy manifest: allowlist admission, env stripping, cwd policy (spec §2a).

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::types::hash_json;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandMode {
    Full,
    #[default]
    Smart,
    Ask,
}

impl CommandMode {
    pub fn as_str(self) -> &'static str {
        match self { Self::Full => "full", Self::Smart => "smart", Self::Ask => "ask" }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowedCommand {
    pub argv0: String,
    #[serde(default)]
    pub arg_prefixes: Vec<Vec<String>>,
    /// Argument vectors admitted only in exactly this form: no trailing
    /// arguments. A prefix cannot express "these flags and nothing else",
    /// so an entry that should admit `tool -Flag` but not `tool -Flag -File`
    /// declares the exact vector here instead of a prefix.
    #[serde(default)]
    pub exact_args: Vec<Vec<String>>,
    /// Permit a bare invocation (no arguments) in addition to the declared
    /// `arg_prefixes`. The shell preset needs this for the bare interactive
    /// shell: an empty `arg_prefixes` entry cannot express it, because `check`
    /// reads an empty prefix as "any arguments" (the wildcard every other
    /// fixture relies on). It never narrows the declared prefixes.
    #[serde(default)]
    pub allow_bare: bool,
    #[serde(default)]
    pub max_seconds: f64,
    #[serde(default)]
    pub max_output_bytes: usize,
    #[serde(default)]
    pub allow_network: bool,
    #[serde(default)]
    pub timeout_ms: u64,
}

impl AllowedCommand {
    pub fn new(argv0: &str, arg_prefixes: Vec<Vec<String>>) -> Self {
        Self {
            argv0: argv0.to_string(),
            arg_prefixes,
            exact_args: Vec::new(),
            allow_bare: false,
            max_seconds: 180.0,
            max_output_bytes: 64 * 1024,
            allow_network: false,
            timeout_ms: 180_000,
        }
    }

    /// Also admit an invocation with no arguments (bare interactive shell).
    pub fn allow_bare(mut self) -> Self {
        self.allow_bare = true;
        self
    }

    /// Also admit these exact argument vectors (no trailing arguments).
    pub fn allow_exact_args(mut self, exact: Vec<Vec<String>>) -> Self {
        self.exact_args.extend(exact);
        self
    }

    pub fn timeout(&self) -> Duration {
        if self.timeout_ms > 0 {
            Duration::from_millis(self.timeout_ms)
        } else if self.max_seconds > 0.0 {
            Duration::from_millis((self.max_seconds * 1000.0) as u64)
        } else {
            Duration::from_secs(180)
        }
    }

    pub fn max_bytes(&self) -> usize {
        if self.max_output_bytes == 0 {
            64 * 1024
        } else {
            self.max_output_bytes
        }
    }

    /// Effective per-call timeout: the policy cap, further clamped to the
    /// remaining task wall time (minus reserve) when known. A single tool
    /// call never gets the whole task budget.
    pub fn timeout_clamped(&self, remaining_seconds: Option<f64>) -> Duration {
        let cap = self.timeout();
        match remaining_seconds {
            Some(r) if r > 0.0 => {
                let r_dur = Duration::from_millis((r * 1000.0) as u64);
                if r_dur < cap { r_dur } else { cap }
            }
            _ => cap,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyManifest {
    /// None preserves the legacy library contract; the new CLI route always selects a mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_mode: Option<CommandMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_programs: Vec<String>,
    #[serde(default)]
    pub allowed_commands: Vec<AllowedCommand>,
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    #[serde(default)]
    pub env_overrides: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<crate::web::WebPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<crate::memory::MemoryPolicy>,
}

pub enum PolicyDecision {
    Admitted(AllowedCommand),
    Denied(String),
}

impl PolicyManifest {
    pub fn for_mode(mode: CommandMode) -> Self {
        Self { command_mode: Some(mode), env_allowlist: default_env_allowlist(), ..Self::default() }
    }

    pub fn hash(&self) -> String {
        hash_json(
            &serde_json::to_value(self).unwrap_or(serde_json::json!({})),
        )
    }

    /// Exact bare-name + arg-prefix match. No shell, ever. The caller must
    /// supply a bare program name (no `/`, `\`, or path prefix); the host
    /// resolves it via the trusted supervisor PATH. Explicit paths such as
    /// `/untrusted/cargo` or `C:\\untrusted\\cargo.exe` are denied so an
    /// allowed basename (e.g. `cargo`) cannot be rerouted to an
    /// attacker-chosen binary. Bare `cargo.exe`-style argv0 is still
    /// accepted on Windows via basename suffix stripping.
    pub fn check(&self, argv: &[String]) -> PolicyDecision {
        if argv.first().is_none_or(|p| p.trim().is_empty()) || argv.iter().any(|a| a.contains('\0')) {
            return PolicyDecision::Denied("invalid command argv".into());
        }
        if cfg!(windows) {
            let name = argv[0].trim_end_matches([' ', '.']).to_ascii_lowercase();
            if name.ends_with(".bat") || name.ends_with(".cmd") {
                return PolicyDecision::Denied("Windows batch shims require explicit shell invocation".into());
            }
        }
        let name = command_basename(&argv[0]);
        if self.deny_programs.iter().any(|p| {
            let denied = command_basename(p);
            if cfg!(windows) { denied.eq_ignore_ascii_case(&name) } else { denied == name }
        }) {
            return PolicyDecision::Denied("direct executable prohibited by operator policy".into());
        }
        if self.command_mode.is_some() {
            return PolicyDecision::Admitted(AllowedCommand::new("", vec![]));
        }
        if argv[0].contains('/') || argv[0].contains('\\') {
            return PolicyDecision::Denied(format!(
                "executable path not allowed: {} (supply a bare command name; the host resolves it from the trusted PATH)",
                argv[0]
            ));
        }
        let base0 = file_name(&argv[0]);
        let args: &[String] = &argv[1..];
        for ac in &self.allowed_commands {
            if file_name(&ac.argv0) != base0 {
                continue;
            }
            if ac.allow_bare && args.is_empty() {
                return PolicyDecision::Admitted(ac.clone());
            }
            if ac.exact_args.iter().any(|e| args == e.as_slice()) {
                return PolicyDecision::Admitted(ac.clone());
            }
            if ac.allow_bare && ac.arg_prefixes.is_empty() {
                return PolicyDecision::Denied(format!(
                    "{} admits a bare invocation only: {:?}",
                    ac.argv0, args
                ));
            }
            if ac.arg_prefixes.is_empty() {
                return PolicyDecision::Admitted(ac.clone());
            }
            for p in &ac.arg_prefixes {
                if args.len() >= p.len() && &args[..p.len()] == p.as_slice() {
                    return PolicyDecision::Admitted(ac.clone());
                }
            }
            return PolicyDecision::Denied(format!(
                "arguments do not match any allowed prefix for {}: {:?}",
                ac.argv0, args
            ));
        }
        let allowed: Vec<String> = self.allowed_commands.iter().map(|a| {
            let bare = if a.allow_bare { Some(a.argv0.clone()) } else { None };
            if a.arg_prefixes.is_empty() {
                bare.unwrap_or_else(|| a.argv0.clone())
            } else {
                bare.into_iter().chain(a.arg_prefixes.iter().map(|pre| [a.argv0.clone()].into_iter().chain(pre.iter().cloned()).collect::<Vec<_>>().join(" "))).collect::<Vec<_>>().join(" | ")
            }
        }).collect();
        PolicyDecision::Denied(format!("command not allowed: {}. Allowed commands: {}. Use git_status for git status, list_files/search_files to explore the repo; no shell is available.", argv[0], allowed.join("; ")))
    }

    /// Build child env: allowlist pass-through minus secrets, plus overrides.
    /// Windows env var names are case-insensitive, so matching is done
    /// case-insensitively (parent blocks commonly use uppercase names while
    /// manifests list title case, e.g. `ProgramFiles(x86)`).
    pub fn build_env(&self, base: HashMap<String, String>) -> Vec<(String, String)> {
        self.build_env_without(base, &[])
    }

    pub(crate) fn build_env_without(&self, base: HashMap<String, String>, secret_envs: &[String]) -> Vec<(String, String)> {
        let override_keys: std::collections::HashSet<String> = self
            .env_overrides
            .iter()
            .map(|(k, _)| k.to_uppercase())
            .collect();
        let allowed = |k: &str| {
            self.env_allowlist.is_empty()
                || self
                    .env_allowlist
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(k))
        };
        let mut out: Vec<(String, String)> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for (k, v) in base {
            if is_secret(&k) && !override_keys.contains(&k.to_uppercase()) {
                continue;
            }
            if !allowed(&k) {
                continue;
            }
            if !seen.insert(k.to_uppercase()) {
                continue; // same name under another case only once
            }
            out.push((k, v));
        }
        for (k, v) in &self.env_overrides {
            out.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
            out.push((k.clone(), v.clone()));
        }
        out.retain(|(key, _)| !secret_envs.iter().any(|s| key.eq_ignore_ascii_case(s))
            && (self.command_mode.is_none() || !is_secret(key)));
        out
    }
}

pub fn is_secret(k: &str) -> bool {
    let u = k.to_uppercase();
    u.ends_with("_TOKEN")
        || u.ends_with("_KEY")
        || u.starts_with("AWS_")
        || u.contains("SECRET")
        || u.split('_').any(|part| matches!(part, "KEY" | "TOKEN" | "PASSWORD" | "APIKEY"))
}

/// Narrower heuristic for literal content screening (`contains_credential`).
/// Child-env stripping (`is_secret`) intentionally stays broad (`AWS_*`,
/// `*_KEY_PATH`, `*_SECRET_FILE`), whereas literal substring screening over
/// task data, model completions, tool output, and verifier output must match
/// actual credential-value variables rather than region/profile/path metadata.
fn is_credential_value_env(k: &str) -> bool {
    let u = k.to_ascii_uppercase();
    if u == "AWS_ACCESS_KEY_ID" {
        return true;
    }
    if u.ends_with("_PUBLIC_KEY") || u == "PUBLIC_KEY" {
        return false;
    }
    let last = u.rsplit('_').next().unwrap_or(&u);
    matches!(
        last,
        "TOKEN" | "KEY" | "APIKEY" | "SECRET" | "PASSWORD" | "PASSWD"
    )
}

/// Detect literals of configured credentials before handing text to a new
/// approval, journal or verification surface. This does not detect arbitrary secrets.
pub fn contains_credential(text: &str, names: &[String]) -> bool {
    std::env::vars_os().any(|(k, value)| {
        let Some(k) = k.to_str() else { return false; };
        let Some(value) = value.to_str() else { return false; };
        let explicit = names.iter().any(|n| n.eq_ignore_ascii_case(k));
        // Only sufficiently long values under credential-value names are
        // screened heuristically. Metadata env vars (AWS_REGION, AWS_PROFILE,
        // *_KEY_PATH, *_SECRET_FILE) are stripped from child envs by is_secret
        // without triggering false-positive literal refusals. Explicit names are exact.
        if value.is_empty()
            || (!explicit && (value.len() < 8 || !is_credential_value_env(k)))
        {
            return false;
        }
        let escaped = serde_json::to_string(&value).expect("string JSON");
        text.contains(value) || text.contains(&escaped[1..escaped.len() - 1])
    })
}

pub(crate) fn command_basename(p: &str) -> String {
    if cfg!(windows) {
        let bare = p.as_bytes().get(0..2).filter(|pair| pair[0].is_ascii_alphabetic() && pair[1] == b':')
            .map_or(p, |_| &p[2..]);
        let base = bare.rsplit(['/', '\\']).next().unwrap_or(bare);
        file_name(base.trim_end_matches([' ', '.']))
    } else {
        file_name(p)
    }
}

pub fn file_name(p: &str) -> String {
    let raw = p.rsplit(|c| c == '/' || c == '\\').next().unwrap_or(p).to_string();
    // Windows parity: allow cargo.exe / cargo.bat style argv0 to match "cargo".
    let lower = raw.to_ascii_lowercase();
    for suf in [".exe", ".bat", ".cmd", ".com"] {
        if lower.ends_with(suf) {
            return raw[..raw.len() - suf.len()].to_string();
        }
    }
    raw
}

/// Fixed child-env set (spec §2a). Deliberately includes toolchain discovery
/// vars (VS/vswhere, Rust) — stripping those breaks builds by accident, and the
/// supervisor's own env is trusted (the model never controls it). Secrets
/// (*_TOKEN, *_KEY, AWS_*, *SECRET*) are always stripped in build_env unless
/// the contract explicitly lists an override.
pub fn default_env_allowlist() -> Vec<String> {
    [
        "PATH",
        "PATHEXT",
        "COMSPEC",
        "SYSTEMROOT",
        "WINDIR",
        "SystemDrive",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "CommonProgramFiles",
        "CommonProgramFiles(x86)",
        "PROCESSOR_ARCHITECTURE",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        // PowerShell's module-analysis cache location: without it, 5.1
        // rebuilds the cache on startup, which takes long enough in a hosted
        // runner (AV-scanned module scan) that shell sessions look hung.
        "PSModuleAnalysisCachePath",
        "ALLUSERSPROFILE",
        "USERNAME",
        "HOME",
        "TEMP",
        "TMP",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "PWD",
        "RUST_BACKTRACE",
        "LANG",
        "LC_ALL",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Shell-capable policy preset (opt-in via VB_POLICY=shell).
///
/// Native shell per platform (PRODUCT-VISION \u00a75): on Windows, PowerShell 7
/// (`pwsh`) with Windows PowerShell 5.1 (`powershell`) as fallback; on Unix,
/// `sh`/`bash`. No Git-Bash/MSYS/WSL dependency is introduced. Legacy
/// `sh`/`bash` remain admitted on Windows when resolvable on PATH (accepted
/// fixtures depend on them); they are never required. The grant is
/// deliberately coarse: the policy model admits argv0 + arg prefix, not
/// shell-string content, so sandbox isolation (U1 container, uid drop,
/// egress, mounts) is the boundary — the same posture as Codex
/// `danger-full-access` inside an externally sandboxed container. The
/// default cargo-only policy remains the default for all existing runs.
pub fn shell_policy() -> PolicyManifest {
    let mut allowed: Vec<AllowedCommand> = Vec::new();
    #[cfg(windows)]
    {
        for name in ["pwsh", "powershell"] {
            allowed.push(
                AllowedCommand::new(
                    name,
                    vec![
                        // Every -Command form keeps its admission. The bare
                        // interactive shell (PA-2 Phase 3 pipe sessions) is
                        // admitted through `allow_bare`, which is also what keeps
                        // a script path as the first argument out.
                        vec!["-Command".to_string()],
                        vec!["-NoProfile".to_string(), "-Command".to_string()],
                        vec!["-NonInteractive".to_string(), "-Command".to_string()],
                        vec![
                            "-NoProfile".to_string(),
                            "-NonInteractive".to_string(),
                            "-Command".to_string(),
                        ],
                        // Interactive PTY sessions launched by the terminal tool
                        // run `-NoLogo -NoProfile` and then `-Command ...`. The
                        // exact vector admits the session form without admitting
                        // trailing arguments (`-NoLogo -NoProfile -File x.ps1`),
                        // which a prefix would; the prefix admits the -Command
                        // continuation.
                        vec!["-NoLogo".to_string(), "-NoProfile".to_string(), "-Command".to_string()],
                    ],
                )
                .allow_exact_args(vec![vec!["-NoLogo".to_string(), "-NoProfile".to_string()]])
                .allow_bare(),
            );
        }
        // Legacy POSIX shells remain admitted when resolvable on PATH:
        // accepted fixtures/replay depend on them, and admission alone
        // introduces no Git-Bash dependency (the native pwsh path above
        // needs none).
        for name in ["sh", "bash"] {
            allowed.push(
                AllowedCommand::new(name, vec![vec!["-lc".to_string()], vec!["-c".to_string()]])
                    .allow_bare(),
            );
        }
    }
    #[cfg(not(windows))]
    {
        // Bare interactive shell (PA-2 Phase 3 pipe sessions) plus the two
        // one-shot command-string forms; `sh <script>` is not admitted.
        allowed.push(
            AllowedCommand::new("sh", vec![vec!["-lc".to_string()], vec!["-c".to_string()]])
                .allow_bare(),
        );
        allowed.push(
            AllowedCommand::new("bash", vec![vec!["-lc".to_string()], vec!["-c".to_string()]])
                .allow_bare(),
        );
    }
    allowed.extend(default_policy().allowed_commands);
    PolicyManifest {
        allowed_commands: allowed,
        env_allowlist: default_env_allowlist(),
        env_overrides: vec![],
        ..PolicyManifest::default()
    }
}

/// Legacy-route developer preset: bare-name developer tools with any
/// arguments. The deny-list, batch-shim denial, and env rules in `check`
/// still apply. The Run/General routes use approval modes instead; this
/// preset serves demo and legacy replay (see `resolve_policy`).
pub fn workspace_dev_policy() -> PolicyManifest {
    let allowed_commands = ["git", "cargo", "python", "python3", "py", "node", "rg"]
        .iter()
        .map(|name| AllowedCommand::new(name, vec![]))
        .collect();
    PolicyManifest {
        allowed_commands,
        env_allowlist: default_env_allowlist(),
        env_overrides: vec![],
        ..PolicyManifest::default()
    }
}

#[cfg(unix)]
fn is_executable_file(p: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(p: &std::path::Path) -> bool {
    p.is_file()
}

/// Resolve a bare program name against a PATH-style directory list,
/// host-side (the model never supplies paths). Returns the first match.
/// Windows prefers `.exe` for extensionless names; Unix requires an
/// executable file. Names containing path separators are refused.
pub fn resolve_executable(name: &str, path_var: &str) -> Option<std::path::PathBuf> {
    if name.is_empty() || name.contains(['/', '\\']) {
        return None;
    }
    let base = file_name(name);
    if base.is_empty() {
        return None;
    }
    for dir in std::env::split_paths(path_var) {
        let mut candidates = vec![dir.join(&base)];
        if cfg!(windows) && !base.contains('.') {
            for ext in ["exe", "com", "bat", "cmd"] {
                candidates.push(dir.join(format!("{base}.{ext}")));
            }
        }
        for c in candidates {
            if is_executable_file(&c) {
                return Some(c);
            }
        }
    }
    None
}

/// Minimal MVP policy: cargo test/clippy only.
pub fn default_policy() -> PolicyManifest {
    PolicyManifest {
        allowed_commands: vec![
            AllowedCommand::new(
                "cargo",
                vec![
                    vec!["test".to_string()],
                    vec!["clippy".to_string()],
                ],
            )
        ],
        env_allowlist: default_env_allowlist(),
        env_overrides: vec![],
        ..PolicyManifest::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn no_prior_command_registration_is_required() {
        for mode in [CommandMode::Full, CommandMode::Smart, CommandMode::Ask] {
            let policy = PolicyManifest::for_mode(mode);
            assert!(matches!(policy.check(&argv(&["previously-unseen", "arbitrary operand"])), PolicyDecision::Admitted(_)));
        }
    }

    #[test]
    fn explicit_denial_and_final_environment_are_mode_independent() {
        for mode in [CommandMode::Full, CommandMode::Ask, CommandMode::Smart] {
            let mut policy = PolicyManifest::for_mode(mode);
            policy.deny_programs = vec!["denied".into()];
            policy.env_allowlist.push("auth".into());
            policy.env_overrides = vec![("AUTH".into(), "synthetic".into()), ("FIXTURE_TOKEN".into(), "synthetic".into())];
            assert!(matches!(policy.check(&argv(&["path/denied", "new argument"])), PolicyDecision::Denied(_)));
            assert!(matches!(policy.check(&argv(&["another", "\0"])), PolicyDecision::Denied(_)));
            let env = policy.build_env_without(HashMap::from([("aUtH".into(), "other".into()), ("Path".into(), "fixture".into())]), &["Auth".into()]);
            assert_eq!(env, vec![("Path".into(), "fixture".into())]);
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn shell_preset_admits_sh_lc_only() {
        let pol = shell_policy();
        assert!(matches!(pol.check(&argv(&["sh", "-lc", "ls"])), PolicyDecision::Admitted(_)));
        assert!(matches!(pol.check(&argv(&["bash", "-c", "ls"])), PolicyDecision::Admitted(_)));
        // Bare interactive shell stays admitted through `allow_bare`.
        assert!(matches!(pol.check(&argv(&["sh"])), PolicyDecision::Admitted(_)));
        assert!(matches!(pol.check(&argv(&["bash"])), PolicyDecision::Admitted(_)));
        assert!(matches!(pol.check(&argv(&["sh", "script.sh"])), PolicyDecision::Denied(_)));
        assert!(matches!(pol.check(&argv(&["bash", "script.sh"])), PolicyDecision::Denied(_)));
        assert!(matches!(pol.check(&argv(&["cargo", "test"])), PolicyDecision::Admitted(_)));
    }

    /// `allow_bare` is additive: it admits the zero-argument form without
    /// narrowing declared prefixes, and an entry without it keeps the
    /// `vec![]` wildcard meaning every other fixture relies on.
    #[test]
    fn allow_bare_is_additive_and_wildcards_keep_their_meaning() {
        let bare_only = PolicyManifest {
            allowed_commands: vec![AllowedCommand::new("tool", vec![]).allow_bare()],
            ..PolicyManifest::default()
        };
        assert!(matches!(bare_only.check(&argv(&["tool"])), PolicyDecision::Admitted(_)));
        assert!(matches!(bare_only.check(&argv(&["tool", "operand"])), PolicyDecision::Denied(_)));

        let wildcard = PolicyManifest {
            allowed_commands: vec![AllowedCommand::new("tool", vec![])],
            ..PolicyManifest::default()
        };
        assert!(matches!(wildcard.check(&argv(&["tool"])), PolicyDecision::Admitted(_)));
        assert!(matches!(
            wildcard.check(&argv(&["tool", "anything", "at all"])),
            PolicyDecision::Admitted(_)
        ));

        let both = PolicyManifest {
            allowed_commands: vec![AllowedCommand::new("tool", vec![vec!["run".to_string()]])
                .allow_bare()],
            ..PolicyManifest::default()
        };
        assert!(matches!(both.check(&argv(&["tool"])), PolicyDecision::Admitted(_)));
        assert!(matches!(both.check(&argv(&["tool", "run", "x"])), PolicyDecision::Admitted(_)));
        assert!(matches!(both.check(&argv(&["tool", "other"])), PolicyDecision::Denied(_)));

        // Exact vectors admit only their own form: no trailing arguments.
        let exact = PolicyManifest {
            allowed_commands: vec![AllowedCommand::new("tool", vec![vec!["-Command".to_string()]])
                .allow_exact_args(vec![vec!["-Flag".to_string()]])],
            ..PolicyManifest::default()
        };
        assert!(matches!(exact.check(&argv(&["tool", "-Flag"])), PolicyDecision::Admitted(_)));
        assert!(matches!(
            exact.check(&argv(&["tool", "-Flag", "-File", "x"])),
            PolicyDecision::Denied(_)
        ));
        assert!(matches!(
            exact.check(&argv(&["tool", "-Command", "x"])),
            PolicyDecision::Admitted(_)
        ));
    }

    #[test]
    fn default_preset_denies_shell() {
        let pol = default_policy();
        assert!(matches!(pol.check(&argv(&["sh", "-lc", "ls"])), PolicyDecision::Denied(_)));
        assert!(matches!(pol.check(&argv(&["cargo", "test"])), PolicyDecision::Admitted(_)));
        assert!(matches!(pol.check(&argv(&["cargo", "build"])), PolicyDecision::Denied(_)));
    }

    #[test]
    fn workspace_dev_admits_dev_tools_denies_shell() {
        let pol = workspace_dev_policy();
        for cmd in ["git", "cargo", "python", "python3", "py", "node", "rg"] {
            assert!(
                matches!(pol.check(&argv(&[cmd, "anything"])), PolicyDecision::Admitted(_)),
                "{cmd} must be admitted with any arguments"
            );
        }
        assert!(matches!(pol.check(&argv(&["sh", "-c", "ls"])), PolicyDecision::Denied(_)));
        assert!(matches!(pol.check(&argv(&["bash", "-lc", "ls"])), PolicyDecision::Denied(_)));
    }

    #[cfg(windows)]
    #[test]
    fn shell_preset_is_native_powershell_on_windows() {
        let pol = shell_policy();
        for shell in ["pwsh", "powershell"] {
            assert!(
                matches!(pol.check(&argv(&[shell, "-NoProfile", "-Command", "Get-Date"])), PolicyDecision::Admitted(_)),
                "{shell} -NoProfile -Command must be admitted"
            );
            assert!(
                matches!(pol.check(&argv(&[shell, "-Command", "Get-Date"])), PolicyDecision::Admitted(_)),
                "{shell} -Command must be admitted"
            );
        }
        // Legacy POSIX shells remain admitted when resolvable (accepted
        // fixtures depend on them); the native pwsh path needs no Git-Bash.
        assert!(matches!(pol.check(&argv(&["sh", "-lc", "ls"])), PolicyDecision::Admitted(_)));
        assert!(matches!(pol.check(&argv(&["bash", "-c", "ls"])), PolicyDecision::Admitted(_)));
        assert!(matches!(pol.check(&argv(&["cargo", "test"])), PolicyDecision::Admitted(_)));
        // Bare invocations are admitted through `allow_bare`; a script path as
        // the first argument is not an admitted argv shape.
        for shell in ["pwsh", "powershell", "sh", "bash"] {
            assert!(
                matches!(pol.check(&argv(&[shell])), PolicyDecision::Admitted(_)),
                "bare {shell} must be admitted"
            );
        }
        for denied in [
            vec!["pwsh", "script.ps1"],
            vec!["powershell", "-File", "x.ps1"],
            vec!["pwsh", "-NoLogo", "-NoProfile", "-File", "x.ps1"],
            vec!["powershell", "-NoLogo", "-NoProfile", "-File", "x.ps1"],
            vec!["sh", "script.sh"],
            vec!["bash", "script.sh"],
        ] {
            assert!(
                matches!(pol.check(&argv(&denied)), PolicyDecision::Denied(_)),
                "{denied:?} must be denied"
            );
        }
        // The interactive session form and its -Command continuation stay
        // admitted; only trailing arguments after the exact flag vector are out.
        for shell in ["pwsh", "powershell"] {
            assert!(
                matches!(pol.check(&argv(&[shell, "-NoLogo", "-NoProfile"])), PolicyDecision::Admitted(_)),
                "{shell} -NoLogo -NoProfile must be admitted"
            );
            assert!(
                matches!(pol.check(&argv(&[shell, "-NoLogo", "-NoProfile", "-Command", "Get-Date"])), PolicyDecision::Admitted(_)),
                "{shell} -NoLogo -NoProfile -Command must be admitted"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn shell_preset_denies_powershell_on_unix() {
        let pol = shell_policy();
        assert!(matches!(pol.check(&argv(&["pwsh", "-Command", "ls"])), PolicyDecision::Denied(_)));
        assert!(matches!(pol.check(&argv(&["powershell", "-Command", "ls"])), PolicyDecision::Denied(_)));
    }

    #[cfg(windows)]
    #[test]
    fn batch_shims_denied_on_all_routes() {
        for pol in [default_policy(), workspace_dev_policy(), shell_policy()] {
            assert!(matches!(pol.check(&argv(&["cargo.bat", "test"])), PolicyDecision::Denied(_)));
            assert!(matches!(pol.check(&argv(&["npm.cmd", "run", "build"])), PolicyDecision::Denied(_)));
        }
        let mode_pol = PolicyManifest::for_mode(CommandMode::Full);
        assert!(matches!(mode_pol.check(&argv(&["tool.cmd"])), PolicyDecision::Denied(_)));
    }

    #[test]
    fn resolve_executable_finds_tempdir_tool() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("pa2tool"), b"stub").unwrap();
        std::fs::write(tmp.path().join("pa2tool.exe"), b"stub").unwrap();
        // Unix resolution requires the execute bit (fs::write makes 0644).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["pa2tool", "pa2tool.exe"] {
                std::fs::set_permissions(tmp.path().join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let found = resolve_executable("pa2tool", tmp.path().to_str().unwrap())
            .expect("tempdir tool must resolve");
        assert_eq!(found.parent(), Some(tmp.path()));
        assert!(resolve_executable("pa2tool/sub", tmp.path().to_str().unwrap()).is_none());
        assert!(resolve_executable("definitely-missing-pa2", tmp.path().to_str().unwrap()).is_none());
    }
}
