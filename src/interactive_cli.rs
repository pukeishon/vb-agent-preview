//! Conversational adapter around the ordinary `ask` admission/dispatch path.
//! No agent loop, provider routing, or durable-session format lives here.
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex};

use rustyline::completion::{Completer, Pair};
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::MemHistory;
use rustyline::validate::Validator;
use rustyline::{Cmd, Config, Context, Editor, Helper, KeyCode, KeyEvent, Modifiers};
use vb_agent::config::{self, ConfigError, SessionMode};
use vb_agent::interaction::{compact, terminal_text, RuntimeEvent};
use vb_agent::session::{SessionRecord, SessionStore};
use vb_agent::{CancellationToken, GeneralOutcome};

pub const HELP: &str =
    "Usage: vb-agent chat [--worktree <dir>] [ask configuration/session/budget options]
  /help                Show commands and keys
  /model [id|default]   Show/select model (next turn); default restores startup selection
  /sessions            List conversation sessions for this worktree
  /resume <id>         Validate and select an existing session
  /retry               Explicitly continue an interrupted/unfinished request
  /status              Model, context estimate, tokens, cache, compaction, outcome
  /new (or /clear)     Start a new conversation; does not delete old sessions
  /exit                Exit (also Ctrl-D on an empty prompt)
Enter submits; Ctrl-J, Ctrl-S or Alt-Enter inserts a newline. Up/Down and Ctrl-R: history.
Tab completes commands, known models, and session IDs. // sends a literal leading /.
Windows: Ctrl-V pastes clipboard text as one editable buffer. Unix: bracketed paste.
Ctrl-C cancels the active run and keeps its session; a second Ctrl-C exits.
A nonempty submitted input resets the Ctrl-C latch. History stays in memory only.
chat requires terminal stdin/stdout; use ask --prompt-stdin --json for pipes.";

const BANNER: &str = r"  __      ______        _                    _
  \ \    / /  _ \      / \   __ _  ___ _ __ | |_
   \ \  / /| |_) |____/ _ \ / _` |/ _ \ '_ \| __|
    \ \/ / |  _ <____/ ___ \ (_| |  __/ | | | |_
     \__/  |_| \_\  /_/   \_\__, |\___|_| |_|\__|
                             |___/
";
const COMMANDS: &[&str] = &[
    "/help",
    "/model",
    "/sessions",
    "/resume",
    "/status",
    "/retry",
    "/new",
    "/clear",
    "/exit",
];

#[derive(Debug, PartialEq, Eq)]
enum Input {
    Empty,
    Prompt(String),
    Help,
    Model(Option<String>),
    Sessions,
    Resume(String),
    Retry,
    Status,
    New,
    Exit,
}

fn parse(line: &str) -> Result<Input, String> {
    let line = line.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(Input::Empty);
    }
    if let Some(literal) = trimmed.strip_prefix("//") {
        return Ok(Input::Prompt(format!("/{literal}")));
    }
    if !trimmed.starts_with('/') {
        return Ok(Input::Prompt(line));
    }
    let mut words = trimmed.split_whitespace();
    let command = words.next().unwrap();
    let arg = words.next();
    if words.next().is_some() {
        return Err("Slash commands accept at most one argument; use // for literal text.".into());
    }
    match (command, arg) {
        ("/help", None) => Ok(Input::Help),
        ("/model", value) => {
            if value.is_some_and(|v| v.starts_with("--") || v.chars().any(char::is_control)) {
                return Err("Invalid model ID".into());
            }
            Ok(Input::Model(value.map(str::to_owned)))
        }
        ("/sessions", None) => Ok(Input::Sessions),
        ("/resume", Some(id)) => {
            vb_agent::session::validate_session_id(id).map_err(|e| e.to_string())?;
            Ok(Input::Resume(id.into()))
        }
        ("/status", None) => Ok(Input::Status),
        ("/retry", None) => Ok(Input::Retry),
        ("/new" | "/clear", None) => Ok(Input::New),
        ("/exit", None) => Ok(Input::Exit),
        _ => Err(
            "Unknown command or arguments. Type /help; use // for literal text beginning with /."
                .into(),
        ),
    }
}

#[derive(Default)]
struct InputHelper {
    sessions: Vec<String>,
    models: Vec<String>,
}
impl Helper for InputHelper {}
impl Highlighter for InputHelper {}
impl Hinter for InputHelper {
    type Hint = String;
}
impl Validator for InputHelper {}
impl InputHelper {
    fn candidates(&self, line: &str, pos: usize) -> Vec<String> {
        let Some(prefix) = line.get(..pos) else {
            return Vec::new();
        };
        let options: Vec<String> = if prefix.starts_with("/resume ") {
            self.sessions
                .iter()
                .map(|s| format!("/resume {s}"))
                .collect()
        } else if prefix.starts_with("/model ") {
            std::iter::once("default".to_string())
                .chain(self.models.clone())
                .map(|s| format!("/model {s}"))
                .collect()
        } else {
            COMMANDS.iter().map(|s| s.to_string()).collect()
        };
        options
            .into_iter()
            .filter(|s| s.starts_with(prefix))
            .collect()
    }
}
impl Completer for InputHelper {
    type Candidate = Pair;
    fn complete(
        &self,
        line: &str,
        pos: usize,
        _: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        Ok((
            0,
            self.candidates(line, pos)
                .into_iter()
                .map(|s| Pair {
                    display: s.clone(),
                    replacement: s,
                })
                .collect(),
        ))
    }
}

#[derive(Default, Debug)]
struct Telemetry {
    context: Option<(usize, usize)>,
    input: usize,
    output: usize,
    estimated: bool,
    cache_read: Option<u64>,
    cache_write: Option<u64>,
    cache_telemetry: String,
    compactions: usize,
    last_compaction: Option<String>,
}
impl Telemetry {
    fn status(&self) -> String {
        let context = match self.context {
            Some((used, budget)) if budget > 0 => format!(
                "~{used}/{budget} ({:.1}%)",
                used as f64 / budget as f64 * 100.0
            ),
            Some((used, _)) => format!("~{used} (unlimited configured budget)"),
            None => "unknown (no dispatch observed)".into(),
        };
        let n = |v: Option<u64>| v.map_or_else(|| "unknown".into(), |n| n.to_string());
        format!("context: {context} [last dispatch estimate; not model window]\ntokens (this CLI attachment): in={} out={}{}\ncache (last completion): read={} write={} telemetry={}\ncompaction events (this attachment): {} last={}",
            self.input, self.output, if self.estimated { " [includes estimates]" } else { "" },
            n(self.cache_read), n(self.cache_write), if self.cache_telemetry.is_empty() { "unmeasured" } else { &self.cache_telemetry },
            self.compactions, self.last_compaction.as_deref().unwrap_or("none"))
    }
    fn observe(&mut self, event: &RuntimeEvent) {
        match event {
            RuntimeEvent::Context {
                estimated_tokens,
                budget_tokens,
            } => self.context = Some((*estimated_tokens, *budget_tokens)),
            RuntimeEvent::Completion {
                prompt_tokens,
                completion_tokens,
                estimated,
                cache_read,
                cache_write,
                cache_telemetry,
                ..
            } => {
                self.input += prompt_tokens;
                self.output += completion_tokens;
                self.estimated |= estimated;
                self.cache_read = *cache_read;
                self.cache_write = *cache_write;
                self.cache_telemetry = cache_telemetry.clone();
            }
            RuntimeEvent::Compaction(name) => {
                self.compactions += 1;
                self.last_compaction = Some(name.clone());
            }
            _ => {}
        }
    }
}

/// Renderer owns stdout only while the editor is inactive. No cursor races,
/// alternate screen, spinner, raw JSON, or printing from a provider callback.
#[derive(Default)]
struct Renderer {
    streaming: bool,
}
impl Renderer {
    fn render(&mut self, event: &RuntimeEvent, out: &mut impl Write) -> io::Result<()> {
        match event {
            RuntimeEvent::TextDelta(text) => {
                if !self.streaming {
                    write!(out, "VB [streaming]> ")?;
                    self.streaming = true;
                }
                write!(out, "{}", terminal_text(text))?;
            }
            RuntimeEvent::Completion { text, .. } => {
                if self.streaming {
                    writeln!(out)?;
                    self.streaming = false;
                } else if let Some(text) = text {
                    writeln!(out, "VB> {}", terminal_text(text))?;
                }
            }
            RuntimeEvent::ToolStarted { name, arguments } => {
                self.end_stream(out)?;
                writeln!(
                    out,
                    "  -> {} {}",
                    compact(name, 60),
                    compact(arguments, 160)
                )?;
            }
            RuntimeEvent::ToolFinished { name, ok, policy } => {
                self.end_stream(out)?;
                writeln!(
                    out,
                    "  <- {} [{}; {}]",
                    compact(name, 60),
                    if *ok { "ok" } else { "failed" },
                    compact(policy, 80)
                )?;
            }
            RuntimeEvent::Notice(message) | RuntimeEvent::Compaction(message) => {
                self.end_stream(out)?;
                writeln!(out, "  [{}]", compact(message, 220))?;
            }
            RuntimeEvent::Context { .. } => {}
        }
        out.flush()
    }
    fn end_stream(&mut self, out: &mut impl Write) -> io::Result<()> {
        if self.streaming {
            writeln!(out, "\n  [stream provisional; no accepted completion]")?;
            self.streaming = false;
        }
        Ok(())
    }
}

/// The one-shot CLI exports resolved provider settings into its process
/// environment. Restore those writes after each interactive turn so selecting
/// another model doesn't silently overwrite the startup config/env defaults.
pub struct EnvironmentRestore(Vec<(String, Option<std::ffi::OsString>)>);
impl EnvironmentRestore {
    pub fn capture(assignments: &[(String, String)]) -> Self {
        Self(
            assignments
                .iter()
                .map(|(key, _)| (key.clone(), std::env::var_os(key)))
                .collect(),
        )
    }
}
impl Drop for EnvironmentRestore {
    fn drop(&mut self) {
        for (key, value) in &self.0 {
            if let Some(value) = value {
                std::env::set_var(key, value);
            } else {
                std::env::remove_var(key);
            }
        }
    }
}

pub struct Turn {
    pub prompt: String,
    pub continue_active: bool,
    pub cancel: CancellationToken,
    pub events: mpsc::Sender<RuntimeEvent>,
    pub session_id: Option<String>,
    pub model: Option<String>,
    pub outcome: Option<GeneralOutcome>,
}

/// One latch shared by editor interrupts and OS interrupts. Submission, not
/// elapsed time, rearms it. Cancelling doesn't discard the current session ID.
#[derive(Default)]
struct Interrupts {
    active: Option<CancellationToken>,
    armed: bool,
}
impl Interrupts {
    fn interrupt(&mut self) -> bool {
        if self.armed {
            return true;
        }
        self.armed = true;
        if let Some(token) = &self.active {
            token.cancel();
        }
        false
    }
    fn submitted(&mut self) {
        self.armed = false;
    }
}

fn install_signals(state: Arc<Mutex<Interrupts>>) -> Result<(), ConfigError> {
    let (ready, wait) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("vb-chat-signals".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready.send(Err(e.to_string()));
                    return;
                }
            };
            rt.block_on(async move {
                #[cfg(windows)]
                let mut signal = match tokio::signal::windows::ctrl_c() {
                    Ok(signal) => signal,
                    Err(e) => {
                        let _ = ready.send(Err(e.to_string()));
                        return;
                    }
                };
                #[cfg(unix)]
                let mut signal =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                    {
                        Ok(signal) => signal,
                        Err(e) => {
                            let _ = ready.send(Err(e.to_string()));
                            return;
                        }
                    };
                let _ = ready.send(Ok(()));
                loop {
                    if signal.recv().await.is_none() {
                        break;
                    }
                    let mut state = state.lock().unwrap();
                    // Raw-mode editor owns idle Ctrl-C; don't count it twice.
                    if state.active.is_none() {
                        continue;
                    }
                    if state.interrupt() {
                        std::process::exit(130);
                    }
                    eprintln!("\n  [cancelling run; session retained; Ctrl-C again exits]");
                }
            });
        })
        .map_err(|e| ConfigError::Session(e.to_string()))?;
    wait.recv()
        .map_err(|e| ConfigError::Session(e.to_string()))?
        .map_err(ConfigError::Session)
}

struct Chat {
    args: Vec<String>,
    worktree: PathBuf,
    session_dir: PathBuf,
    session: Option<String>,
    model_override: Option<String>,
    unfinished_goal: Option<String>,
    effective_model: String,
    telemetry: Arc<Mutex<Telemetry>>,
    last_outcome: String,
}
impl Chat {
    fn new(args: &[String]) -> Result<Self, ConfigError> {
        let flags = super::Flags::parse(args, super::Mode::General)?;
        for flag in [
            "--manifest",
            "--goal",
            "--task-id",
            "--run-id",
            "--no-session",
            "--json",
            "--headless",
            "--prompt-stdin",
            "--allow-mock",
        ] {
            if flags.has(flag) || flags.one(flag).is_some() {
                return Err(ConfigError::Session(format!(
                    "{flag} is not a chat option; use ask/run for programmatic execution"
                )));
            }
        }
        if flags.prompt.is_some() {
            return Err(ConfigError::Session(
                "chat reads prompts interactively, not positionally".into(),
            ));
        }
        let worktree = flags
            .one("--worktree")
            .map(PathBuf::from)
            .unwrap_or(std::env::current_dir().map_err(|e| ConfigError::Session(e.to_string()))?);
        super::validate_worktree(&worktree)?;
        let selection = config::resolve_session_selection(
            false,
            flags.one("--resume").as_deref(),
            flags.has("--continue"),
            flags.one("--session-dir").as_deref(),
        )?;
        let session_dir = selection.session_dir.unwrap_or(
            vb_agent::session::default_session_dir()
                .map_err(|e| ConfigError::Session(e.to_string()))?,
        );
        vb_agent::session::reject_session_dir_inside_worktree(&session_dir, &worktree)
            .map_err(|e| ConfigError::Session(e.to_string()))?;
        let mut chat = Self {
            args: args.to_vec(),
            worktree,
            session_dir,
            session: None,
            model_override: None,
            unfinished_goal: None,
            effective_model: flags
                .one("--model")
                .unwrap_or_else(|| "profile/env default (resolved on first turn)".into()),
            telemetry: Arc::new(Mutex::new(Telemetry::default())),
            last_outcome: "none".into(),
        };
        match selection.mode {
            SessionMode::Resume(id) => chat.resume(&id)?,
            SessionMode::Continue => {
                let cwd =
                    std::env::current_dir().map_err(|e| ConfigError::Session(e.to_string()))?;
                if vb_agent::session::canonical_workspace_root(&cwd)
                    .map_err(|e| ConfigError::Session(e.to_string()))?
                    != vb_agent::session::canonical_workspace_root(&chat.worktree)
                        .map_err(|e| ConfigError::Session(e.to_string()))?
                {
                    return Err(ConfigError::Session(
                        "--continue is cwd-scoped; use --resume for another worktree".into(),
                    ));
                }
                let store =
                    SessionStore::open_latest_for_workspace(&chat.session_dir, &chat.worktree)
                        .map_err(|e| ConfigError::Session(e.to_string()))?;
                let id = store.session_id().to_string();
                drop(store);
                chat.resume(&id)?;
            }
            _ => {}
        }
        Ok(chat)
    }
    fn resume(&mut self, id: &str) -> Result<(), ConfigError> {
        let store = SessionStore::open_for_resume(&self.session_dir, id, &self.worktree)
            .map_err(|e| ConfigError::Session(e.to_string()))?;
        if let Some(reason) = store.execution_refusal() {
            return Err(ConfigError::Session(reason.into()));
        }
        if store.is_planning() || store.is_task_manager() {
            return Err(ConfigError::Session(
                "chat requires a conversation session, not a planning/task-manager session".into(),
            ));
        }
        // No recovery writes here. Runtime owns repair, provenance and replay.
        self.unfinished_goal = store
            .resumed()
            .filter(|r| !r.ends_at_terminal_boundary())
            .and_then(|r| r.active_request_goal().map(str::to_owned));
        self.session = Some(store.session_id().into());
        self.telemetry = Arc::new(Mutex::new(Telemetry::default()));
        self.last_outcome = "resumed; usage before this attachment is not counted".into();
        Ok(())
    }
    fn new_session(&mut self) {
        self.session = None;
        self.unfinished_goal = None;
        self.telemetry = Arc::new(Mutex::new(Telemetry::default()));
        self.last_outcome = "new session (allocated on next prompt)".into();
    }
    fn turn_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        let mut iter = self.args.iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--resume" | "--session" | "--session-dir" | "--worktree" => {
                    iter.next();
                }
                "--continue" => {}
                "--model" if self.model_override.is_some() => {
                    iter.next();
                }
                _ => args.push(arg.clone()),
            }
        }
        args.extend([
            "--worktree".into(),
            self.worktree.to_string_lossy().into(),
            "--session-dir".into(),
            self.session_dir.to_string_lossy().into(),
        ]);
        if let Some(id) = &self.session {
            args.extend(["--resume".into(), id.clone()]);
        }
        if let Some(model) = &self.model_override {
            args.extend(["--model".into(), model.clone()]);
        }
        args
    }
    fn turn(
        &mut self,
        prompt: String,
        interrupts: &Arc<Mutex<Interrupts>>,
        retry: bool,
    ) -> Result<(), ConfigError> {
        if self.unfinished_goal.is_some() && !retry {
            return Err(ConfigError::Session("unfinished request: use /retry to explicitly continue it, or /new for another conversation".into()));
        }
        let (events, receiver) = mpsc::channel();
        let telemetry = self.telemetry.clone();
        let renderer = std::thread::spawn(move || {
            let mut renderer = Renderer::default();
            let mut out = io::stdout();
            for event in receiver {
                telemetry.lock().unwrap().observe(&event);
                let _ = renderer.render(&event, &mut out);
            }
            let _ = renderer.end_stream(&mut out);
        });
        let mut turn = Turn {
            prompt,
            continue_active: retry,
            cancel: CancellationToken::new(),
            events,
            session_id: None,
            model: None,
            outcome: None,
        };
        {
            let mut state = interrupts.lock().unwrap();
            state.submitted();
            state.active = Some(turn.cancel.clone());
        }
        let result = super::run_with_ui(
            &self.turn_args(),
            super::Mode::General,
            None,
            Some(&mut turn),
        );
        interrupts.lock().unwrap().active = None;
        if let Some(id) = turn.session_id {
            self.session = Some(id);
        }
        if let Some(model) = turn.model {
            self.effective_model = model;
        }
        drop(turn.events);
        let _ = renderer.join();
        if let Some(outcome) = turn.outcome {
            self.last_outcome = format!("{} delivered={} cancelled={} journal_durable={} cleanup_unknown={} cleanup_failed={}", outcome.termination.as_str(), outcome.delivered, outcome.cancelled, outcome.journal_durable, outcome.cleanup_unknown, outcome.cleanup_failed);
            println!("  [{}]", self.last_outcome);
            if let Some(ref reason) = outcome.refusal_reason {
                println!("  refusal: {}", compact(&reason, 220));
            }
            if outcome.exit_code() != 0 {
                println!("  journal: {}", terminal_text(&outcome.journal_path));
            }
        }
        if let Some(id) = &self.session {
            if let Ok(store) = SessionStore::open_for_resume(&self.session_dir, id, &self.worktree)
            {
                self.unfinished_goal = store
                    .resumed()
                    .filter(|r| !r.ends_at_terminal_boundary())
                    .and_then(|r| r.active_request_goal().map(str::to_owned));
            }
        }
        result
    }
    fn status(&self) -> String {
        format!(
            "session: {}\nmodel: {}{}\n{}\noutcome: {}",
            self.session.as_deref().unwrap_or("new (not allocated)"),
            terminal_text(&self.effective_model),
            self.model_override
                .as_ref()
                .map(|s| format!("; next turn: {}", terminal_text(s)))
                .unwrap_or_default(),
            self.telemetry.lock().unwrap().status(),
            self.last_outcome
        )
    }
}

/// Read only existing, typed session headers. Full integrity validation and
/// locking happen on /resume and again at dispatch, never on listing.
fn sessions(dir: &Path, worktree: &Path) -> Result<Vec<String>, ConfigError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let workspace = vb_agent::session::canonical_workspace_root(worktree)
        .map_err(|e| ConfigError::Session(e.to_string()))?;
    let mut ids = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| ConfigError::Session(e.to_string()))? {
        let entry = entry.map_err(|e| ConfigError::Session(e.to_string()))?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
            continue;
        }
        let Some(id) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if vb_agent::session::validate_session_id(id).is_err() {
            continue;
        }
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        let mut line = String::new();
        // Header only, bounded even for corrupt files.
        if io::BufReader::new(io::Read::take(file, 65536))
            .read_line(&mut line)
            .is_err()
        {
            continue;
        }
        if let Ok(SessionRecord::SessionHeader {
            session_id,
            workspace_root,
            schema_version: 1 | 2,
            planning_depth: None,
            ..
        }) = serde_json::from_str(line.trim_end())
        {
            if session_id == id && workspace_root == workspace {
                ids.push(session_id);
            }
        }
    }
    ids.sort();
    Ok(ids)
}

pub fn run(args: &[String]) -> Result<(), ConfigError> {
    if args.iter().any(|a| a == "--help" || a == "help") {
        println!("{HELP}");
        return Ok(());
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(ConfigError::Session(
            "chat requires terminal stdin/stdout; use ask --prompt-stdin for redirected input"
                .into(),
        ));
    }
    let mut chat = Chat::new(args)?;
    let mut editor = Editor::<InputHelper, MemHistory>::with_config(
        Config::builder()
            .max_history_size(1000)
            .map_err(|e| ConfigError::Session(e.to_string()))?
            // Bracketed paste is a VT input sequence: enabled only where the
            // terminal implements it (see docs/interactive-cli.md). Windows
            // consoles use Ctrl-V instead.
            .bracketed_paste(cfg!(unix))
            .build(),
    )
    .map_err(|e| ConfigError::Session(e.to_string()))?;
    editor.set_helper(Some(InputHelper::default()));
    editor.bind_sequence(KeyEvent::ctrl('j'), Cmd::Newline);
    editor.bind_sequence(KeyEvent::ctrl('s'), Cmd::Newline);
    editor.bind_sequence(KeyEvent(KeyCode::Enter, Modifiers::ALT), Cmd::Newline);
    let interrupts = Arc::new(Mutex::new(Interrupts::default()));
    install_signals(interrupts.clone())?;
    println!("{BANNER}\n  conversational CLI | /help | Ctrl-J: newline | Ctrl-C: cancel\n");
    loop {
        if let Some(helper) = editor.helper_mut() {
            helper.sessions = sessions(&chat.session_dir, &chat.worktree).unwrap_or_default();
            helper.models = chat
                .model_override
                .iter()
                .cloned()
                .chain(
                    (!chat.effective_model.contains(char::is_whitespace))
                        .then(|| chat.effective_model.clone()),
                )
                .collect();
        }
        let label = compact(
            chat.model_override
                .as_deref()
                .unwrap_or(&chat.effective_model),
            50,
        );
        let line = match editor.readline(&format!("you [{label}]> ")) {
            Ok(line) => line,
            Err(ReadlineError::Interrupted) => {
                if interrupts.lock().unwrap().interrupt() { break; }
                println!("  [input cleared; session kept; Ctrl-C again exits]");
                continue;
            }
            Err(ReadlineError::Eof) => break,
            Err(e) => return Err(ConfigError::Session(format!("terminal editor: {e}; try a native Windows Terminal console, or ask --prompt-stdin"))),
        };
        if !line.trim().is_empty() {
            interrupts.lock().unwrap().submitted();
            editor
                .add_history_entry(line.as_str())
                .map_err(|e| ConfigError::Session(e.to_string()))?;
        }
        let result = match parse(&line) {
            Ok(Input::Empty) => continue,
            Ok(Input::Help) => {
                println!("{HELP}");
                Ok(())
            }
            Ok(Input::Status) => {
                println!("{}", chat.status());
                Ok(())
            }
            Ok(Input::Model(None)) => {
                println!(
                    "model: {}; next override: {}",
                    terminal_text(&chat.effective_model),
                    chat.model_override.as_deref().unwrap_or("none")
                );
                Ok(())
            }
            Ok(Input::Model(Some(id))) => {
                chat.model_override = (id != "default").then_some(id);
                println!("  [model selection applies on next turn; route/auth unchanged]");
                Ok(())
            }
            Ok(Input::New) => {
                chat.new_session();
                println!("  [new conversation; previous session preserved]");
                Ok(())
            }
            Ok(Input::Resume(id)) => chat.resume(&id).map(|()| println!("  [resumed {id}]")),
            Ok(Input::Sessions) => sessions(&chat.session_dir, &chat.worktree).map(|ids| {
                if ids.is_empty() {
                    println!("  [no sessions for this worktree]");
                }
                for id in ids {
                    println!(
                        "  {}{}",
                        id,
                        if chat.session.as_ref() == Some(&id) {
                            " (current)"
                        } else {
                            ""
                        }
                    );
                }
            }),
            Ok(Input::Exit) => break,
            Ok(Input::Retry) => match chat.unfinished_goal.clone() {
                Some(goal) => chat.turn(goal, &interrupts, true),
                None => Err(ConfigError::Session(
                    "no unfinished request to retry".into(),
                )),
            },
            Ok(Input::Prompt(prompt)) => chat.turn(prompt, &interrupts, false),
            Err(e) => {
                eprintln!("error: {e}");
                continue;
            }
        };
        if let Err(e) = result {
            eprintln!("error: {}", terminal_text(&e.to_string()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parsing_is_strict_and_preserves_multiline_utf8() {
        assert_eq!(
            parse(" hé\r\nthere ").unwrap(),
            Input::Prompt(" hé\nthere ".into())
        );
        assert_eq!(parse("//status").unwrap(), Input::Prompt("/status".into()));
        assert_eq!(parse("/clear\r\n").unwrap(), Input::New);
        assert_eq!(
            parse("/model org/model").unwrap(),
            Input::Model(Some("org/model".into()))
        );
        for invalid in [
            "/resume",
            "/resume ../bad",
            "/status extra",
            "/new extra",
            "/exit now",
            "/unknown",
            "/model one two",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
    }
    #[test]
    fn completions_replace_only_valid_prefixes() {
        let h = InputHelper {
            sessions: vec!["sess-1".into()],
            models: vec!["org/model".into()],
        };
        assert_eq!(h.candidates("/res", 4), vec!["/resume"]);
        assert_eq!(h.candidates("/resume se", 10), vec!["/resume sess-1"]);
        assert_eq!(h.candidates("/model org", 10), vec!["/model org/model"]);
        assert!(h.candidates("hello", 5).is_empty());
        assert!(h.candidates("é", 1).is_empty());
    }
    #[test]
    fn cancellation_latch_keeps_session_and_rearms_on_submission() {
        let token = CancellationToken::new();
        let mut state = Interrupts {
            active: Some(token.clone()),
            armed: false,
        };
        assert!(!state.interrupt());
        assert!(token.is_cancelled());
        state.active = None;
        assert!(state.interrupt());
        state.submitted();
        assert!(!state.interrupt());
        assert!(state.interrupt());
    }
    #[test]
    fn rendering_streams_once_and_marks_partial_failure() {
        let mut r = Renderer::default();
        let mut out = Vec::new();
        r.render(&RuntimeEvent::TextDelta("hé".into()), &mut out)
            .unwrap();
        r.render(&RuntimeEvent::TextDelta("llo".into()), &mut out)
            .unwrap();
        let completion = RuntimeEvent::Completion {
            text: Some("héllo".into()),
            prompt_tokens: 12,
            completion_tokens: 3,
            estimated: false,
            cache_read: None,
            cache_write: Some(0),
            cache_telemetry: "unmeasured".into(),
        };
        r.render(&completion, &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "VB [streaming]> héllo\n");
        let mut out = Vec::new();
        r.render(&RuntimeEvent::TextDelta("partial".into()), &mut out)
            .unwrap();
        r.render(&RuntimeEvent::Notice("provider_error".into()), &mut out)
            .unwrap();
        assert!(String::from_utf8(out).unwrap().contains("provisional"));
        let mut t = Telemetry::default();
        t.observe(&completion);
        assert!(t.status().contains("read=unknown write=0"));
        assert!(t.status().contains("in=12 out=3"));
    }
    fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let repo = temp.path().join("repo");
        std::fs::create_dir(&repo).unwrap();
        super::super::git(&repo, &["init", "-q"]);
        super::super::git(&repo, &["config", "core.autocrlf", "false"]);
        std::fs::write(repo.join("file.txt"), "fixture\n").unwrap();
        super::super::git(&repo, &["add", "-A"]);
        super::super::git(
            &repo,
            &[
                "-c",
                "user.name=fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "commit",
                "-qm",
                "fixture",
            ],
        );
        let sessions = temp.path().join("sessions");
        (temp, repo, sessions)
    }
    fn chat(repo: &Path, sessions: &Path) -> Chat {
        Chat::new(&[
            "--worktree".into(),
            repo.to_string_lossy().into(),
            "--session-dir".into(),
            sessions.to_string_lossy().into(),
            "--provider".into(),
            "mock".into(),
            "--approval-mode".into(),
            "full".into(),
        ])
        .unwrap()
    }
    #[test]
    fn real_cli_turns_share_one_durable_session_and_new_does_not_erase_it() {
        let (_temp, repo, sessions) = fixture();
        let mut chat = chat(&repo, &sessions);
        let state = Arc::new(Mutex::new(Interrupts::default()));
        chat.turn("first α\nsecond line".into(), &state, false)
            .unwrap();
        assert!(
            chat.last_outcome.starts_with("answered delivered=true"),
            "{}",
            chat.last_outcome
        );
        let id = chat.session.clone().unwrap();
        chat.turn("remember the first message".into(), &state, false)
            .unwrap();
        assert_eq!(chat.session.as_deref(), Some(id.as_str()));
        let store = SessionStore::open_for_resume(&sessions, &id, &repo).unwrap();
        let restored = store.resumed().unwrap();
        let all = format!(
            "{:?} {:?}",
            restored.effective_pinned_prefix, restored.messages
        );
        assert!(all.contains("first α"), "{all}");
        assert!(all.contains("remember the first message"), "{all}");
        assert_eq!(
            restored
                .messages
                .iter()
                .filter(|m| m["role"] == "assistant")
                .count(),
            2
        );
        drop(store);
        assert_eq!(super::sessions(&sessions, &repo).unwrap(), vec![id.clone()]);
        chat.new_session();
        chat.turn("fresh".into(), &state, false).unwrap();
        assert_ne!(chat.session.as_deref(), Some(id.as_str()));
        chat.resume(&id).unwrap();
        assert_eq!(chat.session.as_deref(), Some(id.as_str()));
    }
    #[test]
    fn resume_refusals_are_transactional_and_argument_wiring_is_additive() {
        let (_temp, repo, sessions) = fixture();
        let mut chat = chat(&repo, &sessions);
        let store = SessionStore::create(&sessions, &repo).unwrap();
        let id = store.session_id().to_string();
        assert!(chat.resume(&id).is_err(), "locked session must be refused");
        assert!(chat.session.is_none());
        drop(store);
        chat.resume(&id).unwrap();
        assert!(chat.resume("missing").is_err());
        assert_eq!(chat.session.as_deref(), Some(id.as_str()));
        chat.args.extend([
            "--model".into(),
            "original".into(),
            "--loop".into(),
            "plugin:custom".into(),
        ]);
        chat.model_override = Some("new-model".into());
        let args = chat.turn_args();
        let flags = super::super::Flags::parse(&args, super::super::Mode::General).unwrap();
        assert_eq!(flags.one("--resume").as_deref(), Some(id.as_str()));
        assert_eq!(flags.one("--model").as_deref(), Some("new-model"));
        assert_eq!(flags.one("--loop").as_deref(), Some("plugin:custom"));
        chat.new_session();
        assert!(!chat
            .turn_args()
            .iter()
            .any(|s| s == "--resume" || s == "--continue"));
        for flag in ["--json", "--headless", "--prompt-stdin", "--no-session"] {
            let mut args = chat.args.clone();
            args.push(flag.into());
            assert!(Chat::new(&args).is_err());
        }
    }
    #[test]
    fn interactive_environment_exports_are_restored() {
        let key = format!("VB_CHAT_TEST_ENV_{}", std::process::id());
        let original = std::env::var_os(&key);
        {
            let _restore = EnvironmentRestore::capture(&[(key.clone(), "temporary".into())]);
            std::env::set_var(&key, "temporary");
            assert_eq!(std::env::var(&key).unwrap(), "temporary");
        }
        assert_eq!(std::env::var_os(&key), original);
    }
}
