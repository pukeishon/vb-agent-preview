//! Persistent terminal sessions: pipe (PA-2 Phase 3) and ConPTY PTY
//! (PA-2 Phase 4, Windows) per design v2 §5/§6.
//!
//! Adapted from CodeWhale's `terminal_session.rs` patterns at the pinned
//! research checkout: absolute-offset ring-buffer cursor reads with
//! dropped-gap reporting (`OutputBuffer::read_since`), sentinel
//! completion for pipe shell command waits, two-phase cancel (grace then
//! terminate), policy-recheck fencing on reuse, and honest
//! stale-on-restart semantics (this registry is run-scoped and
//! in-memory: after a host restart, old session ids are simply
//! `SESSION_NOT_FOUND` — no reattach is ever claimed).
//!
//! For PTY sessions, ConPTY merges stdout/stderr onto a single stream
//! fed into the `stdout` ring; the `stderr` ring stays empty with zero
//! counters. Phase-1 ETX (`0x03`) on PTY termination is best-effort
//! only (spike-proven not to interrupt running `Start-Sleep` in PS 5.1
//! or pwsh 7.7 under ConPTY); phase 2 (`TerminateJobObject` plus the
//! `ActiveProcesses == 0` Job oracle) is the settlement guarantee.
//!
//! Settlement honesty is inherited from `process`: a session is only
//! reported `Killed`/`Exited` as settled when the Job oracle
//! (`ActiveProcesses == 0`) or the Unix process-group check affirms it;
//! otherwise the state is `SettlementUnknown`.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::process::{spawn_managed_child, ManagedChild};
#[cfg(windows)]
use crate::process::{spawn_pty_child, PtyChild};
use crate::types::CancellationToken;

/// Retained bytes per stream (stdout and stderr independently);
/// total retained across both streams is therefore at most 512 KiB.
pub(crate) const STREAM_CAP_BYTES: usize = 256 * 1024;
/// Per-write input cap (same bound as one-shot stdin).
pub(crate) const MAX_WRITE_BYTES: usize = 64 * 1024;

const DEFAULT_IDLE: Duration = Duration::from_secs(300);
const DEFAULT_ABSOLUTE: Duration = Duration::from_secs(3600);
const KILL_GRACE: Duration = Duration::from_secs(2);
const SETTLE_WINDOW: Duration = Duration::from_secs(2);
const PTY_JOIN_BOUND: Duration = Duration::from_secs(2);
const POLL: Duration = Duration::from_millis(25);
#[cfg_attr(not(windows), allow(dead_code))]
const CPR_QUERY: &[u8; 4] = b"\x1b[6n";
#[cfg(windows)]
const CPR_REPLY: &[u8; 6] = b"\x1b[1;1R";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    Pipe,
    Pty,
}

impl SessionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionKind::Pipe => "pipe",
            SessionKind::Pty => "pty",
        }
    }
}

/// Pure incremental scanner for ANSI Cursor Position Request (`ESC[6n`) across
/// arbitrary chunk boundaries. Maintains at most 3 bytes of trailing prefix
/// carry (`\x1b`, `\x1b[`, or `\x1b[6`). Returns how many complete `ESC[6n`
/// sequences ended within `chunk`.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Default)]
pub(crate) struct CprScanner {
    carry: Vec<u8>,
    mode_tail: Vec<u8>,
    win32_input: bool,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl CprScanner {
    pub(crate) fn new() -> Self {
        Self {
            carry: Vec::with_capacity(CPR_QUERY.len() - 1),
            mode_tail: Vec::new(),
            win32_input: false,
        }
    }

    /// Whether the application has enabled Win32 input mode (`ESC[?9001h`)
    /// without disabling it since. Under that mode the pseudoconsole input
    /// pipe parses `ESC[Vk;Sc;Uc;Kd;Cs;Rc_` key records, so a raw
    /// `ESC[1;1R` reply is malformed there and leaves the parser in a half
    /// state that swallows the bytes after it.
    pub(crate) fn win32_input(&self) -> bool {
        self.win32_input
    }

    fn track_win32_input(&mut self, bytes: &[u8]) {
        const ON: &[u8] = b"\x1b[?9001h";
        const OFF: &[u8] = b"\x1b[?9001l";
        let mut window = std::mem::take(&mut self.mode_tail);
        window.extend_from_slice(bytes);
        let mut i = 0usize;
        while i + ON.len() <= window.len() {
            if &window[i..i + ON.len()] == ON {
                self.win32_input = true;
                i += ON.len();
            } else if &window[i..i + OFF.len()] == OFF {
                self.win32_input = false;
                i += OFF.len();
            } else {
                i += 1;
            }
        }
        let keep = window.len().saturating_sub(ON.len() - 1);
        self.mode_tail = window[keep..].to_vec();
    }

    pub(crate) fn scan(&mut self, chunk: &[u8]) -> usize {
        let mut combined = Vec::with_capacity(self.carry.len() + chunk.len());
        combined.extend_from_slice(&self.carry);
        combined.extend_from_slice(chunk);
        self.track_win32_input(&combined);

        let mut count = 0usize;
        let mut i = 0usize;
        while i + CPR_QUERY.len() <= combined.len() {
            if &combined[i..i + CPR_QUERY.len()] == CPR_QUERY {
                count += 1;
                i += CPR_QUERY.len();
            } else {
                i += 1;
            }
        }

        let tail = &combined[i..];
        self.carry.clear();
        let max_prefix = tail.len().min(CPR_QUERY.len() - 1);
        for len in (1..=max_prefix).rev() {
            if &tail[tail.len() - len..] == &CPR_QUERY[..len] {
                self.carry.extend_from_slice(&tail[tail.len() - len..]);
                break;
            }
        }
        count
    }

    #[cfg(test)]
    pub(crate) fn carry(&self) -> &[u8] {
        &self.carry
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    Running,
    Exited(i32),
    Killed,
    TimedOut,
    SettlementUnknown,
    Failed,
}

impl SessionState {
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionState::Running => "running",
            SessionState::Exited(_) => "exited",
            SessionState::Killed => "killed",
            SessionState::TimedOut => "timed_out",
            SessionState::SettlementUnknown => "settlement_unknown",
            SessionState::Failed => "failed",
        }
    }
    pub fn is_terminal(&self) -> bool {
        !matches!(self, SessionState::Running)
    }
}

/// One absolute-offset slice of a stream (CodeWhale `OutputChunk`
/// semantics): offsets count every byte ever appended, not the bytes
/// still retained.
#[derive(Clone, Debug)]
pub struct RingChunk {
    pub bytes: Vec<u8>,
    pub offset: u64,
    pub next_cursor: u64,
    pub total: u64,
    pub dropped: u64,
    pub gap: bool,
}

#[derive(Debug)]
pub struct RingBuf {
    cap: usize,
    buf: VecDeque<u8>,
    total: u64,
}

impl RingBuf {
    pub fn new(cap: usize) -> Self {
        Self { cap, buf: VecDeque::new(), total: 0 }
    }

    pub fn append(&mut self, data: &[u8]) {
        self.total = self.total.saturating_add(data.len() as u64);
        self.buf.extend(data.iter().copied());
        if self.buf.len() > self.cap {
            let excess = self.buf.len() - self.cap;
            self.buf.drain(..excess);
        }
    }

    /// Absolute offset of the oldest retained byte.
    pub fn oldest(&self) -> u64 {
        self.total - self.buf.len() as u64
    }

    pub fn seen(&self) -> u64 {
        self.total
    }

    pub fn retained(&self) -> usize {
        self.buf.len()
    }

    pub fn contains(&self, needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        if needle.len() > self.buf.len() {
            return false;
        }
        let hay: Vec<u8> = self.buf.iter().copied().collect();
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// Non-consuming absolute-cursor read. A cursor past the head clamps
    /// to `total`; a cursor before the retained window reports `gap`.
    pub fn read_since(&self, cursor: u64, max_bytes: usize) -> RingChunk {
        let dropped = self.oldest();
        let gap = cursor < dropped;
        let start = cursor.max(dropped).min(self.total);
        let skip = (start - dropped) as usize;
        let take = max_bytes.min(self.buf.len().saturating_sub(skip));
        let bytes: Vec<u8> = self.buf.iter().skip(skip).take(take).copied().collect();
        RingChunk {
            bytes,
            offset: start,
            next_cursor: start + take as u64,
            total: self.total,
            dropped,
            gap,
        }
    }
}

struct Shared {
    state: SessionState,
    exit_code: Option<i32>,
    cols: Option<u16>,
    rows: Option<u16>,
    stdout: RingBuf,
    stderr: RingBuf,
    last_activity: Instant,
    pending_marker: Option<String>,
    settled: bool,
    terminating: bool,
    termination_completed: bool,
    exec_seq: u64,
}

enum SessionChild {
    Pipe(ManagedChild),
    #[cfg(windows)]
    Pty(PtyChild),
}

impl SessionChild {
    fn poll_exit(&mut self) -> Option<Option<i32>> {
        match self {
            SessionChild::Pipe(c) => c.poll_exit(),
            #[cfg(windows)]
            SessionChild::Pty(c) => c.poll_exit(),
        }
    }

    fn settle_only(&self, window: Duration) -> bool {
        match self {
            SessionChild::Pipe(c) => c.settle_only(window),
            #[cfg(windows)]
            SessionChild::Pty(c) => c.settle_only(window),
        }
    }

    fn terminate_and_settle(&mut self, window: Duration) -> bool {
        match self {
            SessionChild::Pipe(c) => c.terminate_and_settle(window),
            #[cfg(windows)]
            SessionChild::Pty(c) => c.terminate_and_settle(window),
        }
    }

    fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
        match self {
            SessionChild::Pipe(_) => {
                let _ = (cols, rows);
                Err(
                    "PTY_REQUIRED: terminal_resize requires a PTY session; pipe sessions have no window size"
                        .into(),
                )
            }
            #[cfg(windows)]
            SessionChild::Pty(c) => c.resize(cols, rows),
        }
    }

    fn close_pty(&mut self) {
        match self {
            SessionChild::Pipe(_) => {}
            #[cfg(windows)]
            SessionChild::Pty(c) => c.close(),
        }
    }
}

enum SessionInput {
    Pipe(std::process::ChildStdin),
    #[cfg(windows)]
    Pty(std::fs::File),
}

impl Write for SessionInput {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            SessionInput::Pipe(w) => w.write(buf),
            #[cfg(windows)]
            SessionInput::Pty(w) => w.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            SessionInput::Pipe(w) => w.flush(),
            #[cfg(windows)]
            SessionInput::Pty(w) => w.flush(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn drain_stream<R: Read>(mut r: R, shared: Arc<Mutex<Shared>>, stdout: bool) {
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let mut sh = lock(&shared);
                if stdout {
                    sh.stdout.append(&buf[..n]);
                } else {
                    sh.stderr.append(&buf[..n]);
                }
                sh.last_activity = Instant::now();
            }
            Err(_) => break,
        }
    }
}

/// Encode terminal-generated text as Win32-input-mode key records
/// (`ESC[Vk;Sc;Uc;Kd;Cs;Rc_`) - the only form a pseudoconsole in that mode
/// parses. A raw text reply there starts a key record that the `R` terminator
/// never completes.
#[cfg_attr(not(windows), allow(dead_code))]
fn win32_input_records(text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for ch in text.chars() {
        let (vk, uc) = match ch {
            '[' => (219u32, 91u32),
            ';' => (186u32, 59u32),
            c => (c as u32, c as u32),
        };
        out.extend_from_slice(format!("\x1b[{vk};0;{uc};1;0;1_").as_bytes());
    }
    out
}

#[cfg(windows)]
fn drain_pty_stream<R: Read>(
    mut r: R,
    shared: Arc<Mutex<Shared>>,
    stdin: Arc<Mutex<Option<SessionInput>>>,
) {
    // ConPTY merges child stdout/stderr onto this single pipe; feed the stdout
    // ring while leaving stderr empty (counters 0). Answer ANSI CPR (`ESC[6n`)
    // queries with `ESC[1;1R` on the transport input only — replies are never
    // appended to rings, never counted in seen/dropped, and never journalled.
    let mut buf = [0u8; 8192];
    let mut cpr = CprScanner::new();
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = &buf[..n];
                let replies = cpr.scan(chunk);
                if replies > 0 {
                    // Under Win32 input mode the pipe only parses key records,
                    // so the reply is encoded for that mode; otherwise plain.
                    let reply: Vec<u8> = if cpr.win32_input() {
                        win32_input_records("\x1b[1;1R")
                    } else {
                        CPR_REPLY.to_vec()
                    };
                    let mut w_guard = lock(&stdin);
                    if let Some(w) = w_guard.as_mut() {
                        for _ in 0..replies {
                            if w.write_all(&reply).is_err() {
                                break;
                            }
                        }
                        let _ = w.flush();
                    }
                }
                let mut sh = lock(&shared);
                sh.stdout.append(chunk);
                sh.last_activity = Instant::now();
            }
            Err(_) => break,
        }
    }
}

fn join_bounded(handles: Vec<std::thread::JoinHandle<()>>, bound: Duration) {
    let deadline = Instant::now() + bound;
    for h in handles {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            // Detach remaining handles so the finish path never blocks.
            break;
        }
        let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
        let _ = std::thread::spawn(move || {
            let _ = h.join();
            let _ = tx.send(());
        });
        let _ = rx.recv_timeout(remaining);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn is_shell_argv0(argv0: &str) -> bool {
    let base = crate::policy::file_name(argv0).to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    matches!(base, "sh" | "bash" | "pwsh" | "powershell")
}

pub struct SessionSpec {
    pub argv: Vec<String>,
    pub cwd: PathBuf,
    pub cwd_display: String,
    pub env: Vec<(String, String)>,
    pub manifest_hash: String,
    pub resolved_exe: Option<String>,
    pub pty: bool,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug)]
pub struct StartInfo {
    pub session_id: String,
    pub kind: SessionKind,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub state: SessionState,
    pub resolved_exe: Option<String>,
    pub manifest_hash: String,
    pub cwd_display: String,
    pub env_count: usize,
}

#[derive(Debug)]
pub struct ResizeInfo {
    pub session_id: String,
    pub cols: u16,
    pub rows: u16,
    pub state: SessionState,
}

#[derive(Debug)]
pub struct WriteInfo {
    pub session_id: String,
    pub bytes_written: usize,
    pub state: SessionState,
}

#[derive(Debug)]
pub struct ReadInfo {
    pub session_id: String,
    pub state: SessionState,
    pub exit_code: Option<i32>,
    pub stdout: RingChunk,
    pub stderr: RingChunk,
}

#[derive(Debug)]
pub struct ExecInfo {
    pub session_id: String,
    pub completed: bool,
    pub state: SessionState,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub next_stdout_seq: u64,
    pub next_stderr_seq: u64,
    pub stdout_seen: u64,
    pub stderr_seen: u64,
}

#[derive(Debug)]
pub struct KillInfo {
    pub session_id: String,
    pub state: SessionState,
    pub settled: bool,
    pub exit_code: Option<i32>,
}

#[derive(Debug)]
pub struct SessionSummary {
    pub session_id: String,
    pub kind: SessionKind,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub argv0: String,
    pub state: SessionState,
    pub exit_code: Option<i32>,
    pub stdout_seen: u64,
    pub stderr_seen: u64,
    pub age_secs: u64,
}

#[derive(Debug)]
pub struct ReapedInfo {
    pub session_id: String,
    pub state: SessionState,
    pub settled: bool,
}

struct Session {
    id: String,
    num: u64,
    kind: SessionKind,
    argv0: String,
    is_shell: bool,
    manifest_hash: String,
    created: Instant,
    shared: Arc<Mutex<Shared>>,
    child: Arc<Mutex<SessionChild>>,
    stdin: Arc<Mutex<Option<SessionInput>>>,
    threads: Mutex<Vec<std::thread::JoinHandle<()>>>,
}

struct RegistryInner {
    sessions: HashMap<String, Arc<Session>>,
    next_id: u64,
}

/// Run-scoped persistent pipe-session registry. Interior mutability:
/// tool execution borrows the executor (`&self`), so all registry
/// operations take `&self` and synchronize internally.
#[derive(Clone)]
pub struct SessionRegistry {
    inner: Arc<Mutex<RegistryInner>>,
    idle: Duration,
    absolute: Duration,
}

impl SessionRegistry {
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_IDLE, DEFAULT_ABSOLUTE)
    }

    pub(crate) fn with_limits(idle: Duration, absolute: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RegistryInner { sessions: HashMap::new(), next_id: 1 })),
            idle,
            absolute,
        }
    }

    pub fn start(&self, spec: SessionSpec) -> Result<StartInfo, String> {
        let env_count = spec.env.len();
        let argv0 = spec.argv.first().cloned().unwrap_or_default();
        let (kind, cols, rows) = if spec.pty {
            #[cfg(not(windows))]
            return Err(
                "PTY_NOT_AVAILABLE: PTY sessions are only supported on Windows (ConPTY)".into(),
            );
            #[cfg(windows)]
            (SessionKind::Pty, Some(spec.cols), Some(spec.rows))
        } else {
            (SessionKind::Pipe, None, None)
        };

        let shared = Arc::new(Mutex::new(Shared {
            state: SessionState::Running,
            exit_code: None,
            cols,
            rows,
            stdout: RingBuf::new(STREAM_CAP_BYTES),
            stderr: RingBuf::new(STREAM_CAP_BYTES),
            last_activity: Instant::now(),
            pending_marker: None,
            settled: false,
            terminating: false,
            termination_completed: false,
            exec_seq: 0,
        }));

        let mut threads = Vec::new();
        let (child, stdin): (Arc<Mutex<SessionChild>>, Arc<Mutex<Option<SessionInput>>>) =
            if spec.pty {
                #[cfg(windows)]
                {
                    let mut pty = spawn_pty_child(
                        &spec.argv,
                        spec.resolved_exe.as_deref(),
                        &spec.cwd,
                        &spec.env,
                        None,
                        spec.cols,
                        spec.rows,
                    )
                    .map_err(|e| format!("TERMINAL_SPAWN_FAILED: {e}"))?;
                    let stdin = Arc::new(Mutex::new(pty.input.take().map(SessionInput::Pty)));
                    let out = pty.output.take();
                    let child = Arc::new(Mutex::new(SessionChild::Pty(pty)));
                    if let Some(out) = out {
                        // Single merged-stream drain thread (stdout ring); stderr ring stays empty.
                        let sh = shared.clone();
                        let st = stdin.clone();
                        threads.push(std::thread::spawn(move || drain_pty_stream(out, sh, st)));
                    }
                    (child, stdin)
                }
                #[cfg(not(windows))]
                {
                    unreachable!("non-windows PTY rejected above");
                }
            } else {
                let mut pipe_child = spawn_managed_child(&spec.argv, &spec.cwd, &spec.env, None)
                    .map_err(|e| format!("TERMINAL_SPAWN_FAILED: {e}"))?;
                let stdin = Arc::new(Mutex::new(pipe_child.stdin.take().map(SessionInput::Pipe)));
                let out = pipe_child.stdout.take();
                let err = pipe_child.stderr.take();
                let child = Arc::new(Mutex::new(SessionChild::Pipe(pipe_child)));
                if let Some(out) = out {
                    let sh = shared.clone();
                    threads.push(std::thread::spawn(move || drain_stream(out, sh, true)));
                }
                if let Some(err) = err {
                    let sh = shared.clone();
                    threads.push(std::thread::spawn(move || drain_stream(err, sh, false)));
                }
                (child, stdin)
            };

        // Baseline semantics: the idle window starts once the child exists.
        // `Shared` is created before spawn (PTY drain wiring needs it), so
        // refresh activity here; otherwise a slow-spawning child can be
        // born-expired under a tight idle limit.
        lock(&shared).last_activity = Instant::now();

        {
            let ch = child.clone();
            let sh = shared.clone();
            threads.push(std::thread::spawn(move || loop {
                let done = { lock(&ch).poll_exit() };
                if let Some(code) = done {
                    let mut s = lock(&sh);
                    if s.state == SessionState::Running {
                        s.state = SessionState::Exited(code.unwrap_or(-1));
                        s.exit_code = code;
                    }
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }));
        }
        let (id, num) = {
            let mut g = lock(&self.inner);
            let n = g.next_id;
            g.next_id += 1;
            (format!("term-{n}"), n)
        };
        let info = StartInfo {
            session_id: id.clone(),
            kind,
            cols,
            rows,
            state: SessionState::Running,
            resolved_exe: spec.resolved_exe.clone(),
            manifest_hash: spec.manifest_hash.clone(),
            cwd_display: spec.cwd_display.clone(),
            env_count,
        };
        let session = Arc::new(Session {
            id: id.clone(),
            num,
            kind,
            is_shell: is_shell_argv0(&argv0),
            argv0,
            manifest_hash: spec.manifest_hash,
            created: Instant::now(),
            shared,
            child,
            stdin,
            threads: Mutex::new(threads),
        });
        lock(&self.inner).sessions.insert(id, session);
        Ok(info)
    }

    fn get(&self, id: &str) -> Result<Arc<Session>, String> {
        let s = lock(&self.inner)
            .sessions
            .get(id)
            .cloned()
            .ok_or_else(|| format!("SESSION_NOT_FOUND: {id}"))?;
        self.expire_if_needed(&s);
        Ok(s)
    }

    fn expire_if_needed(&self, s: &Session) {
        let expired = {
            let sh = lock(&s.shared);
            sh.state == SessionState::Running
                && (sh.last_activity.elapsed() > self.idle || s.created.elapsed() > self.absolute)
        };
        if expired {
            self.terminate_session(s, Duration::ZERO, SessionState::TimedOut);
        }
    }

    fn fence(&self, s: &Session, current_manifest_hash: &str) -> Result<(), String> {
        if s.manifest_hash != current_manifest_hash {
            return Err(format!(
                "SESSION_POLICY_CHANGED: session {} was spawned under a different policy manifest; kill it and start a new session",
                s.id
            ));
        }
        Ok(())
    }

    /// Two-phase termination:
    /// - Phase 1: pipe closes stdin (EOF); PTY writes best-effort ETX (`0x03`)
    ///   while keeping the writer open (ETX efficacy is NOT claimed: spike-proven
    ///   not to interrupt running `Start-Sleep` in PS 5.1 / pwsh 7.7 under ConPTY).
    ///   Followed by a grace poll for natural exit.
    /// - Phase 2: settle-check then tree-terminate + honest settlement observation
    ///   (`TerminateJobObject` + `ActiveProcesses == 0` oracle on Windows).
    /// `expiry_state` is reported instead of `Killed` when the caller is
    /// terminating for limit expiry and settlement succeeds.
    fn terminate_session(&self, s: &Session, grace: Duration, expiry_state: SessionState) -> (SessionState, bool) {
        enum Role {
            Owner { already_terminal: bool },
            Waiter,
            Done(SessionState, bool),
        }
        let role = {
            let mut sh = lock(&s.shared);
            if sh.termination_completed {
                Role::Done(sh.state, sh.settled)
            } else if sh.terminating {
                Role::Waiter
            } else {
                sh.terminating = true;
                Role::Owner {
                    already_terminal: sh.state.is_terminal(),
                }
            }
        };
        let already_terminal = match role {
            Role::Done(st, settled) => return (st, settled),
            Role::Waiter => {
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    let sh = lock(&s.shared);
                    if sh.termination_completed {
                        return (sh.state, sh.settled);
                    }
                    drop(sh);
                    if Instant::now() >= deadline {
                        let sh = lock(&s.shared);
                        return (sh.state, sh.settled);
                    }
                    std::thread::sleep(POLL);
                }
            }
            Role::Owner { already_terminal } => already_terminal,
        };
        // Phase 1: pipe closes stdin; PTY sends best-effort ETX (0x03) keeping
        // the input writer open, then grace-polls for natural exit.
        if !already_terminal {
            match s.kind {
                SessionKind::Pipe => {
                    let mut stdin = lock(&s.stdin);
                    *stdin = None;
                }
                SessionKind::Pty => {
                    let mut stdin = lock(&s.stdin);
                    if let Some(w) = stdin.as_mut() {
                        let _ = w.write_all(&[0x03]);
                        let _ = w.flush();
                    }
                }
            }
            let deadline = Instant::now() + grace;
            loop {
                if lock(&s.shared).state.is_terminal() || Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        // Phase 2: settle-check (root may have exited with descendants
        // still in the tree), then terminate + observe if needed.
        let current = lock(&s.shared).state;
        let (desired, settled) = if current.is_terminal() {
            let settled = {
                let ch = lock(&s.child);
                if ch.settle_only(SETTLE_WINDOW) {
                    true
                } else {
                    drop(ch);
                    lock(&s.child).terminate_and_settle(SETTLE_WINDOW)
                }
            };
            if settled {
                (current, true)
            } else {
                (SessionState::SettlementUnknown, false)
            }
        } else {
            // Record the cause before killing. The exit observer only records
            // into Running, so observing our own kill can no longer relabel
            // the expiry as a natural Exited(code) - which happened on Windows,
            // where the killed process's exit is reported immediately.
            let cause = if expiry_state == SessionState::TimedOut {
                SessionState::TimedOut
            } else {
                SessionState::Killed
            };
            {
                let mut sh = lock(&s.shared);
                if sh.state == SessionState::Running {
                    sh.state = cause;
                }
            }
            let settled = lock(&s.child).terminate_and_settle(SETTLE_WINDOW);
            if settled {
                (cause, true)
            } else {
                (SessionState::SettlementUnknown, false)
            }
        };
        {
            let mut sh = lock(&s.shared);
            // Preserve a concurrently recorded natural exit when settled;
            // an unsettled tree is honestly SettlementUnknown either way.
            if sh.state == SessionState::Running || desired == SessionState::SettlementUnknown {
                sh.state = desired;
            }
            sh.settled = settled;
        }
        if settled {
            match s.kind {
                SessionKind::Pipe => {
                    let handles: Vec<_> = lock(&s.threads).drain(..).collect();
                    for h in handles {
                        let _ = h.join();
                    }
                }
                SessionKind::Pty => {
                    // Drop input writer, close pseudoconsole, then join drain/waiter
                    // threads with a 2s bound (detach on timeout so finish never blocks).
                    {
                        let mut stdin = lock(&s.stdin);
                        *stdin = None;
                    }
                    {
                        lock(&s.child).close_pty();
                    }
                    let handles: Vec<_> = lock(&s.threads).drain(..).collect();
                    join_bounded(handles, PTY_JOIN_BOUND);
                }
            }
        } else {
            // Detach: drain/waiter threads end when their pipes die; the
            // unsettled tree is reported honestly instead of blocking.
            let _ = lock(&s.threads).drain(..).count();
        }
        let mut sh = lock(&s.shared);
        sh.terminating = false;
        sh.termination_completed = true;
        (sh.state, sh.settled)
    }

    pub fn write(&self, id: &str, data: &[u8], current_manifest_hash: &str) -> Result<WriteInfo, String> {
        let s = self.get(id)?;
        self.fence(&s, current_manifest_hash)?;
        {
            let sh = lock(&s.shared);
            if sh.state != SessionState::Running {
                return Err(format!("SESSION_NOT_RUNNING: {} is {}", s.id, sh.state.as_str()));
            }
        }
        {
            let mut stdin = lock(&s.stdin);
            let Some(w) = stdin.as_mut() else {
                return Err(format!("SESSION_NOT_RUNNING: {} stdin is closed", s.id));
            };
            w.write_all(data).map_err(|e| format!("TERMINAL_IO: write failed: {e}"))?;
            w.flush().map_err(|e| format!("TERMINAL_IO: flush failed: {e}"))?;
        }
        let state = {
            let mut sh = lock(&s.shared);
            sh.last_activity = Instant::now();
            sh.state
        };
        Ok(WriteInfo { session_id: s.id.clone(), bytes_written: data.len(), state })
    }

    pub fn read(
        &self,
        id: &str,
        since_stdout: Option<u64>,
        since_stderr: Option<u64>,
        max_bytes: usize,
        wait: Duration,
        cancel: &CancellationToken,
    ) -> Result<ReadInfo, String> {
        let s = self.get(id)?;
        let cur_out = since_stdout.unwrap_or(0);
        let cur_err = since_stderr.unwrap_or(0);
        let deadline = Instant::now() + wait;
        loop {
            let (state, out, err) = {
                let mut sh = lock(&s.shared);
                if let Some(marker) = sh.pending_marker.clone() {
                    if sh.stdout.contains(marker.as_bytes()) {
                        sh.pending_marker = None;
                    }
                }
                (
                    sh.state,
                    sh.stdout.read_since(cur_out, max_bytes),
                    sh.stderr.read_since(cur_err, max_bytes),
                )
            };
            let has_new = out.total > cur_out || err.total > cur_err;
            if state.is_terminal() || has_new || Instant::now() >= deadline || cancel.is_cancelled() {
                let exit_code = lock(&s.shared).exit_code;
                return Ok(ReadInfo {
                    session_id: s.id.clone(),
                    state,
                    exit_code,
                    stdout: out,
                    stderr: err,
                });
            }
            std::thread::sleep(POLL);
        }
    }

    pub fn exec(
        &self,
        id: &str,
        command: &str,
        timeout: Duration,
        current_manifest_hash: &str,
        cancel: &CancellationToken,
    ) -> Result<ExecInfo, String> {
        let s = self.get(id)?;
        self.fence(&s, current_manifest_hash)?;
        if !s.is_shell {
            return Err(format!(
                "TERMINAL_NOT_SHELL: session {} argv0 {} is not a shell; use terminal_write/terminal_read",
                s.id, s.argv0
            ));
        }
        if s.kind == SessionKind::Pty {
            return Err(
                "SESSION_PTY_EXEC_UNSUPPORTED: sentinel exec is not available on PTY sessions; use terminal_write/terminal_read"
                    .into(),
            );
        }
        let (pre_out, pre_err, marker) = {
            let mut sh = lock(&s.shared);
            if sh.state != SessionState::Running {
                return Err(format!("SESSION_NOT_RUNNING: {} is {}", s.id, sh.state.as_str()));
            }
            if sh.pending_marker.is_some() {
                return Err(format!(
                    "TERMINAL_BUSY: session {} still has a foreground command awaiting its sentinel",
                    s.id
                ));
            }
            sh.exec_seq += 1;
            let marker = format!("__VB_TERM_{}_{}__", s.num, sh.exec_seq);
            (sh.stdout.seen(), sh.stderr.seen(), marker)
        };
        let mut payload = String::from(command);
        if !payload.ends_with('\n') {
            payload.push('\n');
        }
        payload.push_str(&format!("echo {marker}\n"));
        {
            let mut stdin = lock(&s.stdin);
            let Some(w) = stdin.as_mut() else {
                return Err(format!("SESSION_NOT_RUNNING: {} stdin is closed", s.id));
            };
            w.write_all(payload.as_bytes()).map_err(|e| format!("TERMINAL_IO: write failed: {e}"))?;
            w.flush().map_err(|e| format!("TERMINAL_IO: flush failed: {e}"))?;
        }
        {
            let mut sh = lock(&s.shared);
            sh.pending_marker = Some(marker.clone());
            sh.last_activity = Instant::now();
        }
        let deadline = Instant::now() + timeout;
        let mut completed = false;
        loop {
            {
                let sh = lock(&s.shared);
                if sh.stdout.contains(marker.as_bytes()) {
                    completed = true;
                    break;
                }
                if sh.state.is_terminal() || Instant::now() >= deadline || cancel.is_cancelled() {
                    break;
                }
            }
            std::thread::sleep(POLL);
        }
        let (mut out_chunk, err_chunk, state, exit_code) = {
            let sh = lock(&s.shared);
            (
                sh.stdout.read_since(pre_out, usize::MAX),
                sh.stderr.read_since(pre_err, usize::MAX),
                sh.state,
                sh.exit_code,
            )
        };
        if completed {
            if let Some(pos) = find_subslice(&out_chunk.bytes, marker.as_bytes()) {
                out_chunk.bytes.truncate(pos);
                out_chunk.next_cursor = out_chunk.offset + pos as u64;
            }
            let mut sh = lock(&s.shared);
            if sh.pending_marker.as_deref() == Some(marker.as_str()) {
                sh.pending_marker = None;
            }
        }
        Ok(ExecInfo {
            session_id: s.id.clone(),
            completed,
            state,
            exit_code,
            stdout: out_chunk.bytes,
            stderr: err_chunk.bytes,
            next_stdout_seq: out_chunk.next_cursor,
            next_stderr_seq: err_chunk.next_cursor,
            stdout_seen: out_chunk.total,
            stderr_seen: err_chunk.total,
        })
    }

    pub fn resize(
        &self,
        id: &str,
        cols: u16,
        rows: u16,
        current_manifest_hash: &str,
    ) -> Result<ResizeInfo, String> {
        let s = self.get(id)?;
        if s.kind != SessionKind::Pty {
            return Err(
                "PTY_REQUIRED: terminal_resize requires a PTY session; pipe sessions have no window size"
                    .into(),
            );
        }
        self.fence(&s, current_manifest_hash)?;
        if !(1..=4096).contains(&cols) || !(1..=4096).contains(&rows) {
            return Err(format!(
                "INVALID_ARGS: cols and rows must be in 1..=4096 (got {cols}x{rows})"
            ));
        }
        {
            let sh = lock(&s.shared);
            if sh.state != SessionState::Running {
                return Err(format!("SESSION_NOT_RUNNING: {} is {}", s.id, sh.state.as_str()));
            }
        }
        lock(&s.child)
            .resize(cols, rows)
            .map_err(|e| format!("TERMINAL_IO: resize failed: {e}"))?;
        let state = {
            let mut sh = lock(&s.shared);
            sh.cols = Some(cols);
            sh.rows = Some(rows);
            sh.last_activity = Instant::now();
            sh.state
        };
        Ok(ResizeInfo { session_id: s.id.clone(), cols, rows, state })
    }

    pub fn kill(&self, id: &str) -> Result<KillInfo, String> {
        let s = self.get(id)?;
        let (state, settled) = self.terminate_session(&s, KILL_GRACE, SessionState::Killed);
        let exit_code = lock(&s.shared).exit_code;
        Ok(KillInfo { session_id: s.id.clone(), state, settled, exit_code })
    }

    pub fn list(&self) -> Vec<SessionSummary> {
        let sessions: Vec<Arc<Session>> = {
            let g = lock(&self.inner);
            g.sessions.values().cloned().collect()
        };
        let mut out = Vec::new();
        for s in sessions {
            self.expire_if_needed(&s);
            let sh = lock(&s.shared);
            out.push(SessionSummary {
                session_id: s.id.clone(),
                kind: s.kind,
                cols: sh.cols,
                rows: sh.rows,
                argv0: s.argv0.clone(),
                state: sh.state,
                exit_code: sh.exit_code,
                stdout_seen: sh.stdout.seen(),
                stderr_seen: sh.stderr.seen(),
                age_secs: s.created.elapsed().as_secs(),
            });
        }
        out.sort_by_key(|x| x.session_id.trim_start_matches("term-").parse::<u64>().unwrap_or(u64::MAX));
        out
    }

    /// Terminate every session (two-phase with `grace`), remove them
    /// from the registry, and report final states. Idempotent.
    pub fn close_all(&self, grace: Duration) -> Vec<ReapedInfo> {
        let sessions: Vec<Arc<Session>> = {
            let g = lock(&self.inner);
            g.sessions.values().cloned().collect()
        };
        let mut out = Vec::new();
        for s in sessions {
            let (state, settled) = self.terminate_session(&s, grace, SessionState::Killed);
            lock(&self.inner).sessions.remove(&s.id);
            out.push(ReapedInfo { session_id: s.id.clone(), state, settled });
        }
        out.sort_by_key(|x| x.session_id.trim_start_matches("term-").parse::<u64>().unwrap_or(u64::MAX));
        out
    }

    pub fn is_empty(&self) -> bool {
        lock(&self.inner).sessions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_read_since_cursor_gap_and_clamp() {
        let mut r = RingBuf::new(16);
        r.append(b"0123456789abcdef");
        r.append(b"ghij");
        assert_eq!(r.seen(), 20);
        assert_eq!(r.oldest(), 4);
        assert_eq!(r.retained(), 16);
        let c = r.read_since(0, 100);
        assert!(c.gap);
        assert_eq!(c.offset, 4);
        assert_eq!(c.bytes, b"456789abcdefghij");
        assert_eq!(c.next_cursor, 20);
        assert_eq!(c.total, 20);
        assert_eq!(c.dropped, 4);
        let c = r.read_since(6, 4);
        assert!(!c.gap);
        assert_eq!(c.bytes, b"6789");
        assert_eq!(c.next_cursor, 10);
        let c = r.read_since(999, 10);
        assert!(!c.gap);
        assert!(c.bytes.is_empty());
        assert_eq!(c.next_cursor, 20);
        assert_eq!(c.offset, 20);
    }

    #[test]
    fn ring_append_drops_oldest_beyond_cap() {
        let mut r = RingBuf::new(8);
        r.append(b"0123456789");
        assert_eq!(r.retained(), 8);
        assert_eq!(r.oldest(), 2);
        let c = r.read_since(0, 100);
        assert!(c.gap);
        assert_eq!(c.bytes, b"23456789");
    }

    fn spec(argv: Vec<String>, cwd: PathBuf) -> SessionSpec {
        SessionSpec {
            argv,
            cwd,
            cwd_display: ".".into(),
            env: vec![("PATH".into(), std::env::var("PATH").unwrap_or_default())],
            manifest_hash: "testhash".into(),
            resolved_exe: None,
            pty: false,
            cols: 80,
            rows: 24,
        }
    }

    #[test]
    fn cpr_scanner_single_multiple_and_split_across_chunks() {
        // Single chunk and back-to-back queries.
        let mut s = CprScanner::new();
        assert_eq!(s.scan(b"hello\x1b[6nworld"), 1);
        assert!(s.carry().is_empty());
        assert_eq!(s.scan(b"\x1b[6n\x1b[6n"), 2);
        assert!(s.carry().is_empty());

        // Split 1+3.
        assert_eq!(s.scan(b"abc\x1b"), 0);
        assert_eq!(s.carry(), b"\x1b");
        assert_eq!(s.scan(b"[6ndef"), 1);
        assert!(s.carry().is_empty());

        // Split 2+2.
        assert_eq!(s.scan(b"\x1b["), 0);
        assert_eq!(s.carry(), b"\x1b[");
        assert_eq!(s.scan(b"6n"), 1);
        assert!(s.carry().is_empty());

        // Split 3+1.
        assert_eq!(s.scan(b"\x1b[6"), 0);
        assert_eq!(s.carry(), b"\x1b[6");
        assert_eq!(s.scan(b"n"), 1);
        assert!(s.carry().is_empty());

        // Split 1+1+1+1 (every byte in its own chunk).
        assert_eq!(s.scan(b"\x1b"), 0);
        assert_eq!(s.carry().len(), 1);
        assert_eq!(s.scan(b"["), 0);
        assert_eq!(s.carry().len(), 2);
        assert_eq!(s.scan(b"6"), 0);
        assert_eq!(s.carry().len(), 3);
        assert_eq!(s.scan(b"n"), 1);
        assert!(s.carry().is_empty());

        // Overlapping false prefix followed by real sequence.
        assert_eq!(s.scan(b"\x1b[\x1b"), 0);
        assert_eq!(s.carry(), b"\x1b");
        assert_eq!(s.scan(b"[6n"), 1);
        assert!(s.carry().is_empty());

        // Back-to-back where second sequence is split.
        assert_eq!(s.scan(b"\x1b[6n\x1b["), 1);
        assert_eq!(s.carry(), b"\x1b[");
        assert_eq!(s.scan(b"6n"), 1);
        assert!(s.carry().is_empty());
    }

    #[test]
    fn cpr_scanner_ignores_ordinary_esc_sequences() {
        let mut s = CprScanner::new();
        for seq in [
            &b"\x1b[0m"[..],
            &b"\x1b[2J"[..],
            &b"\x1b[?25h"[..],
            &b"\x1b[6m"[..],
            &b"\x1b[1;1H"[..],
            &b"\x1b]0;window title\x07"[..],
            &b"plain text without escapes"[..],
        ] {
            assert_eq!(s.scan(seq), 0, "unexpected CPR match on {seq:?}");
            assert!(s.carry().len() <= 3);
        }
        assert!(s.carry().is_empty());
    }

    #[test]
    fn cpr_scanner_tracks_win32_input_mode_across_chunks() {
        let mut s = CprScanner::new();
        assert!(!s.win32_input());
        s.scan(b"\x1b[?90");
        assert!(!s.win32_input(), "partial mode sequence must not flip the flag");
        s.scan(b"01hrest");
        assert!(s.win32_input());
        s.scan(b"\x1b[?9001l");
        assert!(!s.win32_input());
        // A CPR query is still counted while the mode stream is tracked.
        let mut s = CprScanner::new();
        assert_eq!(s.scan(b"\x1b[6n\x1b[?9001h"), 1);
        assert!(s.win32_input());
    }

    #[test]
    fn win32_input_records_encode_each_character() {
        assert_eq!(
            String::from_utf8(win32_input_records("\x1b[1;1R")).unwrap(),
            "\x1b[27;0;27;1;0;1_\x1b[219;0;91;1;0;1_\x1b[49;0;49;1;0;1_\x1b[186;0;59;1;0;1_\x1b[49;0;49;1;0;1_\x1b[82;0;82;1;0;1_"
        );
    }

    #[test]
    fn spawn_failure_is_typed() {
        let tmp = tempfile::tempdir().unwrap();
        let reg = SessionRegistry::new();
        let err = reg
            .start(spec(vec!["definitely-not-a-real-cmd-vb-xyz".into()], tmp.path().to_path_buf()))
            .unwrap_err();
        assert!(err.contains("TERMINAL_SPAWN_FAILED"), "{err}");
    }

    #[test]
    fn idle_expiry_terminates_and_reports_timed_out() {
        let tmp = tempfile::tempdir().unwrap();
        // EOF must not let the child exit on its own before the idle kill.
        // Allow for interpreter startup on hosted Windows.
        #[cfg(windows)]
        let idle = Duration::from_millis(500);
        #[cfg(not(windows))]
        let idle = Duration::from_millis(100);
        let argv = vec![
            "python3".into(), "-u".into(), "-c".into(),
            "import os, time\nprint(os.getpid())\ntime.sleep(120)\n".into(),
        ];
        let reg = SessionRegistry::with_limits(idle, Duration::from_secs(3600));
        let info = reg.start(spec(argv, tmp.path().to_path_buf())).unwrap();
        let cancel = CancellationToken::new();
        let read = reg.read(&info.session_id, None, None, 4096, Duration::from_secs(5), &cancel).unwrap();
        let text = String::from_utf8_lossy(&read.stdout.bytes).into_owned();
        let pid: u32 = text.trim().lines().next().unwrap_or("").trim().parse().expect("pid");
        std::thread::sleep(idle + Duration::from_millis(200));
        let list = reg.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].state, SessionState::TimedOut);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && crate::process::is_alive(pid) {
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(!crate::process::is_alive(pid), "expired session pid {pid} survived");
    }
}
