//! Policy-gated argv execution with deterministic process-tree kill.
//!
//! No shell interpolation: `argv` is passed to CreateProcess/execve as-is.
//! Windows: suspended child, assigned to a private Job before resume.
//! Unix: a process group, not a containment boundary.

use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::types::CancellationToken;

/// Bounded window for confirming that the whole execution domain closed.
/// Windows Job termination and Unix process-group reaping are asynchronous;
/// a short window produces false `SettlementUnknown` on loaded hosts.
const TEARDOWN_WINDOW: Duration = Duration::from_secs(2);
/// Bounded window for the reader threads to hand over buffered output after
/// teardown. Kept separate from the teardown window so one cannot starve the
/// other.
const DRAIN_WINDOW: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct RunOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub truncated: bool,
    /// Total bytes drained from stdout, including discarded past-cap bytes.
    pub stdout_bytes_seen: u64,
    /// Total bytes drained from stderr, including discarded past-cap bytes.
    pub stderr_bytes_seen: u64,
    pub duration_ms: u64,
    pub cancelled: bool,
    pub timed_out: bool,
    pub outcome: ExecutionOutcome,
    /// Host-resolved executable path recorded by the launch site, when known.
    pub resolved_exe: Option<String>,
}

/// Typed execution outcome. Only `Normal` is a valid test execution;
/// every other outcome must never satisfy verification expectations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcome {
    Normal,
    Cancelled,
    TimedOut,
    SpawnFailed,
    Abnormal,
    EmptyArgv,
    SettlementUnknown,
}

pub fn truncate_bytes(v: &[u8], max: usize) -> (String, bool) {
    if v.len() <= max {
        (String::from_utf8_lossy(v).into_owned(), false)
    } else {
        let mut s = String::from_utf8_lossy(&v[..max]).into_owned();
        s.push_str("\n…truncated (v1: full output not persisted)");
        (s, true)
    }
}

/// Drain a pipe to EOF retaining only the first `max` bytes.
/// Returns `(retained, discarded_past_cap, total_seen)`.
///
/// Memory stays bounded at `max` + one read chunk regardless of how much
/// the child writes, while continuing to drain keeps the child from
/// blocking on a full pipe (no deadlock).
fn drain_bounded<R: Read>(r: &mut R, max: usize) -> (Vec<u8>, bool, u64) {
    let mut buf = Vec::with_capacity(max.min(64 * 1024));
    let mut discarded = false;
    let mut seen: u64 = 0;
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                seen += n as u64;
                let want = max.saturating_sub(buf.len());
                if want == 0 {
                    discarded = true;
                    continue;
                }
                let take = want.min(n);
                buf.extend_from_slice(&chunk[..take]);
                if n > take {
                    discarded = true;
                }
            }
            Err(_) => break,
        }
    }
    (buf, discarded, seen)
}

pub fn run_argv(
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cancel: &CancellationToken,
    max_output_bytes: usize,
) -> RunOutput {
    run_argv_with_options(
        argv,
        cwd,
        env,
        timeout,
        cancel,
        max_output_bytes,
        SettlementProbe::Real,
        None,
        None,
        None,
    )
}

pub(crate) fn run_argv_with_probe(
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cancel: &CancellationToken,
    max_output_bytes: usize,
    probe: SettlementProbe,
) -> RunOutput {
    run_argv_with_options(
        argv,
        cwd,
        env,
        timeout,
        cancel,
        max_output_bytes,
        probe,
        None,
        None,
        None,
    )
}

/// Spawn a bounded worker subprocess inside an OS-killable process domain
/// (Windows Job Object with `KILL_ON_JOB_CLOSE` + optional `PROCESS_MEMORY`
/// ceiling; Unix `setpgid` process group + optional `RLIMIT_AS`), notifying
/// `on_spawn` with the live OS PID as soon as the process is assigned/resumed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_argv_bounded(
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cancel: &CancellationToken,
    max_output_bytes: usize,
    memory_limit_bytes: Option<usize>,
    on_spawn: Option<&dyn Fn(u32)>,
) -> RunOutput {
    run_argv_with_options(
        argv,
        cwd,
        env,
        timeout,
        cancel,
        max_output_bytes,
        SettlementProbe::Real,
        memory_limit_bytes,
        on_spawn,
        None,
    )
}

/// One-shot execution with bounded stdin bytes written then EOF.
/// The caller owns the size cap; the writer runs on a detached thread so a
/// child that never reads cannot block teardown (broken pipe is ignored).
#[allow(clippy::too_many_arguments)]
pub fn run_argv_with_stdin(
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cancel: &CancellationToken,
    max_output_bytes: usize,
    stdin: &[u8],
) -> RunOutput {
    run_argv_with_options(
        argv,
        cwd,
        env,
        timeout,
        cancel,
        max_output_bytes,
        SettlementProbe::Real,
        None,
        None,
        Some(stdin),
    )
}

#[allow(clippy::too_many_arguments)]
fn run_argv_with_options(
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
    timeout: Duration,
    cancel: &CancellationToken,
    max_output_bytes: usize,
    probe: SettlementProbe,
    memory_limit_bytes: Option<usize>,
    on_spawn: Option<&dyn Fn(u32)>,
    stdin: Option<&[u8]>,
) -> RunOutput {
    if argv.is_empty() {
        return RunOutput {
            exit_code: -1,
            stdout: String::new(),
            stderr: "empty argv".into(),
            truncated: false,
            stdout_bytes_seen: 0,
            stderr_bytes_seen: 0,
            duration_ms: 0,
            cancelled: false,
            timed_out: false,
            outcome: ExecutionOutcome::EmptyArgv,
            resolved_exe: None,
        };
    }
    let start = Instant::now();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env.iter().cloned())
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW | win_job::CREATE_SUSPENDED);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mem_limit = memory_limit_bytes;
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(bytes) = mem_limit {
                    let lim = libc::rlimit {
                        rlim_cur: bytes as libc::rlim_t,
                        rlim_max: bytes as libc::rlim_t,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_AS, &lim);
                }
                Ok(())
            });
        }
    }
    let failure = |outcome, stderr: String| RunOutput {
        exit_code: -1, stdout: String::new(), stderr, truncated: false, stdout_bytes_seen: 0, stderr_bytes_seen: 0,
        duration_ms: start.elapsed().as_millis() as u64,
        cancelled: outcome == ExecutionOutcome::Cancelled,
        timed_out: outcome == ExecutionOutcome::TimedOut, outcome,
        resolved_exe: None,
    };
    if cancel.is_cancelled() { return failure(ExecutionOutcome::Cancelled, "cancelled before spawn".into()); }
    if start.elapsed() >= timeout { return failure(ExecutionOutcome::TimedOut, "deadline before spawn".into()); }
    let mut child: Child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return RunOutput {
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("spawn failed: {}", e),
                truncated: false,
                stdout_bytes_seen: 0,
                stderr_bytes_seen: 0,
                duration_ms: start.elapsed().as_millis() as u64,
                cancelled: false,
                timed_out: false,
                outcome: ExecutionOutcome::SpawnFailed,
                resolved_exe: None,
            }
        }
    };
    #[cfg(windows)]
    let guard = match TreeGuard::try_assign_with_memory_limit(&child, memory_limit_bytes) {
        Ok(guard) => {
            if let Err(err) = win_job::resume_process_threads(child.id()) {
                guard.terminate();
                let deadline = Instant::now() + Duration::from_millis(300);
                let closed = wait_until(&mut child, deadline)
                    && observe_settlement(&guard, deadline, SettlementProbe::Real).allows_closed();
                return failure(if closed { ExecutionOutcome::SpawnFailed } else { ExecutionOutcome::SettlementUnknown }, err);
            }
            guard
        }
        Err(err) => {
            let _ = child.kill(); // the suspended process has not executed
            let closed = wait_until(&mut child, Instant::now() + Duration::from_millis(300));
            return failure(if closed { ExecutionOutcome::SpawnFailed } else { ExecutionOutcome::SettlementUnknown }, err);
        }
    };
    if let Some(cb) = on_spawn {
        cb(child.id());
    }
    if let (Some(bytes), Some(mut stdin_handle)) = (stdin, child.stdin.take()) {
        let owned = bytes.to_vec();
        thread::spawn(move || {
            let _ = stdin_handle.write_all(&owned);
        });
    }

    // Drain stdout/stderr continuously so a chatty child cannot deadlock on
    // a full pipe while we poll.
    let (out_tx, out_rx) = mpsc::channel::<(Vec<u8>, bool, u64)>();
    let (err_tx, err_rx) = mpsc::channel::<(Vec<u8>, bool, u64)>();
    if let Some(mut so) = child.stdout.take() {
        let tx = out_tx.clone();
        thread::spawn(move || {
            let _ = tx.send(drain_bounded(&mut so, max_output_bytes));
        });
    }
    if let Some(mut se) = child.stderr.take() {
        let tx = err_tx.clone();
        thread::spawn(move || {
            let _ = tx.send(drain_bounded(&mut se, max_output_bytes));
        });
    }

    let mut cancelled = false;
    let mut timed_out = false;
    let mut abnormal = false;
    let exit_code: i32 = loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                match st.code() {
                    Some(c) => break c,
                    None => {
                        abnormal = true;
                        break -1;
                    }
                }
            }
            Ok(None) => {}
            Err(_) => {
                abnormal = true;
                break -1;
            }
        }
        if cancel.is_cancelled() {
            cancelled = true;
            #[cfg(unix)]
            kill_tree(&mut child);
            break -1;
        }
        if start.elapsed() > timeout {
            timed_out = true;
            #[cfg(unix)]
            kill_tree(&mut child);
            break -1;
        }
        thread::sleep(Duration::from_millis(15));
    };

    // Every exit path closes the whole execution domain, not just the direct
    // child: a naturally exiting leader may have left a descendant running.
    // Windows terminates the Job; Unix signals the process group.
    #[cfg(windows)]
    guard.terminate();
    #[cfg(unix)]
    kill_tree(&mut child);
    // Separate, individually bounded windows. A shared budget lets the child
    // reap starve the settlement observation and the pipe drain, turning a
    // healthy teardown into a false `SettlementUnknown`.
    let child_closed = wait_until(&mut child, Instant::now() + TEARDOWN_WINDOW);
    #[cfg(windows)]
    let domain_closed = observe_settlement(&guard, Instant::now() + TEARDOWN_WINDOW, probe).allows_closed();
    #[cfg(unix)]
    let domain_closed = probe == SettlementProbe::Real && {
        let pgid = child.id() as i32;
        let deadline = Instant::now() + TEARDOWN_WINDOW;
        loop {
            if unsafe { libc::kill(-pgid, 0) } < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) { break true; }
            if Instant::now() >= deadline { break false; }
            thread::sleep(Duration::from_millis(5));
        }
    };
    let drain_deadline = Instant::now() + DRAIN_WINDOW;
    drop((out_tx, err_tx));
    let stdout = out_rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now()));
    let stderr = err_rx.recv_timeout(drain_deadline.saturating_duration_since(Instant::now()));
    let known = child_closed && domain_closed && stdout.is_ok() && stderr.is_ok();
    let (out_bytes, out_discarded, out_seen) = stdout.unwrap_or_default();
    let (err_bytes, err_discarded, err_seen) = stderr.unwrap_or_default();
    let (stdout, t1) = truncate_bytes(&out_bytes, max_output_bytes);
    let (stderr, t2) = truncate_bytes(&err_bytes, max_output_bytes);
    let truncated = t1 || t2 || out_discarded || err_discarded;
    let outcome = if !known {
        ExecutionOutcome::SettlementUnknown
    } else if cancelled {
        ExecutionOutcome::Cancelled
    } else if timed_out {
        ExecutionOutcome::TimedOut
    } else if abnormal {
        ExecutionOutcome::Abnormal
    } else {
        ExecutionOutcome::Normal
    };
    RunOutput {
        exit_code,
        stdout,
        stderr,
        truncated,
        stdout_bytes_seen: out_seen,
        stderr_bytes_seen: err_seen,
        duration_ms: start.elapsed().as_millis() as u64,
        cancelled,
        timed_out,
        outcome,
        resolved_exe: None,
    }
}

/// A spawned child held for persistent-session use (PA-2 Phase 3):
/// stdin/stdout/stderr pipes stay open under caller ownership, the
/// Windows Job (or Unix process group) containment established at spawn
/// is retained, and settlement is observed through the same oracle as
/// one-shot runs — never inferred from kill requests or pipe EOF.
pub(crate) struct ManagedChild {
    child: Child,
    #[cfg(windows)]
    guard: Option<TreeGuard>,
    pub stdin: Option<ChildStdin>,
    pub stdout: Option<ChildStdout>,
    pub stderr: Option<ChildStderr>,
}

impl ManagedChild {
    /// `None` = still running; `Some(Some(code))` = exited with code;
    /// `Some(None)` = terminated abnormally / wait error.
    pub(crate) fn poll_exit(&mut self) -> Option<Option<i32>> {
        match self.child.try_wait() {
            Ok(Some(st)) => Some(st.code()),
            Ok(None) => None,
            Err(_) => Some(None),
        }
    }

    fn settle_until(&self, deadline: Instant) -> bool {
        #[cfg(windows)]
        {
            match &self.guard {
                Some(g) => observe_settlement(g, deadline, SettlementProbe::Real).allows_closed(),
                None => false,
            }
        }
        #[cfg(not(windows))]
        {
            let pgid = self.child.id() as i32;
            loop {
                if unsafe { libc::kill(-pgid, 0) } < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                    return true;
                }
                if Instant::now() >= deadline {
                    return false;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// Settlement observation only (no termination initiated here):
    /// Windows requires kernel-confirmed Job settlement (`ActiveProcesses == 0`
    /// plus IOCP `ACTIVE_PROCESS_ZERO` and any captured member handles);
    /// Unix requires the process group to be empty.
    pub(crate) fn settle_only(&self, window: Duration) -> bool {
        self.settle_until(Instant::now() + window)
    }

    /// Terminate the whole tree (Job object / process group), then
    /// observe settlement and reap within one shared `window` deadline.
    /// Returns true only when the child was reaped AND the settlement
    /// oracle affirmed empty.
    pub(crate) fn terminate_and_settle(&mut self, window: Duration) -> bool {
        let deadline = Instant::now() + window;
        #[cfg(windows)]
        if let Some(g) = &self.guard {
            g.terminate();
        }
        #[cfg(not(windows))]
        {
            kill_tree(&mut self.child);
            // The root zombie keeps the process group observable, and the
            // session waiter cannot reap it while this lock is held, so the
            // group oracle would never see the group empty. Reap the root
            // first, then observe the group in the remaining window.
            let mut reaped = false;
            while Instant::now() < deadline {
                if self.poll_exit().is_some() {
                    reaped = true;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            if !reaped {
                reaped = self.poll_exit().is_some();
            }
            return reaped && self.settle_until(deadline);
        }
        #[cfg(windows)]
        {
            let observed = self.settle_until(deadline);
            let mut reaped = false;
            while Instant::now() < deadline {
                if self.poll_exit().is_some() {
                    reaped = true;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            if !reaped {
                reaped = self.poll_exit().is_some();
            }
            observed && reaped
        }
    }
}

// SAFETY: the Windows Job HANDLE inside `TreeGuard` is a raw pointer
// and not `Send` by itself. After spawn, every access to it (terminate,
// settlement query) happens while holding the caller's
// `Mutex<ManagedChild>`, so the HANDLE is never used concurrently.
// The waiter/terminator threads only ever touch it under that lock.
unsafe impl Send for ManagedChild {}

/// Spawn a persistent-session child with the same hardening order as
/// one-shot runs: suspended spawn (Windows) -> Job assignment -> resume,
/// `CREATE_NO_WINDOW` for pipe mode; `setpgid` + optional `RLIMIT_AS`
/// on Unix. On assignment/resume failure the suspended child (which has
/// not executed) is killed and reaped before returning the error.
pub(crate) fn spawn_managed_child(
    argv: &[String],
    cwd: &Path,
    env: &[(String, String)],
    memory_limit_bytes: Option<usize>,
) -> Result<ManagedChild, String> {
    if argv.is_empty() {
        return Err("empty argv".into());
    }
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env.iter().cloned())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW | win_job::CREATE_SUSPENDED);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let mem_limit = memory_limit_bytes;
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if let Some(bytes) = mem_limit {
                    let lim = libc::rlimit {
                        rlim_cur: bytes as libc::rlim_t,
                        rlim_max: bytes as libc::rlim_t,
                    };
                    let _ = libc::setrlimit(libc::RLIMIT_AS, &lim);
                }
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn().map_err(|e| format!("spawn failed: {e}"))?;
    #[cfg(windows)]
    let guard = match TreeGuard::try_assign_with_memory_limit(&child, memory_limit_bytes) {
        Ok(g) => {
            if let Err(e) = win_job::resume_process_threads(child.id()) {
                g.terminate();
                let _ = child.wait();
                return Err(e);
            }
            Some(g)
        }
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    #[cfg(not(windows))]
    let _ = memory_limit_bytes;
    Ok(ManagedChild {
        stdin: child.stdin.take(),
        stdout: child.stdout.take(),
        stderr: child.stderr.take(),
        child,
        #[cfg(windows)]
        guard,
    })
}

fn wait_until(child: &mut Child, deadline: Instant) -> bool {
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            _ => return false,
        }
    }
}

#[cfg(unix)]
pub(crate) fn kill_tree(child: &mut Child) {
    let pid = child.id() as i32;
    unsafe {
        libc::kill(-pid, libc::SIGKILL);
    }
    let _ = child.kill();
}

#[cfg(unix)]
pub fn is_alive(pid: u32) -> bool {
    unsafe {
        if libc::kill(pid as i32, 0) == 0 {
            return true;
        }
        let e = std::io::Error::last_os_error();
        e.raw_os_error() != Some(libc::ESRCH)
    }
}

#[cfg(windows)]
pub fn is_alive(pid: u32) -> bool {
    win_job::is_alive(pid)
}

/// OS-level process identity binding a PID to its kernel creation timestamp
/// (Windows `GetProcessTimes` 100ns `FILETIME`; bare PID on non-Windows).
/// Distinguishes a genuinely surviving process from a recycled PID while
/// failing closed whenever identity cannot be read on a live handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    #[cfg(windows)]
    pub creation_time: u64,
}

/// Capture the identity of a currently live process, or `None` if it is
/// already dead or inaccessible.
pub fn capture_process_identity(pid: u32) -> Option<ProcessIdentity> {
    #[cfg(windows)]
    {
        win_job::capture_process_identity(pid)
    }
    #[cfg(not(windows))]
    {
        if is_alive(pid) {
            Some(ProcessIdentity { pid })
        } else {
            None
        }
    }
}

/// Returns `true` iff the exact process identified by `id` is still alive, or
/// if identity verification cannot prove the process has exited. Returns
/// `false` only when the OS proves the PID does not exist
/// (`ERROR_INVALID_PARAMETER` on Windows), the process handle is signaled
/// (`WAIT_OBJECT_0`), or a live handle at `id.pid` has a different creation
/// timestamp (recycled PID). Fails closed (`true`) on `ERROR_ACCESS_DENIED` or
/// `GetProcessTimes` failure.
pub fn is_identity_alive(id: ProcessIdentity) -> bool {
    #[cfg(windows)]
    {
        win_job::is_identity_alive(id)
    }
    #[cfg(not(windows))]
    {
        is_alive(id.pid)
    }
}

#[cfg(windows)]
pub(crate) mod win_job {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::sync::Mutex;
    use std::time::Instant;

    use super::ProcessIdentity;

    const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0100;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
    const JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION: u32 = 1;
    const JOB_OBJECT_BASIC_PROCESS_ID_LIST: u32 = 3;
    const JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION: u32 = 7;
    const JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO: u32 = 4;
    const JOB_OBJECT_MSG_NEW_PROCESS: u32 = 6;
    pub(crate) const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    const THREAD_SUSPEND_RESUME: u32 = 0x0002;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;
    const ERROR_INVALID_PARAMETER: i32 = 87;
    const ERROR_MORE_DATA: i32 = 234;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

    #[repr(C)]
    struct JobObjectAssociateCompletionPort {
        completion_key: *mut c_void,
        completion_port: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        lo: u32,
        hi: u32,
    }

    impl FileTime {
        fn to_u64(self) -> u64 {
            ((self.hi as u64) << 32) | (self.lo as u64)
        }
    }

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time: i64,
        per_job_user_time: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity_mask: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct IoCounter {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    pub(crate) struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_counter: IoCounter,
        // The Win32 struct carries four trailing SIZE_T memory-limit fields;
        // omitting them makes the struct 112 bytes instead of 144 on x64 and
        // SetInformationJobObject fails with ERROR_BAD_LENGTH.
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    // JOBOBJECT_BASIC_ACCOUNTING_INFORMATION (48 bytes on x64). C6 observes
    // ActiveProcesses from this structure; a wrong layout makes the query fail
    // and must never be reported as settlement.
    #[repr(C)]
    pub(crate) struct JobObjectBasicAccountingInformation {
        total_user_time: i64,
        total_kernel_time: i64,
        this_period_total_user_time: i64,
        this_period_total_kernel_time: i64,
        total_page_fault_count: u32,
        total_processes: u32,
        active_processes: u32,
        total_terminated_processes: u32,
    }

    #[repr(C)]
    struct ThreadEntry32 {
        dw_size: u32,
        cnt_usage: u32,
        th32_thread_id: u32,
        th32_owner_process_id: u32,
        tp_base_pri: i32,
        tp_delta_pri: i32,
        dw_flags: u32,
    }

    extern "system" {
        fn CreateJobObjectW(lp_attr: *const c_void, lp_name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            h: *mut c_void,
            class: u32,
            info: *const c_void,
            len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h: *mut c_void, ph: *mut c_void) -> i32;
        fn TerminateJobObject(h: *mut c_void, code: u32) -> i32;
        fn QueryInformationJobObject(
            h: *mut c_void,
            class: u32,
            info: *mut c_void,
            len: u32,
            needed: *mut u32,
        ) -> i32;
        fn CreateIoCompletionPort(
            file_handle: *mut c_void,
            existing_port: *mut c_void,
            completion_key: usize,
            concurrent_threads: u32,
        ) -> *mut c_void;
        fn GetQueuedCompletionStatus(
            completion_port: *mut c_void,
            bytes: *mut u32,
            completion_key: *mut usize,
            overlapped: *mut *mut c_void,
            milliseconds: u32,
        ) -> i32;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn OpenProcess(dw: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn IsProcessInJob(
            process_handle: *mut c_void,
            job_handle: *mut c_void,
            result: *mut i32,
        ) -> i32;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        fn GetProcessTimes(
            h_process: *mut c_void,
            lp_creation_time: *mut FileTime,
            lp_exit_time: *mut FileTime,
            lp_kernel_time: *mut FileTime,
            lp_user_time: *mut FileTime,
        ) -> i32;
        fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> *mut c_void;
        fn Thread32First(h_snapshot: *mut c_void, lpte: *mut ThreadEntry32) -> i32;
        fn Thread32Next(h_snapshot: *mut c_void, lpte: *mut ThreadEntry32) -> i32;
        fn OpenThread(dw_desired_access: u32, b_inherit_handle: i32, dw_thread_id: u32) -> *mut c_void;
        fn ResumeThread(h_thread: *mut c_void) -> u32;
    }

    struct JobSettlementState {
        /// Monotonic `TotalProcesses` count at which `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`
        /// was observed with `ActiveProcesses == 0`. Binding to `TotalProcesses`
        /// ensures a dropped `JOB_OBJECT_MSG_NEW_PROCESS` notification cannot leave
        /// a stale zero verdict valid after a later process enters the Job.
        zero_observed_at_total: Option<u32>,
        terminated_handles: Vec<OwnedHandle>,
        capture_incomplete: bool,
        terminate_error: Option<String>,
    }

    /// Windows Job Object paired with a private I/O Completion Port and
    /// `IsProcessInJob`-verified pre-termination member handles.
    ///
    /// Win32 documents `TerminateProcess`/`TerminateJobObject` as asynchronous
    /// (requiring `WaitForSingleObject` to confirm process termination) and
    /// documents Job completion-port notifications as non-guaranteed. Empirically
    /// on Windows 11, `ActiveProcesses` and `JobObjectBasicProcessIdList` were
    /// also observed reading `0` immediately after `TerminateJobObject` while
    /// member process handles remained `WAIT_TIMEOUT`. Requiring IOCP
    /// `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` (bound to monotonic `TotalProcesses`),
    /// `WAIT_OBJECT_0` on all captured member handles, and `ActiveProcesses == 0`
    /// is strictly fail-closed: a dropped IOCP notification or incomplete handle
    /// capture reports `Unknown` rather than a false `Settled`.
    pub struct Job {
        handle: Option<*mut c_void>,
        iocp: Option<*mut c_void>,
        state: Mutex<JobSettlementState>,
    }

    impl Job {
        fn initial_state() -> Mutex<JobSettlementState> {
            Mutex::new(JobSettlementState {
                zero_observed_at_total: None,
                terminated_handles: Vec::new(),
                capture_incomplete: false,
                terminate_error: None,
            })
        }

        pub(crate) fn empty() -> Self {
            Self {
                handle: None,
                iocp: None,
                state: Self::initial_state(),
            }
        }

        #[cfg(test)]
        pub(crate) fn from_raw_handle_without_iocp(h: *mut c_void) -> Self {
            Self {
                handle: Some(h),
                iocp: None,
                state: Self::initial_state(),
            }
        }

        #[cfg(test)]
        pub(crate) fn inject_stale_zero_for_test(&self, total: u32) {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.zero_observed_at_total = Some(total);
        }

        #[cfg(test)]
        pub(crate) fn inject_capture_incomplete_for_test(&self) {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.capture_incomplete = true;
        }

        #[cfg(test)]
        pub(crate) fn inject_terminated_handle_for_test(&self, h: OwnedHandle) {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.terminated_handles.push(h);
        }

        pub fn assign(child: &std::process::Child) -> Job {
            Self::try_assign(child).unwrap_or_else(|_| Self::empty())
        }

        /// Create a Job Object configured with `KILL_ON_JOB_CLOSE`, attach
        /// `child`, and fail closed with the OS error if any Win32 call fails.
        pub fn try_assign(child: &std::process::Child) -> Result<Job, String> {
            Self::try_assign_with_memory_limit(child, None)
        }

        /// Create a Job Object configured with `KILL_ON_JOB_CLOSE`, an optional
        /// per-process commit memory ceiling (`JOB_OBJECT_LIMIT_PROCESS_MEMORY`),
        /// and an associated I/O Completion Port for settlement confirmation,
        /// without assigning a process yet (used by the ConPTY `JOB_LIST` spawn path).
        pub fn try_create_with_memory_limit(
            memory_limit_bytes: Option<usize>,
        ) -> Result<Job, String> {
            unsafe {
                let h = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if h.is_null() {
                    return Err(format!(
                        "CreateJobObjectW failed: {}",
                        std::io::Error::last_os_error()
                    ));
                }
                let (limit_flags, process_memory_limit) = match memory_limit_bytes {
                    Some(bytes) if bytes > 0 => (
                        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY,
                        bytes,
                    ),
                    _ => (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0),
                };
                let info = JobObjectExtendedLimitInformation {
                    basic_limit_information: JobObjectBasicLimitInformation {
                        per_process_user_time: 0,
                        per_job_user_time: 0,
                        limit_flags,
                        minimum_working_set_size: 0,
                        maximum_working_set_size: 0,
                        active_process_limit: 0,
                        affinity_mask: 0,
                        priority_class: 0,
                        scheduling_class: 0,
                    },
                    io_counter: IoCounter {
                        read_operation_count: 0,
                        write_operation_count: 0,
                        other_operation_count: 0,
                        read_transfer_count: 0,
                        write_transfer_count: 0,
                        other_transfer_count: 0,
                    },
                    process_memory_limit,
                    job_memory_limit: 0,
                    peak_process_memory_used: 0,
                    peak_job_memory_used: 0,
                };
                if SetInformationJobObject(
                    h,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    &info as *const _ as *const c_void,
                    std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                ) == 0
                {
                    let err = std::io::Error::last_os_error();
                    let _ = CloseHandle(h);
                    return Err(format!("SetInformationJobObject failed: {}", err));
                }
                let iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, std::ptr::null_mut(), 0, 1);
                if iocp.is_null() {
                    let err = std::io::Error::last_os_error();
                    let _ = CloseHandle(h);
                    return Err(format!("CreateIoCompletionPort failed: {}", err));
                }
                let assoc = JobObjectAssociateCompletionPort {
                    completion_key: h,
                    completion_port: iocp,
                };
                if SetInformationJobObject(
                    h,
                    JOB_OBJECT_ASSOCIATE_COMPLETION_PORT_INFORMATION,
                    &assoc as *const _ as *const c_void,
                    std::mem::size_of::<JobObjectAssociateCompletionPort>() as u32,
                ) == 0
                {
                    let err = std::io::Error::last_os_error();
                    let _ = CloseHandle(iocp);
                    let _ = CloseHandle(h);
                    return Err(format!(
                        "SetInformationJobObject(ASSOCIATE_COMPLETION_PORT) failed: {}",
                        err
                    ));
                }
                Ok(Job {
                    handle: Some(h),
                    iocp: Some(iocp),
                    state: Self::initial_state(),
                })
            }
        }

        /// Create a Job Object with `KILL_ON_JOB_CLOSE` and an optional per-process
        /// commit memory ceiling (`JOB_OBJECT_LIMIT_PROCESS_MEMORY`), then attach
        /// `child`. Fails closed and closes the Job handle on any error.
        pub fn try_assign_with_memory_limit(
            child: &std::process::Child,
            memory_limit_bytes: Option<usize>,
        ) -> Result<Job, String> {
            let job = Self::try_create_with_memory_limit(memory_limit_bytes)?;
            let h = job
                .handle
                .ok_or_else(|| "created job handle missing".to_string())?;
            unsafe {
                let ph = child.as_raw_handle() as *mut c_void;
                if AssignProcessToJobObject(h, ph) == 0 {
                    let err = std::io::Error::last_os_error();
                    drop(job);
                    return Err(format!("AssignProcessToJobObject failed: {}", err));
                }
            }
            Ok(job)
        }

        pub(crate) fn raw_handle(&self) -> Option<*mut c_void> {
            self.handle
        }

        /// Query `(active_processes, total_processes)` from the Job Object.
        /// Err means there is no usable Job observation; it must never be
        /// converted into settlement success.
        pub(crate) fn accounting(&self) -> Result<(u32, u32), String> {
            let h = self
                .handle
                .ok_or_else(|| "no associated job object".to_string())?;
            let mut info: JobObjectBasicAccountingInformation = unsafe { std::mem::zeroed() };
            let mut needed: u32 = 0;
            let ok = unsafe {
                QueryInformationJobObject(
                    h,
                    JOB_OBJECT_BASIC_ACCOUNTING_INFORMATION,
                    &mut info as *mut _ as *mut c_void,
                    std::mem::size_of::<JobObjectBasicAccountingInformation>() as u32,
                    &mut needed,
                )
            };
            if ok == 0 {
                return Err(format!(
                    "QueryInformationJobObject failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok((info.active_processes, info.total_processes))
        }

        /// Query live job membership. Err means there is no usable Job
        /// observation; it must never be converted into settlement success.
        pub fn active_processes(&self) -> Result<u32, String> {
            self.accounting().map(|(active, _)| active)
        }

        /// Snapshot `SYNCHRONIZE` handles for all processes currently listed in
        /// the Job Object, filtering out recycled PIDs via `IsProcessInJob`.
        ///
        /// Returns `(handles, complete)`. `complete` is `false` (fail closed) if
        /// `JobObjectBasicProcessIdList` fails or truncates, if `OpenProcess`
        /// fails with any error other than `ERROR_INVALID_PARAMETER` (already
        /// exited), or if `IsProcessInJob` fails (handle is retained fail-closed
        /// alongside `complete = false`).
        fn snapshot_member_handles(&self) -> (Vec<OwnedHandle>, bool) {
            let Some(h) = self.handle else {
                return (Vec::new(), false);
            };
            #[repr(C)]
            struct PidListHeader {
                assigned: u32,
                listed: u32,
            }
            let header_words =
                (std::mem::size_of::<PidListHeader>() + std::mem::size_of::<usize>() - 1)
                    / std::mem::size_of::<usize>();
            let mut cap: usize = 64;
            let (pids, mut complete): (Vec<u32>, bool) = loop {
                let mut buf = vec![0usize; header_words + cap];
                let byte_len = (buf.len() * std::mem::size_of::<usize>()) as u32;
                let mut needed = 0u32;
                let ok = unsafe {
                    QueryInformationJobObject(
                        h,
                        JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                        buf.as_mut_ptr() as *mut c_void,
                        byte_len,
                        &mut needed,
                    )
                };
                if ok != 0 {
                    let hdr = unsafe { std::ptr::read(buf.as_ptr() as *const PidListHeader) };
                    let count = (hdr.listed as usize).min(cap);
                    let list_ptr = unsafe {
                        (buf.as_ptr() as *const u8).add(std::mem::size_of::<PidListHeader>())
                            as *const usize
                    };
                    let mut out = Vec::with_capacity(count);
                    for i in 0..count {
                        let pid = unsafe { std::ptr::read_unaligned(list_ptr.add(i)) } as u32;
                        if pid != 0 {
                            out.push(pid);
                        }
                    }
                    break (out, hdr.listed >= hdr.assigned);
                }
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(ERROR_MORE_DATA) && cap < 4096 {
                    let hdr = unsafe { std::ptr::read(buf.as_ptr() as *const PidListHeader) };
                    cap = (hdr.assigned as usize).max(cap * 2).min(4096);
                    continue;
                }
                break (Vec::new(), false);
            };
            let mut handles = Vec::with_capacity(pids.len());
            for pid in pids {
                let ph = unsafe {
                    OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid)
                };
                if ph.is_null() {
                    let err = std::io::Error::last_os_error();
                    if !open_process_error_means_gone(err.raw_os_error()) {
                        complete = false;
                    }
                    continue;
                }
                let owned = unsafe { OwnedHandle::from_raw_handle(ph as RawHandle) };
                let mut in_job: i32 = 0;
                let check_ok = unsafe {
                    IsProcessInJob(owned.as_raw_handle() as *mut c_void, h, &mut in_job)
                };
                if check_ok == 0 {
                    // Fail closed: keep handle and mark capture incomplete.
                    complete = false;
                    handles.push(owned);
                } else if in_job != 0 {
                    handles.push(owned);
                }
                // If check_ok != 0 && in_job == 0, the PID was recycled to an
                // unrelated process outside this Job; drop `owned` without waiting.
            }
            (handles, complete)
        }

        fn record_active_process_zero(&self, state: &mut JobSettlementState) -> Result<(), String> {
            let (active, total) = self.accounting()?;
            if active == 0 {
                state.zero_observed_at_total = Some(total);
            } else {
                // Another process is already active (even if NEW_PROCESS was dropped).
                state.zero_observed_at_total = None;
            }
            Ok(())
        }

        fn drain_iocp_nonblocking(&self, state: &mut JobSettlementState) -> Result<(), String> {
            let iocp = self
                .iocp
                .ok_or_else(|| "no associated completion port".to_string())?;
            loop {
                let mut msg: u32 = 0;
                let mut key: usize = 0;
                let mut ov: *mut c_void = std::ptr::null_mut();
                let ok = unsafe { GetQueuedCompletionStatus(iocp, &mut msg, &mut key, &mut ov, 0) };
                if ok != 0 {
                    match msg {
                        JOB_OBJECT_MSG_NEW_PROCESS => state.zero_observed_at_total = None,
                        JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => {
                            self.record_active_process_zero(state)?;
                        }
                        _ => {}
                    }
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(WAIT_TIMEOUT as i32) {
                        return Ok(());
                    }
                    return Err(format!("GetQueuedCompletionStatus failed: {err}"));
                }
            }
        }

        /// Wait on the Job's I/O Completion Port until `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO`
        /// has been delivered for the current monotonic `expected_total` process
        /// count (and not superseded by a subsequent `NEW_PROCESS` or later process
        /// entry), bounded by `deadline`. Returns `Ok(true)` if zero was observed,
        /// `Ok(false)` on timeout, and `Err` on IOCP failure.
        pub(crate) fn wait_iocp_zero(
            &self,
            deadline: Instant,
            expected_total: u32,
        ) -> Result<bool, String> {
            let iocp = self
                .iocp
                .ok_or_else(|| "no associated completion port".to_string())?;
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.drain_iocp_nonblocking(&mut state)?;
            if state.zero_observed_at_total == Some(expected_total) {
                return Ok(true);
            }
            loop {
                let now = Instant::now();
                if now >= deadline {
                    return Ok(false);
                }
                let rem_dur = deadline.saturating_duration_since(now);
                let rem_ms = rem_dur.as_millis().clamp(1, u32::MAX as u128) as u32;
                let mut msg: u32 = 0;
                let mut key: usize = 0;
                let mut ov: *mut c_void = std::ptr::null_mut();
                let ok =
                    unsafe { GetQueuedCompletionStatus(iocp, &mut msg, &mut key, &mut ov, rem_ms) };
                if ok != 0 {
                    match msg {
                        JOB_OBJECT_MSG_NEW_PROCESS => state.zero_observed_at_total = None,
                        JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO => {
                            self.record_active_process_zero(&mut state)?;
                            self.drain_iocp_nonblocking(&mut state)?;
                            if state
                                .zero_observed_at_total
                                .is_some_and(|t| t >= expected_total)
                            {
                                return Ok(true);
                            }
                        }
                        _ => {}
                    }
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(WAIT_TIMEOUT as i32) {
                        if Instant::now() >= deadline {
                            return Ok(false);
                        }
                        continue;
                    }
                    return Err(format!("GetQueuedCompletionStatus failed: {err}"));
                }
            }
        }

        /// Re-check the IOCP non-blockingly and return whether
        /// `JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO` is confirmed for the exact
        /// monotonic `expected_total` process count.
        pub(crate) fn is_iocp_zero_confirmed(&self, expected_total: u32) -> Result<bool, String> {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            self.drain_iocp_nonblocking(&mut state)?;
            Ok(state.zero_observed_at_total == Some(expected_total))
        }

        /// Check whether a prior `terminate()` encountered a `TerminateJobObject`
        /// failure or incomplete pre-terminate member handle capture. Any such
        /// gap forces settlement to fail closed (`Unknown`).
        pub(crate) fn settlement_integrity_error(&self) -> Option<String> {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = &state.terminate_error {
                return Some(format!("terminate_failed: {err}"));
            }
            if state.capture_incomplete {
                return Some("member_capture_incomplete".to_string());
            }
            None
        }

        /// Wait for every pre-terminate member handle snapshotted by
        /// `terminate()` to reach `WAIT_OBJECT_0` within `deadline`. Any
        /// unsignaled handles are retained on timeout so subsequent calls or
        /// callers never drop incomplete waits silently.
        pub(crate) fn wait_terminated_handles(&self, deadline: Instant) -> Result<bool, String> {
            let mut handles = {
                let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut state.terminated_handles)
            };
            while let Some(h) = handles.pop() {
                let rem_dur = deadline.saturating_duration_since(Instant::now());
                let rem_ms = if rem_dur.is_zero() {
                    0
                } else {
                    rem_dur.as_millis().clamp(1, u32::MAX as u128) as u32
                };
                let wait = unsafe { WaitForSingleObject(h.as_raw_handle() as *mut c_void, rem_ms) };
                match wait {
                    WAIT_OBJECT_0 => continue,
                    WAIT_TIMEOUT => {
                        handles.push(h);
                        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        state.terminated_handles.extend(handles);
                        return Ok(false);
                    }
                    other => {
                        handles.push(h);
                        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        state.terminated_handles.extend(handles);
                        return Err(format!(
                            "WaitForSingleObject on terminated job member returned 0x{other:08x}: {}",
                            std::io::Error::last_os_error()
                        ));
                    }
                }
            }
            Ok(true)
        }

        pub fn terminate(&self) {
            if let Some(h) = self.handle {
                let pre_accounting = self.accounting().ok();
                let (snapshot, complete) = self.snapshot_member_handles();
                {
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    let already_settled = matches!(
                        pre_accounting,
                        Some((0, total)) if snapshot.is_empty()
                            && complete
                            && state.zero_observed_at_total == Some(total)
                    );
                    if !already_settled {
                        state.zero_observed_at_total = None;
                    }
                    if !complete {
                        state.capture_incomplete = true;
                    }
                    if !snapshot.is_empty() {
                        state.terminated_handles.extend(snapshot);
                    }
                }
                let ok = unsafe { TerminateJobObject(h, 1) };
                if ok == 0 {
                    let err = std::io::Error::last_os_error().to_string();
                    let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    state.terminate_error = Some(err);
                }
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            if let Some(h) = self.handle.take() {
                unsafe {
                    let _ = CloseHandle(h);
                }
            }
            if let Some(iocp) = self.iocp.take() {
                unsafe {
                    let _ = CloseHandle(iocp);
                }
            }
        }
    }

    /// Only Win32 `ERROR_INVALID_PARAMETER` (87) proves a PID is absent from
    /// the kernel process table. `ERROR_ACCESS_DENIED` (5) or any other error
    /// cannot prove a process has exited and must fail closed.
    pub(crate) fn open_process_error_means_gone(raw_os_error: Option<i32>) -> bool {
        raw_os_error == Some(ERROR_INVALID_PARAMETER)
    }

    pub fn is_alive(pid: u32) -> bool {
        unsafe {
            let h = OpenProcess(SYNCHRONIZE, 0, pid);
            if h.is_null() {
                false
            } else {
                let alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
                CloseHandle(h);
                alive
            }
        }
    }

    pub(crate) fn capture_process_identity(pid: u32) -> Option<ProcessIdentity> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
            if h.is_null() {
                return None;
            }
            let alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
            let mut ct = FileTime::default();
            let mut et = FileTime::default();
            let mut kt = FileTime::default();
            let mut ut = FileTime::default();
            let times_ok = alive && GetProcessTimes(h, &mut ct, &mut et, &mut kt, &mut ut) != 0;
            let _ = CloseHandle(h);
            if times_ok {
                Some(ProcessIdentity {
                    pid,
                    creation_time: ct.to_u64(),
                })
            } else {
                None
            }
        }
    }

    pub(crate) fn is_identity_alive(id: ProcessIdentity) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, id.pid);
            if h.is_null() {
                let err = std::io::Error::last_os_error();
                // Fail closed: only ERROR_INVALID_PARAMETER proves the PID does
                // not exist; ERROR_ACCESS_DENIED or other errors never prove death.
                return !open_process_error_means_gone(err.raw_os_error());
            }
            let alive = WaitForSingleObject(h, 0) == WAIT_TIMEOUT;
            if !alive {
                let _ = CloseHandle(h);
                return false;
            }
            let mut ct = FileTime::default();
            let mut et = FileTime::default();
            let mut kt = FileTime::default();
            let mut ut = FileTime::default();
            let times_ok = GetProcessTimes(h, &mut ct, &mut et, &mut kt, &mut ut) != 0;
            let _ = CloseHandle(h);
            if !times_ok {
                // Fail closed: if a live handle exists for this PID and its
                // creation time cannot be read, treat it as alive.
                return true;
            }
            ct.to_u64() == id.creation_time
        }
    }

    /// Resume the primary thread(s) of a child spawned with `CREATE_SUSPENDED`.
    /// Because `std::process::Command::spawn` closes `PROCESS_INFORMATION.hThread`,
    /// we locate the child's thread(s) via `CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD)`.
    pub(crate) fn resume_process_threads(pid: u32) -> Result<(), String> {
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            let invalid = (-1isize) as *mut c_void;
            if snap.is_null() || snap == invalid {
                return Err(format!(
                    "CreateToolhelp32Snapshot failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let mut te: ThreadEntry32 = std::mem::zeroed();
            te.dw_size = std::mem::size_of::<ThreadEntry32>() as u32;
            let mut resumed = 0u32;
            let mut first_err: Option<String> = None;
            if Thread32First(snap, &mut te) != 0 {
                loop {
                    if te.th32_owner_process_id == pid {
                        let ht = OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32_thread_id);
                        if ht.is_null() {
                            if first_err.is_none() {
                                first_err = Some(format!(
                                    "OpenThread({}) failed: {}",
                                    te.th32_thread_id,
                                    std::io::Error::last_os_error()
                                ));
                            }
                        } else {
                            let prev = ResumeThread(ht);
                            let err = std::io::Error::last_os_error();
                            let _ = CloseHandle(ht);
                            if prev == u32::MAX {
                                if first_err.is_none() {
                                    first_err = Some(format!(
                                        "ResumeThread({}) failed: {}",
                                        te.th32_thread_id, err
                                    ));
                                }
                            } else {
                                resumed += 1;
                            }
                        }
                    }
                    te.dw_size = std::mem::size_of::<ThreadEntry32>() as u32;
                    if Thread32Next(snap, &mut te) == 0 {
                        break;
                    }
                }
            } else {
                first_err = Some(format!(
                    "Thread32First failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let _ = CloseHandle(snap);
            if resumed > 0 {
                Ok(())
            } else {
                Err(first_err.unwrap_or_else(|| format!("no thread found for pid {}", pid)))
            }
        }
    }
}

/// RAII containment for a spawned process tree.
///
/// On Windows this holds a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
/// (the same mechanism [`run_argv`] uses for tool subprocesses). Descendants
/// are killed when the guard is terminated or dropped even if the direct child
/// has already exited — `taskkill /T` cannot reach children orphaned by an
/// early parent exit. On Unix the child is placed in its own process group and
/// `kill_child` signals the group, so the guard is a no-op.
pub(crate) struct TreeGuard {
    #[cfg(windows)]
    job: win_job::Job,
}

impl TreeGuard {
    /// A guard with no associated process (placeholder hosts).
    pub(crate) fn empty() -> Self {
        Self {
            #[cfg(windows)]
            job: win_job::Job::empty(),
        }
    }

    pub(crate) fn try_assign(child: &Child) -> Result<Self, String> {
        Self::try_assign_with_memory_limit(child, None)
    }

    pub(crate) fn try_assign_with_memory_limit(
        child: &Child,
        memory_limit_bytes: Option<usize>,
    ) -> Result<Self, String> {
        #[cfg(windows)]
        {
            Ok(Self {
                job: win_job::Job::try_assign_with_memory_limit(child, memory_limit_bytes)?,
            })
        }
        #[cfg(not(windows))]
        {
            let _ = (child, memory_limit_bytes);
            Ok(Self {})
        }
    }

    #[cfg(windows)]
    pub(crate) fn try_create_with_memory_limit(
        memory_limit_bytes: Option<usize>,
    ) -> Result<Self, String> {
        Ok(Self {
            job: win_job::Job::try_create_with_memory_limit(memory_limit_bytes)?,
        })
    }

    #[cfg(windows)]
    pub(crate) fn raw_job_handle(&self) -> Option<*mut std::ffi::c_void> {
        self.job.raw_handle()
    }

    /// Kill the whole tree now. Safe to call more than once.
    pub(crate) fn terminate(&self) {
        #[cfg(windows)]
        self.job.terminate();
    }
}

/// Format an argv slice into a Windows command line using standard MSVC/CRT
/// quoting rules (quote on space, tab, quote, or empty; double backslash runs
/// immediately preceding a quote or the closing quote).
#[cfg(any(windows, test))]
pub(crate) fn format_win_cmdline(argv: &[String]) -> String {
    let mut out = String::new();
    for (idx, arg) in argv.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let needs_quote = arg.is_empty()
            || arg.chars().any(|c| c == ' ' || c == '\t' || c == '"');
        if !needs_quote {
            out.push_str(arg);
            continue;
        }
        out.push('"');
        let mut backslashes = 0usize;
        for ch in arg.chars() {
            if ch == '\\' {
                backslashes += 1;
            } else if ch == '"' {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            } else {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                out.push(ch);
                backslashes = 0;
            }
        }
        for _ in 0..(backslashes * 2) {
            out.push('\\');
        }
        out.push('"');
    }
    out
}

/// Build a double-NUL-terminated UTF-16 Windows environment block (`KEY=VAL\0...\0\0`).
/// An empty slice produces `[0, 0]` so `CreateProcessW` clears rather than inherits
/// the parent environment.
#[cfg(any(windows, test))]
pub(crate) fn build_win_env_block(env: &[(String, String)]) -> Result<Vec<u16>, String> {
    if env.is_empty() {
        return Ok(vec![0u16, 0u16]);
    }
    let mut sorted: Vec<(&str, &str)> = env
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    sorted.sort_by(|(a, _), (b, _)| a.to_ascii_uppercase().cmp(&b.to_ascii_uppercase()));
    let mut block: Vec<u16> = Vec::new();
    for (k, v) in sorted {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            return Err(format!("invalid environment entry key={k:?}"));
        }
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0u16);
    }
    block.push(0u16);
    Ok(block)
}

#[cfg(windows)]
pub(crate) mod win_pty {
    //! Hand-rolled Windows ConPTY backend (wezterm-derived ConPTY pattern
    //! via Codex utils/pty, MIT).
    //!
    //! Uses `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` + `PROC_THREAD_ATTRIBUTE_JOB_LIST`
    //! at `CreateProcessW` so the PTY child starts atomically inside our private
    //! Job Object before its first instruction; any Win32 failure fails closed
    //! and cleans up every created handle.

    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Path;
    use std::time::{Duration, Instant};

    use super::{
        build_win_env_block, format_win_cmdline, observe_settlement, SettlementProbe, TreeGuard,
    };

    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const PROC_THREAD_ATTRIBUTE_JOB_LIST: usize = 0x0002_000D;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
    const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;
    const WAIT_OBJECT_0: u32 = 0x0000_0000;
    const WAIT_TIMEOUT: u32 = 0x0000_0102;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    pub(crate) struct Coord {
        pub(crate) x: i16,
        pub(crate) y: i16,
    }

    #[repr(C)]
    pub(crate) struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: *mut c_void,
        h_std_output: *mut c_void,
        h_std_error: *mut c_void,
    }

    #[repr(C)]
    pub(crate) struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: *mut c_void,
    }

    #[repr(C)]
    pub(crate) struct ProcessInformation {
        h_process: *mut c_void,
        h_thread: *mut c_void,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

    extern "system" {
        fn CreatePipe(
            h_read_pipe: *mut *mut c_void,
            h_write_pipe: *mut *mut c_void,
            lp_pipe_attributes: *const c_void,
            n_size: u32,
        ) -> i32;
        fn CreatePseudoConsole(
            size: Coord,
            h_input: *mut c_void,
            h_output: *mut c_void,
            dw_flags: u32,
            ph_pc: *mut *mut c_void,
        ) -> i32;
        fn ResizePseudoConsole(h_pc: *mut c_void, size: Coord) -> i32;
        fn ClosePseudoConsole(h_pc: *mut c_void);
        fn InitializeProcThreadAttributeList(
            lp_attribute_list: *mut c_void,
            dw_attribute_count: u32,
            dw_flags: u32,
            lp_size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            lp_attribute_list: *mut c_void,
            dw_flags: u32,
            attribute: usize,
            lp_value: *const c_void,
            cb_size: usize,
            lp_previous_value: *mut c_void,
            lp_return_size: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *const c_void,
            lp_thread_attributes: *const c_void,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *const c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *const StartupInfoExW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    }

    struct ConPtyHandle(Option<*mut c_void>);

    impl ConPtyHandle {
        fn create(
            cols: u16,
            rows: u16,
            h_input: *mut c_void,
            h_output: *mut c_void,
        ) -> Result<Self, String> {
            let mut hpc: *mut c_void = std::ptr::null_mut();
            let hr = unsafe {
                CreatePseudoConsole(
                    Coord {
                        x: cols as i16,
                        y: rows as i16,
                    },
                    h_input,
                    h_output,
                    // No PSEUDOCONSOLE_INHERIT_CURSOR: it makes conhost emit an
                    // `ESC[6n` cursor-position query at startup and wait for the
                    // reply, and in Win32 input mode (`ESC[?9001h`, which
                    // PowerShell 5.1's PSReadLine enables) the input pipe only
                    // parses key records, so the reply never reaches the waiter
                    // and the shell hangs before running anything. These
                    // sessions are headless - there is no parent cursor worth
                    // inheriting.
                    0,
                    &mut hpc,
                )
            };
            if hr < 0 || hpc.is_null() {
                return Err(format!(
                    "CreatePseudoConsole failed: HRESULT 0x{:08x}",
                    hr as u32
                ));
            }
            Ok(Self(Some(hpc)))
        }

        fn raw(&self) -> Option<*mut c_void> {
            self.0
        }
    }

    impl Drop for ConPtyHandle {
        fn drop(&mut self) {
            if let Some(h) = self.0.take() {
                unsafe {
                    ClosePseudoConsole(h);
                }
            }
        }
    }

    struct AttrListGuard {
        ptr: *mut c_void,
        _buf: Vec<usize>,
    }

    impl AttrListGuard {
        fn new(count: u32) -> Result<Self, String> {
            let mut size: usize = 0;
            unsafe {
                InitializeProcThreadAttributeList(std::ptr::null_mut(), count, 0, &mut size);
            }
            if size == 0 {
                return Err(format!(
                    "InitializeProcThreadAttributeList(query) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let words = (size + std::mem::size_of::<usize>() - 1) / std::mem::size_of::<usize>();
            let mut buf = vec![0usize; words.max(1)];
            let ptr = buf.as_mut_ptr() as *mut c_void;
            let ok = unsafe { InitializeProcThreadAttributeList(ptr, count, 0, &mut size) };
            if ok == 0 {
                return Err(format!(
                    "InitializeProcThreadAttributeList failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(Self { ptr, _buf: buf })
        }

        fn update_pseudoconsole(&mut self, hpc: *mut c_void) -> Result<(), String> {
            // Win32 contract: for PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, lpValue is
            // the HPCON value itself (not a pointer to HPCON).
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    self.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                    hpc as *const c_void,
                    std::mem::size_of::<*mut c_void>(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "UpdateProcThreadAttribute(PSEUDOCONSOLE) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }

        fn update_job_list(&mut self, job_handles: &mut [*mut c_void; 1]) -> Result<(), String> {
            // Win32 contract: for PROC_THREAD_ATTRIBUTE_JOB_LIST, lpValue is a
            // pointer to an array of HANDLEs that must stay valid until
            // DeleteProcThreadAttributeList.
            let ok = unsafe {
                UpdateProcThreadAttribute(
                    self.ptr,
                    0,
                    PROC_THREAD_ATTRIBUTE_JOB_LIST,
                    job_handles.as_mut_ptr() as *const c_void,
                    std::mem::size_of::<*mut c_void>(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "UpdateProcThreadAttribute(JOB_LIST) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
    }

    impl Drop for AttrListGuard {
        fn drop(&mut self) {
            unsafe {
                DeleteProcThreadAttributeList(self.ptr);
            }
        }
    }

    fn create_pipe_pair() -> Result<(OwnedHandle, OwnedHandle), String> {
        let mut r: *mut c_void = std::ptr::null_mut();
        let mut w: *mut c_void = std::ptr::null_mut();
        let ok = unsafe { CreatePipe(&mut r, &mut w, std::ptr::null(), 0) };
        if ok == 0 || r.is_null() || w.is_null() {
            return Err(format!(
                "CreatePipe failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        let read_h = unsafe { OwnedHandle::from_raw_handle(r as RawHandle) };
        let write_h = unsafe { OwnedHandle::from_raw_handle(w as RawHandle) };
        Ok((read_h, write_h))
    }

    fn encode_wide_nul_str(s: &str, label: &str) -> Result<Vec<u16>, String> {
        if s.contains('\0') {
            return Err(format!("{label} contains NUL byte"));
        }
        let mut v: Vec<u16> = s.encode_utf16().collect();
        v.push(0);
        Ok(v)
    }

    fn encode_wide_nul_path(p: &Path, label: &str) -> Result<Vec<u16>, String> {
        let mut v: Vec<u16> = p.as_os_str().encode_wide().collect();
        if v.contains(&0) {
            return Err(format!("{label} contains NUL code unit"));
        }
        v.push(0);
        Ok(v)
    }

    /// A ConPTY-hosted child process owned by a persistent terminal session.
    ///
    /// Drop order is load-bearing: `conpty` closes (`ClosePseudoConsole`) before
    /// the two pseudoconsole pipe ends (`_pty_in_read`, `_pty_out_write`) drop.
    pub(crate) struct PtyChild {
        pid: u32,
        process: OwnedHandle,
        _thread: OwnedHandle,
        guard: TreeGuard,
        conpty: Option<ConPtyHandle>,
        _pty_in_read: Option<OwnedHandle>,
        _pty_out_write: Option<OwnedHandle>,
        pub input: Option<std::fs::File>,
        pub output: Option<std::fs::File>,
    }

    impl PtyChild {
        #[allow(dead_code)]
        pub(crate) fn pid(&self) -> u32 {
            self.pid
        }

        /// Non-blocking exit poll via `WaitForSingleObject(proc, 0)` +
        /// `GetExitCodeProcess`. `STILL_ACTIVE` is never used as the wait
        /// predicate.
        pub(crate) fn poll_exit(&mut self) -> Option<Option<i32>> {
            let ph = self.process.as_raw_handle() as *mut c_void;
            let wait = unsafe { WaitForSingleObject(ph, 0) };
            match wait {
                WAIT_TIMEOUT => None,
                WAIT_OBJECT_0 => {
                    let mut code: u32 = 0;
                    let ok = unsafe { GetExitCodeProcess(ph, &mut code) };
                    if ok != 0 {
                        Some(Some(code as i32))
                    } else {
                        Some(None)
                    }
                }
                _ => Some(None),
            }
        }

        fn settle_until(&self, deadline: Instant) -> bool {
            observe_settlement(&self.guard, deadline, SettlementProbe::Real).allows_closed()
        }

        /// Settlement observation only (no termination initiated here):
        /// requires kernel-confirmed Job settlement within `window`.
        pub(crate) fn settle_only(&self, window: Duration) -> bool {
            self.settle_until(Instant::now() + window)
        }

        /// Terminate the whole process tree (`TerminateJobObject(job, 1)`),
        /// then observe settlement and reap the root process handle within
        /// one shared `window` deadline.
        pub(crate) fn terminate_and_settle(&mut self, window: Duration) -> bool {
            let deadline = Instant::now() + window;
            self.guard.terminate();
            let observed = self.settle_until(deadline);
            let mut reaped = false;
            while Instant::now() < deadline {
                if self.poll_exit().is_some() {
                    reaped = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if !reaped && self.poll_exit().is_some() {
                reaped = true;
            }
            observed && reaped
        }

        /// Resize the pseudoconsole (`ResizePseudoConsole`, HRESULT checked).
        pub(crate) fn resize(&mut self, cols: u16, rows: u16) -> Result<(), String> {
            if !(1..=4096).contains(&cols) || !(1..=4096).contains(&rows) {
                return Err(format!(
                    "invalid PTY dimensions {cols}x{rows}; expected 1..=4096"
                ));
            }
            let Some(hpc) = self.conpty.as_ref().and_then(|c| c.raw()) else {
                return Err("pseudoconsole is already closed".into());
            };
            let hr = unsafe {
                ResizePseudoConsole(
                    hpc,
                    Coord {
                        x: cols as i16,
                        y: rows as i16,
                    },
                )
            };
            if hr < 0 {
                return Err(format!(
                    "ResizePseudoConsole failed: HRESULT 0x{:08x}",
                    hr as u32
                ));
            }
            Ok(())
        }

        /// Close the pseudoconsole (`ClosePseudoConsole`) and then drop the two
        /// pseudoconsole pipe ends. Called by the session registry after
        /// termination settles.
        pub(crate) fn close(&mut self) {
            let _ = self.conpty.take();
            let _ = self._pty_in_read.take();
            let _ = self._pty_out_write.take();
        }
    }

    // SAFETY: raw Win32 handles inside `TreeGuard` and `ConPtyHandle` are
    // never used concurrently: after spawn, every access happens while holding
    // the session registry's `Mutex<SessionChild>`.
    unsafe impl Send for PtyChild {}

    pub(crate) fn spawn_pty_child(
        argv: &[String],
        resolved_exe: Option<&str>,
        cwd: &Path,
        env: &[(String, String)],
        memory_limit_bytes: Option<usize>,
        cols: u16,
        rows: u16,
    ) -> Result<PtyChild, String> {
        if argv.is_empty() {
            return Err("empty argv".into());
        }
        let Some(exe) = resolved_exe.filter(|s| !s.is_empty()) else {
            return Err("resolved executable path is required for PTY spawn".into());
        };
        if !(1..=4096).contains(&cols) || !(1..=4096).contains(&rows) {
            return Err(format!(
                "invalid PTY dimensions {cols}x{rows}; expected 1..=4096"
            ));
        }

        let app_native = exe.replace('/', "\\");
        // lpApplicationName stays NULL and the resolved exe becomes argv0 in
        // the command line (quoted by format_win_cmdline). Passing the
        // resolved path as lpApplicationName fails with ERROR_ACCESS_DENIED
        // for WindowsApps execution-alias targets (e.g. pwsh.exe) when the
        // process is created into a precreated Job via JOB_LIST; the NULL
        // form is the spike/Codex-proven ConPTY spawn shape.
        let mut cmd_argv: Vec<String> = Vec::with_capacity(argv.len());
        cmd_argv.push(app_native);
        cmd_argv.extend(argv[1..].iter().cloned());
        let mut cmd_w = encode_wide_nul_str(&format_win_cmdline(&cmd_argv), "command_line")?;
        let cwd_w = encode_wide_nul_path(cwd, "cwd")?;
        let env_w = build_win_env_block(env)?;

        // Declaration order enforces clean reverse drop order on any error:
        // 1) attr_list -> DeleteProcThreadAttributeList
        // 2) in_write / out_read -> close host pipe ends
        // 3) conpty -> ClosePseudoConsole
        // 4) in_read / out_write -> close pseudoconsole pipe ends
        // 5) guard -> close Job Object handle + IOCP
        let guard = TreeGuard::try_create_with_memory_limit(memory_limit_bytes)?;
        let job_raw = guard
            .raw_job_handle()
            .ok_or_else(|| "job handle missing".to_string())?;
        let (in_read, in_write_init) = create_pipe_pair()?;
        let (out_read_init, out_write) = create_pipe_pair()?;
        let conpty = ConPtyHandle::create(
            cols,
            rows,
            in_read.as_raw_handle() as *mut c_void,
            out_write.as_raw_handle() as *mut c_void,
        )?;
        let hpc = conpty
            .raw()
            .ok_or_else(|| "pseudoconsole handle missing".to_string())?;
        let in_write = in_write_init;
        let out_read = out_read_init;

        let mut job_handles: [*mut c_void; 1] = [job_raw];
        let mut attr_list = AttrListGuard::new(2)?;
        attr_list.update_pseudoconsole(hpc)?;
        attr_list.update_job_list(&mut job_handles)?;

        let mut si: StartupInfoExW = unsafe { std::mem::zeroed() };
        si.startup_info.cb = std::mem::size_of::<StartupInfoExW>() as u32;
        si.startup_info.dw_flags = STARTF_USESTDHANDLES;
        si.startup_info.h_std_input = INVALID_HANDLE_VALUE;
        si.startup_info.h_std_output = INVALID_HANDLE_VALUE;
        si.startup_info.h_std_error = INVALID_HANDLE_VALUE;
        si.lp_attribute_list = attr_list.ptr;

        let mut pi: ProcessInformation = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                std::ptr::null(),
                cmd_w.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env_w.as_ptr() as *const c_void,
                cwd_w.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            return Err(format!("CreateProcessW failed: {err}"));
        }
        // Explicitly release attribute list while `job_handles` is still alive.
        drop(attr_list);

        let process = unsafe { OwnedHandle::from_raw_handle(pi.h_process as RawHandle) };
        let thread = unsafe { OwnedHandle::from_raw_handle(pi.h_thread as RawHandle) };
        let input = std::fs::File::from(in_write);
        let output = std::fs::File::from(out_read);

        Ok(PtyChild {
            pid: pi.dw_process_id,
            process,
            _thread: thread,
            guard,
            conpty: Some(conpty),
            _pty_in_read: Some(in_read),
            _pty_out_write: Some(out_write),
            input: Some(input),
            output: Some(output),
        })
    }
}

#[cfg(windows)]
pub(crate) use win_pty::{spawn_pty_child, PtyChild};

#[cfg(not(windows))]
pub(crate) struct PtyChild;

#[cfg(not(windows))]
#[allow(dead_code)]
pub(crate) fn spawn_pty_child(
    _argv: &[String],
    _resolved_exe: Option<&str>,
    _cwd: &Path,
    _env: &[(String, String)],
    _memory_limit_bytes: Option<usize>,
    _cols: u16,
    _rows: u16,
) -> Result<PtyChild, String> {
    Err("PTY_NOT_AVAILABLE: PTY sessions are only supported on Windows (ConPTY)".into())
}

/// C6 settlement evidence. `Closed` requires an affirmative
/// `ActiveProcesses == 0` reading inside the already authorized deadline.
/// Missing or unreadable evidence is `Unknown`, never success.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettlementStatus {
    Settled,
    Unknown,
    #[cfg_attr(windows, allow(dead_code))]
    NotApplicable,
}

/// Test-only observation faults. Production always uses `Real`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettlementProbe {
    Real,
    QueryFailed,
    Stuck,
}

#[derive(Debug, Clone)]
pub(crate) struct SettlementEvidence {
    pub(crate) status: SettlementStatus,
    pub(crate) observed_active_processes: Option<u32>,
    pub(crate) window_ms: u64,
    pub(crate) observed_ms: u64,
    pub(crate) reason: Option<String>,
}

impl SettlementEvidence {
    /// True only for an affirmative Windows Job `ActiveProcesses == 0` check,
    /// or `NotApplicable` on non-Windows targets where C6 Job settlement does
    /// not apply (preserving C4 `Closed` semantics).
    pub(crate) fn allows_closed(&self) -> bool {
        matches!(
            self.status,
            SettlementStatus::Settled | SettlementStatus::NotApplicable
        )
    }

    pub(crate) fn to_value(&self) -> serde_json::Value {
        serde_json::json!({
            "outcome": match self.status {
                SettlementStatus::Settled => "settled",
                SettlementStatus::Unknown => "unknown",
                SettlementStatus::NotApplicable => "not_applicable",
            },
            "observed_active_processes": self.observed_active_processes,
            "window_ms": self.window_ms,
            "observed_ms": self.observed_ms,
            "reason": self.reason,
            "source": if cfg!(windows) {
                "QueryInformationJobObject/JobObjectBasicAccountingInformation+IOCP+WaitForSingleObject"
            } else {
                "none"
            },
        })
    }
}

/// Observe whole-tree settlement for one plugin's Job. Never extends
/// `deadline`: a late observation is `Unknown`, as is any failed/absent query.
pub(crate) fn observe_settlement(
    guard: &TreeGuard,
    deadline: Instant,
    probe: SettlementProbe,
) -> SettlementEvidence {
    let started = Instant::now();
    let window_ms = deadline.saturating_duration_since(started).as_millis() as u64;
    let elapsed = || started.elapsed().as_millis() as u64;
    #[cfg(not(windows))]
    {
        let _ = guard;
        // The probe is a test-only injection: honor it on Unix too, so the
        // unconfirmed-settlement contract is exercised where the real oracle
        // is the process group rather than a Job query.
        match probe {
            SettlementProbe::QueryFailed => {
                return SettlementEvidence {
                    status: SettlementStatus::Unknown,
                    observed_active_processes: None,
                    window_ms,
                    observed_ms: elapsed(),
                    reason: Some("query_failed: injected settlement failure".to_string()),
                };
            }
            SettlementProbe::Stuck => {
                while Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                return SettlementEvidence {
                    status: SettlementStatus::Unknown,
                    observed_active_processes: Some(1),
                    window_ms,
                    observed_ms: elapsed(),
                    reason: Some("deadline_expired".to_string()),
                };
            }
            SettlementProbe::Real => {}
        }
        return SettlementEvidence {
            status: SettlementStatus::NotApplicable,
            observed_active_processes: None,
            window_ms,
            observed_ms: elapsed(),
            reason: None,
        };
    }
    #[cfg(windows)]
    {
        match probe {
            SettlementProbe::QueryFailed => {
                return SettlementEvidence {
                    status: SettlementStatus::Unknown,
                    observed_active_processes: None,
                    window_ms,
                    observed_ms: elapsed(),
                    reason: Some(
                        "query_failed: injected QueryInformationJobObject failure".to_string(),
                    ),
                };
            }
            SettlementProbe::Stuck => {
                loop {
                    if Instant::now() >= deadline {
                        return SettlementEvidence {
                            status: SettlementStatus::Unknown,
                            observed_active_processes: Some(1),
                            window_ms,
                            observed_ms: elapsed(),
                            reason: Some("deadline_expired".to_string()),
                        };
                    }
                    let sleep_for = deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(10));
                    if !sleep_for.is_zero() {
                        std::thread::sleep(sleep_for);
                    }
                }
            }
            SettlementProbe::Real => {}
        }

        let (mut active, mut total) = match guard.job.accounting() {
            Ok(pair) => pair,
            Err(e) => {
                let no_job = e.contains("no associated job object");
                return SettlementEvidence {
                    status: SettlementStatus::Unknown,
                    observed_active_processes: None,
                    window_ms,
                    observed_ms: elapsed(),
                    reason: Some(if no_job {
                        "no_job".to_string()
                    } else {
                        format!("query_failed: {}", e)
                    }),
                };
            }
        };

        if let Some(integrity_err) = guard.job.settlement_integrity_error() {
            return SettlementEvidence {
                status: SettlementStatus::Unknown,
                observed_active_processes: Some(active),
                window_ms,
                observed_ms: elapsed(),
                reason: Some(integrity_err),
            };
        }

        // If no process ever entered the Job (`total == 0 && active == 0`),
        // JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO will never be posted; verify no
        // pending terminated handles remain and report Settled.
        if total == 0 && active == 0 {
            match guard.job.wait_terminated_handles(deadline) {
                Ok(true) => {
                    return SettlementEvidence {
                        status: SettlementStatus::Settled,
                        observed_active_processes: Some(0),
                        window_ms,
                        observed_ms: elapsed(),
                        reason: None,
                    };
                }
                Ok(false) => {
                    return SettlementEvidence {
                        status: SettlementStatus::Unknown,
                        observed_active_processes: Some(0),
                        window_ms,
                        observed_ms: elapsed(),
                        reason: Some("deadline_expired".to_string()),
                    };
                }
                Err(e) => {
                    return SettlementEvidence {
                        status: SettlementStatus::Unknown,
                        observed_active_processes: Some(0),
                        window_ms,
                        observed_ms: elapsed(),
                        reason: Some(format!("query_failed: {}", e)),
                    };
                }
            }
        }

        // At least one process entered this Job (`total > 0`, monotonic).
        // Win32 documents TerminateProcess/TerminateJobObject as asynchronous
        // and Job IOCP messages as non-guaranteed; empirically on Windows 11,
        // `ActiveProcesses` and `JobObjectBasicProcessIdList` also drop to 0
        // immediately on TerminateJobObject while member handles remain
        // `WAIT_TIMEOUT`. Fail closed unless ALL three hold within `deadline`:
        //   1) IOCP JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO observed for `total`
        //      (a dropped notification times out to `Unknown`, never `Settled`)
        //   2) WaitForSingleObject == WAIT_OBJECT_0 on every `IsProcessInJob`-
        //      verified pre-terminate member handle (complete capture required)
        //   3) Confirmed `ActiveProcesses == 0` with `zero_observed_at_total == Some(total)`
        loop {
            match guard.job.wait_iocp_zero(deadline, total) {
                Ok(true) => {}
                Ok(false) => {
                    let latest = guard.job.active_processes().ok().or(Some(active));
                    return SettlementEvidence {
                        status: SettlementStatus::Unknown,
                        observed_active_processes: latest,
                        window_ms,
                        observed_ms: elapsed(),
                        reason: Some("deadline_expired".to_string()),
                    };
                }
                Err(e) => {
                    return SettlementEvidence {
                        status: SettlementStatus::Unknown,
                        observed_active_processes: Some(active),
                        window_ms,
                        observed_ms: elapsed(),
                        reason: Some(format!("query_failed: {}", e)),
                    };
                }
            }
            match guard.job.wait_terminated_handles(deadline) {
                Ok(true) => {}
                Ok(false) => {
                    let latest = guard.job.active_processes().ok().or(Some(active));
                    return SettlementEvidence {
                        status: SettlementStatus::Unknown,
                        observed_active_processes: latest,
                        window_ms,
                        observed_ms: elapsed(),
                        reason: Some("deadline_expired".to_string()),
                    };
                }
                Err(e) => {
                    return SettlementEvidence {
                        status: SettlementStatus::Unknown,
                        observed_active_processes: Some(active),
                        window_ms,
                        observed_ms: elapsed(),
                        reason: Some(format!("query_failed: {}", e)),
                    };
                }
            }
            if let Some(integrity_err) = guard.job.settlement_integrity_error() {
                return SettlementEvidence {
                    status: SettlementStatus::Unknown,
                    observed_active_processes: Some(active),
                    window_ms,
                    observed_ms: elapsed(),
                    reason: Some(integrity_err),
                };
            }
            match guard.job.accounting() {
                Ok((a, t)) => {
                    active = a;
                    total = t;
                }
                Err(e) => {
                    return SettlementEvidence {
                        status: SettlementStatus::Unknown,
                        observed_active_processes: Some(active),
                        window_ms,
                        observed_ms: elapsed(),
                        reason: Some(format!("query_failed: {}", e)),
                    };
                }
            }
            let zero_confirmed = match guard.job.is_iocp_zero_confirmed(total) {
                Ok(z) => z,
                Err(e) => {
                    return SettlementEvidence {
                        status: SettlementStatus::Unknown,
                        observed_active_processes: Some(active),
                        window_ms,
                        observed_ms: elapsed(),
                        reason: Some(format!("query_failed: {}", e)),
                    };
                }
            };
            if active == 0 && zero_confirmed {
                return SettlementEvidence {
                    status: SettlementStatus::Settled,
                    observed_active_processes: Some(0),
                    window_ms,
                    observed_ms: elapsed(),
                    reason: None,
                };
            }
            if Instant::now() >= deadline {
                return SettlementEvidence {
                    status: SettlementStatus::Unknown,
                    observed_active_processes: Some(active),
                    window_ms,
                    observed_ms: elapsed(),
                    reason: Some("deadline_expired".to_string()),
                };
            }
        }
    }
}

/// Exit code used when a second termination signal forces immediate exit
/// (conventional SIGINT death: 128 + 2).
pub const SECOND_SIGNAL_EXIT_CODE: i32 = 130;

/// Drive cooperative-then-forced signal handling over an abstract signal stream:
/// the first received signal cancels `token`; a second signal invokes
/// `on_second_signal(SECOND_SIGNAL_EXIT_CODE)` (130). Stream EOF (`false`)
/// returns without cancelling or exiting.
async fn drive_cancellation_signals<S, F, Fut, E>(
    token: CancellationToken,
    state: S,
    mut next_signal: F,
    mut on_second_signal: E,
) where
    F: FnMut(S) -> Fut,
    Fut: std::future::Future<Output = (S, bool)>,
    E: FnMut(i32),
{
    let (state, fired) = next_signal(state).await;
    if !fired {
        return;
    }
    token.cancel();
    let (_state, fired2) = next_signal(state).await;
    if fired2 {
        on_second_signal(SECOND_SIGNAL_EXIT_CODE);
    }
}

/// Install an OS termination-signal watcher for headless execution (design §4.5).
///
/// Runs a current-thread Tokio runtime on a detached thread watching Ctrl-C
/// (plus `SIGTERM` on Unix):
/// - First signal: triggers cooperative cancellation (`token.cancel()`) so the
///   running engine traverses its ordered shutdown and reconciliation path.
/// - Second signal: immediately exits the process with code 130
///   (`SECOND_SIGNAL_EXIT_CODE`) as an escape hatch if a component ignores
///   cancellation (Windows Job Objects with `KILL_ON_JOB_CLOSE` reap children on
///   handle close; Unix callers must terminate their process group).
///
/// Waits briefly until the OS signal handler is registered before returning so
/// signals arriving immediately after run-identity publication are not missed.
pub fn install_cancellation_watcher(token: CancellationToken) {
    let _ = install_cancellation_watcher_inner(token);
}

fn install_cancellation_watcher_inner(token: CancellationToken) -> bool {
    let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);
    let spawned = thread::Builder::new()
        .name("vb-agent-signal-watcher".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                let _ = ready_tx.send(false);
                return;
            };
            rt.block_on(async move {
                #[cfg(unix)]
                {
                    use tokio::signal::unix::{signal, SignalKind};
                    let (Ok(sigint), Ok(sigterm)) = (
                        signal(SignalKind::interrupt()),
                        signal(SignalKind::terminate()),
                    ) else {
                        let _ = ready_tx.send(false);
                        return;
                    };
                    let _ = ready_tx.send(true);
                    drive_cancellation_signals(
                        token,
                        (sigint, sigterm),
                        |(mut sigint, mut sigterm)| async move {
                            let fired = tokio::select! {
                                r = sigint.recv() => r.is_some(),
                                r = sigterm.recv() => r.is_some(),
                            };
                            ((sigint, sigterm), fired)
                        },
                        |code| std::process::exit(code),
                    )
                    .await;
                }
                #[cfg(windows)]
                {
                    let Ok(ctrl_c) = tokio::signal::windows::ctrl_c() else {
                        let _ = ready_tx.send(false);
                        return;
                    };
                    let _ = ready_tx.send(true);
                    drive_cancellation_signals(
                        token,
                        ctrl_c,
                        |mut ctrl_c| async move {
                            let fired = ctrl_c.recv().await.is_some();
                            (ctrl_c, fired)
                        },
                        |code| std::process::exit(code),
                    )
                    .await;
                }
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = ready_tx.send(true);
                    drive_cancellation_signals(
                        token,
                        (),
                        |()| async move { ((), tokio::signal::ctrl_c().await.is_ok()) },
                        |code| std::process::exit(code),
                    )
                    .await;
                }
            });
        });
    if spawned.is_err() {
        return false;
    }
    ready_rx
        .recv_timeout(Duration::from_secs(2))
        .unwrap_or(false)
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(fut);
    }

    #[test]
    fn cancellation_watcher_first_signal_cancels_without_forcing_exit() {
        let token = CancellationToken::new();
        let events = VecDeque::from([true, false]);
        let forced = Arc::new(Mutex::new(Vec::<i32>::new()));
        let forced_c = Arc::clone(&forced);
        run_async(drive_cancellation_signals(
            token.clone(),
            events,
            |mut events| async move {
                let next = events.pop_front().unwrap_or(false);
                (events, next)
            },
            move |code| forced_c.lock().unwrap().push(code),
        ));
        assert!(token.is_cancelled(), "first signal must cancel token");
        assert!(
            forced.lock().unwrap().is_empty(),
            "first signal alone must not force exit"
        );
    }

    #[test]
    fn cancellation_watcher_second_signal_invokes_exit_130() {
        let token = CancellationToken::new();
        let events = VecDeque::from([true, true]);
        let seen_cancelled_before_exit = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen_c = Arc::clone(&seen_cancelled_before_exit);
        let token_for_cb = token.clone();
        let forced = Arc::new(Mutex::new(Vec::<i32>::new()));
        let forced_c = Arc::clone(&forced);
        run_async(drive_cancellation_signals(
            token.clone(),
            events,
            |mut events| async move {
                let next = events.pop_front().unwrap_or(false);
                (events, next)
            },
            move |code| {
                seen_c.store(
                    token_for_cb.is_cancelled(),
                    std::sync::atomic::Ordering::SeqCst,
                );
                forced_c.lock().unwrap().push(code);
            },
        ));
        assert!(token.is_cancelled());
        assert!(
            seen_cancelled_before_exit.load(std::sync::atomic::Ordering::SeqCst),
            "first signal must have cancelled token before second signal forces exit"
        );
        assert_eq!(*forced.lock().unwrap(), vec![SECOND_SIGNAL_EXIT_CODE]);
    }

    #[test]
    fn cancellation_watcher_stream_eof_leaves_token_uncancelled() {
        let token = CancellationToken::new();
        let forced = Arc::new(Mutex::new(Vec::<i32>::new()));
        let forced_c = Arc::clone(&forced);
        run_async(drive_cancellation_signals(
            token.clone(),
            (),
            |()| async move { ((), false) },
            move |code| forced_c.lock().unwrap().push(code),
        ));
        assert!(!token.is_cancelled());
        assert!(forced.lock().unwrap().is_empty());
    }

    #[test]
    fn install_cancellation_watcher_registers_cleanly_without_cancelling() {
        let token = CancellationToken::new();
        assert!(
            install_cancellation_watcher_inner(token.clone()),
            "OS signal watcher must register cleanly"
        );
        assert!(!token.is_cancelled());
    }
}

#[cfg(test)]
mod drain_tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn job_struct_size_matches_win32() {
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION is 144 bytes on x64; a shorter
        // struct makes SetInformationJobObject fail with ERROR_BAD_LENGTH and
        // silently disables JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
        assert_eq!(
            std::mem::size_of::<win_job::JobObjectExtendedLimitInformation>(),
            144
        );
    }

    #[cfg(windows)]
    #[test]
    fn run_argv_job_contains_grandchild() {
        // A child that spawns a grandchild and exits must not leak the
        // grandchild: the Job Object's KILL_ON_JOB_CLOSE fires when run_argv
        // drops the job handle. The grandchild pid goes to a file because it
        // inherits the output pipe and run_argv collects at EOF.
        let dir = std::env::temp_dir().join(format!("vbag-job-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let py = std::process::Command::new("python3")
            .arg("-c")
            .arg("import sys; print(sys.executable)")
            .output()
            .unwrap();
        let python = String::from_utf8_lossy(&py.stdout).trim().to_string();
        let script = format!(
            "import subprocess; g=subprocess.Popen([r'{}','-c','import time;time.sleep(60)']); open('pid.txt','w').write(str(g.pid))",
            python
        );
        let out = run_argv(
            &[python.clone(), "-c".into(), script],
            &dir,
            &[],
            Duration::from_secs(5),
            &CancellationToken::new(),
            4096,
        );
        assert_eq!(out.outcome, ExecutionOutcome::Normal, "stderr={:?}", out.stderr);
        let pid: u32 = std::fs::read_to_string(dir.join("pid.txt"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && win_job::is_alive(pid) {
            thread::sleep(Duration::from_millis(50));
        }
        assert!(!win_job::is_alive(pid), "grandchild {} survived run_argv", pid);
    }

    #[test]
    fn drain_bounded_caps_memory_and_reports_truncation() {
        let big = vec![b'x'; 100_000];
        let mut cur = std::io::Cursor::new(big);
        let (buf, discarded, seen) = drain_bounded(&mut cur, 1000);
        assert_eq!(buf.len(), 1000);
        assert!(discarded);
        assert_eq!(seen, 100_000);
        let mut small = std::io::Cursor::new(b"hello".to_vec());
        let (buf2, discarded2, seen2) = drain_bounded(&mut small, 1000);
        assert_eq!(buf2, b"hello");
        assert!(!discarded2);
        assert_eq!(seen2, 5);
    }


    #[test]
    fn run_argv_reports_per_stream_bytes_seen_past_cap() {
        // PA-2 Phase 2: counters report total drained bytes per stream,
        // including bytes discarded past the retention cap, while the
        // retained output stays bounded.
        let py = std::process::Command::new("python3")
            .arg("-c")
            .arg("import sys; print(sys.executable)")
            .output()
            .unwrap();
        let python = String::from_utf8_lossy(&py.stdout).trim().to_string();
        assert!(!python.is_empty(), "python3 fixture image required");
        let script = "import sys; sys.stdout.write('x'*5000); sys.stdout.flush(); sys.stderr.write('y'*3000); sys.stderr.flush()";
        let env: Vec<(String, String)> = vec![("PATH".into(), std::env::var("PATH").unwrap_or_default())];
        let dir = std::env::temp_dir();
        let out = run_argv(
            &[python, "-c".into(), script.to_string()],
            &dir,
            &env,
            Duration::from_secs(30),
            &CancellationToken::new(),
            1024,
        );
        assert_eq!(out.outcome, ExecutionOutcome::Normal, "stderr={:?}", out.stderr);
        assert_eq!(out.stdout_bytes_seen, 5000);
        assert_eq!(out.stderr_bytes_seen, 3000);
        assert!(out.stdout.len() <= 1024 && out.stderr.len() <= 1024);
        assert!(out.truncated);
    }
    #[cfg(windows)]
    #[test]
    fn c6_unit_accounting_struct_size_matches_win32() {
        assert_eq!(
            std::mem::size_of::<win_job::JobObjectBasicAccountingInformation>(),
            48
        );
    }

    #[test]
    fn c6_unit_observation_without_job_is_unknown() {
        let guard = TreeGuard::empty();
        let evidence = observe_settlement(
            &guard,
            Instant::now() + Duration::from_millis(20),
            SettlementProbe::Real,
        );
        #[cfg(windows)]
        {
            assert_eq!(evidence.status, SettlementStatus::Unknown);
            assert!(!evidence.allows_closed());
            assert_eq!(evidence.observed_active_processes, None);
            assert!(
                evidence.reason.as_deref().unwrap_or("").contains("no_job"),
                "absent Job evidence must be reported, not inferred: {:?}",
                evidence
            );
        }
        #[cfg(not(windows))]
        assert_eq!(evidence.status, SettlementStatus::NotApplicable);
    }

    #[cfg(windows)]
    #[test]
    fn c6_unit_query_failure_and_window_expiry_are_unknown() {
        let not_applicable = SettlementEvidence {
            status: SettlementStatus::NotApplicable,
            observed_active_processes: None,
            window_ms: 0,
            observed_ms: 0,
            reason: None,
        };
        assert_eq!(not_applicable.to_value()["outcome"], "not_applicable");
        let guard = TreeGuard::empty();
        let failed = observe_settlement(
            &guard,
            Instant::now() + Duration::from_millis(100),
            SettlementProbe::QueryFailed,
        );
        assert_eq!(failed.status, SettlementStatus::Unknown);
        assert!(
            failed.reason.as_deref().unwrap_or("").contains("query_failed"),
            "{:?}",
            failed
        );
        let stuck = observe_settlement(
            &guard,
            Instant::now() + Duration::from_millis(60),
            SettlementProbe::Stuck,
        );
        assert_eq!(stuck.status, SettlementStatus::Unknown);
        assert_eq!(stuck.reason.as_deref(), Some("deadline_expired"));
        assert_eq!(stuck.observed_active_processes, Some(1));
        assert!(
            stuck.observed_ms < 500,
            "observation must be bounded by the supplied deadline: {:?}",
            stuck
        );
    }

    #[test]
    fn c6_unit_settlement_evidence_allows_closed_variants() {
        let mk = |status| SettlementEvidence {
            status,
            observed_active_processes: None,
            window_ms: 10,
            observed_ms: 1,
            reason: None,
        };
        assert!(mk(SettlementStatus::Settled).allows_closed());
        assert!(mk(SettlementStatus::NotApplicable).allows_closed());
        assert!(!mk(SettlementStatus::Unknown).allows_closed());
    }

    #[cfg(windows)]
    #[test]
    fn c6_unit_invalid_job_handle_active_processes_fails_closed() {
        // Use the current-process pseudo-handle (-1) as a non-Job handle so
        // QueryInformationJobObject genuinely fails with ERROR_INVALID_HANDLE
        // inside Job::active_processes() without fault-injection short-circuits.
        let guard = std::mem::ManuallyDrop::new(TreeGuard {
            job: win_job::Job::from_raw_handle_without_iocp((-1isize) as *mut std::ffi::c_void),
        });
        let err = guard
            .job
            .active_processes()
            .expect_err("QueryInformationJobObject on non-Job handle must fail");
        assert!(
            err.contains("QueryInformationJobObject failed:"),
            "unexpected error: {}",
            err
        );
        let ev = observe_settlement(
            &guard,
            Instant::now() + Duration::from_millis(50),
            SettlementProbe::Real,
        );
        assert_eq!(ev.status, SettlementStatus::Unknown);
        assert!(!ev.allows_closed());
        assert!(
            ev.reason
                .as_deref()
                .unwrap_or("")
                .contains("query_failed: QueryInformationJobObject failed:"),
            "{:?}",
            ev
        );
    }

    #[cfg(windows)]
    #[test]
    fn c6_unit_tree_guard_try_assign_and_resume_contains_process() {
        use std::os::windows::process::CommandExt;
        let mut cmd = std::process::Command::new("cmd.exe");
        cmd.args(["/c", "exit", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(win_job::CREATE_SUSPENDED);
        let mut child = cmd.spawn().expect("spawn suspended cmd.exe");
        let guard = TreeGuard::try_assign(&child).expect("try_assign on suspended child");
        assert_eq!(guard.job.active_processes().unwrap(), 1);
        win_job::resume_process_threads(child.id()).expect("resume primary thread");
        let st = child.wait().expect("wait exited cmd.exe");
        assert!(st.success());
        let ev = observe_settlement(
            &guard,
            Instant::now() + Duration::from_secs(1),
            SettlementProbe::Real,
        );
        assert_eq!(ev.status, SettlementStatus::Settled);
        assert_eq!(ev.observed_active_processes, Some(0));
    }

    #[test]
    fn conpty_cmdline_quoting_and_env_block() {
        assert_eq!(
            format_win_cmdline(&["pwsh".into(), "-NoLogo".into()]),
            "pwsh -NoLogo"
        );
        assert_eq!(
            format_win_cmdline(&["app".into(), "".into(), "a b".into(), "c\td".into()]),
            r#"app "" "a b" "c	d""#
        );
        assert_eq!(
            format_win_cmdline(&["app".into(), r#"say "hi""#.into(), r#"C:\dir\"#.into()]),
            r#"app "say \"hi\"" C:\dir\"#
        );
        assert_eq!(
            format_win_cmdline(&["app".into(), r#"C:\my dir\"#.into(), r#"a\\"b"#.into()]),
            r#"app "C:\my dir\\" "a\\\\\"b""#
        );
        let empty = build_win_env_block(&[]).unwrap();
        assert_eq!(empty, vec![0u16, 0u16]);
        let block = build_win_env_block(&[
            ("Z_KEY".into(), "2".into()),
            ("a_key".into(), "1".into()),
        ])
        .unwrap();
        let decoded = String::from_utf16(&block).unwrap();
        assert_eq!(decoded, "a_key=1\0Z_KEY=2\0\0");
        assert!(build_win_env_block(&[("BAD=KEY".into(), "v".into())]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn conpty_win32_struct_sizes_and_precreated_job() {
        assert_eq!(std::mem::size_of::<win_pty::Coord>(), 4);
        assert_eq!(std::mem::size_of::<win_pty::StartupInfoW>(), 104);
        assert_eq!(std::mem::size_of::<win_pty::StartupInfoExW>(), 112);
        assert_eq!(std::mem::size_of::<win_pty::ProcessInformation>(), 24);
        let guard = TreeGuard::try_create_with_memory_limit(None).expect("precreate job");
        assert!(guard.raw_job_handle().is_some());
        assert_eq!(guard.job.active_processes().unwrap(), 0);
    }

    #[cfg(windows)]
    #[test]
    fn conpty_spawn_requires_resolved_exe() {
        let dir = std::env::temp_dir();
        let err = match spawn_pty_child(&["pwsh".into()], None, &dir, &[], None, 80, 24) {
            Ok(_) => panic!("missing resolved_exe must fail closed"),
            Err(e) => e,
        };
        assert!(err.contains("resolved executable"), "{err}");
    }

    #[cfg(windows)]
    fn test_open_sync_handle(pid: u32) -> std::os::windows::io::OwnedHandle {
        use std::ffi::c_void;
        use std::os::windows::io::{FromRawHandle, OwnedHandle, RawHandle};
        const SYNCHRONIZE: u32 = 0x0010_0000;
        extern "system" {
            fn OpenProcess(dw: u32, inherit: i32, pid: u32) -> *mut c_void;
        }
        let h = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
        assert!(
            !h.is_null(),
            "OpenProcess(SYNCHRONIZE, {pid}) failed: {}",
            std::io::Error::last_os_error()
        );
        unsafe { OwnedHandle::from_raw_handle(h as RawHandle) }
    }

    #[cfg(windows)]
    fn test_handle_is_signaled(h: &std::os::windows::io::OwnedHandle) -> bool {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawHandle;
        const WAIT_OBJECT_0: u32 = 0x0000_0000;
        extern "system" {
            fn WaitForSingleObject(handle: *mut c_void, milliseconds: u32) -> u32;
        }
        unsafe { WaitForSingleObject(h.as_raw_handle() as *mut c_void, 0) == WAIT_OBJECT_0 }
    }

    #[cfg(windows)]
    fn test_python_exe() -> String {
        for cand in ["python", "python3"] {
            if let Ok(out) = std::process::Command::new(cand)
                .args(["-c", "import sys; print(sys.executable)"])
                .output()
            {
                if out.status.success() {
                    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    if !s.is_empty() {
                        return s;
                    }
                }
            }
        }
        panic!("python executable required for ptyfix tests");
    }

    #[cfg(windows)]
    #[test]
    fn ptyfix_settlement_waits_for_terminated_grandchild_exit() {
        // Regression for root cause (a): TerminateJobObject decrements
        // ActiveProcesses to 0 synchronously while member processes are still
        // tearing down in the kernel. observe_settlement must not return
        // Settled until every terminated descendant has actually exited
        // (WaitForSingleObject == WAIT_OBJECT_0 on held handles).
        let python = test_python_exe();
        let dir = tempfile::tempdir().unwrap();
        for i in 0..10 {
            let pid_tmp = dir.path().join(format!("gc-{i}.tmp"));
            let pid_file = dir.path().join(format!("gc-{i}.pid"));
            let script = format!(
                "import os, subprocess, time\nprocs=[subprocess.Popen([r'{}','-c','import time;time.sleep(60)']) for _ in range(3)]\nwith open(r'{}','w') as f: f.write(','.join(str(p.pid) for p in procs))\nos.replace(r'{}', r'{}')\ntime.sleep(60)\n",
                python,
                pid_tmp.display(),
                pid_tmp.display(),
                pid_file.display()
            );
            let mut cmd = Command::new(&python);
            cmd.args(["-c", &script])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x0800_0000 | win_job::CREATE_SUSPENDED);
            }
            let mut child = cmd.spawn().unwrap();
            let guard = TreeGuard::try_assign(&child).unwrap();
            win_job::resume_process_threads(child.id()).unwrap();

            let wait_file = Instant::now() + Duration::from_secs(10);
            while !pid_file.exists() && Instant::now() < wait_file {
                thread::sleep(Duration::from_millis(10));
            }
            let raw = std::fs::read_to_string(&pid_file).unwrap_or_default();
            let gcs: Vec<u32> = raw
                .trim()
                .split(',')
                .filter_map(|s| s.parse::<u32>().ok())
                .collect();
            assert_eq!(gcs.len(), 3, "iter {i}: raw={raw:?}");

            let handles: Vec<(u32, std::os::windows::io::OwnedHandle)> = gcs
                .iter()
                .map(|&pid| (pid, test_open_sync_handle(pid)))
                .collect();
            for (pid, h) in &handles {
                assert!(!test_handle_is_signaled(h), "iter {i}: gc {pid} already dead pre-kill");
            }

            guard.terminate();
            let ev = observe_settlement(
                &guard,
                Instant::now() + Duration::from_secs(5),
                SettlementProbe::Real,
            );
            assert_eq!(ev.status, SettlementStatus::Settled, "iter {i}: {ev:?}");
            assert_eq!(ev.observed_active_processes, Some(0));

            for (pid, h) in &handles {
                assert!(
                    test_handle_is_signaled(h),
                    "iter {i}: grandchild {pid} still unsignaled immediately after observe_settlement returned Settled"
                );
            }
            let _ = child.wait();
        }
    }

    #[cfg(windows)]
    #[test]
    fn ptyfix_conpty_job_list_settlement_waits_for_grandchild_exit() {
        // Regression for root cause (a) on the ConPTY PROC_THREAD_ATTRIBUTE_JOB_LIST
        // path: PtyChild::terminate_and_settle must not return true while a
        // grandchild spawned inside the PTY is still unsignaled in the kernel.
        let python = test_python_exe();
        let dir = tempfile::tempdir().unwrap();
        let env: Vec<(String, String)> = std::env::vars().collect();
        for i in 0..5 {
            let pid_tmp = dir.path().join(format!("pty-gc-{i}.tmp"));
            let pid_file = dir.path().join(format!("pty-gc-{i}.pid"));
            let script_file = dir.path().join(format!("pty-gc-{i}.py"));
            let script = format!(
                "import os, subprocess, time\n\
                 procs = [subprocess.Popen([r'{}', '-c', 'import time; time.sleep(60)']) for _ in range(4)]\n\
                 procs.append(subprocess.Popen(['powershell', '-NoLogo', '-NoProfile', '-Command', 'Start-Sleep 60']))\n\
                 f = open(r'{}', 'w')\n\
                 f.write(','.join(str(p.pid) for p in procs))\n\
                 f.close()\n\
                 os.replace(r'{}', r'{}')\n\
                 time.sleep(60)\n",
                python,
                pid_tmp.display(),
                pid_tmp.display(),
                pid_file.display()
            );
            std::fs::write(&script_file, script).unwrap();
            let mut pty = spawn_pty_child(
                &[
                    "python".into(),
                    "-u".into(),
                    script_file.to_string_lossy().into_owned(),
                ],
                Some(&python),
                dir.path(),
                &env,
                None,
                80,
                24,
            )
            .expect("spawn_pty_child");
            let mut pty_in = pty.input.take();
            let drain = pty.output.take().map(|mut out| {
                std::thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    let mut replied = false;
                    while let Ok(n) = out.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        if !replied && buf[..n].windows(4).any(|w| w == b"\x1b[6n") {
                            if let Some(w) = pty_in.as_mut() {
                                let _ = w.write_all(b"\x1b[1;1R");
                                let _ = w.flush();
                            }
                            replied = true;
                        }
                    }
                })
            });

            let wait_file = Instant::now() + Duration::from_secs(10);
            while !pid_file.exists() && Instant::now() < wait_file {
                thread::sleep(Duration::from_millis(10));
            }
            let raw = std::fs::read_to_string(&pid_file).unwrap_or_default();
            let gcs: Vec<u32> = raw
                .trim()
                .split(',')
                .filter_map(|s| s.parse::<u32>().ok())
                .collect();
            assert_eq!(gcs.len(), 5, "iter {i}: raw={raw:?}");

            let handles: Vec<(u32, std::os::windows::io::OwnedHandle)> = gcs
                .iter()
                .map(|&pid| (pid, test_open_sync_handle(pid)))
                .collect();
            for (pid, h) in &handles {
                assert!(!test_handle_is_signaled(h), "iter {i}: gc {pid} already dead pre-kill");
            }

            let settled = pty.terminate_and_settle(Duration::from_secs(5));
            assert!(settled, "iter {i}: PtyChild::terminate_and_settle must settle");
            let mut unsignaled = Vec::new();
            for (pid, h) in &handles {
                if !test_handle_is_signaled(h) {
                    unsignaled.push(*pid);
                }
            }
            pty.close();
            if let Some(d) = drain {
                let _ = d.join();
            }
            assert!(
                unsignaled.is_empty(),
                "iter {i}: ConPTY grandchildren {unsignaled:?} still unsignaled immediately after terminate_and_settle returned true"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn ptyfix_identity_bound_liveness_distinguishes_reused_pid() {
        // Deterministic test for fix (b) and F4: identity-bound liveness proves
        // the exact live process is alive, reports dead once exited, does NOT
        // false-positive when the same PID belongs to a different creation time,
        // and fails closed (alive) on any OpenProcess error other than
        // ERROR_INVALID_PARAMETER (87).
        assert!(win_job::open_process_error_means_gone(Some(87)));
        assert!(!win_job::open_process_error_means_gone(Some(5))); // ERROR_ACCESS_DENIED -> fail closed
        assert!(!win_job::open_process_error_means_gone(Some(1450)));
        assert!(!win_job::open_process_error_means_gone(None));

        let python = test_python_exe();
        let mut child = Command::new(&python)
            .args(["-c", "import time; time.sleep(60)"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let id = capture_process_identity(pid).expect("live child must yield identity");
        assert!(is_identity_alive(id), "live process must report alive");

        // Simulate PID reuse: same live PID, older creation timestamp -> dead.
        let stale_id = ProcessIdentity {
            pid,
            creation_time: id.creation_time.wrapping_sub(1),
        };
        assert!(is_alive(pid), "bare PID is alive");
        assert!(
            !is_identity_alive(stale_id),
            "mismatched creation_time must not be treated as the original process surviving"
        );

        let _ = child.kill();
        let _ = child.wait();
        assert!(!is_identity_alive(id), "terminated process must report dead");
    }

    #[cfg(windows)]
    #[test]
    fn ptyfix_stale_iocp_zero_and_incomplete_capture_fail_closed() {
        // Deterministic regression for Win32 notification-contract hardening
        // (F3, F6, F7) and fail-closed missing-evidence semantics:
        // 1) A cached ACTIVE_PROCESS_ZERO from an earlier TotalProcesses count
        //    must NOT satisfy settlement after a later process enters the Job
        //    (even if NEW_PROCESS was dropped).
        // 2) Incomplete pre-terminate member handle capture must fail closed to
        //    Unknown rather than reporting Settled.
        // 3) SettlementEvidence::to_value() reports the combined oracle source.
        let python = test_python_exe();
        let mut cmd = Command::new(&python);
        cmd.args(["-c", "import time; time.sleep(60)"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000 | win_job::CREATE_SUSPENDED);
        }
        let mut child = cmd.spawn().unwrap();
        let guard = TreeGuard::try_assign(&child).unwrap();
        win_job::resume_process_threads(child.id()).unwrap();

        // Inject stale zero from total=0 while child (total=1) is live.
        guard.job.inject_stale_zero_for_test(0);
        let ev_stale = observe_settlement(
            &guard,
            Instant::now() + Duration::from_millis(120),
            SettlementProbe::Real,
        );
        assert_eq!(ev_stale.status, SettlementStatus::Unknown, "{ev_stale:?}");
        assert_eq!(ev_stale.reason.as_deref(), Some("deadline_expired"));
        assert!(ev_stale.observed_active_processes.unwrap_or(0) >= 1);
        let source = ev_stale.to_value()["source"]
            .as_str()
            .unwrap_or("")
            .to_string();
        assert!(
            source.contains("IOCP") && source.contains("WaitForSingleObject"),
            "unexpected settlement provenance source: {source}"
        );

        // Terminate the child, then mark capture incomplete: must still fail closed.
        guard.terminate();
        guard.job.inject_capture_incomplete_for_test();
        let ev_incomplete = observe_settlement(
            &guard,
            Instant::now() + Duration::from_secs(2),
            SettlementProbe::Real,
        );
        assert_eq!(ev_incomplete.status, SettlementStatus::Unknown, "{ev_incomplete:?}");
        assert_eq!(
            ev_incomplete.reason.as_deref(),
            Some("member_capture_incomplete")
        );
        let _ = child.wait();
    }

    #[cfg(windows)]
    #[test]
    fn ptyfix_terminate_and_settle_uses_single_bounded_deadline() {
        // Deterministic regression for F5: terminate_and_settle shares one
        // `deadline` across settlement observation and root reap instead of
        // restarting a second full `window`.
        let python = test_python_exe();
        let dir = tempfile::tempdir().unwrap();
        let env: Vec<(String, String)> = std::env::vars().collect();
        let mut mc = spawn_managed_child(
            &[python.clone(), "-c".into(), "import time; time.sleep(60)".into()],
            dir.path(),
            &env,
            None,
        )
        .expect("spawn_managed_child");

        // Spawn an unrelated sibling outside mc's Job and inject its SYNCHRONIZE
        // handle so wait_terminated_handles blocks for the full `window` budget.
        let mut blocker = Command::new(&python)
            .args(["-c", "import time; time.sleep(60)"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let blocker_h = test_open_sync_handle(blocker.id());
        mc.guard
            .as_ref()
            .expect("windows guard")
            .job
            .inject_terminated_handle_for_test(blocker_h);

        let window = Duration::from_millis(200);
        let started = Instant::now();
        let settled = mc.terminate_and_settle(window);
        let elapsed = started.elapsed();

        let _ = blocker.kill();
        let _ = blocker.wait();

        assert!(!settled, "unsignaled handle must fail closed");
        assert!(
            elapsed >= Duration::from_millis(180) && elapsed < Duration::from_millis(360),
            "terminate_and_settle must honor one shared 200ms deadline, took {:?}",
            elapsed
        );
    }

    #[cfg(windows)]
    #[test]
    fn ptyfix_surviving_descendant_fails_closed_then_settles_on_terminate() {
        // Verifies that our IOCP-backed observe_settlement preserves C6
        // fail-closed semantics when a direct child exits naturally leaving a
        // live grandchild in the Job, then settles cleanly once terminated.
        let python = test_python_exe();
        let dir = tempfile::tempdir().unwrap();
        let pid_tmp = dir.path().join("desc.tmp");
        let pid_file = dir.path().join("desc.pid");
        let script = format!(
            "import os, subprocess\n\
             p = subprocess.Popen([r'{}', '-c', 'import time; time.sleep(60)'])\n\
             f = open(r'{}', 'w')\n\
             f.write(str(p.pid))\n\
             f.close()\n\
             os.replace(r'{}', r'{}')\n",
            python,
            pid_tmp.display(),
            pid_tmp.display(),
            pid_file.display()
        );
        let script_file = dir.path().join("desc.py");
        std::fs::write(&script_file, script).unwrap();

        let mut cmd = Command::new(&python);
        cmd.arg(&script_file)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000 | win_job::CREATE_SUSPENDED);
        }
        let mut child = cmd.spawn().unwrap();
        let guard = TreeGuard::try_assign(&child).unwrap();
        win_job::resume_process_threads(child.id()).unwrap();
        // Direct child spawns grandchild and exits immediately.
        assert!(child.wait().unwrap().success());
        let wait_file = Instant::now() + Duration::from_secs(5);
        while !pid_file.exists() && Instant::now() < wait_file {
            thread::sleep(Duration::from_millis(10));
        }
        let gc_pid: u32 = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let gc_handle = test_open_sync_handle(gc_pid);
        assert!(!test_handle_is_signaled(&gc_handle), "grandchild must be alive");

        // Without termination, observe_settlement must fail closed within deadline.
        let ev_unknown = observe_settlement(
            &guard,
            Instant::now() + Duration::from_millis(200),
            SettlementProbe::Real,
        );
        assert_eq!(ev_unknown.status, SettlementStatus::Unknown, "{ev_unknown:?}");
        assert_eq!(ev_unknown.reason.as_deref(), Some("deadline_expired"));
        assert!(
            ev_unknown.observed_active_processes.unwrap_or(0) >= 1,
            "{ev_unknown:?}"
        );
        assert!(ev_unknown.observed_ms < 1000, "{ev_unknown:?}");

        // After terminate, observe_settlement must wait until grandchild handle is signaled.
        guard.terminate();
        let ev_settled = observe_settlement(
            &guard,
            Instant::now() + Duration::from_secs(5),
            SettlementProbe::Real,
        );
        assert_eq!(ev_settled.status, SettlementStatus::Settled, "{ev_settled:?}");
        assert_eq!(ev_settled.observed_active_processes, Some(0));
        assert!(
            test_handle_is_signaled(&gc_handle),
            "grandchild {gc_pid} still unsignaled after Settled"
        );
    }
}
