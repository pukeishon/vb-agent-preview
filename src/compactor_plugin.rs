//! One finite transaction in the existing subprocess plugin host. No Runtime,
//! capability broker, service dispatcher, or provider handle enters this module.
use super::*;
use crate::compactor::{
    self, CompactorDescriptor, Limits, ProjectionInput, Proposal, SourceRef, SourceRevision,
    PLUGIN_CONTRACT,
};
use crate::process::{observe_settlement, SettlementProbe};
use crate::trace_fold::{self, FoldRejection};
use std::thread::{self, JoinHandle};

const SESSION_CAP: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    id: u64,
    ok: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Response {
    id: u64,
    ok: bool,
    result: Option<Reply>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    descriptor: CompactorDescriptor,
    revision: SourceRevision,
    input_digest: String,
    proposal: Selection,
}

// Only the strict Projection subset of the host Proposal grammar is on the
// wire. TruncatePrefix is legacy-only and cannot be supplied by a plugin.
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Selection {
    Keep {},
    Replace { edits: Vec<SourceRef> },
}

struct Clock<'a> {
    deadline: Instant,
    cancel: &'a CancellationToken,
}

impl Clock<'_> {
    fn remaining(&self) -> Result<Duration, FoldRejection> {
        if self.cancel.is_cancelled() {
            return Err(FoldRejection::Cancelled);
        }
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(FoldRejection::Deadline)
    }

    fn receive<T>(
        &self,
        rx: &mpsc::Receiver<T>,
        disconnected: &'static str,
    ) -> Result<T, FoldRejection> {
        loop {
            match rx.recv_timeout(self.remaining()?.min(POLL)) {
                Ok(value) => {
                    self.remaining()?;
                    return Ok(value);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => continue,
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err(failure(disconnected)),
            }
        }
    }

    fn write(&self, writer: &StdinWriter, line: String) -> Result<(), FoldRejection> {
        self.remaining()?;
        let (tx, rx) = mpsc::channel();
        writer
            .tx
            .send((line, tx))
            .map_err(|_| failure("request write failed"))?;
        self.receive(&rx, "request writer disconnected")?
            .map_err(|_| failure("request write failed"))
    }
}

fn failure(reason: &'static str) -> FoldRejection {
    FoldRejection::Plugin(reason)
}

enum Output {
    Frame(Vec<u8>),
    Eof,
    Invalid(&'static str),
}

fn output(mut stdout: std::process::ChildStdout) -> (mpsc::Receiver<Output>, JoinHandle<()>) {
    let (tx, rx) = mpsc::sync_channel(1);
    let join = thread::spawn(move || {
        let mut complete = true;
        let read = read_rpc_lines(&mut stdout, |line, newline| {
            let item = match (line, newline) {
                (Some(bytes), true) => Output::Frame(bytes.to_vec()),
                (None, _) => Output::Invalid("oversize response line"),
                _ => Output::Invalid("unterminated response frame"),
            };
            if tx.send(item).is_err() || !newline {
                complete = false;
            }
            complete
        });
        if complete {
            let _ = tx.send(if read.is_ok() {
                Output::Eof
            } else {
                Output::Invalid("response pipe read failed")
            });
        }
    });
    (rx, join)
}

fn read_frame(
    clock: &Clock<'_>,
    rx: &mpsc::Receiver<Output>,
    missing: &'static str,
) -> Result<Vec<u8>, FoldRejection> {
    match clock.receive(rx, missing)? {
        Output::Frame(bytes) => Ok(bytes),
        Output::Eof => Err(failure(missing)),
        Output::Invalid(reason) => Err(failure(reason)),
    }
}

fn join_until<T>(join: JoinHandle<T>, deadline: Instant) -> Option<T> {
    while !join.is_finished() {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        thread::sleep(remaining.min(POLL));
    }
    join.join().ok()
}

fn finalize_lifecycle(cleanup: LifecycleOutcome, stdio_settled: bool) -> LifecycleOutcome {
    if cleanup == LifecycleOutcome::Closed && !stdio_settled {
        LifecycleOutcome::Unknown
    } else {
        cleanup
    }
}

fn exchange(
    clock: &Clock<'_>,
    stdin: &mut Option<StdinWriter>,
    writer_join: &mut Option<JoinHandle<()>>,
    rx: &mpsc::Receiver<Output>,
    request: String,
    evidence: &mut Value,
) -> Result<Vec<u8>, FoldRejection> {
    let writer = stdin.as_ref().expect("session stdin");
    clock.write(
        writer,
        json!({"id":0,"method":"init","params":{
            "protocol_version":PROTOCOL_VERSION,"contract":PLUGIN_CONTRACT
        }})
        .to_string(),
    )?;
    let ready = read_frame(clock, rx, "missing init readiness")?;
    let ready: Ready =
        serde_json::from_slice(&ready).map_err(|_| failure("malformed init readiness"))?;
    if ready.id != 0 || !ready.ok {
        return Err(failure("init readiness refused"));
    }
    if !matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
        return Err(failure("unsolicited frame after init"));
    }
    clock.write(writer, request)?;
    evidence["request_written"] = json!(true);
    let StdinWriter { tx, join } = stdin.take().expect("session stdin");
    drop(tx); // writer exits and closes the sole stdin handle immediately
    *writer_join = Some(join);
    let response = read_frame(clock, rx, "missing propose response")?;
    match clock.receive(rx, "response reader disconnected before EOF")? {
        Output::Eof => Ok(response),
        Output::Frame(_) => Err(failure("extra frame after propose response")),
        Output::Invalid(reason) => Err(failure(reason)),
    }
}

fn parse(
    bytes: &[u8],
    id: u64,
    descriptor: &CompactorDescriptor,
    input: &ProjectionInput<'_>,
) -> Result<Proposal, FoldRejection> {
    let response: Response =
        serde_json::from_slice(bytes).map_err(|_| failure("malformed propose response"))?;
    if response.id != id {
        return Err(failure("wrong response id"));
    }
    if !response.ok {
        return Err(failure("proposal refused"));
    }
    let reply = response
        .result
        .ok_or_else(|| failure("missing response result"))?;
    if &reply.descriptor != descriptor {
        return Err(failure("response descriptor mismatch"));
    }
    if reply.revision != input.revision {
        return Err(FoldRejection::StaleSource(
            "proposal revision differs from input".into(),
        ));
    }
    if reply.input_digest != input.digest {
        return Err(FoldRejection::SourceChanged(
            "proposal input digest differs".into(),
        ));
    }
    Ok(match reply.proposal {
        Selection::Keep {} => Proposal::Keep,
        Selection::Replace { edits } => Proposal::Replace {
            revision: reply.revision,
            input_digest: reply.input_digest,
            edits,
        },
    })
}

pub(crate) fn propose(
    loaded: &LoadedPlugin,
    descriptor: &CompactorDescriptor,
    input: &ProjectionInput<'_>,
    limits: &Limits<'_>,
    id: u64,
    secret_envs: &[String],
) -> (Result<Proposal, FoldRejection>, Value) {
    let mut evidence = json!({"event":"compactor_invocation","compactor":descriptor,
        "request_id":id,"revision":input.revision,"input_sha256":input.digest,
        "spawned":false,"request_written":false});
    let result = transact(
        loaded,
        descriptor,
        input,
        limits,
        id,
        secret_envs,
        &mut evidence,
    );
    evidence["outcome"] = json!(if result.is_ok() {
        "proposed"
    } else {
        "refused"
    });
    if let Err(reason) = &result {
        evidence["reason"] = json!(reason.to_string());
    }
    (result, evidence)
}

fn transact(
    loaded: &LoadedPlugin,
    descriptor: &CompactorDescriptor,
    input: &ProjectionInput<'_>,
    limits: &Limits<'_>,
    id: u64,
    secret_envs: &[String],
    evidence: &mut Value,
) -> Result<Proposal, FoldRejection> {
    let cap = Instant::now() + SESSION_CAP;
    let clock = Clock {
        deadline: limits.deadline.map_or(cap, |d| d.min(cap)),
        cancel: limits.cancel,
    };
    clock.remaining()?;
    // Revalidate using the originally bound deployment, not a new search path.
    let current = load_plugin(&descriptor.id, Some(&loaded.dir), "compactor")
        .map_err(|_| failure("compactor descriptor deployment changed"))?;
    if compactor::plugin_descriptor(&current, limits.target)
        .ok()
        .as_ref()
        != Some(descriptor)
    {
        return Err(failure("compactor descriptor deployment changed"));
    }
    let units: Vec<_> = input
        .units
        .iter()
        .map(|u| {
            let (cost, replacement) = u.proposal_costs();
            json!({"source":u.reference,"cost_tokens":cost,"replacement_tokens":replacement})
        })
        .collect();
    let frame = json!({"id":id,"method":"compact.propose","params":{
        "descriptor":descriptor,"limits":{"target_tokens":limits.target,
            "remaining_ms":clock.remaining()?.as_millis() as u64},
        "input":{"revision":input.revision,"digest":input.digest,"units":units}
    }});
    // Only host-projected unit metadata crosses the process boundary. The host
    // retains full source bytes, pinned messages and all service capabilities.
    let bytes = compactor::bounded_json(&frame, MAX_RPC_LINE_BYTES - 1)?;
    evidence["request_sha256"] = json!(sha256_hex(&bytes));
    let request = String::from_utf8(bytes).expect("JSON is UTF-8");
    clock.remaining()?;
    let SpawnedPlugin {
        mut child, guard, ..
    } = spawn_plugin(&current, secret_envs).map_err(|_| failure("compactor spawn failed"))?;
    evidence["spawned"] = json!(true);
    let mut stdin = Some(spawn_stdin_writer(child.stdin.take().expect("piped stdin")));
    let (rx, stdout_join) = output(child.stdout.take().expect("piped stdout"));
    let mut stderr = child.stderr.take().expect("piped stderr");
    let stderr_join = thread::spawn(move || std::io::copy(&mut stderr, &mut std::io::sink()));
    let mut writer_join = None;
    let response = exchange(&clock, &mut stdin, &mut writer_join, &rx, request, evidence);
    if let Some(StdinWriter { tx, join }) = stdin.take() {
        drop(tx);
        writer_join = Some(join);
    }
    drop(rx); // release backpressure on any protocol failure before cleanup
    let result = response.and_then(|bytes| {
        loop {
            let wait = clock.remaining()?;
            match child.try_wait() {
                Ok(Some(status)) if status.success() => break,
                Ok(Some(_)) => return Err(failure("compactor did not clean exit")),
                Ok(None) => thread::sleep(wait.min(POLL)),
                Err(_) => return Err(failure("compactor wait failed")),
            }
        }
        parse(&bytes, id, descriptor, input)
    });
    let cleanup_deadline = Instant::now() + DEFAULT_CLEANUP_WINDOW;
    let observation_deadline = if result.is_ok() {
        clock.deadline
    } else {
        cleanup_deadline
    };
    let (reap, settlement) = if result.is_ok() {
        let settlement = observe_settlement(&guard, observation_deadline, SettlementProbe::Real);
        let reap = TerminateReapResult {
            timely_reaped: true,
            observed_reaped: true,
            observed_exit: Some(0),
            cleanup_error: None,
        };
        (reap, settlement)
    } else {
        let reap = abort_session(&mut child, &guard, cleanup_deadline);
        let settlement = observe_settlement(&guard, cleanup_deadline, SettlementProbe::Real);
        (reap, settlement)
    };
    let (cleanup, _) = classify_terminal(&reap, &settlement);
    if cleanup != LifecycleOutcome::Closed && result.is_ok() {
        // Success-path settlement timed out e.g. a descendant retained stderr.
        // Force cleanup even though the proposal is now permanently refused.
        let _ = abort_session(&mut child, &guard, cleanup_deadline);
    }
    let writer_settled = writer_join
        .and_then(|j| join_until(j, cleanup_deadline))
        .is_some();
    let reader_settled = join_until(stdout_join, cleanup_deadline).is_some();
    let stderr_settled = join_until(stderr_join, cleanup_deadline).is_some_and(|r| r.is_ok());
    let stdio_settled = writer_settled && reader_settled && stderr_settled;
    let cleanup = finalize_lifecycle(cleanup, stdio_settled);
    evidence["cleanup"] = json!(cleanup);
    evidence["settlement"] = settlement.to_value();
    evidence["exit_code"] = json!(reap.observed_exit);
    evidence["stdio_settled"] = json!(stdio_settled);
    if cleanup != LifecycleOutcome::Closed {
        return Err(failure("compactor settlement not proven"));
    }
    result.and_then(|proposal| {
        clock.remaining()?;
        Ok(proposal)
    })
}

fn abort_session(
    child: &mut Child,
    guard: &crate::process::TreeGuard,
    deadline: Instant,
) -> TerminateReapResult {
    #[cfg(windows)]
    {
        // The Job was assigned before resume. Prefer its retained handle over
        // a taskkill/PID probe, which can race a child exiting after EOF.
        guard.terminate();
        if let Some(code) = reap_until(child, deadline.min(Instant::now() + POLL * 10)) {
            return TerminateReapResult {
                timely_reaped: true,
                observed_reaped: true,
                observed_exit: code,
                cleanup_error: None,
            };
        }
    }
    kill_child_bounded(child, Some(guard), deadline, None, None)
}

pub(super) fn probe(loaded: &LoadedPlugin, secret_envs: &[String]) -> RoleReport {
    let mut report = RoleReport::new("compactor");
    let result = (|| {
        let cancel = CancellationToken::new();
        let limits = Limits::new(1000, None, &cancel);
        let descriptor = compactor::plugin_descriptor(loaded, limits.target)?;
        let pinned = json!({"role":"user","content":"check"});
        probe_case(
            loaded,
            &descriptor,
            &limits,
            secret_envs,
            std::slice::from_ref(&pinned),
            false,
        )
        .map_err(|err| match err {
            FoldRejection::InvalidProposal => "invalid proposal for pinned check input".into(),
            _ => err.to_string(),
        })?;
        report
            .observations
            .push("ready; one proposal; EOF and clean settlement".into());

        // A fresh transaction with the same pinned prefix and one eligible
        // whole source: the final message remains protected by the host.
        let messages = [
            pinned,
            json!({"role":"user","content":"x".repeat(6000)}),
            json!({"role":"user","content":"current"}),
        ];
        probe_case(loaded, &descriptor, &limits, secret_envs, &messages, true)
            .map_err(|err| err.to_string())?;
        report
            .observations
            .push("over-budget probe: Replace accepted".into());
        Ok::<(), String>(())
    })();
    if let Err(reason) = result {
        report.passed = false;
        report
            .diagnostics
            .push(Diagnostic::error("compactor", reason, None));
    }
    report
}

fn probe_case(
    loaded: &LoadedPlugin,
    descriptor: &CompactorDescriptor,
    limits: &Limits<'_>,
    secret_envs: &[String],
    messages: &[Value],
    require_replace: bool,
) -> Result<(), FoldRejection> {
    use crate::runtime::{estimate_tokens, validate_history};

    let pinned = &messages[..1];
    let revision = SourceRevision {
        attempt: 0,
        bound_occurrences: 0,
    };
    validate_history(messages, pinned).map_err(FoldRejection::UnsafeHistory)?;
    let estimate = estimate_tokens(messages);
    let budget = limits.target;
    if require_replace != (estimate > budget) {
        return Err(failure("check input does not match its probe budget"));
    }
    let units = trace_fold::source_units(
        messages,
        pinned.len(),
        revision.attempt,
        revision.bound_occurrences,
        &Default::default(),
    )?;
    let digest = compactor::input_digest_messages(revision, messages)?;
    let original_sha = compactor::sha256_messages(messages)?;
    let input = ProjectionInput {
        revision,
        digest: &digest,
        messages,
        units: &units,
        pinned_len: pinned.len(),
        sealed_count: 0,
        logical_turns: &[],
        protected_tail_start: 0,
        effective_tokens: None,
    };
    let (proposal, _) = propose(loaded, descriptor, &input, limits, 1, secret_envs);
    let edits = match proposal? {
        Proposal::Keep if require_replace => {
            return Err(FoldRejection::OverBudget { estimate, budget })
        }
        Proposal::Keep => return Ok(()),
        Proposal::Replace { edits, .. } if require_replace => edits,
        _ => return Err(FoldRejection::InvalidProposal),
    };

    // Use the runtime's host renderer and validators, not the plugin's
    // claimed costs or rendered content. Nothing is published or dispatched.
    let mut sources = trace_fold::SourceLedger::default();
    let projected = trace_fold::render_edits(&units, &edits, revision.attempt, &mut sources)?;
    let after = projected.projected_estimate;
    if after >= estimate {
        return Err(FoldRejection::NoProgress {
            before: estimate,
            after,
        });
    }
    if after > budget {
        return Err(FoldRejection::OverBudget {
            estimate: after,
            budget,
        });
    }
    validate_history(&projected.messages, pinned).map_err(FoldRejection::UnsafeHistory)?;
    trace_fold::validate_tool_batch_membership(&projected.messages, messages)?;
    let recovered = trace_fold::recover_exact(&projected, &sources)?;
    if compactor::sha256_messages(&recovered)? != original_sha {
        return Err(FoldRejection::SourceChanged(
            "projection changed its exact origin".into(),
        ));
    }
    compactor::sha256_messages(&projected.messages)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compactor_plugin_unsettled_stdio_preserves_confirmed_cleanup_failure() {
        assert_eq!(
            finalize_lifecycle(LifecycleOutcome::Failed, false),
            LifecycleOutcome::Failed,
            "an unjoined stdio thread must not obscure a confirmed cleanup failure"
        );
        assert_eq!(
            finalize_lifecycle(LifecycleOutcome::Closed, false),
            LifecycleOutcome::Unknown
        );
        assert_eq!(
            finalize_lifecycle(LifecycleOutcome::Closed, true),
            LifecycleOutcome::Closed
        );
    }
}
