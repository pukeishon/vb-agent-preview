# Unified plugin contract — POC feasibility (2026-11-06)

Status: proposal + implemented POC (see Implementation results at the end). ReAct remains the default and only built-in loop.

## 1. Current seams (verified in source)

- `Runtime` (src/runtime.rs) owns all invariants: budgets, cancellation, journal,
  verification, tool execution, checkpoint recovery, completion gates.
- `AgentLoop::run(&mut Runtime, &TaskContract, &dyn ModelProvider, &CancellationToken) -> Receipt`
  (src/loops.rs). Loops act only through Runtime services.
- `ModelProvider::complete(&CompletionRequest, &CancellationToken)` (src/provider.rs).
- `ToolExecutor::execute(&ToolCall, &CancellationToken)` (src/tools.rs).
- `TaskContract`, `Receipt`, `Budget`, `VerificationPlan` are Serialize/Deserialize.
  `CompletionRequest`/`CompletionResponse`/`ToolCall` are NOT (blocker for any wire protocol).
- `Runtime::complete/execute_tool/try_complete/finish/incomplete_receipt` are `pub(crate)`:
  an in-crate adapter can call them today; an out-of-process plugin cannot.

## 2. Why tools/hooks-only designs structurally exclude loops

Four roles differ in direction of control:

| Role | Direction | Pattern |
|---|---|---|
| tool | host -> plugin | unary request/response: execute(call) -> result |
| hook | host -> plugin | unary: on(event) -> allow/modify/veto (latency-sensitive) |
| provider | host -> plugin | unary (streaming later): complete(req) -> response |
| loop | plugin -> host | long-lived, many host callbacks over its lifetime |

A loop needs a callback channel: host.llm.complete, host.tools.execute,
host.verifier.try_complete, host.budget/cancel queries, host.finish. Any
contract without bidirectional host services cannot host a loop. The unified
contract therefore defines ONE logical host-service API; backends differ only
in transport.

## 3. Unified contract

- Manifest (plugin.json): id, version, protocol_version, role(s),
  backend (builtin|subprocess|wasm), entry, requested capabilities,
  required sandbox level. Host admits or refuses to load.
- Logical messages: JSON, {method, params} / {ok, result|error{code,message,retryable}}.
- Host services (the ctx.* equivalent), loop-facing:
  llm.complete, tools.schemas, tools.execute, session.messages.get/append,
  verifier.run, budget.status, cancel.status, journal.append (scoped kind),
  finish.try_complete / finish.final_verify.
- Receipt invariant: plugins NEVER construct a Receipt. Completion only via
  host try_complete/final_verify_and_finish; host builds the Receipt from its
  own counters (steps, tokens, cost, diff). Plugin crash/timeout -> host
  incomplete_receipt with journaled cause.
- Backends:
  - builtin (in-process Rust, zero serialization, trusted only)
  - subprocess (stdio JSON-RPC, spawn per run; host services = RPC handlers)
  - wasm (wasmtime; same messages -> wasm exports/imports; capability sandbox
    by default, fuel for timeouts)
  Same plugin logic, different adapter. Backend choice = trust-level choice:
  host refuses a backend below the manifest's required sandbox level.

## 4. Isolation is not sandboxing (Windows)

- Subprocess + Job Object (KILL_ON_CLOSE, CPU/mem limits): lifecycle only.
  Kill, timeout, resource caps. Does NOT restrict filesystem or network:
  child runs with the user's token and can read/write any accessible path
  and open sockets. Must never be presented as a security sandbox.
- Actual sandboxing options:
  - AppContainers: declarative file/network capabilities, directory-scoped
    access, can wrap a subprocess plugin. Moderate Win32 plumbing.
  - Restricted/low-integrity tokens + ACLs: cheaper, partial.
  - WASM: no fs/net unless host imports grant them. Strongest by construction.
- POC (subprocess) therefore runs the plugin as trusted-equivalent code.
  Its purpose is feasibility of the loop seam, not sandboxing. Untrusted
  plugins require the AppContainer or WASM backend before any real use.

## 5. Smallest end-to-end POC: external minimal loop, subprocess backend

Host changes (~300-500 lines, ReAct untouched, default unchanged):
1. Serialize/Deserialize on CompletionRequest, CompletionResponse, ToolCall.
2. LoopKind::Plugin{id} + loader; PluginLoop implements AgentLoop in-crate
   (can call pub(crate) Runtime services directly).
3. PluginLoop::run spawns the plugin, pumps JSON-RPC: implements host
   services by calling Runtime methods; enforces budgets/cancel on every
   RPC; kills plugin on cancel/budget; translates plugin death -> incomplete.
4. CLI/config: --loop plugin:<id> selects it; --loop react stays default.

Plugin (~150 lines, e.g. Python): reads contract from init; loops:
resp = host.llm.complete(messages); tool_calls -> host.tools.execute each;
no tool_calls -> host.finish.try_complete; on complete, return done.
It cannot forge a Receipt and cannot bypass budgets: every host service
call is counted/journaled by the host.

## 6. Feasibility and measurable overhead

- Feasible with zero new native dependencies (subprocess POC).
- Correctness gate: MockProvider golden trace, same script through React
  and plugin loop -> identical journal event sequence.
- Overhead to measure, not guess: spawn cost (cold ms), per-RPC latency
  p50/p95, end-to-end wall on the 5 comparison tasks vs React (expect
  <1-2%: LLM latency dominates; RPC is local pipes).
- Risks: bidirectional deadlock (avoided by strict alternation: plugin
  calls host only while host pumps), cancellation propagation (kill),
  message size caps (tool outputs already capped), protocol version skew
  (handshake, refuse mismatch), streaming providers (deferred).

## 7. Deferred (explicitly not this POC)

WASM backend, AppContainer sandboxing, dynamic tools/hooks/providers
(after the loop seam proves out), streaming, plugin marketplace/versioning,
any migration of ReAct. Next step if approved: implement step 5 items 1-4
plus the Python loop, then run the overhead measurements above.

## Implementation results (2026-11-06, POC built)

Status: IMPLEMENTED as POC. ReAct remains the default (`--loop react` unchanged);
frozen binaries untouched (sha256 re-verified: v1 `0010c0b7...`, v2 `8c873fd8...`).

### Host changes (`src/plugin.rs`, ~600 lines; `src/types.rs`, `src/loops.rs`, `src/runtime.rs`, `src/main.rs`)

- `ToolCall`/`CompletionRequest`/`CompletionResponse` now `Serialize/Deserialize`.
- `LoopKind::Plugin(String)`; `create_loop_with(kind, plugin_dir)`; CLI `--loop plugin:<id> --plugin-dir <dir>` (env fallback `VB_PLUGIN_DIR`/`VB_PLUGIN_PATH`).
- `PluginLoop` spawns the plugin (sanitized env: host env minus secret-looking keys), sends `init`, pumps NDJSON requests on a reader thread (50 ms poll for cancellation/wall budget).
- Host services: `llm.complete`, `tools.schemas`, `tools.execute`, `session.messages.get/append/set`, `budget.status`, `cancel.status`, `finish.try_complete`, `finish.final_verify`, `loop.done`. Unknown methods -> error + `plugin_unknown_method` journal event.
- Receipts: only via host `try_complete`/`final_verify_and_finish`; forged plugin fields ignored (tested). Plugin death/protocol error/cancel -> `incomplete_receipt` with journaled cause. Budgets checked before `llm.complete`/`tools.execute` even if the plugin ignores `budget.status` (tested: steps_used <= max).
- Manifest validation: id match, `protocol_version == "1"`, `backend == "subprocess"` only, `loop` role required, non-empty entry command.
- Journal events: `plugin_spawned` (spawn_ms), `plugin_rpc_stats` (counts by method, total/max ms), `plugin_end` (reason, exit code, stderr tail).

### Proof plugins (`plugins/`)

- `poc-react-loop`: ReAct-like interleaving. Golden test: same MockProvider script through built-in ReAct and the external loop produce identical MODEL/TOOL/VERIFIER/CHECKPOINT journal sequences, both COMPLETE.
- `poc-batch-loop`: verify-first + batched tools + host-driven completion. Test proves its first TOOL event precedes its first MODEL event (observes baseline before any model call) and still COMPLETEs.

### Tests (`tests/plugin_loop.rs`, 10 tests; full suite 60/60 green)

Manifest rejections (4), malformed JSON, unknown method, plugin crash (reaped, bounded), cancellation kills hung plugin promptly, forged-completion refusal, step-budget enforcement, RPC stats present, ReAct equivalence, batch-loop ordering.

### Measured overhead

- Spawn: 30 ms. 34 RPCs: 43 ms total host-side handling (max 43 ms was a `try_complete` running `cargo test`, i.e. service time, not transport). Transport per RPC is sub-ms to a few ms.
- End-to-end on the sub-second mock demo: React 0.585 s vs plugin loop 0.948 s. The ~0.36 s delta is fixed cost dominated by Python interpreter startup, not RPC. Against real LLM latency (seconds per call) this is <1%.

### Protocol lesson learned during implementation

The plugin's `init` reply is a *response* to the host's init request, not a new request. The host must not ack it; an ack desynchronizes the plugin's request/response stream by one line (observed: plugin never saw `exhausted`, looped until killed). Fixed by removing the ack.

### Limitations revealed (not fixed; out of POC scope)

1. **Trusted-only.** Subprocess + kill is lifecycle isolation, not sandboxing: the plugin runs with the user's full privileges (filesystem/network unrestricted). Untrusted plugins require the AppContainer or WASM backend.
2. **Windows `CREATE_NO_WINDOW` deliberately not set for plugins** (kept for tool subprocesses): the WindowsApps `python3` execution-alias stub misbehaves with piped stdio + that flag on this machine. Windows console-window behavior for plugin processes is therefore untested here.
3. **Journal clobbering on checkpoint restart — FIXED 2026-11-06.** `journal.jsonl` lives inside the worktree; `git snapshot` (`add -A`) captures it and `git restore` (`read-tree --reset -u`) overwrites it with the snapshot-time (near-empty) version. After a restart, the journal file loses all pre-restart events (seq jumps). Any loop can trigger this; it hampered POC debugging and affects benchmark journal completeness. Fix: snapshot_excluding keeps journal.jsonl out of snapshot trees (all runtime snapshots route through Runtime::snapshot_tree), so restore never touches the live journal. Regression test: git::tests::snapshot_excluding_journal_survives_restore. Plain snapshot (model-visible git_snapshot tool) unchanged.
4. **Unary provider calls only** — no streaming; no plugin `journal.append` (host journals every service call itself).
5. **No per-RPC timeout** beyond wall budget + cancellation poll; a host service call that hangs (provider/tool have their own timeouts) blocks the pump until wall budget.
6. **Manifest entry resolution is PATH-based** (`python3` etc.); on Windows this resolves via the App Execution Alias shim. Pinning absolute interpreter paths is the plugin author's responsibility.

---

## Phase 2 completion (2026-11-06, same session)

Phase 1's stubs became production-ready:

- **Subprocess host hardened** (`src/plugin.rs`, `tests/plugin_loop.rs` 10/10):
  cancelled/hung plugin killed promptly; malformed-JSON replies rejected with
  `protocol_error` (no panic); unknown methods answered `unknown_method`;
  forged `COMPLETE` receipts refused (host `try_complete` decides); budget
  checked before every model/tool RPC (`steps_used <= max_steps` enforced);
  `plugin_rpc_stats` journaled (counts + total/max ms).
- **Two distinct example plugins**: `poc-react-loop` (ReAct-like interleaving —
  golden-equivalence test: identical MODEL/TOOL/VERIFIER/CHECKPOINT journal
  sequences vs built-in ReAct, both `COMPLETE`) and `poc-batch-loop`
  (verify-first + batched tools + host-driven `try_complete` — ordering test
  proves its first TOOL precedes its first MODEL).
- **Measured overhead**: spawn 30 ms; 34 RPCs 43 ms host-side (max was
  `try_complete` → `cargo test` service time); end-to-end 0.948 s vs 0.585 s
  React on the sub-second mock demo — ~0.36 s fixed = Python interpreter
  startup, not RPC. <1% vs real LLM latency.
- **Protocol lesson**: the plugin's `init` reply is a *response*, not a
  request. An ack desynchronizes the stream by one line. The host never acks.
- **Limitations**: trusted-only (subprocess ≠ sandbox); Windows
  `CREATE_NO_WINDOW` deliberately unset for plugins (WindowsApps `python3`
  alias stub misbehaved with piped stdio); pre-existing journal clobbering on
  checkpoint restart (journal inside worktree gets captured/restored by git
  snapshot ops — affects all loops, not plugin-caused); unary provider only.

## Phase 3: `tool` role + public contract + clean-room validation

- **Tool role implemented**: manifest `tools: [{name, description, parameters}]`;
  name validation (`[a-z][a-z0-9_]*`, unique, never shadows built-ins);
  one long-lived subprocess per plugin (`PluginToolHost`, unary `execute`);
  schemas merged into model-facing tool list (`Runtime::all_tool_schemas`);
  registration failures refuse startup (`plugin_load_error` → `INCOMPLETE`,
  CLI exit 2); shutdown journals `plugin_rpc_stats`/`plugin_end`.
  Example: `plugins/poc-tool-wordcount/`. Tests: 3 runtime unit tests +
  3 binary-level tests (`tests/plugin_tool.rs`); full suite 67/67 green.
- **Public contract**: `docs/plugin-protocol.md` (the protocol is the source
  of truth; no SDK yet), workshop dev aids `docs/workshop/mock_host.py` /
  `mock_tool_host.py`, and a `vb-agent-plugin-workshop` skill (staged for
  approval).
- **Plugin identity**: `plugin_spawned` now carries `plugin_version`,
  `manifest_sha256`, and per-file `code_sha256` for entry files inside the
  plugin dir (self-contained SHA-256, known-vector tested). Informational —
  pinning/enforcement is future work.
- **Clean-room validation passed**: an agent built a third loop plugin
  (read-first: reads `src/lib.rs` via `tools.execute` before its first model
  call) using **only** the protocol doc + examples + mock host. Mock host
  PASS on first attempt; real host behaved identically to `--loop react`;
  identity hashes journaled. Friction found: (a) mock host does not assert
  strategy ordering (documented limitation), (b) first draft dropped the
  `messages` returned by `session.messages.append` — now a bolded protocol
  rule ("always adopt the returned messages").
