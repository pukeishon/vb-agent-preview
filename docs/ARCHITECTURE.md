# Architecture map

VB-Agent is a host runtime plus selectable components. The runtime, not the model, owns budgets,
tool policy, journaling, verification, cancellation and the completion seal. Components plug into
documented seams and cannot bypass those guarantees.

## Execution shape

1. Prepare the worktree, scope, plan and baseline; write the pinned prefix.
2. A loop drives the run through host services (`llm.complete`, `tools.execute`,
   `session.messages.*`, `budget.status`, `finish.*`).
3. The host dispatches tools in issued order under policy and budget, tracking review debt and
   pending reads/diffs.
4. The verifier captures the baseline, re-runs the plan on the candidate, and distinguishes
   regression, failure and non-discriminating evidence.
5. Only the host can seal `COMPLETE`; the run writes an append-only journal and a JSON receipt.

## Seams

- **Loops**: `react` (default), `focus` (provisional coding loop), `single`, `plugin:<id>`.
- **Compactors**: `truncate`, `trace-fold`, `progressive-summary`, `plugin:<id>`.
- **Tools**: built-in tools plus `tool`-role plugins.
- **Providers**: provider profiles or explicit `--provider`/`--model`.
- **Web roles**: `web_search`, `web_extract`, `web_browser`.
- **Policy**: approval mode, policy presets, strategy policy, scope paths.

## Component boundaries

- **Host runtime** (`src/runtime.rs`) owns authority: request admission, tool dispatch, policy and
  scope, budgets, review debt, pending reads/diffs, verification, completion, cancellation,
  checkpoint recovery, journal and receipt.
- **Loops** (`src/loops.rs`, `src/loops/`) only drive the runtime through host services. They
  cannot declare completion.
- **Providers** (`src/provider.rs`) own transport and wire format. Route capacity is a provider
  property consumed by the context envelope.
- **Tools** (`src/tools.rs` plus `tool`-role plugins) execute only issued calls, in order, under
  the host's policy and budget.
- **Compactors** (`src/compactor.rs`, `src/trace_fold.rs`) propose whole-unit projections.
  The runtime applies them and verifies the evidence.
- **Session, journal, replay** (`src/session.rs`, `src/journal.rs`, `src/replay.rs`) make state
  durable and inspectable.
- **Plugins** (`src/plugin.rs`) are subprocesses in six implemented roles; the host owns the
  protocol, identity hashing and lifecycle.

## Runtime lifecycle

This is a summary; `docs/run-cli.md` and `docs/REVIEW-CONTRACT.md` are authoritative.

1. **Startup.** Parse CLI, resolve config (CLI > environment > config > default), merge the
   selected profile, resolve the provider and route capacity, bind the compactor (identity and
   target are run-frozen), discover and validate plugins, validate the worktree and scope, load or
   create the session, resolve the plan/task contract, and capture the baseline.
2. **Run.** Write the pinned prefix and host instructions. The loop requests a generation; the
   host admits the final request against the context envelope, dispatches issued tool calls in
   order under policy and budget, journals every step, and tracks review debt and pending
   obligations. Repeated failure can trigger a bounded checkpoint restart.
3. **Finish.** Enter the final-verification reserve. The loop asks to complete; the host checks
   mutations and review debt, runs the verifier on the exact candidate, distinguishes regression,
   failure and non-discriminating evidence, and seals only when the evidence holds.
4. **Commit.** Write the receipt and commit the session. A verdict is never inferred from a model
   claim.
5. **Resume.** F5 requires the exact dispatched parent prefix; the first dispatch after resume may
   legitimately defer with `awaiting_resume_parent`. The durable active user turn is restored by
   the host, not re-derived from the replaceable tail.
6. **Cancel.** A cancellation token is checked at dispatch boundaries; a hard stop ends the run
   with an honest terminal state, and journal durability is preserved.

## Documents

- `v2-architecture-decision.md` - the v2 architecture decision.
- `ADR-0001-single-reconciliation-transition.md` - the reconciliation transition.
- `docs/REVIEW-CONTRACT.md` - what the host owns: review, verification, seal.
- `docs/COMPACTION.md` - compaction architecture, invariants and known blockers.
- `docs/extending.md` - how to compose and build components.
- `docs/plugin-protocol.md` - the complete plugin contract.
- `docs/configuration.md` - configuration keys and precedence.
- `docs/loop-evaluation-contract.md` - how loops are compared as evidence.
- `CONFORMANCE.md`, `CORRECTNESS.md`, `BASELINE.md` - conformance, correctness and baseline records.
