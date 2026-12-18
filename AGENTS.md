# AGENTS.md - working in this repository

This is the entry point for coding agents and new contributors. It is not a substitute for the
contracts; it says which document is authoritative for what.

## Read order

1. `README.md` - what the project is and how to run it.
2. `docs/INDEX.md` - the documentation map.
3. `docs/VISION.md` - the problem it solves and the design philosophy.
4. `docs/ARCHITECTURE.md` - component boundaries and runtime lifecycle.
5. `docs/REVIEW-CONTRACT.md` - what the host owns (review, verification, seal).
6. `docs/extending.md` - only if you are composing or building components.
7. `docs/plugin-protocol.md` - only if you are writing a plugin.

## Repository map

| Path | Contents |
|---|---|
| `src/main.rs` | CLI surface and command dispatch |
| `src/runtime.rs` | The host runtime: budgets, dispatch, review debt, verification, seal, journal |
| `src/loops.rs`, `src/loops/` | `AgentLoop` seam and built-in loops (`react`, `focus`, `single`) |
| `src/tools.rs`, `src/terminal.rs`, `src/process.rs` | Built-in tools, PTY/session handling, process lifecycle |
| `src/provider.rs` | Model providers, wire formats, context capacity |
| `src/plugin.rs` | Plugin loader, roles, probes, RPC host |
| `src/compactor.rs`, `src/trace_fold.rs`, `src/compactor_evidence.rs` | Compaction policies, exact projection, evidence verification |
| `src/session.rs`, `src/journal.rs`, `src/replay.rs` | Durable session, journal and replay |
| `src/verifier.rs`, `src/review.rs` | Verification plan and review-debt tracking |
| `src/policy.rs`, `src/strategy.rs`, `src/context.rs` | Tool policy, strategy policy, context envelope |
| `src/memory/`, `src/web/`, `src/memory_cli.rs` | Memory store, web tools, memory CLI |
| `tests/`, `plugins/`, `schemas/`, `docs/`, `examples/` | Integration tests, example plugins, JSON schemas, contracts, profiles |

## Authoritative contracts

| Question | Document |
|---|---|
| What must the host guarantee? | `docs/REVIEW-CONTRACT.md`, `CONFORMANCE.md` |
| What are the correctness invariants? | `CORRECTNESS.md`, `SOL_INVARIANTS_DESIGN_20261108.md` |
| How does compaction work? | `docs/COMPACTION.md` |
| How do I write a plugin? | `docs/plugin-protocol.md`, `docs/plugin-development-playbook.md` |
| How do I select or compose components? | `docs/extending.md`, `docs/configuration.md` |
| How is a loop evaluated? | `docs/loop-evaluation-contract.md` |
| What does the CLI accept? | `docs/run-cli.md`, `docs/commands.md`, `docs/interactive-cli.md` |
| Why was the architecture chosen? | `v2-architecture-decision.md`, `ADR-0001-single-reconciliation-transition.md` |
| What is the baseline? | `BASELINE.md`, `CONFORMANCE.md` |

## Status vocabulary

Use these labels exactly; do not upgrade a claim without evidence.

- **Implemented** - the code path exists and is exercised by tests.
- **Validated** - a real run or a qualified lane produced evidence; name the evidence.
- **Experimental** - implemented but explicitly not frozen (`plugin` protocol, web roles,
  `focus`, `trace-fold`, `progressive-summary`).
- **Proposed** - a design record, not implemented.
- **Reserved** - a name the host refuses (`hook`, `provider` plugin roles).
- **Not provided** - SDK, registry, updater, sandbox, non-subprocess plugin backend.

"Supported capacity" (for example the Savant 4,194,304-token route window) is not "validated
usage". Keep them separate.

## Validate your change

```sh
cargo test --offline
cargo clippy --offline --all-targets
cargo fmt --all -- --check          # advisory while the baseline is unformatted
vb-agent doctor
vb-agent plugin check <id> --plugin-dir plugins --role <role>
```

On Windows, some console/PTY tests fail in restricted environments on the base commit too
(ConPTY access denials, one empty-PID test); a serial lane (`--test-threads=1`) is less prone to
them. Do not "fix" a pre-existing failure by weakening the test.

## Rules

- **The host owns the seal.** Never add a path that lets a loop, plugin or model declare
  completion. A plugin may ask to finish; the host decides.
- **Do not weaken tests or invariants** to make a change pass. Preserve genuine negatives.
- **Fail closed** on ambiguity: unknown roles, versions, backends and malformed evidence are
  refused, not guessed.
- **Plugin stdout is protocol-only.** Diagnostics go to stderr.
- **Never commit secrets or local absolute paths.** `api_key_env` names a variable; it never
  contains a value.
- **Update the authoritative document**, not a duplicate. Historical records are preserved, not
  rewritten.
- **Keep claims honest.** If a field is unavailable (cost, cache writes), report it as unavailable.
- **One writer per worktree.** Do not fight another process for a shared Cargo target.

## Where to record decisions

- Architecture or invariant changes: a new ADR or a section in `docs/ARCHITECTURE.md`, reviewed
  against `docs/REVIEW-CONTRACT.md`.
- Contract changes: the owning document plus tests.
- Experimental results: a dated record with the exact command, artifact paths and limitations.

If code and documentation disagree, the code and its tests are the truth - then fix the
documentation in the same change.
