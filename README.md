# VB-Agent

**Verifiable Backtrack v2** - a coding agent written in Rust whose host runtime, not the model, owns
completion, verification and review. Selectable agent loops, external plugins, durable sessions and a
sealed execution receipt.

> Status: pre-release (`0.2.0`). The engine is functional and heavily tested; the interactive
> experience and packaging are still being built. See [Status](#status).

## Contextmax Benchmark: 4M vs. 512k Native Context on SubQ Savant

SubQ Savant declares a native 4,194,304-token context window. VB-Agent uses that window directly -
the whole repository, session and tool output stay in real context, with no retrieval index, chunk
search or short-context RAG layered on top. As the prompt approaches the window, the host compacts
with a committed progressive summary (`vbag-summary-v2`) instead of dropping or silently truncating
context.

Both arms audited the same 104-file, ~22.3M-token Rust/Python corpus (polars + datafusion) with the
same goal and a final retention check that forbids re-reading. Arm 1 ran with automatic 4M sizing
(compaction trigger 2.5M); Arm 2 with a 512k budget (trigger 350k).

| Metric | Arm 1 (4M / trigger 2.5M) | Arm 2 (512k / trigger 350k) |
|---|---|---|
| Rounds (model requests) | 154 | 574 |
| Prompt tokens (sum) | 202,090,872 | 168,780,260 |
| Cache-read fraction | 98.0% | 93.1% |
| Max prompt (exact) | 2,520,850 | 459,778 |
| Committed compactions | 1 | 37 |
| Wall time (receipt sum) | 3,128 s | 4,323 s |
| Files fully read | 104/104 | 104/104 |
| Retention, file:line facts (final) | 4/4 | 2/4 |
| Fabricated recalls | 0 | 0 |

![Prompt-token trajectory with compaction boundaries](contextmax/arm1_vs_arm2_compaction.png)

![Committed compaction and honest-miss evidence](contextmax/evidence_snippet.png)

Full records, sanitized session evidence and reproduction scripts: [contextmax/RUN-NOTE.md](contextmax/RUN-NOTE.md).

## Why it is different

Most coding agents let the model decide when it is done. VB-Agent separates the two:

- **The host owns the seal.** A run can only report `COMPLETE` when the host has verified the exact
  candidate artifact it reviewed, bound to a verification-plan hash, with no outstanding review debt.
- **Verification is evidence, not a claim.** The verifier captures a baseline, re-runs the plan on the
  candidate, and distinguishes regression, failure, and "tests pass but cannot discriminate".
- **Everything is durable.** Each run writes an append-only journal and a JSON receipt; sessions can be
  resumed, continued, or inspected.
- **Loops are interchangeable.** The agent loop is a seam: built-in strategies or an external plugin
  speak the same protocol, and the runtime invariants apply to all of them.
- **Tools are plugins too.** Loop, tool, compactor, web-search, web-extract and web-browser roles are
  all pluggable.

## Requirements

- Rust 1.96.1 (pinned in `rust-toolchain.toml`)
- Windows, Linux or macOS (Windows is the primary development host)

## Install

```sh
git clone https://github.com/pukeishon/vb-agent.git vb-agent
cd vb-agent
cargo install --path .
```

Prebuilt binaries are not published yet - build from source for now.

## Quickstart

Run a task in a worktree, with a real verification command:

```sh
vb-agent run --worktree . \
  --goal "Fix the failing test in src/parser.rs" \
  --approval-mode smart \
  --verify -- cargo test
```

Ask a question that does not need a sealed task receipt:

```sh
vb-agent ask --worktree . "Where is the retry policy configured?"
```

Machine-readable output (one JSON document on stdout):

```sh
vb-agent run --worktree . --goal "..." --headless --approval-mode full --verify -- cargo test
```

## Commands

| Command | Purpose |
|---|---|
| `run` | Execute a task in a worktree; produces the sealed receipt |
| `ask` | General (non-coding) turn; answers, never certifies task success |
| `chat` | Interactive conversational CLI over durable General sessions |
| `doctor` | Read-only environment and configuration diagnostics |
| `show` | Inspect a run: receipt summary, journal statistics |
| `plan draft / show / approve / withdraw / request-changes` | Durable planning lifecycle |
| `task init / create / link / start / resume / show / ready / cancel / reconcile` | Task manager with dependencies and goal mode |
| `memory enroll / inspect / search / open / correct / confirm / supersede / archive` | Provenance-tracked memory store |
| `plugin check <id>` | Validate an installed plugin against the protocol |
| `auth siwc sign-in / status / sign-out` | Sign in with ChatGPT (Codex subscription route) |
| `--list-models` | List model slugs for the current provider |
| `demo` | Self-contained demonstration |

Global options worth knowing: `--config <file>`, `--profile <name>`, `--loop <react|focus|single|plugin:<id>>`,
`--compactor <truncate|trace-fold|progressive-summary|plugin:<id>>`, `--session-dir <dir>`,
`--resume <id>`, `--continue`, `--no-session`, `--json`.

## Configuration

Configuration is YAML with named profiles (`docs/configuration.md` is the reference). Typical knobs:

- provider (`kind`, `base_url`, `model`, `wire`, `api_key_env`)
- `context_budget`, `summary_trigger_tokens`, `compactor`
- `budget` (`max_steps`, `max_wall_seconds`, `max_tool_seconds`, `max_output_tokens`)
- `loop_sel`, `plugin_dir`, `policy`, `scope_paths`

`VB_CONTEXT_BUDGET` overrides the context budget for a single run.

## A modular harness, not a fixed agent

Every layer above the host runtime is selectable, and the same binary is used at three levels.

**1. Use the validated default.** `react` + `truncate` + a provider profile. No plugins needed.

**2. Compose existing components.** Pick a model route, loop, compactor, tool plugins and policy
independently:

```sh
vb-agent run --worktree . --config examples/provider-profiles.yaml --profile subq \
  --loop focus --compactor trace-fold \
  --tool-plugin poc-tool-wordcount --plugin-dir plugins \
  --approval-mode full --goal "..." --verify -- cargo test
```

**3. Build a component.** Implement a documented plugin role against
`docs/plugin-protocol.md`. A plugin is a directory with `plugin.json` and a stdio JSON entry
program; the host owns budgets, policy, journaling, verification and the seal. A plugin can ask
to finish; it can never declare itself finished.

Loops coexist because they are different decision policies over the same runtime: `react`
(default, general), `focus` (review-aware coding loop, provisional), `single` (strategy-policy
root), and `plugin:<id>`. Compactors coexist because they trade exactness against compression:
`truncate` (default), `trace-fold` (deterministic, exact recovery), `progressive-summary`
(model-written summaries), and `plugin:<id>`. Select with `--loop` / `--compactor` /
`--tool-plugin`, or `loop` / `compactor` / `tool_plugins` in config; CLI beats config. Compactor
identity and target are run-frozen, so a choice cannot change mid-run.

The extension guide with full examples, contracts and a minimal plugin is
`docs/plugin-development-playbook.md`. Six plugin roles are implemented (`loop`, `tool`, `compactor`,
`web_search`, `web_extract`, `web_browser`); `hook` and `provider` are reserved and not
implemented. The plugin protocol is explicitly experimental; the default configuration and the
host invariants are the stable surface. Plugins are trusted code, not sandboxed.

## Long-context work with SubQ Savant

SubQ Savant (`subq-savant-1.4`) is the long-context route this harness targets, reached
through the SubQ Chat API at `https://api.subq.ai/v1`.

**Automatic context sizing (implemented).** On exactly that route - API-key Chat with the exact
model name - the host declares a 4,194,304-token window. Leave `VB_CONTEXT_BUDGET` unset and the
history target is derived from the window: the window minus the run's output reserve minus 2%
safety (rounded down, at least 1,024 tokens). The output allowance (`--max-output-tokens`,
including reasoning) shares the same window, so input and output are admitted together. An
explicit smaller `context_budget` or `VB_CONTEXT_BUDGET` is respected as a history policy; an
oversized or zero target is rejected rather than clamped. Every other route keeps the 32,768
default. Each dispatch is checked against the final assembled request (messages, tail
injections, checklist and tool schemas), and the journal records `context_envelope`,
`context_admitted` or `context_refused`.

**Supported capacity is not validated usage.** 4,194,304 tokens is the route's declared window
and what the admission envelope is computed from. It is not a demonstrated working set. The
largest recorded VB-Agent request so far is about 31k tokens; a 128k qualification and larger
multi-million-token experiments are in progress. <!-- QUALIFICATION-PLACEHOLDER -->

**Compaction.** `truncate` (default), `trace-fold` (deterministic, provider-free, source-linked
projection with exact recovery) and `progressive-summary` (Savant-generated summaries of
completed turns, with reasoning fields omitted on this route) are available. Compaction is a
history policy inside the window; it does not widen the window.

## Status

Supported and exercised:

- one-shot `run` / `ask`, headless and JSON output
- durable sessions (`--session-dir`, `--resume`, `--continue`)
- external loop and tool plugins, compaction policies
- approval modes (`ask`, `smart`, `full`)
- the host completion seal and per-run journal/receipt
- the plan, task and memory CLIs (documented in `--help`)

Incomplete or in progress:

- **Memory store is CLI-only**: it is not yet consulted by the agent loop during `run`.
- **Plan and task managers are separate commands**, not yet driven from inside a `run`.
- **Long context is one qualified route**: Savant via API-key Chat at `https://api.subq.ai/v1`
  gets the 4M envelope; every other route keeps the 32,768 default. An old Savant session
  bound to a compactor under the previous default may refuse to resume - pin
  `VB_CONTEXT_BUDGET` to the old value for those.
- **No prebuilt binaries yet**; build from source.

## Documentation

- `docs/run-cli.md` - the run command surface
- `docs/commands.md` - command reference for the plan, task, memory, plugin and auth surfaces (and what is not yet integrated into `run`)
- `docs/configuration.md` - configuration reference
- `docs/REVIEW-CONTRACT.md` - what the host owns: review, verification, seal
- `docs/plugin-protocol.md` and `docs/plugin-development-playbook.md` - plugin contracts
- `docs/loop-evaluation-contract.md` - how loops are compared as evidence
- `CONFORMANCE.md`, `CORRECTNESS.md`, `BASELINE.md` - conformance, correctness and baseline records
- `ADR-0001-single-reconciliation-transition.md` - the reconciliation transition design

## Development

```sh
cargo test --offline
cargo clippy --offline --all-targets
```

On Windows, a few console/PTY tests fail in restricted environments (ConPTY access denials and an
empty-PID terminal test) on the base commit as well; a serial lane (`--test-threads=1`) is less prone
to them.

## License

Apache License 2.0. See [LICENSE](LICENSE).
