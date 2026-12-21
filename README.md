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

## Agent Loop Experiments

The agent loop is a seam, not the agent. A loop is a decision policy; the host runtime still
owns budgets, tool admission, review, verification, durable journaling and the completion
seal. Swapping the loop changes *how* the agent decides, not the security policy or the
evidence required to finish. That is the property these experiments test.

**Loop lineup.** "Available" means selectable in this preview snapshot. "Opt-in" and
"Experimental" are development-line loops documented for context; they are not part of the
stable surface.

| Loop | Status | Decision policy |
|---|---|---|
| `react` | Available | Flat complete -> dispatch tools -> repeat. Default in this preview. |
| `focus` | Available, provisional | ReAct-shaped and review-aware: at most one targeted hint per batch, trailing calls cut after a failed edit, no extra plan phase or reviewer. |
| `single` | Available | Strategy-policy v1 root for strict single-shot profiles. |
| `plugin:<id>` | Available | External loop over the plugin protocol, under the same host invariants. |
| `flow` | Opt-in | Serial, effect-aware strategy: keeps independent observations after a failure, defers later dependent effects, and trusts only the host's settlement. |
| `worker` | Experimental | Advisory edit-cycle tracking (read streak, reproduce, patch, verify). Advice can never block a tool call or a finish proposal. |
| `focus-reviewer`, `focus-reviewer-relaxed` | Experimental | Explicit review state machine: contract -> impact map -> hypotheses -> investigate -> adjudicate -> submit verdict. Strict enforces the phase order; relaxed proposes finish on a visible verdict fence. No phase grants tool authority. |

### Latest tournament: 3 tasks x 3 arms

Same binary, model, compactor, context budget and step/wall/tool/output limits in every
arm; fresh clone per run; each re-run arm with its own Cargo target directory. Arms:
**A** `flow` (control), **B** `flow` plus an instruction-matched static line (control for
"more guidance"), **W** `worker` (treatment). Every task was baseline-red before the arms;
target tests were checked independently after each run.

| Metric (n=3 tasks/arm) | A `flow` | B `flow`+static | W `worker` |
|---|---|---|---|
| Sealed `COMPLETE` | 3/3 | 3/3 | 2/3* |
| Target tests correct post-run | 3/3 tasks (5/5 tests) | 3/3 tasks (5/5 tests) | 3/3 tasks (5/5 tests) |
| Steps, mean | 17.0 | 25.3 | 29.7 |
| Wall seconds, mean | 184.4 | 163.2 | 272.8 |
| Output tokens, mean | 4,551 | 6,104 | 7,807 |
| Input tokens, mean | 430,449 | 614,948 | 843,420 |
| Cached input tokens, mean | 357,973 | 566,528 | 771,584 |
| Tool calls, total across tasks | 78 | 104 | 114 |
| Context truncations, total across tasks | 11 | 19 | 26 |

\* The missing worker seal is one environment-invalid run: the verifier's test step was
refused by a storage guard, not by the loop; its patch still passed the target tests.

Because that run is not a loop measurement, the matched two-task subset below excludes
ripgrep-2209 from **all three** arms (clap-5527 + fd-590), so every arm sees the same tasks:

| Metric (n=2 tasks/arm) | A `flow` | B `flow`+static | W `worker` |
|---|---|---|---|
| Sealed `COMPLETE` | 2/2 | 2/2 | 2/2 |
| Target tests correct post-run | 2/2 tasks | 2/2 tasks | 2/2 tasks |
| Steps, mean | 17.5 | 17.5 | 23.5 |
| Wall seconds, mean | 191.5 | 116.0 | 208.6 |
| Output tokens, mean | 4,640 | 3,069 | 6,253 |
| Input tokens, mean | 481,841 | 290,877 | 604,615 |
| Cached input tokens, mean | 408,256 | 264,704 | 538,304 |
| Tool calls, total across tasks | 55 | 60 | 69 |
| Context truncations, total across tasks | 10 | 0 | 14 |

**Two kinds of comparison.** The A/B/W matrix is a *mechanism-isolation* experiment, not a
race between three independent algorithms: A and B are the same Flow algorithm with and
without one static instruction, and W swaps the decision mechanism for Worker's advisory
edit cycle. Its purpose is attribution - does extra guidance explain a difference, or does
the mechanism? The *direct algorithm comparisons* are the separate experiments where
independently implemented loops meet a common host: ReAct vs Codex-derived, the four-loop
campaign, Flow vs Focus, Flow vs Worker in fix mode, and Flow vs Focus-Reviewer. Those
answer "which algorithm, at what cost?" and carry the n=1 limitation most heavily.

What the matrix supports, and what it does not:

- Correctness saturated: every isolated run produced a patch that passes the target tests.
- The instruction-matched static line changed nothing measurable: A and B patches were
  byte-identical on all three tasks.
- `worker` produced the most economical patches (exact gold on one task, gold on the other
  two) but used more steps, tool calls and context.
- Sealed rates and means differ by single runs. **No loop is shown superior.** Four
  first-pass arms were invalidated by a host baseline-capture anomaly and re-run; see
  [LOOP-REPORT.md](LOOP-REPORT.md#6-invalidated-runs).

### Earlier loop evidence

These are the comparisons that established the seam as worth keeping. They are matched
on task, host, model and budgets where noted; they are exploratory, not powered studies.

| Experiment | Setup | Result |
|---|---|---|
| Matched pair, 2026-11-11 | ripgrep-2209, DeepSeek V4.1 Flash, same host/tools/verifier/budgets | ReAct 50 steps / 68 tool calls / 702.9 s / 2.10 M prompt, `INCOMPLETE`; Codex-derived 24 / 34 / 410.8 s / 0.88 M, `COMPLETE`. Both patches correct. |
| Five-arm screen, 2026-12-15 | clap-5520, Savant, 5 loops x 2 reps | 10/10 completed and fixed; 11-44 steps, 102-305 s. ReAct had the widest spread; Focus and Codex-derived were within noise. |
| Four-loop campaign, 2026-12-15 | 4 loops x 2 models on clap-5520 and ripgrep-2209, 1 rep/cell | 12/12 correct. Ranking was not stable across tasks; changing model moved steps 1.4-1.9x and prompt tokens up to 4.1x, more than changing loop. |
| Injection-only loops | Five prompt-injection variants (reminder, plan-execute-verify, stateful, LivePlan-lite, PAUSE-lite) | None moved never-edit stagnation. "Injection loops do not create commitment." |

What this supports: the same runtime, tools, verifier, journal and seal run unchanged
across native loops and an external plugin loop; loop choice measurably changes steps,
tokens and wall time; and structural mechanisms (ordered dispatch, forced review
evidence, fail-stop) changed outcomes where prompt-only guidance did not. What it does
not support: a general loop ranking, or that more structure improves the seal rate.

Full methodology, per-task rows, controls, invalidated runs and limitations:
[LOOP-REPORT.md](LOOP-REPORT.md).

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
`--resume <id>`, `--continue`, `--no-session`, `--json`. The development line adds the
opt-in `flow` strategy and the experimental `worker` and `focus-reviewer` loops (see
[Agent Loop Experiments](#agent-loop-experiments)).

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
root), and `plugin:<id>`. The development line adds `flow` (serial, effect-aware strategy),
`worker` (advisory edit-cycle tracking) and `focus-reviewer` (explicit review state machine);
all three stay opt-in or experimental and run under the same host invariants. Compactors
coexist because they trade exactness against compression:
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
