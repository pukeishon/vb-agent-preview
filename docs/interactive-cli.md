# Conversational CLI

Start `vb-agent chat --worktree <Git-worktree-root>`. Omitting `--worktree`
uses the current directory, which must itself be a committed Git worktree root.
This is a scrollback-oriented REPL, not an alternate-screen TUI.

Use the same `--config`, `--profile`, `--provider`, `--model`, `--approval-mode`,
`--loop`, `--compactor`, tool-plugin, capability-policy, strategy-policy, scope,
and per-request budget options as `ask`. `chat --help` describes the keys.
The existing approval default is still `ask`; `full` is not silently selected.
Each prompt is a General request, not a verified Execute task. Use `run` when
an explicitly authorized verification plan and a coding receipt are needed.

Examples:

- `vb-agent chat --worktree C:/src/project --config agent.yaml --profile coding`
- `vb-agent chat --worktree C:/src/project --resume <session-id>`
- `vb-agent chat --worktree C:/src/project --provider mock` (offline,
  deliberately non-mutating demonstration replies)

## Input

Enter submits. Ctrl-J, Ctrl-S, or Alt-Enter inserts a literal newline into the
editable buffer. Up/Down browse history; Ctrl-R searches it. Tab completes the
small slash-command set, currently known model selections, and session IDs
from the selected session directory. History is bounded to 1,000 entries and
is in-memory only; the existing durable session remains the conversation's
persistent source of truth, not a second history/transcript file.

On Unix terminals, Rustyline enables bracketed paste: a pasted multiline block
is inserted without submitting its individual lines. On native Windows consoles,
use Ctrl-V to insert the clipboard as one editable block. The pinned Rustyline
Windows backend uses console input records, not an ANSI bracketed-paste parser;
we do not enable unsupported VT-input escape sequences there. Terminal-level
paste shortcuts that synthesize Enter keys are not equivalent to atomic
clipboard insertion. Windows Terminal/cmd/PowerShell consoles are the intended
Windows host; Mintty and PowerShell ISE are not supported by the editor.

CRLF and standalone CR are normalized to LF on submission. Unicode text remains
Unicode. `//` at the start sends a literal leading `/` instead of interpreting
a slash command. Provider-supplied terminal control characters are stripped
from displayed output; the authoritative runtime/session content is unchanged.

## Commands

- `/help`: show commands and keys.
- `/model`: show the last resolved model and the next-turn override.
- `/model <id>`: select a model for the next turn without changing provider,
  credentials, profile, or wire API. Existing provider/model validation applies
  before dispatch. This does not perform a paid model-probing request.
- `/model default`: restore the startup CLI/config/environment selection.
  The one-shot CLI's environment exports are restored after each interactive
  turn so a previous model selection cannot accidentally become the default.
- `/sessions`: list conversation-session headers for this worktree. This is
  discovery, not a claim that every listed session is unlocked or uncorrupted.
- `/resume <id>`: validate and select a session using `SessionStore` and its
  normal workspace/lock/integrity checks. No recovery writes occur merely from
  listing/selecting; the runtime owns recovery at execution admission.
- `/retry`: explicitly continue an unfinished request, with its original goal,
  using the existing `ContinueActiveRequest` protocol.
- `/status`: show session/model, last dispatched context estimate, token totals,
  last completion's cache telemetry, compaction-stage events, and outcome flags.
- `/new` or `/clear`: detach and start a new conversation on the next prompt.
  Old sessions are not deleted; this is not a terminal-screen erase operation.
- `/exit`: exit. Ctrl-D on an empty input also exits.

`--resume`/`--session`, `--continue`, and `--session-dir` retain their existing
meaning. `--continue` is cwd-scoped. A new session is allocated lazily on the
first prompt. Each turn reopens the same authoritative session and constructs a
fresh normal runtime/run journal inside this process, using the existing replay,
provenance, compaction, and cache-epoch machinery. There is no replacement loop
or session format. Session locks are held during turns, not throughout idle
editing; admission revalidates before every run.

## Cancellation and unfinished requests

While a run is active, the first Ctrl-C cancels its existing `CancellationToken`.
The runtime performs its ordinary shutdown/reconciliation and retains the session.
At the prompt, the first Ctrl-C discards the editable input and retains the
session. A second Ctrl-C exits; a nonempty submitted input resets the latch.
A second signal during execution is the same emergency exit-code-130 escape
hatch as the existing headless supervisor; it is not a claim of clean settlement.

The runtime intentionally refuses a different new request after nonterminal
history. The CLI does not manufacture an assistant answer or weaken that guard
just to make interruption look seamless. Use `/retry` to finish the original
request or `/new` for a separate conversation. After a successful retry, normal
follow-up prompts work again. Existing recovery and settlement refusals remain
in force, including after an emergency exit.

## Output and observability

On API-key Chat routes, `chat` opts into the existing SSE transport. Text deltas
are provisional, labeled `VB [streaming]>`, and sent to a renderer thread without
terminal I/O in the provider callback. Reasoning fragments and raw tool-argument
fragments are not streamed. The complete response remains the only authority;
an errored partial stream is marked provisional, not accepted/delivered. Known
configured credentials split across chunks are withheld in presentation.

API-key Responses and SIWC Responses currently retain the existing buffered
presentation path, explicitly labeled at run start. In particular, SIWC's
transport consumes SSE but its existing provider API does not expose incremental
content deltas. This CLI does not fake streaming by retyping a complete response
and does not change those wire adapters. A nonstreaming provider is displayed
once on completion.

Tool activity uses compact start/result lines: tool name, a bounded allowlist of
key arguments (paths, queries, URLs, command argv), and result status/policy.
It never dumps tool output, file bodies, reasoning, or arbitrary plugin JSON.
No spinner, syntax-highlighted Markdown renderer, or second cursor manager is
needed. The line editor is inactive while the runtime and approvals are running.

`/status` deliberately distinguishes:

- A rough last-dispatch message-token estimate versus the configured context
  management budget, not the model's advertised context window. It excludes tool
  schemas, matching the runtime's existing message-estimate accounting.
- Recorded token totals for this CLI attachment, not historical lifetime spend.
  Resume/new reset these counters rather than inventing unavailable history.
- Unknown cache counters versus measured zero. Cache information is the last
  recorded completion's telemetry, not an inference from logical prefix reuse.
- Compaction event/stage counts (including prepared projections), not a claim
  that every preparation committed a durable summary.
- Answered/delivered/cancelled, journal durability, and cleanup uncertainty.
  A displayed answer is not a certification of coding-task success.

## Programmatic compatibility

`chat` is explicit and additive. No-argument invocation and the existing `ask`,
`run`, manifest, plan/task, demo, plugin-loop, `--json`, `--headless`, and
`--prompt-stdin` dispatch paths keep their previous defaults and output schemas.
`chat` requires terminal stdin/stdout and refuses programmatic/prompt-building
flags; use the existing one-shot commands for redirected I/O.

Core tests do not need a PTY. `tests/interactive_runtime.rs` exercises real
runtime/session streaming notifications, tool activity, cancellation, explicit
continuation, follow-ups, and receiver disconnection with deterministic providers.
The binary's unit tests cover parsing, completion, rendering, status, environment
restoration, session selection and actual multi-turn CLI-to-runtime wiring.
