# Running a task with `vb-agent`

```text
vb-agent run --worktree /path/to/repo --goal "Fix the failing add test" --scope src --provider openai --verify -- cargo test --offline -- add_works
vb-agent run --worktree /path/to/repo --manifest task.json --authorize-verification yes --provider openai
vb-agent demo
vb-agent --help
```

`run` requires an existing Git worktree root with a `HEAD` commit. With no
`--manifest`, supply a nonblank goal and exactly one verification command.
Put **all vb-agent options before `--verify --`**. The next token is the
executable, and every remaining token belongs to that command, including any
later `--` or option-like token. Quote a single argument with spaces for your
shell; do not quote the entire command. vb-agent does not split or interpret
shell strings. The operator's verifier command is checked against host
prohibitions, not the agent command approval mode.

Select the built-in coding loop with `--loop focus` (or `loop: focus` in
an active profile). The default remains `react`. Focus keeps one conversation,
encourages short batched reads and review in the edit batch, and uses host
feedback for repair. After a failed built-in file edit it still runs issued
`read_file`, `search_files`, `list_files`, `git_status` and `git_diff` calls
in order. Remaining calls in that batch get explicit `NOT EXECUTED` replies
and must be reissued if still needed. This is not rollback. A clipped or
incomplete diff can require full `read_file` coverage. Submission and green
verification-command tails both go through the host's review and verification
gates. `ask` uses the standard General driver; the strict strategy registry,
planning and managed-task selection rules do not change.

`--approval-mode full|smart|ask` overrides `VB_POLICY` and the profile's
policy selection. `yolo` is an alias for `full`. `run` defaults to `ask`;
Smart is opt-in pending qualification. `run` rejects the legacy `default` and
`shell` selectors; those are only for legacy replay and `demo`, which do not
accept the new mode selectors. The new modes require no command inventory.

- **Full** skips approval. **Ask** requires one-time console consent. Without
  an answer channel, a required prompt is refused.
- **Smart** runs unflagged commands without review. Set `VB_APPROVAL_MODEL`
  to select an auxiliary reviewer on the configured OpenAI-compatible route.
  A flagged call with no console is refused without model review. With a
  console, eligible findings may receive one-shot model approval; a denial
  blocks, and uncertainty or reviewer unavailability asks the operator.
- `VB_DENY_PROGRAMS` optionally specifies a JSON array of direct executable
  basenames prohibited in all three modes and in verification. It is not a
  transitive policy for scripts or children. Approval does not confine file
  or network effects. Use trusted workloads or separately enforced isolation.

| Option | Generated contract behavior |
| --- | --- |
| `--task-id <id>` | Defaults to `run`; separate from the unique journal run ID. |
| `--scope <path>` | Repeatable; replaces the profile's scope list. Use forward-slash relative paths (new paths are allowed). `.` explicitly selects the root. Without CLI or profile scope, model writes are denied. |
| `--base-ref <revision>` | Defaults to `HEAD`. Recorded in the contract; does not check out another revision or change the runtime baseline. |
| `--max-steps <n>` / `--max-output-tokens <n>` | Positive integers; defaults 96 / 100000. |
| `--max-wall-seconds <n>` / `--max-tool-seconds <n>` | Positive finite deadline-representable seconds, fractions allowed; defaults 1800 / 120. |

Individual CLI budget overrides take precedence over profile values. The
verification command is also recorded as `test_command`. The single `verify`
step expects exit 0 and must improve on the captured baseline; a preexisting
pass does not count as improvement. The engine still owns review and completion.

Use `--manifest` for a full JSON `TaskContract`, e.g. multiple verification
steps. It is mutually exclusive with the goal, scope, budget, base-ref, task-ID
and verification CLI flags. The source bytes are never rewritten. Existing
profile budget/scope patches still apply in memory. `--authorize-verification yes`
authorizes the plan for the Runtime only; it grants no authority to the agent. The historical
`vb-agent --manifest … --worktree …` replay invocation remains supported.

See [configuration](configuration.md) for existing selectors and credentials.
For real work, select `openai` via CLI or a profile. Flag-based runs without an
explicit CLI `--provider mock` do not use the mock's canned edit. Explicit
`--provider mock` is for disposable add fixtures only: it attempts to replace
`src/lib.rs`. `demo` retains the original synthetic fixture and script. Bare
`vb-agent` does not run it. `vb-agent plugin check` is unchanged.

Exit 0 means `Complete` (or successful help), 1 means a run did not complete,
and 2 means usage/configuration/startup refusal. After admission, the existing
pipeline publishes and verifies hash-addressed effective config and resolved
manifest artifacts next to the worktree, then creates the per-run journal.

## Provider profiles and endpoint selection

[`examples/provider-profiles.yaml`](../examples/provider-profiles.yaml) ships
five named profiles using `OpenAiCompatProvider` (`chat` wire with `api_key`,
or `responses` streaming wire with Sign in with ChatGPT `auth: siwc`) and the
synthetic `mock` fixture driver:

| Profile | `provider.kind` / `auth` | Endpoint `base_url` | Model | Credential source |
|---|---|---|---|---|
| `mock` | `mock` | — | — | `OPENAI_API_KEY` (default; unused) |
| `subq` | `openai` (`api_key`) | `https://api.subq.ai/v1` | `subq-savant-1.4` | `SUBQ_API_KEY` |
| `openrouter` | `openai` (`api_key`) | `https://openrouter.ai/api/v1` | `nvidia/nemotron-3.5-lightning:free` | `OPENROUTER_API_KEY` |
| `gemini-api` | `openai` (`api_key`) | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-3.5-flash-lite` | `GEMINI_API_KEY` |
| `siwc-chatgpt` | `auth: siwc` (`responses`) | `https://api.openai.com/v1` | Catalog-driven (`--model <slug>` required) | Protected SIWC local store (`vb-agent auth siwc sign-in`) |

Keys are read from the process environment variable named by `api_key_env`
only; never place secret values in YAML files or CLI flags. Profiles with
`provider.kind: openai` resolve to the OpenAI-compatible selector without
requiring `--provider openai`, while CLI `--provider` still wins under
`CLI > env > config > default`.

```text
# Smoke-check endpoint connectivity and auth via resolved profile (GET /models)
vb-agent --list-models --config examples/provider-profiles.yaml --profile subq
vb-agent --list-models --config examples/provider-profiles.yaml --profile openrouter
vb-agent --list-models --config examples/provider-profiles.yaml --profile gemini-api

# Bare-environment --list-models (OPENAI_API_KEY + optional OPENAI_BASE_URL)
vb-agent --list-models

# Run or ask using a named profile (reads key from that profile's api_key_env)
vb-agent ask --worktree /path/to/repo --config examples/provider-profiles.yaml --profile subq "Summarize src/"
vb-agent run --worktree /path/to/repo --config examples/provider-profiles.yaml --profile openrouter --goal "Fix failing test" --scope src --verify -- cargo test --offline

# Headless mock is refused unless explicitly opted in with --allow-mock
vb-agent ask --worktree /path/to/repo --config examples/provider-profiles.yaml --profile mock --approval-mode full --headless --allow-mock "Demo check"
```

- **Effective-selection banner & snapshot:** Before provider construction,
  `vb-agent` prints one informational line to **stderr** derived from the
  secret-free effective-config `Snapshot`:
  `provider: kind=… base=… model=… wire=… key_env=<VAR>(present|absent) profile=…`.
  URL user-info is redacted, secret values are never printed, and mock runs
  include the literal `MOCK` marker. Stdout contracts (including headless
  single-JSON output and `--list-models` model IDs) are unchanged. The full
  hash-addressed `Snapshot` (`effective-config-<sha256>.json`) remains the
  authoritative run artifact.
- **`--list-models` resolution:** `--list-models` uses the same
  `CLI > env > config > profile` resolver as `run`/`ask` and builds the provider
  from the resolved `api_key_env` and `base_url`. Bare `vb-agent --list-models`
  with `OPENAI_*` env vars remains supported; missing key env fails exit 2
  naming the variable only. Explicitly selecting `mock` with `--list-models`
  is rejected with exit 2.
- **Headless mock guard (`--allow-mock`):** Under `--headless`, if the resolved
  provider is `mock` and `--allow-mock` is absent, `vb-agent` exits 2 before
  snapshot publication, worktree/session/journal creation, or any provider call
  (empty stdout, stderr names `--allow-mock`). Non-headless `demo` and default
  mock behavior are unchanged.
- **Official-route constraints:** Antigravity is strictly external-worker-only
  (`vb-agent` never invokes `agy`, reads Antigravity credentials, or accesses
  unofficial endpoints).
- **Chat-wire streaming (PA-1b, opt-in):** A profile may set
  `provider.stream: true` (Chat wire with `api_key` only; default off) to use
  SSE streaming (`stream:true` + `stream_options.include_usage:true`).
  Streamed chunks are assembled and validated through the same parser as
  non-streaming responses, so text, tool calls, reasoning, usage
  (conservative estimated accounting when no usage chunk arrives),
  cancellation, deadlines, and error semantics are unchanged; success
  requires the terminating `[DONE]`. Content deltas are provisional
  presentation data — only the returned completion is authoritative.
  The knob is refused at resolve time for `auth: siwc`, `wire: responses`,
  and `mock`. No shipped profile enables it; enable per endpoint only after
  live qualification. The effective-config snapshot/banner record
  `stream=true` only when enabled, and streamed completions carry a
  `streamed_deltas` count in their journal `MODEL` evidence.

### Sign in with ChatGPT (`auth: siwc`)

`vb-agent` supports native Sign in with ChatGPT (SIWC) public-client OIDC PKCE
authentication for the `siwc-chatgpt` profile (`provider.auth: siwc`,
`provider.wire: responses`):

```text
# 1. Authenticate interactively via loopback callback (127.0.0.1 ephemeral port, /auth/callback)
vb-agent auth siwc sign-in

# 2. Inspect non-secret account status (fingerprint, client_id, scopes, expiry, plan usage)
vb-agent auth siwc status

# 3. Discover account-visible model slugs (GET /v1/models, models[] visibility=list, server order)
vb-agent --list-models --config examples/provider-profiles.yaml --profile siwc-chatgpt

# 4. Run or ask with an explicit --model <slug> (never auto-selects first catalog entry)
vb-agent ask --worktree /path/to/repo --config examples/provider-profiles.yaml \
  --profile siwc-chatgpt --model <slug> --approval-mode full --headless "Summarize src/"

# 5. Revoke refresh token and clear local tokens (retains client mapping and host ID)
vb-agent auth siwc sign-out
```

- **Credential protection & isolation:** Tokens are stored only in `vb-agent`'s
  private store directory (`VB_AGENT_SIWC_HOME` override, else
  `%LOCALAPPDATA%/vb-agent/chatgpt` on Windows with DPAPI current-user
  encryption, or owner-only `0600` file / `0700` dir on Unix). Tokens exist
  only in-process (`Authorization: Bearer`) and never enter process environment
  variables, child tool environments, CLI argv, snapshots, journals, or logs.
- **Banner & snapshot fields (privacy-preserving):** For `auth: siwc`, the
  stderr banner and immutable `Snapshot` record `auth=siwc`, a non-identifying
  account fingerprint `account=acct-<first-8-hex-of-sha256(sub)>`, and the
  issued `client_id`. Email addresses and personal identifiers are never
  persisted or displayed (`login_hint` is omitted; `id_token_hint` is used only
  for reauthorization routing and redacted from any logged or stderr URL).
- **Official-endpoint restriction:** OIDC discovery (`https://auth.openai.com/.well-known/openid-configuration`)
  requires an exact issuer match and HTTPS same-origin endpoints. Bearer tokens
  are transmitted only to `https://api.openai.com/v1` (`/responses`, `/models`)
  with HTTP redirects disabled.
- **Preview limitations enforced fail-closed:** SIWC inference always sends
  `stream=true`, `store=false`, full stateless `input` history (mapping system
  prompts to `developer` role), and function tools grouped in the `vb_agent`
  namespace (no hosted tools). Unsupported fields (`temperature`, `top_p`,
  `max_output_tokens`, `max_tool_calls`, `previous_response_id`, `background`,
  `conversation`, `metadata`, `moderation`, `multi_agent`, `prompt`,
  `prompt_cache_retention`, `safety_identifier`, `top_logprobs`, `truncation`,
  `user`, `provider_order`, `strict`) are never emitted and are refused at
  resolve time when configured on an `auth: siwc` profile.
- **No silent billing fallback:** `run` and `ask` never open a browser and fail
  closed before provider construction or snapshot publication if SIWC
  credentials are missing, expired/refresh-dead, or lack the
  `chatgpt.tokens.use.direct` scope (naming `vb-agent auth siwc sign-in`).
  `vb-agent` never falls back to `OPENAI_API_KEY`, `mock`, or another profile.

## Headless (programmatic) execution

External agents and automation scripts can invoke `run` and `ask` as
subprocessess with `--headless`, `--prompt-stdin`, `--allow-mock`, and `--json`.
`--headless`, `--prompt-stdin`, `--allow-mock`, and `--json` are admitted only
for `run` and `ask` (rejected with exit 2 on `demo`, legacy replay, or
duplicate occurrence). Under `--headless`, a resolved `mock` provider requires
`--allow-mock` (exit 2 pre-run otherwise).

```text
# General (ask) with stdin prompt and explicit Smart/Full policy
printf 'Summarize recent changes\n' | vb-agent ask --worktree /path/to/repo \
  --session-dir /path/to/sessions --provider openai --approval-mode smart \
  --headless --prompt-stdin

# Execute (run) with stdin goal, single-JSON receipt stdout, and verifier
printf 'Fix the failing add test\n' | vb-agent run --worktree /path/to/repo \
  --session-dir /path/to/sessions --provider openai --approval-mode full \
  --headless --prompt-stdin --scope src --verify -- cargo test --offline -- add_works

# Manifest forms under --headless
vb-agent ask --worktree /path/to/repo --manifest ask.json --provider openai --approval-mode smart --headless
vb-agent run --worktree /path/to/repo --manifest task.json --authorize-verification yes --provider openai --approval-mode full --headless
```

### Prompt sourcing (`--prompt-stdin`)

Prompt sources are mutually exclusive (supplying any two exits 2 before
snapshot publication or provider calls):

- `ask`: positional prompt · `--goal` · `--prompt-stdin` · `--manifest`
  (verification must be `null`).
- `run`: `--manifest` · `--goal` · `--prompt-stdin` (supplies the goal for the
  generated `--verify` contract).

`--prompt-stdin` may be used with or without `--headless`. Stdin is read after
config resolution and headless validation via a bounded `Read::take` capped at
**16 MiB** (`16_777_216` bytes + 1-byte overflow probe) and UTF-8 validated.
Empty, whitespace-only, invalid UTF-8, or >16 MiB input exits 2 without echoing
stdin content. The 16 MiB cap is an admission ceiling only: stdin text becomes
`contract.goal` and flows unchanged through existing prepare-time credential
screening, context-budget enforcement (`VB_CONTEXT_BUDGET` / compactor), and
journal/session rules. Stdin prompt text grants no authority.

### Machine-readable output protocol (stdout / stderr)

- **stdout (stable contract):**
  - Under `--headless` (or `--json` on `run`/`ask`), every path that reaches
    outcome printing emits **exactly one pretty JSON document** on stdout and
    nothing else: `GeneralOutcome` for `ask` (raw answer text suppressed) and
    `Receipt` (with existing optional flattened `compactor` evidence) for `run`
    (trailing `journal:`/`worktree:`/`config:`/`session:` lines suppressed in
    both normal and startup-refusal paths). No schema fields are added and no
    stdout wrapper envelope is introduced.
  - Pre-run exit-2 refusals emit **empty stdout** and no `vb-agent-run:` line.
    Human-facing `error: …` lines on stderr are diagnostic and not a stable
    parsing contract.
- **stderr identity channel (additive):**
  - Once a journal is active, the host writes one machine line to stderr:
    `vb-agent-run: {"schema_version":"1","run_id":…,"task_id":…,"worktree":…,"journal_path":…,"effective_config_sha256":…,"resolved_manifest_sha256":…}`
    plus `"intent":"general"` for `ask`, `"session_id"` / `"session_path"` when
    a session is attached, and `"headless":true` (additive) only when
    `--headless` is passed. Callers should read `effective_config_sha256` and
    `session_id` from this line.

### Exit codes (preserved)

| Verb / path | Exit `0` | Exit `1` | Exit `2` | Exit `130` |
|---|---|---|---|---|
| `run` | `verdict == "COMPLETE"` | Completed non-`COMPLETE` receipt (single JSON under `--headless`/`--json`) | Pre-run CLI/config/headless refusal (empty stdout), **or** post-identity startup refusal (e.g. tool plugin startup error: receipt JSON printed on stdout, then exit 2) | Second termination signal under `--headless` |
| `ask` (General) | `termination == "answered" && delivered && !cancelled` (never implies certified success) | Any other constructed `GeneralOutcome` (including prepare/loop refusals inside `run_general`, cancellation, provider error, budget exhaustion; single JSON on stdout) | Pre-run CLI/config/headless/session/plan-bearing/tool-plugin startup refusal via `Engine::new_general` (empty stdout, no `vb-agent-run:` line) | Second termination signal under `--headless` |

### Permissions under `--headless` (no escalation)

`--headless` requires the resolved command approval mode to be `full` or
`smart`. Resolved `ask` — whether synthesized default or explicitly selected
via `--approval-mode ask`, `VB_POLICY=ask`, or a profile — is refused pre-run
with exit 2 (naming `--approval-mode full|smart`). Headless never upgrades or
synthesizes a more permissive policy, and policy admission (`VB_DENY_PROGRAMS`,
credential screening, snapshot recording) always applies.

- **`smart` off-TTY:** unflagged policy-checked commands run without review;
  flagged commands are denied immediately with `APPROVAL_UNAVAILABLE` without
  consulting `VB_APPROVAL_MODEL` (console consent is unavailable off-TTY).
- **`full`:** the invoking caller is the consent authority for policy-admitted
  commands. `Full` is not an OS sandbox.

Non-headless invocations retain the existing synthesized-`ask` default and
`ConsoleApproval` TTY gating unchanged.

### Session continuity recipe

1. Run the first headless invocation with `--worktree <dir>` and
   `--session-dir <outside-worktree>`; parse `session_id` from the stderr
   `vb-agent-run:` JSON line.
2. Pass `--session <id>` (alias `--resume <id>`) with the same `--worktree` and
   `--session-dir` on subsequent invocations.
3. Prefer explicit `--session <id>` over cwd-scoped `--continue` in automation;
   use `--no-session` for ephemeral one-shot invocations.

### Cancellation and child-process cleanup

Under `--headless` only, the CLI installs an OS signal watcher immediately
after publishing `vb-agent-run:` (non-headless Ctrl-C behavior is unchanged;
pre-run stdin/snapshot phases retain default kill semantics):

- **First signal (`Ctrl-C` everywhere; `SIGINT` / `SIGTERM` on Unix):** cancels
  the shared `CancellationToken`. Cooperative exit traverses the existing
  ordered shutdown (`shutdown_plugin_tools`, mutation tracking, reconciliation)
  and prints the resulting JSON outcome (`GeneralOutcome` with
  `cancelled:true, delivered:false`, exit 1; or `Receipt` with `INCOMPLETE`,
  exit 1).
- **Second signal (forced escape hatch):** immediately calls `process::exit(130)`
  if a component ignores cancellation. In-process destructors, reconciliation,
  and stdout JSON printing are skipped; prior durable journal entries stand.
  On Windows, children inside `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job Objects
  are terminated by the kernel when the job handle closes at process death; on
  Unix, vb-agent-owned children run in their own process groups (`setpgid`) and
  the supervising caller is responsible for terminating the process group.
  Normal callers should signal once and await the outcome document.

## Durable checklist

New persistent `run` sessions enable the advisory `task_plan` tool by default.
Use `--no-checklist` before `--verify --` to opt out for that run without
disabling conversation persistence. A new opted-out session uses the v1 format;
resuming an existing v2 session with the flag does not erase or downgrade it.
`--no-session` and existing v1 sessions do not offer the tool. There is no
in-place upgrade; use a new persistent session to start a checklist from v1.
Older binaries do not support the v2 session format.
`task_plan` is a reserved built-in tool name. A plugin tool declaring it is
rejected, even when the checklist is disabled.

The tool reads with `{}`, replaces with `{"items":[{"text":"…","status":"pending"}]}`,
and clears with `{"items":[]}`. Statuses are `pending`, `in_progress`,
`completed`, and `cancelled`; only one item may be active. The returned revision
is the session sequence of the last committed update. The matching workspace
and task contract recover checklist context automatically after resume or
context compaction, without adding synthetic turns to the saved transcript.
A restored nonempty list is marked `needs_recheck`; a committed checkpoint
restart clears it. An earlier checklist may still appear in historical tool
messages. Item states never grant permission, cancel a process, or substitute
for the Runtime's verifier and completion gates.

## Normal Plan Mode

```text
vb-agent plan draft --worktree <dir> --session-dir <outside-worktree> --goal <text> --provider openai [--resume <id>]
vb-agent plan show --worktree <dir> --session-dir <outside-worktree> <id>
vb-agent plan export --worktree <dir> --session-dir <outside-worktree> <id>
vb-agent plan approve --worktree <dir> --session-dir <outside-worktree> <id>@<rev> <sha256>
vb-agent plan request-changes --worktree <dir> --session-dir <outside-worktree> <id>@<rev> <sha256> <feedback>
vb-agent plan withdraw --worktree <dir> --session-dir <outside-worktree> <id>@<rev> <sha256>
```

Drafting requires an explicit `OPENAI_BASE_URL`, `OPENAI_MODEL` and
`OPENAI_API_KEY`. Showing, exporting, reviewing and reopening a pending or
terminal plan do not call a model. `show` returns a `PlanOutcome` with the exact
versioned artifact bytes as a JSON string and their SHA-256. `export` prints a
deterministic Markdown rendering to stdout; the rendering is never read back
as authority. Keep the explicit export destination outside the worktree if you
want to leave it unchanged.

`plan_save` accepts `expected_rev` (exact current revision, or `null` initially),
`document` and `submit_for_review`. The document has `objective`, `scope_notes`
(array), `strategy_md`, and `criteria` (array of `{id,check}`). IDs are unique
and required. The artifact and inbound tool arguments are capped at 64 KiB;
there are at most 32 revisions, scope notes, and criteria respectively. The
`plan_read` tool can read an exact revision or the latest, by section with UTF-8
byte offsets and a page limit of 4 KiB. The tool names are reserved.

Submission freezes the exact revision until review. `request-changes` allows a
new immutable revision; `approve` and `withdraw` close this plan. A pending
plan with an interrupted log can be recovered by explicit `draft --resume`;
the existing repair mechanism preserves a torn suffix before truncation.
Planning uses its own v3 session kind; coding `run --resume` refuses it, and
coding `--continue` never selects it. Approval acknowledges intent only. To
implement an approved plan, issue a separate ordinary `run` with its own task,
scope, verifier and authorization. Neither the plan ID nor its digest is a grant.

This profile admits only native bounded workspace reads and plan metadata.
It does not run plugins, shell, Git checkpoint/inspection tools, or the verifier;
it never returns a successful coding receipt. The read path uses workspace path
checks, not an OS sandbox against a concurrent filesystem writer. If the
completion pipeline stops without a usable turn, `provider_stopped` projects
the durable state; it does not imply a submission or approval. A session write
failure is an error (exit 2), not a review projection.

## Superplan

`vb-agent /superplan <draft options>` is shorthand for
`vb-agent plan draft --depth super <draft options>`. Depth is chosen once per
session; `plan draft --resume` uses the stored depth unless an explicitly
requested depth conflicts. Use the same `plan show`, `export`, and review
commands for both depths. If a shell rewrites slash-prefixed arguments, use
`plan draft --depth super`.

The bundled `skills/superplan/SKILL.md` guides drafting. An operator can replace
it for a drafting run with `--superplan-skill <local Markdown file>` (regular
UTF-8 file, up to 8 KiB). The file is prompt guidance only: no tool, budget,
approval, or execution authority comes from its text. Pass the option again to
reuse it on a later drafting run. Superplan has per-draft limits of 24 steps,
180 seconds wall, 30 seconds tool time, and 24,576 output tokens (local
admission limits, not a remote billing cap).

Superplan adds two required lists of 1–16 entries to the same plan document:

- `evidence`: `{id,status,locator,observation,limitation}`. `status` is
  `observed`, `asserted`, or `unresolved`. `locator` has `source` (workspace-relative
  slash path or HTTP(S) URL) plus `pin` and/or a `span` with inclusive one-based
  `start_line` and `end_line`. An `unavailable` reason replaces both for an
  unresolved locator. These are citations and author labels, not verified claims.
- `phases`: `{id,prerequisites,scope_notes,change,criteria,verification,rollback}`.
  Prerequisites refer to other phase IDs and cannot form a cycle; `criteria`
  links to acceptance-check IDs. Verification and rollback are bounded prose,
  not commands. The host checks structure, not whether a proposed check suffices.

`plan_read` adds `evidence` and `phases` sections with the same bounded paging.
The same detached export includes both sections. No network retrieval, extra
capabilities, execution grants, or phase runner are exposed. Super sessions
use the same v3 records with a depth marker; older readers reject the marker
rather than interpreting Superplan as Normal. Existing Normal bytes are unchanged.

## Task Manager and managed recovery

Every command below also takes `--worktree <dir> --session-dir <outside-worktree>`.
`init` returns a `manager_id`; use that ID explicitly in subsequent commands.

```text
vb-agent task init [--manager <existing-v4-id>]
vb-agent task create --manager <id> --id <task> --objective <text>
    [--agent <id>] [--assignee <id>] [--claim <text>] [--provenance <text>]
vb-agent task <list|recover> --manager <id>
vb-agent task <show|ready|cancel> --manager <id> --id <task>
vb-agent task <link|unlink> --manager <id> --id <task> --dependency <prerequisite>
```

New tasks are `draft`. `ready` requests readiness; the manager derives `ready`
if the task has no unsatisfied prerequisites, or `blocked` with `blocked_by`
otherwise. Neither state authorizes execution. Only a certified, projected
managed result satisfies a prerequisite. A cancelled prerequisite still blocks
its dependents. `unlink` explicitly
removes a prerequisite. `cancel` closes a metadata record and never signals a
process. Duplicate, unknown and cyclic links are rejected. The board caps tasks
at 128, links per task at 16, and changes per ledger at 4,096. Task IDs are
case-sensitive, up to 64 simple ASCII characters (alphanumerics, `_` and `-`).
Handoff fields are operator-supplied labels and notes, not authenticated
identities, claims on a runtime, verification evidence, or grants.
Task metadata screening matches credential literals in the current process
environment (by name heuristic, plus explicit names on the managed admission
path). It is not a general secret detector: it cannot see credentials held
only in a file, keychain, or another process. Do not put credentials in a task.

The board is a projection of typed changes in a workspace-bound v4 session
JSONL, independent of transcript compaction. Each invocation reopens it under
the existing session lock. `recover` audits and preserves a torn suffix before
truncation, or restores a missing final newline; it never retries a task or
repairs interior corruption. Check the board after any uncertain write before
submitting a new change.
Coding `--continue` skips manager sessions; `run --resume <manager-id>` refuses
them. A separate ordinary `run` still requires its own TaskContract and grants.

Use a worktree reserved for managed execution. `init` designates one manager per
canonical worktree, including across `--session-dir` values. On the same directory
it reopens the designated manager; to designate an existing v4 ledger in a lane
without a designation, pass its `--manager` on `init`. Plain `init` refuses to
replace an existing v4 ledger for that worktree in the supplied directory.
Existing v4 metadata needs no rewrite. If restoring a legacy ledger whose
designation file is already absent, adopt the original ID directly; do not
delete or replace a live lane's lock file. The lane's OS lock contains only the
immutable ledger designation.
It fences managed starts, not unrelated tools or other programs.

```text
vb-agent task bind --manager <id> --id <task> --manifest <file>
vb-agent task start --manager <id> --id <task> --manifest <file> --spec-digest <sha256>
vb-agent task resume --manager <id> --id <task> --manifest <file> --spec-digest <sha256>
vb-agent task reconcile --manager <id> --id <task> [--retire <run-id>]
```

All three manifest commands also require `--provider openai --approval-mode full
--authorize-verification yes`. They reuse the ordinary run config and provider
path, with an explicit endpoint/model and no plugins, auxiliary model, or provider
retry. Full mode is the existing direct command approval policy, **not a sandbox**.
Mark the task ready before binding. `bind` records inline contract/config, exact
spec revision and starting HEAD, and returns a digest; binding is not a grant.
`start` requires the exact bound digest, a fresh operator grant and a clean
checkout. `running` means an attempt was admitted, not that a process is live.
The managed child owns the transcript, original verifier baseline and final
Runtime receipt. Plain `run --resume <child-id>` (alias `--session <child-id>`)
refuses a managed child; `run --continue` skips it.

`reconcile` is bookkeeping only. It checks the child marker and journal binding
and projects a missing parent result once. Missing final evidence projects
`interrupted` / `RECONCILE_REQUIRED` with the run ID, not permission to rerun a
command. An otherwise valid Runtime receipt with incompatible managed evidence
is recorded as `blocked`, with its original receipt, expected and observed HEAD,
and conflict code. It is not a managed success, even if the receipt says `COMPLETE`.

`reconcile --retire <run-id>` can permanently close the exact admitted task as
`cancelled`. It requires either an intact initial child admission with no run
directory ever allocated and the original clean checkout, or a verified final
record whose only conflict was a moved HEAD. Retirement preserves the evidence,
never launches anything, and does not return that task to `ready` or satisfy
dependencies. It permits separately bound and authorized tasks to use the lane.
Missing, damaged, or ambiguous evidence still blocks the lane; do not remove
or alter records to make a retirement pass. A missing final record and released
lock are not proof that work never ran.

A known cooperative stop with complete evidence may be explicitly resumed
once at the same spec/config, HEAD, tree and index, using its original baseline
and fresh review and verification. An abrupt stop is not a cooperative stop.
There is no scheduler, background process, or automatic retry.

### Goal Mode (opt-in, ReAct only)

Create a task and mark it ready as above, then use these operator commands:

```text
vb-agent task goal-bind --manager <id> --id <task> --manifest <file> --goal-policy <json-file>
vb-agent task goal-start --manager <id> --id <task> --manifest <file> --spec-digest <sha256>
vb-agent task goal-resume --manager <id> --id <task> --manifest <file> --spec-digest <sha256>
```

These use the same required worktree, session directory, provider and verifier
authorization options as managed runs. Example policy:

```json
{"criteria":["tests"],"max_attempts":2,"max_continuations":2,"max_tool_dispatches":12}
```

The objective is the manifest's `goal`. Each criterion is the exact ID of a
required verifier step. The lists must match without duplicates and `all_must_pass`
must be true. Manual criteria are not certification evidence; the operator is
responsible for deciding whether the verifier checks the intended objective.
Binding alone does not admit a run. Start/resume must name the exact bound
digest, present the same contract/config, and grant verification again.

Each admitted attempt reserves one full slice of the manifest budget, with no
refund when an attempt is interrupted or stops early. `max_attempts` is 1–2;
the total authorized envelope is the fixed slice multiplied by that count.
Each attempt permits 0–8 host continuations and 1–128 model tool dispatches
(reads count too; this is not a count of individual file writes or subprocesses).
The existing runtime enforces per-attempt time, steps, and output limits. These
are local admission limits, not a remote token or billing guarantee.

After a completion candidate, Runtime may continue in the same attempt to
review a changed candidate or address inconclusive verification. It stops on
repeated unchanged evidence, exhausted limits, unknown usage or settlement,
and terminal verifier or provider failure. Model tools can inspect status but
cannot admit, resume, or certify a goal. Goal Mode does not expose model shell
commands; the operator-authorized verifier still executes its declared commands
under the ordinary host policy. This is not an OS sandbox.

Use `task show` for the attempt reservation and `task reconcile` for durable
child progress and settlement. A cooperative stop through the running host's
`CancellationToken` can be resumed explicitly if reconciled and budget remains,
or retired with `task reconcile --retire <run-id>`. There is no cross-process
pause command; terminating the one-shot CLI is an interruption, not a known
pause. The existing managed interruption rules apply: ambiguous effects remain
blocked and are never redispatched. A draft goal can be cancelled with `task
cancel`; retirement of a settled goal preserves its evidence and never makes
it ready again.
