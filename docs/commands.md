# CLI command surfaces

Reference for the `vb-agent` command groups in this checkout: `plan`, `task`,
`memory`, `plugin check`, and `auth siwc`.

Every entry below is taken from the command's `--help`/usage output and from
`src/plan_cli.rs`, `src/task_cli.rs`, `src/memory_cli.rs`, and `src/main.rs`.
No flag is listed unless the checkout accepts it. Flags take a separate value
token (`--flag value`); `--flag=value` is not accepted by these parsers.
Repeating a value flag is an error in the `plan`, `task`, and `memory` parsers.

Exit codes follow the top-level convention: `0` success/help, `1` for a
failed run or report, `2` for usage, configuration, or startup refusal.

## Integration status

These command groups are separate top-level entry points. They are dispatched
before `run`/`ask` (`src/main.rs`) and are not subcommands of `run`.

| Surface | Status in this checkout |
| --- | --- |
| Plan manager (`plan`, `/superplan`) | Exists as its own Plan Mode CLI and session store. Not integrated into `run`/`ask`. Plan approval is advisory and is not execution permission. |
| Task manager (`task` metadata verbs) | Exists as an operator-only metadata adapter over the session store. Not integrated into `run`/`ask`. |
| Memory store (`memory`) | Exists as a model-free, offline owner lifecycle/recall CLI over `NativeMemoryStore`. Not integrated into `run`/`ask`; it never constructs a provider or Runtime. |

The one explicit handoff is `task bind|start|resume` and `task
goal-bind|goal-start|goal-resume`: those verbs validate managed options and
delegate to the run path with a managed request (`src/task_cli.rs::dispatch`).
An ordinary `vb-agent run` invocation does not use the plan manager, the task
manager, or the `memory` CLI store.

Runtime memory tools (`memory_search`, `memory_open`, `memory_save`) are a
separate subsystem configured through the policy (`src/runtime.rs`,
`src/memory/mod.rs`); the `vb-agent memory` command does not configure or drive
that subsystem.

## `plan` (and `/superplan`)

Usage output of `vb-agent plan --help`:

```text
vb-agent plan draft --worktree <dir> --session-dir <dir> --goal <text> --provider openai [--resume <id>]
Add --depth normal|super or --superplan-skill <file> to plan draft.
vb-agent /superplan <draft options>  (alias for plan draft --depth super)
vb-agent plan <show|export> --worktree <dir> --session-dir <dir> <id>
vb-agent plan <approve|withdraw> --worktree <dir> --session-dir <dir> <id>@<rev> <sha256>
vb-agent plan request-changes --worktree <dir> --session-dir <dir> <id>@<rev> <sha256> <feedback>
```

Subcommands:

| Verb | Positional arguments | Allowed flags |
| --- | --- | --- |
| `draft` | none | `--worktree`, `--session-dir`, `--goal`, `--provider`, `--resume`, `--depth`, `--superplan-skill` |
| `show` | `<id>` | `--worktree`, `--session-dir` |
| `export` | `<id>` | `--worktree`, `--session-dir` |
| `approve` | `<id>@<rev> <sha256>` | `--worktree`, `--session-dir` |
| `withdraw` | `<id>@<rev> <sha256>` | `--worktree`, `--session-dir` |
| `request-changes` | `<id>@<rev> <sha256> <feedback>` | `--worktree`, `--session-dir` |

Notes:

- `--worktree` and `--session-dir` are required for every verb.
- `draft` requires an explicit `--provider openai` (there is no default or
  fallback) and `--goal`. It also requires `OPENAI_BASE_URL` and
  `OPENAI_MODEL` in the environment, and reads the key named by
  `OPENAI_API_KEY`.
- `--depth` is `normal` or `super`; the default is `normal`. `--resume` reopens
  an existing planning session and the requested depth must match it.
  `--superplan-skill` requires `super` depth and reads a regular file no larger
  than 8 KiB (`MAX_METHODOLOGY_BYTES`).
- `/superplan` is the shortcut form: it implies `draft` with `super` depth and
  rejects `--depth normal`.
- For the review verbs, `<rev>` must be a positive integer written as
  `<id>@<rev>`, and `<sha256>` must be exactly 64 lowercase hexadecimal
  characters. `request-changes` also takes the feedback text.
- `--strategy-policy` (or a nonempty `VB_STRATEGY_POLICY`) is rejected in
  planning mode.
- Only the exact invocation `plan --help` prints usage. Unknown flags or verbs
  are errors.

## `task`

Usage output of `vb-agent task --help` (also printed when `task` is called
with no arguments):

```text
Usage (all commands require --worktree <dir> --session-dir <outside-worktree>):
vb-agent task init [--manager <existing-v4-id>]
vb-agent task <list|recover> --manager <session-id>
vb-agent task <show|ready|cancel> --manager <session-id> --id <task-id>
vb-agent task create --manager <session-id> --id <task-id> --objective <text>
[--agent <id>] [--assignee <id>] [--claim <text>] [--provenance <text>]
vb-agent task <link|unlink> --manager <session-id> --id <task-id> --dependency <task-id>
vb-agent task reconcile --manager <session-id> --id <task-id> [--retire <run-id>]
vb-agent task <bind|start|resume> --manager <session-id> --id <task-id> --manifest <file>
--provider openai --approval-mode full --authorize-verification yes
[--model <model>] [--spec-digest <sha256> (required for start/resume)]
Goal Mode: use goal-bind with --goal-policy <json-file>, then goal-start or goal-resume with the exact digest.
```

Metadata verbs:

| Verb | Required flags | Optional flags |
| --- | --- | --- |
| `init` | `--worktree`, `--session-dir` | `--manager <existing-v4-id>` |
| `list` | `--worktree`, `--session-dir`, `--manager` | |
| `recover` | `--worktree`, `--session-dir`, `--manager` | |
| `show` | `--worktree`, `--session-dir`, `--manager`, `--id` | |
| `ready` | `--worktree`, `--session-dir`, `--manager`, `--id` | |
| `cancel` | `--worktree`, `--session-dir`, `--manager`, `--id` | |
| `create` | `--worktree`, `--session-dir`, `--manager`, `--id`, `--objective` | `--agent`, `--assignee`, `--claim`, `--provenance` |
| `link` | `--worktree`, `--session-dir`, `--manager`, `--id`, `--dependency` | |
| `unlink` | `--worktree`, `--session-dir`, `--manager`, `--id`, `--dependency` | |
| `reconcile` | `--worktree`, `--session-dir`, `--manager`, `--id` | `--retire <run-id>` |

Managed execution verbs:

- `bind`, `start`, `resume`, `goal-bind`, `goal-start`, `goal-resume`.
- Required: `--worktree`, `--session-dir`, `--manager`, `--id`, `--manifest`,
  `--provider openai`, `--approval-mode full`, `--authorize-verification yes`.
- `--model <model>` is optional.
- `--spec-digest <sha256>` is required for `start`, `resume`, `goal-start`,
  and `goal-resume`; it is not accepted for `bind` or `goal-bind`.
- `--goal-policy <json-file>` is required for `goal-bind` (and only for it).
  The file must be bounded JSON (at most 8192 bytes).
- `--strategy-policy` (or a nonempty `VB_STRATEGY_POLICY`) is rejected for
  managed execution.
- The session directory must be outside the worktree.

Notes:

- Metadata verbs print a JSON task-board view. `init` can designate an
  existing v4 session as the manager, or create one.
- `create` metadata is rejected if it contains a configured credential.
- Unsupported verbs fail with "task manager records metadata only".

## `memory`

Usage output of `vb-agent memory --help`:

```text
Usage:
  vb-agent memory enroll --store-dir <dir> --scope <scope> --key <key> --kind <kind> (--body <text> | --source-file <rel-path> --worktree <dir> --summary <text>) --source-locator <loc> --occurrence-id <occ> --op-id <op> [--json]
  vb-agent memory inspect --store-dir <dir> --scope <scope> --id <id> [--json]
  vb-agent memory search --store-dir <dir> --scope <scope> [--query <text>] [--key <key>] [--limit <n>] [--json]
  vb-agent memory open --store-dir <dir> --scope <scope> (--id <id> | --key <key>) [--worktree <dir>] [--json]
  vb-agent memory correct --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] (--body <text> | --source-file <rel-path> --worktree <dir> --occurrence-id <occ> --summary <text>) --op-id <op> [--json]
  vb-agent memory confirm --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] [--worktree <dir>] --op-id <op> [--json]
  vb-agent memory supersede --store-dir <dir> --scope <scope> --id <old-id> --expected-revision <rev> --key <new-key> --kind <kind> (--body <text> | --source-file <rel-path> --worktree <dir> --summary <text>) --source-locator <loc> --occurrence-id <occ> --op-id <op> [--json]
  vb-agent memory archive --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] --op-id <op> [--json]
  vb-agent memory suppress --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] --op-id <op> [--json]
  vb-agent memory restore --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] --op-id <op> [--json]
  vb-agent memory retire --store-dir <dir> --scope <scope> --id <id> --expected-revision <rev> [--expected-digest <sha>] --op-id <op> [--json]
  vb-agent memory export --store-dir <dir> --scope <scope> [--bundle-file <path>] [--json]
  vb-agent memory import --store-dir <dir> --scope <scope> --bundle-file <path> --op-id <op> [--json]
  vb-agent memory reconcile --store-dir <dir> --scope <scope> --op-id <op> --fingerprint <sha> [--json]
```

Verbs: `enroll`, `inspect`, `search`, `open`, `correct`, `confirm`,
`supersede`, `archive`, `suppress`, `restore`, `retire`, `export`, `import`,
`reconcile`.

Common flags:

- `--store-dir <dir>` and `--scope <scope>` are required by every verb.
- `--worktree <dir>` is accepted by every verb; when present, a store
  directory inside the worktree is rejected.
- `--json` switches output to a JSON object. `--help`/`-h` prints the usage
  (also accepted after a verb).
- `--id`, `--key`, `--kind`, `--body`, `--source-file`, `--source-locator`,
  `--occurrence-id`, `--summary`, `--origin`, `--expected-revision`,
  `--expected-digest`, `--op-id`, `--query`, `--limit`, `--bundle-file`, and
  `--fingerprint` are the value flags the parser accepts; each verb uses the
  subset shown in the usage lines above.
- `--origin` is read by `enroll` and `supersede` and defaults to
  `owner_cli`.
- `--kind` is one of `preference`, `convention`, `lesson`, `note`, or
  `episode_pointer`.
- `--expected-revision` must be an integer >= 1.
- `search` requires `--query` or `--key`. `--limit` must be >= 1; the default
  is `DEFAULT_SEARCH_LIMIT` (5).
- Content is supplied either as `--body <text>` or as `--source-file
  <rel-path>` together with `--worktree` and `--summary`; supplying both forms,
  or neither, is an error.
- `open` takes exactly one of `--id` or `--key`.

Notes:

- `vb-agent memory` with no arguments prints usage and exits 2.
  `vb-agent memory --help`, `help`, or a verb followed by `--help` exits 0.
- Argument errors exit 2 (`MEMORY_INVALID_INPUT`); memory errors exit 2 for
  invalid input/scope denial and 1 otherwise.

## `plugin check`

There is no `--help` handler for this group. Running `vb-agent plugin --help`
(or `plugin check` with no id) prints this usage to stderr and exits 2:

```text
usage: vb-agent plugin check <id> [--plugin-dir <dir>] [--role loop|tool|compactor|web_search|web_extract|web_browser|all] [--json]
```

| Argument/flag | Meaning |
| --- | --- |
| `<id>` | Plugin id to check (exactly one positional). |
| `--plugin-dir <dir>` | Directory to resolve the plugin from. |
| `--role <role>` | `loop`, `tool`, `compactor`, `web_search`, `web_extract`, `web_browser`, or `all` (default `all`). |
| `--json` | Print the `CheckReport` as pretty JSON instead of the human report. |

Exit code is `0` when the report passes, `1` when it fails, and `2` for usage
errors.

## `auth siwc`

Usage output of `vb-agent auth --help` (also `auth siwc --help`):

```text
Usage:
  vb-agent auth siwc sign-in [--account <id>]
  vb-agent auth siwc status [--account <id>]
  vb-agent auth siwc sign-out [--account <id>]
```

Subcommands: `sign-in`, `status`, `sign-out`. The only flag is
`--account <id>` (a non-empty value). `--help`/`help` is accepted at the
`auth`, provider, and verb positions and prints the usage above.

Notes:

- `siwc` is the only supported auth provider; any other provider is an error
  (exit 2).
- `sign-in` performs the interactive SIWC OIDC PKCE flow and prints the
  account fingerprint, client id, and plan-usage status.
- `status` prints the non-secret account status: account fingerprint, client
  id, status, plan usage, scopes, and expiry.
- `sign-out` revokes the refresh token and clears local tokens.
- Command errors exit 1; argument/provider errors exit 2.

## `doctor` and `show`

`vb-agent doctor [--worktree <dir>] [--config <file>]` is a read-only environment
check: Rust toolchain, Git, worktree validity, config presence, provider key
*presence* (never values) and the default context budget. It makes no network
call and writes nothing; exit `0` means no blocking problem, `1` names one.

`vb-agent show <run-dir | receipt.json | journal.jsonl>` inspects a finished run.
For a receipt it prints the verdict, steps, wall/tool/verification/setup seconds,
output tokens, cost when recorded, diff sha, journal durability, cleanup flags and
the final answer; for a journal it prints the event count, kind histogram and
prompt/completion/cache-read totals. A run directory is resolved to `run.out`,
`receipt.json` or `journal.jsonl` in that order. Read-only.
