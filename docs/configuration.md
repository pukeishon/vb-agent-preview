# vb-agent configuration surface

Status: **documented and validated** (E3, branch `e3-config-validation-20261112`).

This is the complete, validated configuration surface of the host. It is a
*validation and precedence* contract over the existing CLI + environment +
manifest mechanisms — not a new configuration system. Unknown selectors are
rejected with a clean error (exit 2); they are never panicked on or silently
substituted (OM-1.V).

## 1. Precedence

Highest first: **CLI flag > environment variable > config file > default.**

Config-file keys are listed in §7 (`provider.*`, `loop`, `plugin_dir`,
`tool_plugins`, `capability_policy`, `strategy_policy`, `policy`,
`context_budget`, `pricing`, `budget`, `scope_paths`, `api_key_env`).

| Selector | CLI | Environment | Default |
|---|---|---|---|
| loop | `--loop <react\|focus\|single\|plugin:<id>>` | — | `react` |
| strategy policy | `--strategy-policy <path>` | `VB_STRATEGY_POLICY` | none |
| provider | `--provider <openai\|mock>` | — | `mock` (demo path) |
| model | `--model <id>` | `OPENAI_MODEL` | `gpt-4o-mini` |
| wire API | — | `OPENAI_WIRE_API <chat\|responses>` | `chat` |
| command policy | — | `--approval-mode`, `VB_POLICY <full\|smart\|ask>` | `ask` for `run`; `default` for demo/legacy replay |
| context budget | — | `VB_CONTEXT_BUDGET <positive int>` | `DEFAULT_CONTEXT_BUDGET_TOKENS` |
| request timeout | — | `OPENAI_TIMEOUT_SECS <positive int>` | `120` |
| provider strict | — | `OPENAI_PROVIDER_STRICT <1\|0\|true\|false>` | `false` |
| provider order | — | `OPENAI_PROVIDER_ORDER <slug,slug,...>` | none |
| provider base URL | — | `OPENAI_BASE_URL` | `https://api.openai.com/v1` |
| provider api key | — | `OPENAI_API_KEY` | (required for `--provider openai`) |
| pricing | — | `VB_PRICE_INPUT_PER_1M`, `VB_PRICE_OUTPUT_PER_1M` | unknown (costs report `null`) |
| plugin dirs | `--plugin-dir <dir>` | `VB_PLUGIN_DIR`, `VB_PLUGIN_PATH` | — |
| tool plugins | `--tool-plugin <id>` (repeatable) | — | none |

## 2. CLI flags

Use `vb-agent run` for a task and `vb-agent demo` for the synthetic fixture.
See [run CLI](run-cli.md) for task inputs, argv syntax, and manifest replay.

| Flag | Values | Notes |
|---|---|---|
| `--loop` | `react`, `focus`, `single`, `plugin:<id>` | unknown → exit 2 |
| `--strategy-policy` | absolute path | host-owned strict v1 strategy policy JSON file outside the worktree; cannot be combined with explicit `--loop` or profile `loop`; rejected in `plan` and managed `task` modes (see [strategy policy](strategy-policy.md)) |
| `--provider` | `openai`, `mock` | unknown → exit 2; default `mock` |
| `--model` | any non-empty string | requires `--provider openai`; otherwise exit 2 |
| `--manifest` | path | must exist and parse as `TaskContract`; otherwise exit 2 |
| `--worktree` | path | required by `run` and with `--manifest` |
| `--plugin-dir` | path | plugin search directory |
| `--tool-plugin` | id | repeatable |
| `--no-session` | — | disable durable session persistence (on by default); cannot combine with `--resume` or `--continue` |
| `--resume` | id | resume exact session `<id>` (workspace-scoped, fails closed if missing/corrupt/locked) |
| `--continue` | — | cwd-scoped resume of latest session matching the current working directory and `--worktree` (fails closed on mismatch or if none exists; unsupported in `demo`) |
| `--session-dir` | path | override default user-profile session directory (must resolve outside `--worktree`; defaults to `%LOCALAPPDATA%\vb-agent\sessions` on Windows, `$XDG_DATA_HOME/vb-agent/sessions` or `~/.local/share/vb-agent/sessions` on Unix) |
| `--list-models` | — | standalone smoke check; requires `OPENAI_API_KEY` |

`vb-agent plugin check <id> [--plugin-dir <dir>] [--role loop|tool|compactor|web_search|web_extract|web_browser|all] [--json]`
validates a plugin's manifest and protocol behavior without running a task
(exit 0 = pass, 1 = fail, 2 = usage error). It is not a run selector; it is a
conformance gate for plugin authors. See `docs/plugin-development-playbook.md`.

## 3. Validation rules

- `--loop`: `react`, `focus`, `single`, or `plugin:<non-empty id>`. Anything else → exit 2.
- `--strategy-policy` / `VB_STRATEGY_POLICY` / `strategy_policy`: absolute, secret-free host
  path resolving canonically outside the worktree root to a strict v1 JSON strategy policy
  (`{"version":1,"default":"single","allow":["single"],"fallback":"single"}`). Combining a
  strategy policy with an explicit `--loop` / profile `loop` selector, using a relative or
  in-worktree path, or supplying it to `plan` / `/superplan` / managed `task` / `demo` → exit 2.
  Policy absence, unreadability, invalidity, unsupported version, unknown strategy, or missing
  capability never aborts the run; it journals `strategy_policy_invalid` and selects `single`
  using the fixed reason taxonomy. See [strategy policy](strategy-policy.md).
- `--provider`: `openai` or `mock`. Anything else → exit 2 (no silent mock).
- `--model` without `--provider openai` → exit 2 (no silent ignore).
- `--manifest` missing/unreadable/unparseable → exit 2.
- `--worktree` missing with `--manifest` → exit 2.
- `OPENAI_WIRE_API`: `chat` or `responses`. Anything else → exit 2.
- `VB_POLICY` / `--approval-mode`: `full`, `smart` or `ask` (alias `yolo` →
  `full`) on `run`. The legacy `default`, `shell` (native shell: `pwsh` /
  `powershell` on Windows plus legacy `sh`/`bash` when resolvable; `sh` /
  `bash` on Unix), and `workspace-dev`
  (`git`/`cargo`/`python`/`py`/`python3`/`node`/`rg`) presets remain for
  `demo` and legacy `--manifest` replay. A selector that is valid for a
  different mode is rejected with exit 2, never silently substituted.
  Anything else → exit 2.
- `run_command` accepts optional `cwd` (worktree-relative subdirectory,
  confined to the worktree) and optional `stdin` (text written to the
  child's stdin, then EOF; 64 KiB cap). Tool results record the
  host-resolved executable path (`resolved_exe=` line).
- `VB_DENY_PROGRAMS`: optional JSON array of direct executable basenames that
  every approval mode and verification must refuse. Not a transitive policy.
- `VB_APPROVAL_MODEL`: optional reviewer model for `smart`; it uses the
  configured endpoint and credential without the main model's provider pin or
  pricing.
- `VB_CONTEXT_BUDGET`: positive integer. Invalid or zero → exit 2.
- `OPENAI_TIMEOUT_SECS`: positive integer. Invalid or zero → exit 2. Each model
  attempt is bounded by `min(OPENAI_TIMEOUT_SECS, remaining run wall)`; the
  per-request deadline is the remaining model wall, not a fixed short window
  (the coarse window only sizes output-allowance tiers). A pre-header timeout
  (no response headers, no streamed deltas) is retried once while budget
  remains; a partial stream is never replayed. The 60s idle timeout applies
  only to streaming chunk reads.
- `OPENAI_PROVIDER_STRICT`: `1`/`0`/`true`/`false`. Anything else → exit 2.
- `OPENAI_PROVIDER_ORDER`: comma-separated non-empty slugs; empty entries → exit 2.
- A value-taking flag with no value (e.g. a trailing `--config`, `--profile`,
  `--loop`, `--strategy-policy`, `--provider`, `--model`, `--plugin-dir`, `--tool-plugin`) → exit 2.
  An omitted optional flag remains valid.

All errors are printed as `error: <message>` on stderr with exit code 2.

## 4. Configurable vs host-owned

**Configurable:** model, provider and base URL, wire API, loop, plugin dirs and
tool plugins, policy preset, context budget/policy, request timeout, provider
routing/strictness, pricing, and (via the manifest) budgets, scope paths,
verification plan, generated roots and candidate overrides.

**Host-owned — never configurable:** the completion seal, review-debt
discharge, verification discrimination, budget enforcement, cancellation,
journal durability, receipt authority, worktree confinement, policy admission,
and secret stripping. A plugin or loop can ask to finish; it cannot declare
itself finished.

## 5. Secrets

`OPENAI_API_KEY` is read from the environment only. It is never written to the
journal, the receipt, or any configuration snapshot. The plugin launcher
strips the **effective** credential env var (the configured `api_key_env`,
default `OPENAI_API_KEY`) explicitly by name, and additionally strips env vars
whose names contain `KEY`, `TOKEN`, `SECRET` or `PASSWORD` as defence in depth
(`src/plugin.rs`). On Windows env names are case-insensitive, so the explicit
comparison is case-insensitive there (`VB_AUTH` strips `vb_auth`); on Unix it
is exact. A credential carried by a non-standard env var name therefore cannot
be inherited by a plugin subprocess. `plugin check` has no config context, so
it strips the default credential name plus the heuristic.

## 6. Reproducibility

The journal records the task-contract and policy hashes
(`src/journal.rs:18–34`). For a full effective-configuration snapshot, see the
E1+E2 config file and snapshot below.

## 7. Declarative config file (E1) and effective-config snapshot (E2)

`--config <config.yaml>` selects an optional declarative config file;
`--profile <name>` selects a profile. The selected profile's merged values are
what actually resolve — `--profile` changes the effective configuration, not
just a label — and `--profile` requires `--config` (exit 2 otherwise). The file
is a *thin layer*: it resolves to the existing env vars, CLI flags and manifest
fields — there is no second runtime configuration system, and the source
manifest is never mutated.

```yaml
version: 1
profile: default          # selected profile (or --profile)
profiles:
  default:                # base values, merged under the selected profile
    provider: {kind: openai, base_url: "https://openrouter.ai/api/v1"}
    loop: react
    policy: default
    context_budget: 262144
  strict:                 # selected profile overrides/extends the base
    provider: {wire: responses, timeout_secs: 300, provider_order: [relace/fp4], strict: true}
    policy: shell
```

Provider and execution keys map onto existing mechanisms: `provider.*` → `OPENAI_*` /
`--provider` / `--model`; `loop` → `--loop`; `plugin_dir` → `--plugin-dir`;
`tool_plugins` → `--tool-plugin`; `strategy_policy` → `--strategy-policy` / `VB_STRATEGY_POLICY` (takes a path string, never inline policy content); `policy` → `VB_POLICY`; `context_budget` →
`VB_CONTEXT_BUDGET`; `pricing` → `VB_PRICE_*`; `budget`/`scope_paths` patch a
source manifest **in memory** or supply defaults for a flag-based run. Explicit
task CLI values take precedence for a flag-based run. `api_key_env` names the
key's env var — a name, never a value.

### Savant long context

For `ask` or `run`, use `--config examples/provider-profiles.yaml --profile subq`
with `SUBQ_API_KEY`. Leave `VB_CONTEXT_BUDGET` unset for automatic sizing.
Use `--prompt-stdin` for real inputs too large for argv (16 MiB UTF-8 limit);
the initial goal is pinned, not a pool of droppable evidence. `--max-output-tokens`
sets the **run** allowance, including reasoning; time and step limits still apply.

Only API-key Chat at `https://api.subq.ai/v1` with exact model `subq-savant-1.4`
gets the 4,194,304-token envelope. Other routes retain the 32,768 default.
The initial history target is window minus output reserve minus 2% (rounded
down, minimum 1,024). An explicit smaller `context_budget` or `VB_CONTEXT_BUDGET`
remains a history policy; an oversized or zero Savant target is rejected.

Resuming a session bound to a compactor under an earlier default target can be
refused with a bound-target mismatch: pin `VB_CONTEXT_BUDGET` to the value the
session was created with. Plain sessions without a compactor binding are
unaffected.
[Chat max_tokens](https://docs.subq.ai/endpoints/chat-completions-api/#token-limits)
shares the window with input. No lower independent Savant cap is assumed.

Default `truncate` keeps verbatim history until the target or estimated request
pressure warrants dropping the oldest safe prefix. The gate counts the final
messages (including tails), tools, tool mask and framing, reserving the same
remaining output sent on the wire. It carries forward a prior reported prompt
underestimate on matching prefixes. The checklist is advisory. If still too
large, the host refuses before committing the projection. Serialized JSON
bytes / 4 plus allowances are **not** a tokenizer guarantee. The provider can
still reject dense input. `trace-fold` and `progressive-summary` remain opt-in
with separate evidence limits; they are not full-window substitutes.

Inspect `context_envelope` in the effective snapshot, `context_admitted` or
`context_refused` in the journal. `context_truncated` describes staging;
`context_projection_committed` confirms application on this route. Check the
model record's `context.reported_prompt_fraction`,
`reported_cache_read_fraction` (cached / prompt), and `projection_committed`.
Null fractions mean unavailable, not zero. Admission is not a successful call;
provider usage, not a target or a cache classification, measures utilization.

### Reasoning and progressive summary

`provider.disable_thinking: true` is a config-only opt-in for API-key Chat
endpoints that accept `"thinking":{"type":"disabled"}`. It applies to the main
model, including streamed requests and its one-shot summary calls, not the
separate approval reviewer. Omit it or set it to `false` to send no `thinking`
field. Acceptance does not guarantee that the endpoint stops reasoning.

Independently, `progressive-summary` can summarize older completed turns with
string `reasoning` or `reasoning_content` on routes that permit replay without
those fields (currently `subq-savant-1.4` at `https://api.subq.ai/v1` on Chat).
The host omits them from both main and summary requests, not from the source
history or evidence. A summary cannot fork if replay state would reach the
summarizer, including structured reasoning, signed tool calls or Responses
output. Other context policies retain their existing replay behavior.

For durable `ask` or `run`, optionally set `summary_trigger_tokens` alongside
`context_budget` in the profile with `progressive-summary`. For example, a
trigger of `5000` and a budget of `12000` allow an early summary above 5000
while keeping 12000 as the hard history limit. These are estimates of serialized
canonical messages (including stored reasoning), not provider usage or the
size of the tool schemas. The trigger must be positive and below the effective
budget, including any `VB_CONTEXT_BUDGET` override. Omit it for strict
crossing-only behavior. Keep both settings fixed after the first commit.

In that early window, `context_summary_deferred` means the unchanged history
can still be dispatched: no eligible older prefix, no predicted savings
(the range costs at most the 64-token placeholder), or the first resumed request
must establish a real parent. The next ordinary completion (e.g. after a tool
reply) rechecks eligibility. Empty answers do not count as completed turns.
There is no extra root call, retry, or truncation. An early summary costs a
step and output tokens and must shrink history, not necessarily below the trigger.
Above the hard budget, a missing parent or no eligible unit remains terminal;
failed forks and invalid summaries are always terminal. A prepared event alone
is not a commit: check for a `vbag-summary-v2:<head>` compaction record and
reopen the session. The `run` receipt also reports `summary_projection_evidence_head`.

**Precedence is unchanged:** CLI > env > config file > default.

**Snapshot.** For every run — including CLI/env-only runs — an immutable,
secret-free effective-configuration snapshot is written beside the worktree
(`effective-config-<sha256>.json` in `<worktree>.vb-agent/`) after resolution
and before execution, together with `resolved-manifest-<sha256>.json`. It is deterministic (compact
JSON, fixed field order) and SHA-256 hash-addressed; the CLI prints
`config: <path> (sha256 <hash>)`. The snapshot records only the key's env var
name and presence, never its value.

## 8. Operator prompt, project instructions, and skills

All three are opt-in through the explicitly selected YAML config. For example:

```yaml
profiles:
  default:
    prompt:
      system_file: SOUL.md
      project_instructions: true
      instruction_dir: src     # optional; default is the worktree root
      skills_dir: shared       # optional operator-controlled Agent Skills directory
      project_skills: true     # also admit <worktree>/.agents/skills
  plain:
    prompt: {}                # clear the inherited block
```

The selected profile replaces the entire `prompt` block if it supplies one;
otherwise it inherits the `default` block. Relative `system_file` and
`skills_dir` paths are relative to the selected config file's directory.
There is no implicit home lookup, environment override, or loading of repo
configuration. Use these settings with an explicit worktree, not the synthetic
`demo` fixture. `SOUL.md` is a conventional name, not a special file lookup.

- **Operator prompt:** plain UTF-8 Markdown, at most 32 KiB. The operator
  section follows the Runtime's nonreplaceable instruction and capability
  section. It cannot change tools, scope, budget, command approval, or the
  authorized verifier. Neither section supports interpolation or includes.
- **Project guidance:** root `AGENTS.md`, or root `CLAUDE.md` only if
  `AGENTS.md` is absent. An empty `AGENTS.md` suppresses that fallback.
  With `instruction_dir`, check each directory from the root through that
  worktree-relative directory for `AGENTS.md`; do not scan siblings or walk
  above the root. Use forward slashes, at most eight components. Deeper rules
  take precedence within their subtree, below the explicit task and operator
  guidance. Project Markdown is not an authorization to run listed commands.
  The combined input is limited to 32 KiB.
- **Skills:** immediate `<name>/SKILL.md` packages in the supplied roots use
  [Agent Skills](https://agentskills.io/specification) YAML `name` and
  `description` plus a Markdown body. The directory and name must match.
  The catalog lists qualified IDs and descriptions in ID order. Same-named
  entries remain distinct (`operator:repair-add`, `project:repair-add`).
  Collisions and safe-to-name unusable entries are reported in the prompt,
  snapshot, and journal; unsafe names are counted without being echoed.
  There are no bare aliases and no fallback: a malformed `operator:repair-add`
  is refused, and a valid `project:repair-add` requires explicit selection.
  An over-limit catalog is refused (32 admitted skills, 128 entries visited
  per root). `load_skill` takes the exact ID (e.g. `{"name":"operator:repair-add"}`)
  and reads its body on demand as lowest-precedence procedure. It does not
  run commands, install dependencies, or interpret `allowed-tools`. A loaded
  skill's UTF-8 companion files can be read with `read_file`
  (e.g. `{"skill":"operator:repair-add","path":"references/guide.md"}`)
  after loading it. Paths stay inside the package; hidden paths, traversal,
  and symlinks/reparse points are not admitted by this loader. This read
  surface grants no write or execution authority and never supplies worktree
  review evidence. Skill and companion files are bounded at 32 KiB per read;
  discovery only needs the frontmatter (at most 8 KiB).

The operator/project text and skill metadata are fixed for a run. A skill's
first successful load binds its exact bytes; if its frontmatter has changed
since discovery or its body has changed after the first load, start a new
run. Companions are read on request, not snapshotted or automatically loaded.
Checkpoints keep the pinned instructions and catalog. If a previous tool
result is no longer in history, load the skill again. Reads consume tool and
wall time and do not borrow the final-verification reserve. Initial discovery
is accounted for separately as setup time. Byte/estimated
context limits do not guarantee exact provider token counts or an OS-level
I/O deadline on stalled storage.

The effective-config snapshot records the renderer version and source slots
(including project depth), paths, and digests, not prompt bodies. A skill's
startup digest identifies its frontmatter, not its body. The run journal
binds the rendered prefix, records full-file hashes
on skill/companion reads, and distinguishes a skill result from its first
confirmed inclusion in a completed model request. A digest does not recover
overwritten bytes. Use only content intended for the selected model and
trusted loop: tool output and compaction evidence can contain file text.

### Public API and plugin compatibility

`load_skill` is a reserved built-in tool name even when the skill catalog is
disabled. A tool plugin declaring this name is rejected during manifest
validation; rename that tool before upgrading. With no admitted skills,
`load_skill` is not advertised and dispatch treats it as unknown. In that
case a `read_file` call still uses the worktree, ignoring an extra `skill`
key as before. When skill routing is available, `load_skill.name` and
`read_file.skill` take exact qualified IDs instead of the original candidate's
bare names.

Rust consumers have optional `Profile.prompt`, `ResolvedConfig.prompt`, and
`Snapshot.prompt_context` fields. Exhaustive struct literals must supply the
new field (usually `None`), or use default construction where available.
`Engine::with_bound_context` accepts a host-prepared `PreparedContext` in
addition to the optional compactor. `Engine::new`, `with_secret_envs`, and
`with_bound_compactor` remain available and do not implicitly enable context.
No plugin protocol version change is needed.
