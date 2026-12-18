# vb-agent plugin protocol (EXPERIMENTAL)

Status: **experimental**. This protocol is not frozen. It will change while it
remains experimental. The `loop`, `tool`, `compactor` (opt-in, §8), `web_search`, `web_extract` (§9) and
`web_browser` (§9b) roles are implemented; `hook` and `provider` remain
reserved. Do not build long-lived integrations against it yet.

This document is the complete public contract for vb-agent plugins. If
something is not documented here, it is not guaranteed. You do not need to
read the Rust source to write a plugin.

Design principles:

- The **protocol is the source of truth**. Any SDK (future, optional) is a
  convenience layer over exactly what is documented here.
- The host owns all guarantees: budgets, tool policy, journaling,
  verification, cancellation, and the final receipt. A plugin can *ask* to
  finish; it can never declare itself finished.
- Plugins are **trusted code**. A subprocess plugin runs with your full user
  privileges (filesystem and network unrestricted). Only install plugins
  from sources you trust. There is no sandbox in this experimental version.

---

## 1. Plugin layout and manifest

A plugin is a directory containing `plugin.json` plus the entry program:

```
my-plugin/
  plugin.json
  loop.py            # or any executable in any language
```

`plugin.json`:

```json
{
  "id": "my-plugin",
  "version": "0.1.0",
  "protocol_version": "1",
  "roles": ["loop"],
  "backend": "subprocess",
  "entry": {"command": ["python3", "loop.py"]}
}
```

| Field | Meaning |
|---|---|
| `id` | Unique plugin id. Directory name should match it. |
| `version` | Plugin's own version string (free-form). |
| `protocol_version` | Wire protocol version. Must be `"1"`; the host refuses anything else. |
| `roles` | Roles this plugin implements. `"loop"`, `"tool"`, `"compactor"`, `"web_search"`, `"web_extract"`, and `"web_browser"` are dispatched by the host. `"hook"`, `"provider"` are reserved names (see §8–§9). |
| `backend` | Must be `"subprocess"`. Other values are refused. |
| `entry.command` | argv for the entry program. `command[0]` is resolved relative to the plugin directory if it contains a path separator; arguments that are files inside the plugin directory are hashed for identity (see §10). |
| `api_key_env` | Optional (string or array of env var names matching `[A-Za-z_][A-Za-z0-9_]*`; names only, never secret values). For `web_search`/`web_extract` plugins, passed through **only** to the selected plugin that declares them, never to other plugins, and never bypassing host LLM `secret_envs` or `DEFAULT_SECRET_ENVS` (`OPENAI_API_KEY`). Validated whenever non-empty. |
| `endpoints` | Optional array of upstream `http://`/`https://` endpoint URLs declared by `web_search`/`web_extract` plugins. Validated against the IMDS floor at load time and filtered through `WebPolicy::check_fetch_origin` before spawn. Empty `endpoints` means the host applies no pre-spawn endpoint-admission filter (see §9). |

Install = copy the directory into a plugin directory and select it at run
time. There is no registry and no updater.

Discovery order for `--loop plugin:<id>` (and `plugin:<id>` web/tool/compactor selectors):

1. `--plugin-dir <dir>`: `<dir>/<id>/plugin.json`, then `<dir>/plugin.json`.
2. `VB_PLUGIN_DIR` (single directory), then `VB_PLUGIN_PATH` (path-list).
3. For bundled default web plugins (`keyless-ring`) only, when not found in explicit operator roots, provenance-bound bundled discovery checks a single trusted bundle root (`VB_BUNDLED_PLUGIN_DIR` if explicitly configured, otherwise `<exe_dir>/plugins` directly adjacent to the running executable — never CWD, never ancestor traversal, and never compile-time build-host paths). Any artifact resolved from the bundled root must match the binary's pinned bundled `manifest_sha256` and `code_sha256` before execution; mismatched or tampered bundled artifacts fail closed. Explicit `--plugin-dir`, `VB_PLUGIN_DIR`, and `VB_PLUGIN_PATH` always take precedence and retain their existing explicit-plugin policy.

Windows note: `python3` may resolve to the Microsoft Store execution-alias
stub. If your plugin misbehaves on Windows, try `python` or an absolute
interpreter path in `entry.command`. The host intentionally does not set
`CREATE_NO_WINDOW` for plugin processes.

---

## 2. Transport framing

- The host spawns your entry command with **stdin and stdout as pipes**,
  one JSON object per line (newline-delimited), UTF-8.
- **stdout is the protocol channel.** Never print anything else to stdout;
  diagnostics go to stderr (the host captures a stderr tail into the journal
  on exit).
- Messages are strictly alternating request/response after the handshake:
  you send one request, read one response, then send the next. The host
  never sends unsolicited messages.

Request (you → host):

```json
{"id": 7, "method": "llm.complete", "params": { ... }}
```

Response (host → you):

```json
{"id": 7, "ok": true, "result": { ... }}
```

or, on error:

```json
{"id": 7, "ok": false, "error": {"code": "budget_exhausted", "message": "..."}}
```

`id` is chosen by you (any number, increasing recommended). The host echoes it.

Error codes you may receive, and what to do:

| Code | Meaning | Plugin behavior |
|---|---|---|
| `budget_exhausted` | Host step/wall/output budget is spent. | Stop. Send `loop.done` and exit. |
| `provider_error` | Model call failed or was cancelled. | Stop. Send `loop.done` and exit. |
| `invalid_params` | Your params were malformed (e.g. bad tool call). | Fix the call and retry, or stop. |
| `unknown_method` | Host does not implement that method. | Do not retry; fix your code or stop. |
| `plugin_finished` | Host already issued a receipt. | Exit immediately. |

---

## 3. Handshake (read this carefully)

1. The host sends one request:

```json
{"id": 0, "method": "init", "params": {
  "protocol_version": "1",
  "intent": "execute",            // or "general"; absent on old hosts => "execute"
  "contract": { ... TaskContract ... },
  "tool_schemas": [ ... ],
  "messages": [ ... ],          // system + user messages the host prepared
  "plugin": {"id": "...", "version": "..."}
}}
```

`intent` (additive; protocol version unchanged) tells a dual-mode loop
plugin which completion service to use: `finish.try_complete` /
`finish.final_verify` under `execute`, `finish.general` under `general`.
Treat an absent field as `execute`.

2. **You reply with a *response*, not a request:**

```json
{"id": 0, "ok": true, "result": {"ready": true}}
```

3. The host does **not** ack your reply. Do not wait for one. Your next
   message is your first request.

> **Pitfall that bit us:** if the host acked the init reply, your stream
> desynchronizes by one line (every response you read belongs to the
> previous request). The current host does not ack. If your plugin reads an
> unexpected response shape on its first call, check this first.

---

## 4. Loop role: host services

A loop plugin drives the run by calling these host services. The host
executes each one against its own runtime (budgets, journal, policy,
verification) and returns the result plus the current `messages` state
where relevant.

> **Always adopt the returned `messages`.** Every stateful service returns
> the host's authoritative conversation state after the call. It may differ
> from what you sent in (the host appends verified tool results, verifier
> feedback, and budget notices). Discarding it sends your next request on a
> stale conversation — the single most common bug in first plugins.

### `llm.complete`

Params: `{"messages": [...]}` (optional; defaults to the host's messages).
Result:

```json
{
  "text": "...",                       // string or null
  "tool_calls": [
    {"id": "1", "name": "apply_patch", "args": { ... }, "extra_content": { ... }}  // extra_content: optional provider-opaque extras on the call (e.g. Gemini thought_signature); omitted when absent
  ],
  "usage": {"prompt_tokens": 0, "completion_tokens": 0, "estimated": true, "cost_usd": null},
  "reasoning": ...,                   // string/array or null (native wire key)
  "reasoning_key": "reasoning",       // which key reasoning arrived under
  "reasoning_details": ...,           // semantic reasoning blocks or null
  "responses_output": ...,            // verbatim Responses output array or null
                                      // (typed transport replay state, Responses wire)
  "finish_reason": "tool_calls",      // normalized: stop | tool_calls | length | ...
  "messages": [ ... ]                  // host message state after the call
}
```

The host counts this as one step, journals it, and enforces budgets. If the
budget is exhausted it returns `budget_exhausted` instead of calling the model.

**History admission, provenance lineage, and review evidence (F3 / WP-7).**
Supplying `messages` to `llm.complete` is admitted only after structural
validation (provider-ready, zero unanswered tool calls) AND exact-prefix
provenance lineage validation against the host's current authoritative history:
only an identical round-trip, an exact-prefix truncation (retaining the pinned
prefix, committed sealed summaries, and committed trace-fold source bindings),
or an exact-suffix extension is accepted. Newly appended suffix occurrences are
classified with non-operator plugin origins (`HostInstruction`, `Assistant`,
`Tool`, or `System` — never `UserTurn`, `AssistantTerminal`, or
`SealedSummary`); retained prefix occurrences keep their original host
authority verbatim. Divergent in-place modification, reordering, or insertion
before existing origin-bearing occurrences is rejected fail-closed with
`invalid_params` without mutating history or dispatching to the provider.
An identical `messages` parameter (or omitting `messages`) preserves pending
review observations and retained completion state; when a session store is
attached, a changed candidate persists synchronously before provider dispatch
and on write failure returns `session_write_failed` while restoring the
previous in-memory history (sessionless runs perform no durable write, and a
late failure during a multi-message append does not undo records already
committed on disk). Review obligations
(`git_diff`/`read_file` discharge) remain bound to the exact delivered evidence
bytes, and tampering with a pending skill result still fails closed with
`skill_delivery_refused`.

**Incoming batch validation.** Every provider response's tool batch is
validated against retained history AND the attempt's consumed-id registry
before any dispatch (a batch mixing fresh + consumed ids rejects before
anything runs). Direct `tools.execute` RPC dispatches pass the same gates
after the batch-order check. Ids are unique within an attempt (attempt =
prepare→restart); a consumed id is rejected unconditionally, even when
restored as pending. Calls execute only as issued: a pending
provider-issued id must match its bound name and arguments. Diagnostics:
`completion_batch_rejected`, `tool_id_rejected`, `tool_envelope_mismatch`
journal events.

### `tools.schemas`

Result: `{"schemas": [...]}` — the OpenAI function schemas of built-in tools.

The `run_command` description is derived from the run's policy manifest
as EFFECTIVE admission (first entry per normalized executable; token
boundaries unambiguous; prefixes note that further trailing arguments
are permitted), so custom policies disclose exactly what they actually
admit; admission is enforcement-side, disclosure is informational.

### `tools.execute`

Params: one tool call: `{"id": "1", "name": "apply_patch", "args": {...}}`.
Result:

```json
{"ok": true, "output": "...", "truncated": false, "policy": "ADMITTED",
 "messages": [ ... ]}
```

This goes through the host's policy-gated executor (worktree confinement,
command allowlist, output caps). Tool output is **untrusted data** — the
host already marks it as such in the message stream; treat it the same way.

After every mutation-capable call (builtin edits, V4A patches, shell
commands, plugin tools), the host reconciles the worktree's actual effects
against the candidate checkpoint: every changed path becomes a review
obligation — tracked or in-scope paths anywhere (including under `target/`
and `Cargo.lock`), while untracked out-of-scope build output is absorbed
as non-candidate. Snapshot trees include ignored candidates (seeded from
the real index; in-scope paths force-included), and renames report both
endpoints so deletions register. Deleted untracked files need no review
(tracked deletions keep diff-reviewable debt). Failed calls' partial
effects are reconciled too. Baseline and restart checkpoints reconcile
through the same boundary instead of adopting snapshots blindly; the
inconclusive-verification identity tracks candidate state only, so
artifact churn cannot reset it.

Item 3 shared green tail: when the call finishes a batch (no pending
calls remain) and is a green verification command (exact verification-plan
argv, `exit_code=0`) with all review obligations discharged, the host
verifies and returns `"complete": true` with a `"receipt"`, like built-in
ReAct. A plugin that sees `complete` should send `loop.done`. Verifier
failures still flow through `finish.try_complete`; a timeout is `FAIL`,
never `REGRESSION` (only normal now-failing steps regress).

### `session.messages.get` / `.append` / `.set` / `.append_assistant`

Read or update the host's conversation state. Params: `{"messages": [...]}`.
Result: `{"messages": [...]}`.

- **`session.messages.append`** takes **new suffix messages to append** (not a
  replacement history), validates the resulting cumulative history (allowing a
  temporarily unanswered final tool batch), and assigns non-operator plugin
  origins (`HostInstruction`, `Assistant`, `Tool`, or `System` — never
  `UserTurn`, `AssistantTerminal`, or `SealedSummary`) to the appended entries.
- **`session.messages.set`** takes a **candidate full history** and enforces
  exact-prefix provenance lineage against the host's current authoritative
  history: only an identical round-trip, an exact-prefix truncation (retaining
  the pinned prefix, committed sealed summaries, and committed trace-fold
  source bindings), or an exact-suffix extension with non-operator plugin
  origins is accepted; divergent in-place edits, reordering, or insertions
  before existing occurrences return `invalid_params`. Unlike `llm.complete`,
  explicit `session.messages.set` always clears the retained completion and
  pending review observations, even on an identical round-trip.

When a session store is attached, both `.append` and `.set` persist before
acknowledging success (sessionless runs perform no durable write). On write
failure they return `session_write_failed` and restore the previous in-memory
history; rollback applies to in-memory state only and does not undo records
that were already durably committed during an incremental multi-message append.

**`session.messages.append_assistant`** takes no params and appends the
last `llm.complete` response as the assistant turn. The host builds it
losslessly (content, tool calls with the original argument string,
reasoning under its native key, `reasoning_details`, and typed
`responses_output` replay state); plugins must not
reconstruct assistant messages in their own language. Call it once after
each `llm.complete` — for tool calls and for tool-free turns alike,
before executing tools or calling `finish.*`. A plugin that needs to
withhold a turn simply does not call it. Calling it twice for one
completion is an `invalid_params` error; the retained completion is
cleared by `session.messages.set` and checkpoint restart.

Tool calls must execute in batch order: the host rejects an
out-of-order `tools.execute` without executing it. When deferring a
call, append its synthetic `tool` reply at its position in the batch
(one `session.messages.append` per position, or an in-order batch);
never execute allowed calls first and defer afterwards across positions.

> Migrating: replace any manual `{"role": "assistant", ...}` construction
> (including `json.dumps(args)` re-serialization) with
> `session.messages.append_assistant`. The old `session.messages.append`
> assistant path remains valid for hand-built user/tool messages.

After an `llm.complete` that returns tool calls, append the assistant message
carrying them (OpenAI format) before executing, exactly like:

```json
{"role": "assistant", "content": "...",
 "tool_calls": [{"id": "1", "type": "function",
                 "function": {"name": "apply_patch", "arguments": "{...}"}}]}
```

### `budget.status` / `cancel.status`

`budget.status` result: `{"steps_used", "max_steps", "elapsed_seconds",
"max_wall_seconds", "in_final_reserve", "exhausted"}`. Check `exhausted`
before each model call; the host enforces it regardless, but checking lets
you exit cleanly. `cancel.status` result: `{"cancelled": bool}`.

### `finish.try_complete`

Ask the host to complete. The host runs its review gate and verification
plan through the single completion seal: it reconciles post-verification
mutations as review debt, enforces budgets/cancellation, and only then
certifies the exact verified tree. A candidate changed during verification
is never certified. Result: `{"complete": bool, "hard_stop": bool, "receipt": {...}}`
(`receipt` present whenever the host produced one — including an incomplete
verdict, so the plugin can inspect why completion was refused; absent only when
the host could not produce a receipt at all). Any verdict/receipt fields
you send in params are **ignored** — completion is decided solely by host
verification. If `complete` is false and `hard_stop` is false, the host has
pushed verifier/review feedback into the message state; continue the loop.
If `hard_stop` is true, stop.

### `finish.final_verify`

Verify-and-finish inside the host's final-verification reserve. Same result
shape. Use when `budget.status` reports `in_final_reserve`.

### `finish.general`

Seal-free delivery for **General** runs (`init.intent == "general"`).
After appending the final assistant turn via
`session.messages.append_assistant`, call `finish.general`. Any
`answer`/`verdict`/`receipt`/`termination` fields you send are **ignored**:
the host captures the answer itself from the appended session message.
Provenance note (NB-I4): the host verifies the final message's
role/content/tool-call state, not the exact call path that appended it;
plugins are trusted code, so a hand-built assistant message via
`session.messages.append` reaches the same capture. A prompt beginning
with `-` must use `--goal` (a leading `-` parses as a flag).
Result: `{"accepted": bool, "termination": "...", "delivered": bool, "answer": string|null}`
(plus `refusal_reason` on refusal). `accepted: true` means the host gate
passed at that moment; durable `delivered` is confirmed only at final
reconciliation after `loop.done`. On refusal you may keep driving
tools/model or send `loop.done`; the final outcome then uses the stored
host refusal reason. In an Execute run `finish.general` is refused with
`{"accepted": false, "termination": "refused_wrong_intent", "delivered": false}`
and nothing is stored. Against an old host you receive `unknown_method`:
treat that as "host has no General mode" and fall back to `loop.done`.

Legacy plugins that only call `finish.try_complete`/`finish.final_verify`
are refused in General with `termination: "refused_wrong_intent"`
(`hard_stop: false` on `finish.try_complete`), store nothing, and end
`stopped_without_answer` at `loop.done`/budget exhaustion. Execute
behavior is unchanged. In General, `budget.status` always reports
`in_final_reserve: false`.

### `loop.done`

Signal voluntary exit. Result: `{"done": true}`. Exit the process after
sending it. If no host-issued receipt is stored, the run ends `INCOMPLETE`.

Exiting without `loop.done` (crash, EOF) also ends the run as `INCOMPLETE`
with the cause journaled. There is no way for a plugin to produce a
`COMPLETE` receipt except through `finish.*`.

**Receipt semantics.** The receipt the host returns is authoritative as of the
finish call that produced it. A `COMPLETE` verdict certifies the exact tree the
host verified at that moment; it is not re-derived from how the plugin process
shuts down. After a `COMPLETE` receipt the host refuses further tool execution
and kills a plugin that does not exit — that shutdown outcome does not by
itself change the verdict. The one post-finish downgrade is journal durability:
if the terminal journal writes are not durable, a `COMPLETE` verdict downgrades
to `INCOMPLETE`. A `finish.*` call that returns `complete: false` stores that
incomplete receipt as the last host-issued one; continue the loop and call
`finish.*` again — a later call replaces it.

---

## 5. Minimal loop skeleton (Python)

```python
import json, sys

_next = [1]
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()

def call(method, params=None):
    rid = _next[0]; _next[0] += 1
    send({"id": rid, "method": method, "params": params or {}})
    resp = json.loads(sys.stdin.readline())
    if not resp.get("ok"):
        if resp["error"]["code"] in ("budget_exhausted", "provider_error"):
            return None
        raise SystemExit(f"host error {resp['error']}")
    return resp.get("result", {})

init = json.loads(sys.stdin.readline())          # host -> you: init request
messages = init["params"].get("messages", [])
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})  # reply

while True:
    status = call("budget.status") or {}
    if status.get("exhausted"):
        break
    if status.get("in_final_reserve"):
        call("finish.final_verify"); break
    resp = call("llm.complete", {"messages": messages})
    if resp is None:
        break
    messages = resp.get("messages", messages)
    # Host-owned lossless append (tool and tool-free turns alike).
    messages = (call("session.messages.append_assistant") or {}).get("messages", messages)
    tool_calls = resp.get("tool_calls") or []
    if not tool_calls:
        out = call("finish.try_complete") or {}
        if out.get("complete") or out.get("hard_stop"):
            break
        messages = (call("session.messages.get") or {}).get("messages", messages)
        continue
    for tc in tool_calls:  # always in batch order
        res = call("tools.execute", tc)
        if res is None:
            return
        messages = res.get("messages", messages)
call("loop.done")
```

Working examples live in `plugins/poc-react-loop/` (ReAct-like) and
`plugins/poc-batch-loop/` (verify-first, batched tools).

---

## 6. Running and debugging your plugin

```bash
vb-agent --loop plugin:<id> --plugin-dir <dir>          # demo fixture (mock model)
vb-agent --loop plugin:<id> --plugin-dir <dir> \
         --provider openai --model <model> \
         --manifest <contract.json> --worktree <dir>    # real task
```

`--loop react` (the default) needs no plugin directory.

Debug via the journal (`journal.jsonl` in the worktree):

- `plugin_spawned` — `spawn_ms`, backend.
- `plugin_rpc_stats` — per-method call counts and timings.
- `plugin_end` — `reason` (`plugin_exited`, `cancelled`,
  `wall_budget_exhausted`, `protocol_error`), exit code, `stderr_tail`.
- `plugin_protocol_error` / `plugin_unknown_method` / `plugin_load_error` —
  protocol and manifest problems.

A mock host for developing without Rust or cargo fixtures is at
`docs/workshop/mock_host.py` (see the Workshop skill).

### Checking your plugin

`vb-agent plugin check <id> [--plugin-dir <dir>] [--role loop|tool|compactor|web_search|web_extract|all] [--json]` validates the manifest and
speaks the real protocol to your plugin, reporting actionable diagnostics
for the handshake, framing, tool-call pairing, message adoption, completion
semantics, web capability probe responses, unknown methods, and exit/settlement
behavior. For `web_search` and `web_extract`, `plugin check` sets `probe_mode: true`
and `allow_loopback_override: false` in `init` so plugins return offline
synthetic conformance responses with zero live network egress. `--json` emits a
machine-readable report. See `docs/plugin-development-playbook.md` for the
full create/validate/run/swap workflow.

---

## 7. Tool role (implemented)

A `tool`-role plugin declares its tools in the manifest:

```json
{
  "id": "my-tools",
  "version": "0.1.0",
  "protocol_version": "1",
  "roles": ["tool"],
  "backend": "subprocess",
  "entry": {"command": ["python3", "tool.py"]},
  "tools": [
    {"name": "word_count", "description": "...",
     "parameters": {"type": "object", "properties": {"text": {"type": "string"}},
                    "required": ["text"]}}
  ]
}
```

Host rules:

- Tool names must match `[a-z][a-z0-9_]*`, be unique across all registered
  plugins, and never shadow a built-in tool (`read_file`, `write_file`,
  `apply_patch`, `apply_patch_v4a`, `run_command`, `run_tests`, `run_lint`,
  `git_diff`, `list_files`, `search_files`, `git_status`, `git_snapshot`,
  `load_skill`, `web_search`, `web_fetch`, `web_artifact_read`,
  `browser_open`, `browser_navigate`, `browser_snapshot`, `browser_act`,
  `browser_screenshot`, `browser_close`, `browser_eval`, or built-in
  planning/task-plan tools).
  Violations refuse startup (the run ends `INCOMPLETE` with
  `plugin_load_error` journaled; the CLI exits 2).
- The host spawns one long-lived subprocess per tool plugin, merges the
  declared schemas into the schemas served to the model, and routes calls
  by name. Registration is journaled (`plugin_spawned` with identity
  hashes, `role: "tool"`); shutdown journals `plugin_rpc_stats` /
  `plugin_end`.
- Select tool plugins with repeated `--tool-plugin <id>` flags (same
  discovery rules as `--loop plugin:<id>`).

Wire protocol (same transport and handshake as §2–§3):

1. Host sends `init` with `params`: `protocol_version`, `plugin` {id,
   version}, `tools` (declared names). Reply with a *response*, not a
   request; the host does not ack.
2. Per call, the host sends:

```json
{"id": 3, "method": "execute", "params": {"name": "word_count", "args": {"text": "..."}}}
```

Reply with:

```json
{"id": 3, "ok": true, "result": {"output": "...", "truncated": false}}
```

On failure reply `{"id": 3, "ok": false, "error": {"code": "...", "message": "..."}}`;
the model then sees the error as the tool result.
3. The host closes stdin at shutdown; exit.

The host journals tool calls exactly like built-in tools and marks their
output `[UNTRUSTED tool result ...]`. Plugin tool output is **untrusted
data**. A plugin that times out or crashes fails that call with
`PLUGIN_ERROR`; it does not hang the run.

Working example: `plugins/poc-tool-wordcount/`; development aid:
`docs/workshop/mock_tool_host.py`.

---

## 8. Compactor role and reserved roles

Select `--compactor plugin:<id>` (also `VB_COMPACTOR` or profile `compactor`);
lookup uses `--plugin-dir`, `VB_PLUGIN_DIR`, then `VB_PLUGIN_PATH`. IDs are
1–128 ASCII letters, digits, hyphens or underscores, starting alphanumeric.
The default remains `truncate`; `trace-fold` and `progressive-summary` are the native opt-ins.

The compactor session is **one process per proposal**, with no host services:

1. Host sends `{"id":0,"method":"init","params":{"protocol_version":"1","contract":"vbag-compactor-ndjson/1"}}`.
   Reply exactly `{"id":0,"ok":true}`.
2. Host sends one `compact.propose` request with a positive run-local numeric
   `id`, then closes stdin. `params` contains the bound `descriptor`,
   `limits: {target_tokens, remaining_ms}`, and `input: {revision, digest, units}`.
   Each unit contains `source: {index, id, digest}`, `cost_tokens`, and
   `replacement_tokens` (null if ineligible). No messages, tool schema, or
   capabilities cross this role boundary. Target 0 disables the token cap.
3. Reply on stdout with exactly one newline-terminated UTF-8 response:
   `{"id":N,"ok":true,"result":{"descriptor":D,"revision":R,"input_digest":H,"proposal":{"kind":"keep"}}}`.
   Echo the request descriptor, input revision and digest. To select whole
   eligible units use `{"kind":"replace","edits":[...]}` with exact SourceRefs
   in increasing index order. Refuse with `{"id":N,"ok":false}`. No callbacks,
   extra fields or additional frames are allowed, including after a valid reply.
4. Close stdout and exit 0. The host requires response cardinality through EOF,
   a clean exit and stdio/owned-tree settlement before host validation or
   dispatch. Each frame is capped at 4 MiB; the exchange has a five-second cap,
   further shortened by the host deadline. Cancellation is terminal.

`vb-agent plugin check <id> --role compactor --plugin-dir <dir>` runs the same
transaction on a pinned synthetic input. The run descriptor binds manifest
and discovered entry-code hashes, target tokens and deployment identity.
Compactor code remains trusted OS-user code, not sandboxed. The host retains
source recovery, proposal validation, journaling, tools, verification and receipts.

Reserved roles:

- **`hook`** — event filter (allow/modify/veto around tool calls and
  completion). Must meet a strict latency budget; design deferred.
- **`provider`** — unary `complete` (streaming deferred). Credential
  handling and cost accounting need explicit design before this role opens.

The loop and tool roles are the reference implementations for how any role
will work: manifest-declared, subprocess-spawned, host-guaranteed.

---

## 9. Web capability roles: `web_search` and `web_extract` (implemented)

The `web_search` and `web_extract` roles extend the subprocess plugin contract
for interchangeable search and content-extraction backends (`plugin:<id>` in
`web.search.chain` / `web.extract.chain`). Plugin IDs must match
`[a-z0-9][a-z0-9_-]{0,63}`.

### 9.1 Handshake, `probe_mode`, and endpoint overrides

Web plugins use the same NDJSON v1 stdio framing (§2–§3) with one long-lived
subprocess per plugin id per run (lazily spawned on first dispatch and settled
through the runtime shutdown path):

1. Host sends `init`:

```json
{"id": 0, "method": "init", "params": {
  "protocol_version": "1",
  "roles": ["web_search", "web_extract"],
  "probe_mode": false,
  "allow_loopback_override": false,
  "plugin": {"id": "keyless-ring", "version": "0.1.0"}
}}
```

2. Plugin replies with `{"id": 0, "ok": true, "result": {"ready": true}}`. The
   host does not ack.
3. **`probe_mode: true`** is sent by `vb-agent plugin check --role web_search|web_extract`.
   In probe mode, plugins must answer `web.search` / `web.extract` with a valid
   offline synthetic payload without performing live network requests.
4. **`allow_loopback_override` (test-only, F5):** Always `false` in ordinary
   runtime and CLI execution and in `plugin check`. Host unconditionally strips
   `PROBE_ONLY_PLUGIN_ENVS` (`VB_RING_ENDPOINTS_JSON`) from plugin environments
   when `allow_loopback_override` is `false`. Test-only harnesses may enable
   `allow_loopback_override: true` for local loopback stubs (`127.0.0.1`, `::1`,
   `localhost`); non-loopback overrides are rejected, host `WebPolicy` canonical
   endpoint admission still applies before spawn, and active test overrides are
   audited in `plugin_start` (`endpoint_override_mode: "test_loopback"`) and
   `degraded_reasons`.

### 9.2 `web.search` RPC schema

Host → plugin request:

```json
{"id": 1, "method": "web.search", "params": {
  "query": "rust reqwest",
  "limit": 5,
  "recency": "week",
  "timeout_ms": 10000,
  "policy": {
    "egress_mode": "public_internet",
    "fetch_allow": [],
    "fetch_deny": [],
    "allow_private_urls": false,
    "robots_txt": "respect",
    "allowed_endpoints": ["https://mcp.exa.ai/mcp"]
  }
}}
```

`recency` is `null` or `"day" | "week" | "month" | "year"`. `policy.allowed_endpoints`
is present whenever `plugin.json` declares non-empty `endpoints` and lists only
those declared endpoints admitted by `WebPolicy::check_fetch_origin`.

Plugin → host success response:

```json
{"id": 1, "ok": true, "result": {
  "provider": "exa",
  "hits": [
    {"title": "...", "url": "https://...", "snippet": "...", "published_at": "2026-11-01"}
  ],
  "recency_applied": false,
  "degraded_reasons": ["recency_not_supported"],
  "provider_attempts": [
    {"provider": "exa", "outcome": "ok", "latency_ms": 420}
  ]
}}
```

The host drops any hit whose `url` is not a valid `http://`/`https://` URL,
enforces the deployment `limit` cap, registers run-scoped `web_<sha256>`
citations, and if `recency` was requested while `recency_applied` is false,
ensures `plugin:<id>:recency_not_supported` is recorded in `degraded_reasons`.

### 9.3 `web.extract` RPC schema

Host → plugin request:

```json
{"id": 2, "method": "web.extract", "params": {
  "url": "https://docs.rs/reqwest",
  "format": "markdown",
  "timeout_ms": 15000,
  "max_bytes": 5242880,
  "policy": { ... }
}}
```

Plugin → host success response:

```json
{"id": 2, "ok": true, "result": {
  "provider": "firecrawl",
  "final_url": "https://docs.rs/reqwest/latest/reqwest/",
  "status_code": 200,
  "is_origin_error": false,
  "title": "reqwest - Rust",
  "content": "# reqwest ...",
  "content_kind": "markdown",
  "redirects": null,
  "ua_retried": null,
  "degraded_reasons": ["robots_delegated"],
  "provider_attempts": [
    {"provider": "firecrawl", "outcome": "ok", "latency_ms": 730}
  ]
}}
```

Semantic fidelity and host-enforced validation rules (F3):

- **`content_kind`:** Derived from the actual response (`result.content_kind`
  or conservative content inspection), never copied from requested `format`.
  If `format == "text"` and the response is `"markdown"`, the host keeps
  `content_kind: "markdown"` and records `plugin:<id>:format_not_supported`.
- **`robots_txt`:** External plugins fetch remotely outside the host HTTP stack;
  when `robots_txt == "respect"`, `plugin:<id>:robots_delegated` is disclosed
  in `degraded_reasons`.
- **`final_url` verification:** Before calling the plugin, the host validates
  the requested target URL (`validate_and_pin_hop`). After the call:
  - If `final_url` is present, the host re-validates it against `WebPolicy`,
    SSRF, and IMDS guards (discarding the body and failing closed on violation),
    records `final_url_verification: "delegated_reported"` (never `"verified"`,
    which is reserved for host-observed redirects in `builtin:http`), and
    appends `plugin:<id>:final_url_delegated`.
  - If `final_url` is omitted/null: under strict policy (`allowlist_only` or
    non-empty `fetch_deny`), the host discards the body and fails closed with
    `WEB_POLICY_DENIED` (`final_url_verification: "unverifiable"`); under
    non-strict `public_internet`, the result is returned with
    `final_url_verification: "unverifiable"` and `final_url_unverifiable` in
    `degraded_reasons`.
- **`redirects` and `ua_retried`:** Recorded as `null` when not observed and
  reported by the plugin (never fabricated as `0` or `false`).
- **Empty extraction:** Blank `content` with `status_code != 204` is mapped to
  failover-eligible `empty_extraction`, never reported as `ok`.

### 9.4 Error schema and failure-path attribution (F4)

On error, plugins reply:

```json
{"id": 1, "ok": false, "error": {
  "code": "rate_limited",
  "message": "all admitted keyless-ring providers are in rate-limit cooldown",
  "status": 429,
  "challenge_detected": false,
  "retry_after_ms": 45000,
  "provider_attempts": [
    {"provider": "exa", "outcome": "rate_limited", "status": 429, "latency_ms": 120, "cooldown_secs": 45, "reason": "HTTP 429: busy"}
  ],
  "degraded_reasons": ["exa:rate_limited"]
}}
```

Failover classification:
- **Failover-eligible** (advances explicit/default chain): `rate_limited`,
  `timeout`, `transport_error`, `provider_auth`, `provider_unavailable`,
  `empty_with_unresponsive_engines`, `empty_extraction`.
- **Non-failover** (stops chain immediately): `policy_denied`, `ssrf_blocked`,
  `origin_http_error` (e.g. target HTTP 404/403), `invalid_args`, `cancelled`.

The host preserves `provider_attempts`, `degraded_reasons`, and `retry_after_ms`
from `error` (and from post-call origin/guard failures) into the chain's
`attempted[]` receipts, tool output JSON, and `journal.jsonl` (`web_search_call`,
`web_fetch_call`, `web_degraded`, `web_policy_denied`) on both total failures
and mixed partial successes.

### 9.5 Default chains and the bundled Keyless Free-Tier Ring (`plugin:keyless-ring`)

- **Default chains (zero user configuration):** When `web` is enabled and the
  operator omits `web.search.chain` / `web.extract.chain` (and corresponding
  `VB_WEB_*_CHAIN` env vars), the defaults are:
  - Search: `["builtin:ddg_html", {"backend": "plugin:keyless-ring", "optional": true}]`
  - Extract: `["builtin:http", {"backend": "plugin:keyless-ring", "optional": true}]`
- **Native primary & explicit-chain provenance:** Native `builtin:ddg_html` and
  `builtin:http` always execute first on the default path; `plugin:keyless-ring`
  is invoked only after the native primary fails with a failover-eligible error.
  Default vs. operator-authored chains are distinguished by explicit
  configuration provenance (`search_chain_source` / `extract_chain_source`:
  `"default"` vs `"explicit"`), never by value equality. Any operator-authored
  `search.chain` or `extract.chain` — including one whose backend IDs match the
  default — is honored verbatim with zero ring injection, reordering, or silent
  downgrade to `optional: true`.
- **Policy & hash freezing:** At config resolution, `WebPolicy` freezes the
  resolved `manifest_sha256`, `code_sha256`, `api_key_env`, and `endpoints` of
  every bound web plugin into `WebSnapshot.plugins` and `PolicyManifest::hash()`.
  Runtime refuses to run if manifest/code bytes drift after resolution. Under
  `allowlist_only` (without ring hosts allowlisted) or `fetch_deny` matching all
  ring endpoints, the host denies the fallback **before spawning** with zero
  network requests.
- **Bundled `plugin:keyless-ring` vendor eligibility & rate-limiting boundaries:**
  Ships zero-key Streamable HTTP MCP support strictly for vendors whose
  first-party documentation, privacy disclosures, and terms were verified to
  permit general-purpose default anonymous AI-agent fallback (operational
  engineering assessment, not legal advice; ambiguous or restricted vendors fail
  closed):
  - `exa` (`https://mcp.exa.ai/mcp`): currently the sole bundled default-ring
    vendor; explicitly published keyless MCP (`web_search_exa`, `web_fetch_exa`)
    at Exa's unpublished free MCP rate limit; sequential concurrency `1`,
    immediate `429`/cooldown without inventing a numeric quota. Anonymous
    keyless MCP does **not** provide Zero Data Retention (ZDR), and Exa ToS §4.2
    restricts unauthorized redistribution/resale of outputs. Operators requiring
    ZDR or wishing to disable Exa can deny `mcp.exa.ai` via `web.policy.fetch_deny`
    or author an explicit chain.
  - `keenable` (`https://api.keenable.ai/mcp-public`) is **excluded fail-closed**
    from the default automatic ring: Keenable's data-privacy documentation
    states that keyless requests and results are logged and stored with no fixed
    retention period and are not covered by organization ZDR, and Keenable's
    Terms restrict API Output to internal business purposes, prohibit
    competitive use, and prohibit standalone third-party disclosure. Because
    VB-Agent's default path does not establish an internal-business-only or
    non-competitive context and its secret guard is not a personal-data filter,
    Keenable is excluded.
  - `firecrawl` (`https://mcp.firecrawl.dev/v2/mcp`) is **excluded fail-closed**
    from the default automatic ring because Firecrawl Terms of Service §5.d.1
    prohibit commercial use except as expressly authorized, and VB-Agent's
    general-purpose default runs do not restrict users to non-commercial use.
    Operators with explicit authorization may still configure `http:firecrawl`
    or a custom plugin explicitly.
  - `parallel` (`https://mcp.parallel.ai/mcp`) is **excluded fail-closed** from
    the default automatic ring: although Parallel's current MCP docs publish
    free keyless access at `https://mcp.parallel.ai/mcp`, Parallel's Acceptable
    Use Policy and Customer Terms contain agent/output/customer conditions whose
    applicability to default-bundled third-party fallback remains unestablished
    without explicit customer-terms clearance. Operators who accept Parallel's
    terms may author an explicit custom plugin.
  - **Rate-limit scope distinction:** Any client-side rate limiter implemented
    inside a plugin subprocess is strictly **per-plugin-process** and cannot
    globally enforce a vendor's cross-process or per-IP quota.
  - No live availability SLA or private ZDR guarantee is implied for any free
    keyless third-party tier.

### 9.6 Guaranteed (host-enforced) vs advisory / delegated boundaries

| Property | Boundary |
|---|---|
| Manifest schema, role checks, frozen `manifest_sha256` & `code_sha256` drift detection | **Host-enforced (guaranteed)** |
| Pre-dispatch target URL SSRF/IMDS/allow/deny/secret-egress screening & query secret screening | **Host-enforced (guaranteed)** |
| Pre-spawn `WebPolicy::check_fetch_origin` admission of declared `manifest.endpoints` | **Host-enforced (guaranteed)** when `endpoints` is non-empty; **not filtered** if `endpoints` is empty |
| Selected-plugin-only `api_key_env` pass-through; stripping host LLM `secret_envs`, `DEFAULT_SECRET_ENVS`, and `PROBE_ONLY_PLUGIN_ENVS` in normal mode | **Host-enforced (guaranteed)** |
| Post-call `final_url` re-validation, strict-mode rejection of omitted `final_url`, spillover artifacts outside Git worktree, non-discharge of code-review debt, journaled attribution | **Host-enforced (guaranteed)** |
| Subprocess & descendant termination and C6 settlement (`win_job::Job` / Unix process group) | **Host-enforced (guaranteed)** for lifecycle cleanup; **NOT an OS filesystem or network sandbox** |
| Remote HTTP dialing, intermediate redirect hops, DNS resolution, `robots.txt` honoring, and response format conversion inside external plugins/vendors | **Delegated / advisory** (not host-observed; disclosed via `delegated_reported`, `unverifiable`, and `degraded_reasons`) |

---

## 9b. Discrete browser capability role: `web_browser` (W4, implemented)

The `web_browser` role extends the NDJSON v1 subprocess capability seam for opt-in, discrete, host-governed browser automation (`web.browser.backend: "plugin:<id>"`; disabled by default with zero silent fallback).

### 9b.1 Manifest `browser_capabilities` and `init` Handshake

Every manifest declaring `"web_browser"` in `roles` MUST declare a strictly validated `browser_capabilities` object:
- `engine`: `"chromium" | "firefox" | "webkit" | "fixture"`
- `supports_request_interception`: `bool`
- `interception_scope`: subset of `["document", "redirect", "subresource", "xhr_fetch", "form_post", "websocket_handshake"]` (non-empty when `supports_request_interception: true`; strict interception under `allowlist_only` requires both `"subresource"` and `"redirect"`)
- `supports_network_telemetry`, `supports_download_control`, `supports_ax_snapshot` (required `true`), `supports_screenshot`, `supports_js_eval`, `supports_owned_launch`, `supports_attach_cdp`, `supports_isolated_profiles` (required `true`).

On `init` (`id: 0`), the host supplies `protocol_version`, `roles`, `probe_mode`, `allow_loopback_override`, `plugin`, `ownership` (`"owned" | "attached"`), `attach_cdp_url`, `profile` (`profile_id`, `kind`, `profile_dir`, `allowed_origins`), `download_policy`, and `policy` (`egress_mode`, `browser_allow`, `browser_deny`, `allow_private_urls`, `imds_blocked_hosts`). The plugin replies with `{"id": 0, "ok": true, "result": {"ready": true, "capabilities": {...}, "browser_pid": <pid>}}`. Runtime `init` may neither downgrade security-relevant capabilities (`WEB_ADAPTER_CAPABILITY_MISMATCH`) nor upgrade beyond the frozen manifest.

### 9b.2 Unary RPC Methods & Unified `ViewportObservation` Contract

All seven `browser.*` methods run strictly alternating over NDJSON v1 (`MAX_RPC_LINE_BYTES = 4 MiB`):
- `browser.open`: `{url?, viewport?, timeout_ms}` -> `{tab_id, url, final_url, viewport, status_code?, title?, navigation_epoch, network_events_summary}`. Owned mode always sends a clamped `viewport` (default `1280x720`); attached mode omits `viewport` unless explicitly supplied by the model.
- `browser.navigate`: `{tab_id, url?, direction?, timeout_ms}` -> `{tab_id, final_url, status_code?, title?, navigation_epoch, redirects?, network_events_summary}`.
- `browser.snapshot`: `{tab_id, mode, max_nodes, timeout_ms}` -> `{tab_id, final_url, title, viewport, navigation_epoch, nodes, truncated, network_events_summary}`.
- `browser.act`: `{tab_id, action, ref?, text?, key?, value?, expected_viewport?, delta_x?, delta_y?, upload_paths?, wait_ms?, timeout_ms}` -> `{tab_id, final_url, title?, viewport?, navigation_epoch, outcome, downloads, network_events_summary}`. For `action == "resize_viewport"`, `expected_viewport` (`ViewportObservation`) and signed `i64` `delta_x`/`delta_y` (`[-10_000, 10_000]`) are unconditionally required (zero legacy bypass); an in-domain CAS mismatch returns `error.code == "viewport_changed"` with `actual_viewport` (`retryable: true`) without mutating. Host executes at most 2 attempts (1 bounded retry) and verifies post-action `result.viewport == target`.
- `browser.screenshot`: `{tab_id, full_page, format, output_path, max_bytes, timeout_ms}` -> `{tab_id, final_url, bytes, width, height, mime_type, sha256, network_events_summary}` (written directly to a pre-validated path inside `ArtifactStore` outside the Git worktree; host verifies size, magic bytes, and SHA-256).
- `browser.eval`: `{tab_id, expression, timeout_ms, max_result_bytes}` -> `{tab_id, final_url, result_json, truncated, network_events_summary}`.
- `browser.close`: `{reason, detach_only, timeout_ms}` -> `{closed_tabs, detached, network_events_summary}` (explicit and idempotent, including pre-admission cleanup when no tab was created).

Every wire `ViewportObservation` (`result.viewport`, `params.expected_viewport`, `viewport_changed.actual_viewport`) MUST be a JSON object with exact keys `{"width", "height"}` and integers in `1..=10_000`. If a tab's truthful live viewport exceeds `10_000` on either axis, compliant adapters MUST return `error.code == "viewport_outside_observation_domain"` (`retryable: false`) carrying no viewport object; host maps both that error and defensive rejection of positive over-range objects to `WEB_BROWSER_VIEWPORT_INVALID` with `"browser:viewport_outside_observation_domain"`.

### 9b.3 `network_events_summary` & Error Codes

Every response includes `network_events_summary` (`telemetry_available`, `requests_total`, `by_type`, `blocked_by_policy`, `blocked_samples`; numeric fields are `null` when `telemetry_available == false`).
Error codes: `policy_denied`, `ssrf_blocked`, `origin_http_error`, `invalid_args`, `stale_ref`, `element_not_found`, `navigation_failed`, `download_blocked`, `eval_error`, `timeout`, `cancelled`, `adapter_unavailable`, `attach_failed`, `viewport_changed`, `viewport_outside_observation_domain`. `invalid_args` and `policy_denied` normatively guarantee zero viewport mutation; other non-CAS live-channel `ok: false` errors clear host `observed_viewport = None` until a fresh `browser_snapshot` resynchronizes.

### 9b.4 Pre-Admission Cleanup, Mid-Session Adapter Death & Owned-vs-Attached Teardown

- **Pre-admission failed-open cleanup:** Every `browser_open` failure after resource acquisition reserves a unique non-reused provisional `session_id` (never exposed to the caller), sends one bounded idempotent `browser.close` when the channel is initialized, settles `TreeGuard` with C6 `observe_settlement` strictly before releasing `profile.lock`, emits `plugin_settlement` (iff spawned) + failed `browser_call` (with JSON `null` for `origin`, `url`, `final_url_verification`, `network_requests_delta`, and `blocked_requests_delta`), and emits zero `browser_session_start` / `browser_session_end`.
- **Terminal mid-session lifecycle:** Each admitted `session_id` is bound 1:1 to its adapter process (`spawn_count == 1`). Timeout, cancellation, framing/protocol error, disconnect, or unexpected adapter exit permanently transitions the session to `Terminated`, runs ordered C6 settlement before `profile.lock` release, emits `browser_session_end` once, and rejects all subsequent calls with `WEB_BROWSER_SESSION_TERMINATED` (zero implicit respawn).
- **Owned vs attached:** Owned teardown reaps the adapter and all browser descendants via `TreeGuard` (`Closed`) and cleans ephemeral `profile_dir` iff `Closed`. Attached teardown sends `detach_only: true`, settles only the adapter `TreeGuard` (`Detached`), leaves the external user browser alive, and never deletes attached user profiles.

### 9b.5 Guaranteed vs Partial vs Delegated Boundaries

| Property | Classification |
|---|---|
| Manifest/capabilities validation, frozen `manifest_sha256`/`code_sha256` drift checks, top-level URL & post-call `final_url` admission, escalation-only tier gates & numeric clamping, pre-dispatch durable `browser_external_side_effect` journaling (`write_all` -> `flush` -> `sync_data`), `profile.lock`, stale-ref protection, mid-session terminal enforcement, owned-vs-attached C6 settlement | **`HOST-ENFORCED`** *(lifecycle cleanup is not an OS sandbox; journal durability covers process crash/`SIGKILL`, excluding parent-dir `fsync` & dishonest power-loss disk caches)* |
| Subresource/redirect/XHR/form/WebSocket interception (`supports_request_interception: true`), semantic T3 heuristic detection, download quarantine (`supports_download_control: true`) | **`PARTIAL`** |
| Unintercepted browser subresource egress (`allow_delegated_browser_egress: true` opt-in), OS-level process/filesystem isolation | **`DELEGATED (NOT HOST-ENFORCED)`** |

---

## 10. Plugin identity and reproducibility

At spawn the host journals `plugin_id`, plugin `version`, `manifest_sha256`,
and `code_sha256` for every entry-command file that lives inside the plugin
directory (e.g. `loop.py`), plus the spawn `backend`. A run's journal
therefore identifies the exact plugin bytes that participated. For `compactor`,
`web_search`, `web_extract`, and `web_browser` roles, `manifest_sha256` and
`code_sha256` are frozen at config resolution and checked against deployment
drift before spawn; for `loop` and `tool` roles hashes remain informational in
this experimental version.

---

## 11. Compatibility policy (experimental)

- `protocol_version` is an integer string today (`"1"`). The host refuses
  any mismatch. Additive changes (new methods, new optional fields) will
  not bump it; breaking changes will, and old hosts will refuse new plugins
  rather than misbehave.
- Unknown manifest fields are ignored (forward compatibility).
- Unknown methods you call return `unknown_method`; the host never sends
  you methods outside this document without a version bump.
