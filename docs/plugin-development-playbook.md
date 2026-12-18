# Plugin development playbook

Status: practical workflow for the experimental plugin protocol. The protocol
contract is `docs/plugin-protocol.md`; `plugin check` was added on branch
`plugin-conformance-20261112`.

This is the shortest reliable path from an empty directory to a validated,
runnable plugin. It assumes a built `vb-agent` binary and Python 3.

## 1. The model in one paragraph

A plugin is a directory with `plugin.json` and an entry program. The host
spawns the program, speaks newline-delimited JSON over stdio, and owns all
guarantees: budgets, tool policy, journaling, verification, cancellation, and
the final receipt. A plugin drives the run by calling host services
(`llm.complete`, `tools.execute`, `finish.try_complete`, ...). It can ask to
finish; it can never declare itself finished.

Six roles are implemented:

| Role | Direction | What it does |
|---|---|---|
| `loop` | plugin to host | Drives the whole run by calling host services. |
| `tool` | host to plugin | Serves one unary `execute` per declared tool. |
| `compactor` | host to plugin | Serves bounded history compaction (`compact`). |
| `web_search` | host to plugin | Serves typed `web.search` backends inside `web.search.chain`. |
| `web_extract` | host to plugin | Serves typed `web.extract` backends inside `web.extract.chain`. |
| `web_browser` | host to plugin | Serves discrete host-governed browser sessions (`web.browser.backend`). |

`hook` and `provider` are reserved and not implemented; `plugin check`
reports them as such.

A plugin may declare multiple roles (for example `loop`+`tool` or
`web_search`+`web_extract`). The manifest has a single `entry.command`, so a
combined plugin's entry program must dispatch on the init params and incoming
RPC methods (`tools` present means `tool`; `contract`/`messages` present means
`loop`; `web.search` / `web.extract` requests mean the web capability roles).
`plugin check` probes each declared role independently.

Plugins are **trusted code**. Subprocess + kill is lifecycle isolation, not a
sandbox: the plugin runs with your full user privileges. Only install plugins
from sources you trust.

## 2. Loop plugin: shortest workflow

### Scaffold

```
my-loop/
  plugin.json
  loop.py
```

`plugin.json`:

```json
{
  "id": "my-loop",
  "version": "0.1.0",
  "protocol_version": "1",
  "roles": ["loop"],
  "backend": "subprocess",
  "entry": {"command": ["python3", "loop.py"]}
}
```

### Implement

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

init = json.loads(sys.stdin.readline())
messages = init["params"].get("messages", [])
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})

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
    messages = (call("session.messages.append_assistant") or {}).get("messages", messages)
    tool_calls = resp.get("tool_calls") or []
    if not tool_calls:
        out = call("finish.try_complete") or {}
        if out.get("complete") or out.get("hard_stop"):
            break
        messages = (call("session.messages.get") or {}).get("messages", messages)
        continue
    for tc in tool_calls:
        r = call("tools.execute", tc)
        if r is None:
            call("loop.done"); sys.exit(0)
        messages = r.get("messages", messages)
        if (r or {}).get("complete"):
            call("loop.done"); sys.exit(0)
call("loop.done")
```

### Validate

```
vb-agent plugin check my-loop --plugin-dir .
```

Expected:

```
plugin check: my-loop
  manifest: PASS  id=my-loop version=0.1.0 roles=["loop"] protocol=1 backend=subprocess
  loop: PASS  llm_calls=2 tool_calls=1 finish=true loop_done=true exit_code=Some(0)
  result: PASS
```

The check reuses the host's manifest rules and exercises the selected role with
a bounded diagnostic exchange. **PASS means the checks actually exercised in
this run produced no checker errors**; inspect warnings and observations for
missing coverage. For example, a loop that never calls `llm.complete` or
`tools.execute` can pass with warnings. PASS does not prove unexercised methods,
every possible trace, a successful real-host run, or plugin safety. The
repository's deterministic Engine/checker parity tests are a separate gate.
In protocol v1, both the host and checker enforce issued batch order even
when the assistant turn is withheld. A pending transcript call still takes
precedence. A newer accepted completion retires undispatched calls from the
old batch; do not dispatch those IDs later. Failures print `ERROR`/`WARN`
with a `help:` hint; `--json` emits a machine-readable report.

### Run

```
# Demo fixture (mock model, no API key)
vb-agent --loop plugin:my-loop --plugin-dir .

# Real task
vb-agent --loop plugin:my-loop --plugin-dir . \
         --provider openai --model <model> \
         --manifest <contract.json> --worktree <dir>
```

## 3. Tool plugin: shortest workflow

`plugin.json`:

```json
{
  "id": "my-tools",
  "version": "0.1.0",
  "protocol_version": "1",
  "roles": ["tool"],
  "backend": "subprocess",
  "entry": {"command": ["python3", "tool.py"]},
  "tools": [
    {"name": "word_count", "description": "Count words in text.",
     "parameters": {"type": "object",
                    "properties": {"text": {"type": "string"}},
                    "required": ["text"]}}
  ]
}
```

`tool.py`:

```python
import json, sys
def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()
init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})
for line in sys.stdin:
    req = json.loads(line)
    params = req.get("params") or {}
    if req.get("method") != "execute":
        send({"id": req.get("id"), "ok": False,
              "error": {"code": "unknown_method", "message": str(req.get("method"))}})
        continue
    text = (params.get("args") or {}).get("text", "")
    send({"id": req.get("id"), "ok": True,
          "result": {"output": json.dumps({"words": len(text.split())}), "truncated": False}})
```

Validate and run:

```
vb-agent plugin check my-tools --plugin-dir .
vb-agent --tool-plugin my-tools --plugin-dir .          # with any loop
```

## 3b. Web capability plugins (`web_search` and `web_extract`)

Web capability plugins plug into `web.search.chain` and/or `web.extract.chain`
as `plugin:<id>` entries (see `docs/plugin-protocol.md` §9 for full schemas and
failover error codes). They are strictly subordinate to host `WebPolicy`
(`egress_mode`, `fetch_allow`, `fetch_deny`, SSRF/IMDS floor, and pre-dispatch
secret screening).

`plugin.json`:

```json
{
  "id": "my-web-backend",
  "version": "0.1.0",
  "protocol_version": "1",
  "roles": ["web_search", "web_extract"],
  "backend": "subprocess",
  "entry": {"command": ["python3", "web_backend.py"]},
  "api_key_env": ["MY_WEB_API_KEY"],
  "endpoints": ["https://api.example.com/v1"]
}
```

- `api_key_env` (optional): env var names only (never secret values). The host
  passes listed env vars **only** to this selected plugin, never to other
  plugins, and never forwards host LLM credentials (`OPENAI_API_KEY` /
  `secret_envs`).
- `endpoints` (optional): upstream `http://`/`https://` endpoints validated
  against the IMDS floor at load time and filtered through
  `WebPolicy::check_fetch_origin` before spawn. Omitting `endpoints` disables
  host pre-spawn endpoint filtering.
- `probe_mode`: when `init.params.probe_mode` is `true` (used by
  `vb-agent plugin check`), return deterministic offline fixture responses with
  zero live network requests.
- `allow_loopback_override`: always `false` in ordinary runtime and
  `plugin check`; ignore any test-only override env vars unless `true`.

`web_backend.py` (minimal skeleton):

```python
import json, sys

def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()

init = json.loads(sys.stdin.readline())
probe = bool((init.get("params") or {}).get("probe_mode", False))
send({"id": init.get("id", 0), "ok": True,
      "result": {"ready": True, "capabilities": ["web_search", "web_extract"]}})

for line in sys.stdin:
    req = json.loads(line)
    rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
    if method == "web.search":
        send({"id": rid, "ok": True, "result": {
            "provider": "probe" if probe else "my-web-backend",
            "hits": [{"title": "Example", "url": "https://example.com/doc", "snippet": "summary"}],
            "recency_applied": False, "degraded_reasons": [],
            "provider_attempts": [{"provider": "my-web-backend", "outcome": "ok", "latency_ms": 0}],
        }})
    elif method == "web.extract":
        send({"id": rid, "ok": True, "result": {
            "provider": "probe" if probe else "my-web-backend",
            "final_url": params.get("url"), "status_code": 200, "title": "Example",
            "content": "# Example\n\nBody text.", "content_kind": "markdown",
            "degraded_reasons": [],
            "provider_attempts": [{"provider": "my-web-backend", "outcome": "ok", "latency_ms": 0}],
        }})
    else:
        send({"id": rid, "ok": False,
              "error": {"code": "unknown_method", "message": str(method)}})
```

Validate offline (no live network egress) and run:

```
vb-agent plugin check my-web-backend --plugin-dir . --role web_search
vb-agent plugin check my-web-backend --plugin-dir . --role web_extract
```

Configure in a profile YAML (`web.search.chain` / `web.extract.chain`):

```yaml
profiles:
  default:
    plugin_dir: ./my-plugins
    web:
      enabled: true
      search:
        chain:
          - builtin:ddg_html
          - plugin:my-web-backend
      extract:
        chain:
          - builtin:http
          - backend: plugin:my-web-backend
            optional: true
```

## 3c. Discrete browser plugins (`web_browser`, W4)

Browser plugins plug into `web.browser.backend: "plugin:<id>"` (opt-in only; disabled by default, zero silent fallback). See `docs/plugin-protocol.md` §9b for full RPC and `ViewportObservation` schemas.

Manifest capability checklist (`browser_capabilities` is required whenever `"web_browser"` is in `roles`):
- `engine`: `"chromium" | "firefox" | "webkit" | "fixture"`
- `supports_ax_snapshot: true` and `supports_isolated_profiles: true` (required for all compliant adapters)
- `supports_request_interception` + `interception_scope` (must include `"subresource"` and `"redirect"` for strict `allowlist_only` without `allow_delegated_browser_egress: true`)
- `supports_network_telemetry`, `supports_download_control`, `supports_screenshot`, `supports_js_eval`, `supports_owned_launch`, `supports_attach_cdp`
- Runtime `init.result.capabilities` must be consistent with the frozen manifest (no security-flag downgrades, no runtime upgrades).

Validate offline (`probe_mode: true`, `allow_loopback_override: false`, `about:blank`, zero outbound network):

```
vb-agent plugin check my-browser-adapter --plugin-dir . --role web_browser
```

The probe verifies manifest + `browser_capabilities`, `init` capability consistency, `browser.open` (`about:blank` + `ViewportObservation` in `1..=10_000`), `browser.snapshot`, idempotent `browser.close`, and C6 process-tree settlement (`Closed`).

## 4. Configuration and discovery

| Selection | CLI | Environment | Config file |
|---|---|---|---|
| loop | `--loop plugin:<id>` | — | `loop` |
| plugin dirs | `--plugin-dir <dir>` | `VB_PLUGIN_DIR`, `VB_PLUGIN_PATH` | `plugin_dir` |
| tool plugins | `--tool-plugin <id>` (repeatable) | — | `tool_plugins` |
| web chains | — | `VB_WEB_SEARCH_CHAIN`, `VB_WEB_EXTRACT_CHAIN` | `web.search.chain`, `web.extract.chain` |
| bundled root | — | `VB_BUNDLED_PLUGIN_DIR` | — (defaults to `<exe_dir>/plugins`) |

Precedence is unchanged: **CLI > env > config file > default**.

Discovery for `plugin:<id>` selectors (`loop`, `tool`, `compactor`, `web_search`, `web_extract`):

1. Explicit operator paths first (preserving existing explicit-plugin policy):
   `--plugin-dir <dir>` (`<dir>/<id>/plugin.json`, then `<dir>/plugin.json`),
   then `VB_PLUGIN_DIR` (single dir), then `VB_PLUGIN_PATH` (path-list).
2. Provenance-bound bundled discovery (for bundled `keyless-ring` only when not
   found in explicit operator paths): checks only `VB_BUNDLED_PLUGIN_DIR` (if
   set) or `<exe_dir>/plugins` directly adjacent to the executable — never CWD,
   never ancestor directories, never compile-time build-host paths — and
   verifies both `manifest_sha256` and `code_sha256` against the binary's
   pinned bundled identity before execution (failing closed on mismatch/tamper).

Chain provenance: omitted `web.search.chain` / `web.extract.chain` synthesize
the default chains (`search_chain_source: "default"` /
`extract_chain_source: "default"`) with `plugin:keyless-ring` marked
`optional: true`. Any explicitly authored chain (`"explicit"`) — even one
whose backend IDs match the default — is honored verbatim (`optional: false`
unless `{ backend: ..., optional: true }` is explicitly written).

## 5. What a plugin controls vs. what the host owns

**Plugin controls:** the control strategy (when to call the model, which
tools to dispatch, when to ask for completion, how to sequence batches), the
tool implementations (tool role), and its own internal state.

**Host owns — never configurable:** the completion seal, review-debt
discharge, verification discrimination, budget enforcement, cancellation,
journal durability, receipt authority, worktree confinement, policy
admission, and secret stripping. A plugin can *ask* to finish; it cannot
declare itself finished. Forged `verdict`/`receipt` fields in `finish.*`
params are ignored.

## 6. Diagnostics

`vb-agent plugin check <id>` reports:

- **manifest**: id, version, protocol version, backend, roles, entry, identity hashes.
- **loop**: handshake, framing, id echo, batch-order tool-call pairing
  (matching id/name/args), message adoption, completion semantics, unknown
  methods, and exit code. A plugin that does not adopt the host's returned
  messages **fails**. Direct `tools.execute` dispatches that did not come
  from `llm.complete` are allowed. A voluntary `loop.done` without a
  host-issued receipt is a warning (the run would be `INCOMPLETE`).
- **tool**: handshake, per-tool execute response shape, exit code. A tool that
  errors on the schema-derived sample args is a warning (the output shape is
  not validated in that case).
- **web_search / web_extract**: offline `probe_mode: true` handshake
  (`allow_loopback_override: false`), typed `web.search` / `web.extract`
  response shape, declared `api_key_env`/`endpoints` validation, and clean
  process-tree settlement (`Closed`).

Journal events (`journal.jsonl` in the worktree):

- `plugin_spawned` / `plugin_start` — identity hashes, spawn_ms (and `endpoint_override_mode` when applicable).
- `plugin_rpc_stats` — per-method counts/timings.
- `plugin_end` — reason, exit code, settlement outcome, stderr tail.
- `plugin_protocol_error`, `plugin_unknown_method`, `plugin_load_error`.
- `web_search_call`, `web_fetch_call`, `web_degraded`, `web_policy_denied` — ordered `attempted[]`, `provider_attempts`, `degraded_reasons`, and `retry_after_ms`.

Common failures:

| Symptom | Cause | Fix |
|---|---|---|
| `first plugin message must be the init response` | sent a request before replying to init | reply to init first |
| `malformed JSON line` | non-JSON on stdout | stdout is protocol-only; diagnostics go to stderr |
| `unknown method` | called a method outside the protocol | see `docs/plugin-protocol.md` |
| `tool call mismatch` | dispatched a call with wrong id/name/args | dispatch exactly what `llm.complete` returned, in batch order |
| `never dispatched` | ignored a tool call | execute every tool call from `llm.complete` |
| `no llm.complete call observed` | strategy never called the model | expected for a normal loop; warning only |
| `plugin supplied its own messages...` | did not adopt the host's returned messages | adopt the returned `messages`, or call `session.messages.set` first |
| `plugin exited voluntarily via loop.done...` | no host-issued receipt | call `finish.try_complete`/`finish.final_verify` if you want completion |

## 7. Quick local development vs. full qualification

**Quick local development** (no Rust, no cargo): use the mock hosts.

```
python3 docs/workshop/mock_host.py <plugin_dir>          # loop role
python3 docs/workshop/mock_tool_host.py <plugin_dir>     # tool role
```

They print PASS/FAIL and a transcript. They do not emulate budgets, policy,
or verification, and they do not assert strategy ordering — use them for a
fast first pass, then `plugin check`, then the real host.

**Full reproducible qualification** (benchmark lane):

1. `vb-agent plugin check <id>` passes.
2. A real-host run on the target fixture produces a journal with the plugin
   identity hashes and the expected MODEL/TOOL/VERIFIER/CHECKPOINT sequence.
3. The regression suite (`cargo test --offline`) passes, including
   `tests/plugin_loop.rs`, `tests/plugin_tool.rs`, and `tests/plugin_check.rs`.

## 8. Swapping plugins

Plugins are selected at run time; there is no registration or rebuild.

1. Copy the new plugin directory into your plugin dir.
2. `vb-agent plugin check <new-id> --plugin-dir <dir>`.
3. Point `--loop plugin:<new-id>` (or `--tool-plugin <new-id>`) at it.
4. Bump `version`; keep shipped bytes stable per version (identity hashes are
   journaled but not yet enforced).

To replace a plugin temporarily, pass a different `--plugin-dir` or set
`VB_PLUGIN_PATH`. No Rust change, no recompile.

## 9. Architectural findings and limitations

**Adding a new loop plugin requires no Rust host or plugin changes.** The
host resolves `--loop plugin:<id>` at run time, loads and validates the
manifest, and spawns the entry command. Verified on this branch with a fresh
`my-read-first` plugin built only from `docs/plugin-protocol.md`: the check
passed and a real-host demo run journaled `plugin_spawned` /
`plugin_rpc_stats` / `plugin_end` with the expected tool sequence and no host
changes.

Concrete limitations (not violations of the above):

1. **Trusted-only.** No sandbox; the plugin runs with full user privileges.
2. **Windows interpreter resolution.** `python3` may resolve to the Microsoft
   Store alias stub. Pin `python` or an absolute interpreter path in
   `entry.command` if startup misbehaves.
3. **Discovery is directory-based.** No registry; `--plugin-dir` /
   `VB_PLUGIN_PATH` must contain the plugin.
4. **Protocol experimental.** `protocol_version` is `"1"` and not frozen;
   additive changes will not bump it.
5. **No per-RPC timeout** beyond the wall budget and cancellation poll; a
   hung host service blocks the pump until the wall budget.
6. **Manifest identity enforcement.** `manifest_sha256` / `code_sha256` are
   journaled for all roles, frozen at config resolution for `web_search` /
   `web_extract` (refusing startup on post-resolution drift), and verified
   against pinned bundled hashes for auto-discovered bundled `keyless-ring`.
   Explicit `loop` and `tool` hashes remain informational.
7. **Tool name collisions** across plugins refuse startup.
8. **Entry command is PATH-based** unless it contains a path separator.
9. **One entry command for all roles.** A combined `loop`+`tool` plugin must
   dispatch on the init params; the host spawns the same entry program for
   each role with different init payloads.
