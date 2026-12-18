# Extending VB-Agent

VB-Agent is a modular agent harness, not a fixed agent implementation. The runtime owns the
guarantees (budgets, tool policy, journaling, verification, cancellation, the completion seal);
everything above that is a selectable piece: a model route, a loop strategy, a compaction policy,
tools, and policy settings.

This guide is written for both humans and coding agents. If you are an agent asked to extend
VB-Agent, read this file, then `docs/plugin-protocol.md` (the complete contract) and
`docs/plugin-development-playbook.md` (the shortest working path).

## Three levels of use

### 1. Use the validated default

The default configuration is the recommended starting point: the built-in `react` loop and the
`truncate` compactor, with a provider profile you supply.

```sh
vb-agent run --worktree . \
  --config examples/provider-profiles.yaml --profile subq \
  --goal "Fix the failing test in src/parser.rs" \
  --approval-mode smart \
  --verify -- cargo test
```

Nothing needs to be installed beyond the binary. Use this level unless you have a measured reason
to change a component.

### 2. Compose existing components

Every component is selected independently: model route, loop, compactor, tool plugins and policy.

```sh
vb-agent run --worktree . \
  --config examples/provider-profiles.yaml --profile subq \
  --loop focus \
  --compactor trace-fold \
  --tool-plugin poc-tool-wordcount --plugin-dir plugins \
  --approval-mode full \
  --goal "..." --verify -- cargo test
```

The same choices in YAML:

```yaml
version: 1
profile: savant

profiles:
  default:
    provider:
      kind: openai
      base_url: "https://api.subq.ai/v1"
      model: "subq-savant-1.4"
      wire: chat
      api_key_env: SUBQ_API_KEY
    context_budget: 131072
    compactor: trace-fold
    loop: focus
    tool_plugins: [poc-tool-wordcount]
    plugin_dir: plugins
    budget:
      max_steps: 80
      max_wall_seconds: 1800
      max_tool_seconds: 600
      max_output_tokens: 100000
  savant: {}
```

Precedence is uniform: **CLI flag > environment variable > config file > default**
(`docs/configuration.md`).

### 3. Build a component

Implement one of the documented plugin roles against `docs/plugin-protocol.md`. There is no SDK,
registry or updater; a plugin is a directory with `plugin.json` and an entry program speaking
newline-delimited JSON over stdio.

## The host/plugin boundary

The host spawns the plugin, owns the run, and applies every guarantee. A plugin can *ask* to
finish; it can never declare itself finished.

Implemented roles:

| Role | Direction | Purpose | Selected with |
|---|---|---|---|
| `loop` | plugin to host | Drives the run through host services | `--loop plugin:<id>` |
| `tool` | host to plugin | Serves one unary `execute` per declared tool | `--tool-plugin <id>` |
| `compactor` | host to plugin | Proposes bounded history compaction | `--compactor plugin:<id>` |
| `web_search` | host to plugin | Search backend inside the web search chain | web configuration |
| `web_extract` | host to plugin | Extraction backend inside the web extract chain | web configuration |
| `web_browser` | host to plugin | Discrete host-governed browser sessions | web browser configuration |

Reserved and **not implemented**: `hook`, `provider`. Do not build against them.

Plugins are trusted code. A subprocess plugin runs with your user privileges; the process boundary
is lifecycle isolation, not a sandbox. Install only plugins you trust.

## Why several loops coexist

All loops drive the same runtime, so they differ in *decision policy*, not in authority or safety:

- **`react`** - the default and the general-purpose baseline. Flat complete/tool/repeat.
- **`focus`** - the review-aware coding loop, currently provisional: it cuts the tail of a batch
  after a failed edit, hints at most once per batch (failed edit, identical observation,
  incomplete diff coverage, new review debt) and defers reserve handling to the host.
- **`single`** - the host-owned strategy-policy path; it executes the same root-owned ReAct path.
- **`plugin:<id>`** - an external loop implementing any policy the protocol allows.

They coexist so the same task can be run under different policies for comparison, and so a task
can use the policy that fits it (for example, a coding task with review debt versus a long
research turn). The runtime invariants are identical for all of them; that is what makes the
comparison meaningful. Selection precedence: `--loop` > `loop` in config > `react`.

## Why several compaction mechanisms coexist

- **`truncate`** (default) - drops the oldest safe prefix. Cheap and predictable.
- **`trace-fold`** - deterministic, provider-free, source-linked projection with exact recovery.
  Best when evidence must remain reconstructable.
- **`progressive-summary`** - summarizes completed turns with the model. Best when semantic
  compression matters more than exactness. On the qualified Savant route, reasoning fields are
  omitted from summary requests.
- **`plugin:<id>`** - an external compactor under the same run-frozen identity rules.

Compaction is a history policy *inside* the context window; it never widens the window. The
compactor identity and target are bound at run start and are part of the descriptor hash, so they
do not change mid-run. Selection precedence: `--compactor` > `compactor` in config > `truncate`.
A session resumed under a different default target may refuse; pin the original budget.

## Models, tools and policies

- **Models** are provider profiles (`examples/provider-profiles.yaml`: `subq`, `openrouter`,
  `gemini-api`, `siwc-chatgpt`, `mock`) or explicit `--provider` / `--model` values.
- **Tools** are built-in tools plus any tool-role plugins selected with `--tool-plugin`.
- **Policies** are the approval mode (`ask`, `smart`, `full`), policy presets (`--policy` /
  `VB_POLICY`), the strategy policy (`--strategy-policy`), and scope paths (`--scope`).

## Minimal plugin example: a tool plugin

The runnable example is `plugins/poc-tool-wordcount/`. Manifest:

```json
{
  "id": "poc-tool-wordcount",
  "version": "0.1.0",
  "protocol_version": "1",
  "roles": ["tool"],
  "backend": "subprocess",
  "entry": {"command": ["python3", "tool.py"]},
  "tools": [
    {
      "name": "word_count",
      "description": "Count words, characters, and lines of a text string.",
      "parameters": {
        "type": "object",
        "properties": {"text": {"type": "string"}},
        "required": ["text"]
      }
    }
  ]
}
```

The entry program follows the protocol: read `init`, answer it, then serve `execute` requests and
never write anything but JSON to stdout.

```python
import json, sys

def send(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()

init = json.loads(sys.stdin.readline())
send({"id": init.get("id", 0), "ok": True, "result": {"ready": True}})

for line in sys.stdin:
    if not line.strip():
        continue
    req = json.loads(line)
    rid = req.get("id")
    if req.get("method") != "execute":
        send({"id": rid, "ok": False,
              "error": {"code": "unknown_method", "message": str(req.get("method"))}})
        continue
    text = (req.get("params") or {}).get("args", {}).get("text", "")
    result = {"words": len(text.split()), "chars": len(text)}
    send({"id": rid, "ok": True,
          "result": {"output": json.dumps(result), "truncated": False}})
```

The full, runnable version (including unknown-tool handling and line counting) is
`plugins/poc-tool-wordcount/tool.py`.

Validate any plugin against its declared roles:

```sh
vb-agent plugin check poc-tool-wordcount --plugin-dir plugins --role tool
vb-agent plugin check poc-react-loop --plugin-dir plugins --role loop
```

`--role` accepts `loop`, `tool`, `compactor`, `web_search`, `web_extract`, `web_browser` or `all`.

## Contracts

- `docs/plugin-protocol.md` - complete plugin contract, all roles, identity and compatibility policy
- `docs/plugin-development-playbook.md` - shortest path from empty directory to validated plugin
- `docs/configuration.md` - configuration keys and precedence
- `docs/run-cli.md` - the `run` surface
- `docs/REVIEW-CONTRACT.md` - what the host owns
- `docs/strategy-policy.md` - strategy policy format
- `docs/loop-evaluation-contract.md` - how loops are compared as evidence

## Stable versus experimental

"Stable" here means documented and exercised, not a promise of a frozen API forever.

| Surface | Status |
|---|---|
| `run` / `ask` behavior and host invariants | stable |
| Default `react` loop and `truncate` compactor | stable default |
| Tool-plugin role | implemented |
| Plugin protocol v1 as a whole | **experimental** - explicitly not frozen |
| `focus`, `single` loops | provisional / experimental |
| `trace-fold`, `progressive-summary`, compactor plugins | opt-in / experimental |
| Web roles (`web_search`, `web_extract`, `web_browser`) | implemented, experimental |
| `hook`, `provider` roles | reserved, not implemented |
| SDK, registry, updater, sandbox | not provided |

Do not assume capabilities beyond this list. The host refuses unknown protocol versions and
non-subprocess backends.

## Prompt for a coding agent

> You are working in the VB-Agent repository. Read `docs/extending.md`,
> `docs/plugin-protocol.md` and `docs/plugin-development-playbook.md`. Build a `<role>`-role plugin
> for `<purpose>` using protocol version 1, following the closest example under `plugins/`.
> Keep stdout JSON-only, handle unknown methods and tools with typed errors, and validate with
> `vb-agent plugin check <id> --plugin-dir <dir> --role <role>`. Do not use `hook` or `provider`
> roles; they are reserved. Report the validation output and any protocol limits you hit.
