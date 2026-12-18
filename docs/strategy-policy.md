# Strategy Policy (Strict v1)

Status: **PC-6a (`single`-only registry, strict default-only v1 schema)**.

Agent-loop strategy selection in `vb-agent` is a host-owned, versioned-data
decision resolved **once** before effective-config snapshot publication and
plugin registration. The single bound `LoopKind` is used consistently across
snapshot publication (`loop_sel`), plugin registration, factory construction
(`create_loop_with`), dispatch, and journaling.

## 1. Host authority and trust boundary (AP-1 / A6)

- Only host configuration can select a strategy policy file (CLI flag,
  environment variable, or host profile key).
- Task contracts/manifests, plugin manifests, tool results, session messages,
  and worktree files can never request, alter, or authorize a strategy or policy
  path. Any extra `strategy` or `strategy_policy` key in a task or plugin
  manifest is ignored and never opened.
- **Host path boundary:** the configured policy path must be **absolute**,
  secret-free, and resolve canonically (following symlinks and Windows
  junctions) **outside the resolved worktree root**. Relative paths, paths
  resolving into the worktree, and credential-bearing paths are rejected at
  startup before the file is ever opened.
- The host opens the verified canonical path **once** as a bounded regular file
  (256 KiB cap) before task or plugin execution, reads bounded bytes, and
  hashes, validates, and selects from those exact bytes.
- Scope of authority claim: this boundary governs the host selection interface;
  it is not OS sandboxing of a same-user plugin.
- With no strategy policy configured, behavior is unchanged: `react` remains
  the default loop selector, no strategy journal events are emitted, and the
  effective-config snapshot omits `strategy_policy` and
  `strategy_policy_sha256`.

## 2. Precedence, conflicts, and entry points

Precedence (highest first):

1. CLI flag: `--strategy-policy <abs-path>` (or `--strategy-policy=<abs-path>`)
2. Environment variable: `VB_STRATEGY_POLICY`
3. Profile key in `--config`: `strategy_policy: <abs-path>`
4. None (default: no policy active)

`strategy_policy` in a profile takes a path string, not inline policy content,
and the config file is never mutated.

- **Conflict rule:** combining any strategy policy source with an explicit
  legacy loop selector (`--loop` or profile `loop`) is a **startup error**
  (exit 2). Neither selector alone changes behavior.
- **Supported entry points:** standard Execute (`run`) and General (`ask`)
  dispatch only.
- **Rejected entry points:** Planning (`plan`, `/superplan`), managed execution
  (`task bind|start|resume|goal-*`, which explicitly requires ReAct), and
  synthetic `demo` mode **reject** a strategy policy (`--strategy-policy`,
  `VB_STRATEGY_POLICY`, or profile `strategy_policy`) at startup with a clear
  error. They never silently apply or ignore it.

## 3. Strict v1 policy schema

v1 is intentionally trimmed to a strict **default-only** UTF-8 JSON document
(bounded at 256 KiB). Rules return with `cascade` in PC-6b; `rule_id` is always
`null` in v1.

```json
{
  "version": 1,
  "default": "single",
  "allow": ["single"],
  "fallback": "single"
}
```

### Validation rules

All four top-level members are required:

| Field | Type | Rules |
|---|---|---|
| `version` | integer | Must be the exact integer `1` (not float/string). Other integers → `policy_unsupported_version`. |
| `default` | string | Non-empty registered strategy id; must appear in `allow`. |
| `allow` | array of strings | Non-empty registered strategy ids. |
| `fallback` | string | Must equal `"single"` in v1. |

- Unknown members (including `rules` or `schema`), duplicate JSON members at
  any depth, trailing data, missing required members, wrong value types,
  `default` not in `allow`, or non-`single` `fallback` → `policy_invalid`.
- Unregistered strategy ids in `allow` or `default` → `strategy_unknown`.

## 4. Built-in v1 registry

In PC-6a, only `single` is registered:

| Strategy id | `LoopKind` | Required capabilities | Behavior |
|---|---|---|---|
| `single` | `LoopKind::Single` | none | Root-owned ReAct execution path, behaviorally equivalent to `react`. |

`cascade` and `critique` are not registered in PC-6a and are rejected as
`strategy_unknown`. Capability-missing fallback (`strategy_not_admitted`) is
unreachable with `single` alone in the production v1 registry and is verified in
tests via a test-only registered candidate strategy requiring an explicit host
capability.

## 5. Fail-closed fallback and fixed evidence taxonomy

Fallback to `single` applies **only** to:

| Reason code | Meaning | `policy_sha256` |
|---|---|---|
| `policy_absent` | Host policy path outside worktree does not exist. | `null` |
| `policy_unreadable` | Host policy file cannot be opened/read, is not a regular file, or exceeds 256 KiB. | `null` |
| `policy_invalid` | Bytes read failed UTF-8, strict JSON (incl. duplicate members), schema, type, `allow`/`default`, or `fallback` validation. | SHA-256 of bytes read |
| `policy_unsupported_version` | Valid JSON object whose integer `version` is not `1`. | SHA-256 of bytes read |
| `strategy_unknown` | Valid v1 document referencing an unregistered strategy id. | SHA-256 of bytes read |
| `strategy_not_admitted` | Selected registered strategy requires a capability absent from the host's frozen capability set. | SHA-256 of bytes read |

Fallback does **not** apply to invalid legacy selectors (`--loop`), CLI misuse,
legacy-loop + policy conflicts, relative/in-worktree/credential-bearing policy
paths, planning/managed entry-point rejections, or journal/snapshot failures —
those fail loudly at startup.

### Journal and snapshot evidence

- Policy validation and selection are deterministic functions of `(registry,
  policy bytes, frozen host capabilities)` and issue zero provider calls.
- Snapshot (`effective-config-<hash>.json`): records `loop_sel` (the single
  bound loop, e.g. `"single"`), secret-free `strategy_policy`, and
  `strategy_policy_sha256` (omitted when bytes were not read). All strategy
  fields are omitted when no policy is configured.
- Journal (`KIND_ENGINE`):
  - On normal selection: one `strategy_selected` event with
    `{event, version, policy_sha256, strategy, reason: null, rule_id: null}`.
  - On fallback: `strategy_policy_invalid` followed by `strategy_selected`,
    both carrying `{event, version, policy_sha256, strategy: "single", reason,
    rule_id: null}` where `reason` is strictly one of the six fixed codes above.
  - Raw parser errors, policy text, and unvalidated identifiers are never
    echoed into journal or snapshot evidence.
