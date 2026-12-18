# Loop evaluation contract (v1)

Status: **experimental, design slice 1**. Scope: an external developer or agent
implementing, validating, evaluating, and comparing a vb-agent loop. This
contract reuses the existing plugin protocol, `plugin check`, eval sandbox,
frozen benchmarks, and run artifacts. It does not introduce a runner, checker,
registry, DSL, or benchmark framework.

## Workflow

```
Author ──► Conformance gate ──► Evaluation packet ──► Evaluation receipt ──► Comparison
(manifest)   (check + smoke)     (frozen inputs)      (run + score)        (fail-closed)
```

1. **Author.** A plugin directory per `docs/plugin-protocol.md`. Loop identity
   is the manifest (`id`, `version`, `protocol_version`, `roles`,
   `entry.command`); the host journals `manifest_sha256` and `code_sha256`.
   Compatibility is `protocol_version` plus a named host baseline.
2. **Conformance gate.** `vb-agent plugin check <id> --role loop --json`, a
   real-host demo/mock smoke journal, and host regressions. Output: conformance
   receipt v1. Conformance is independent of task quality;
   `task_quality_claimed` is always `false`. `CheckReport` is referenced by
   hash and verdict, never schema-frozen.
3. **Evaluation packet.** Packet v1 consolidates existing artifacts: contract,
   freeze/identity records, task base, hidden tests, vendor, model/endpoint/
   wire, budgets, evaluator, isolation image, calibration, required controls,
   and spend authorization. The packet is frozen before execution; its hash is
   recorded in every receipt.
4. **Evaluation receipt.** Receipt v1 records identity, comparability
   conditions, correctness, completion, cost, runtime, lifecycle, and
   integrity. It is collected from existing run artifacts; no new runner.
5. **Comparison.** The comparator checks essential evidence, comparability
   conditions, and integrity controls. It fails closed.

The smoke journal must show one selected loop instance's `plugin_spawned` →
`plugin_rpc_stats` → `plugin_end` in journal order. New host records identify
the loop by plugin ID and `role: "loop"`; the host dispatches one loop per run.
Untagged legacy lifecycle records qualify only when the selected ID identifies
a single unambiguous loop and there is no competing role evidence. Ambiguous
attribution is `UNKNOWN`, not conformance; an identifiable but incomplete or
out-of-order sequence is `NONCONFORMANT`. Observed protocol errors still block
conformance. Evaluation uses the same attribution and leaves unproven loop
lifecycle fields null. A tool's `host_shutdown` remains separate evidence in
the run journal and does not replace the loop's terminal record.

## Schemas

| Schema | File |
|---|---|
| Packet v1 | `schemas/loop-evaluation-packet-v1.json` |
| Evaluation receipt v1 | `schemas/loop-evaluation-receipt-v1.json` |
| Conformance receipt v1 | `schemas/loop-conformance-receipt-v1.json` |

All three are JSON Schema draft-07 subsets. `tools/loop_contract.py` validates
them with a stdlib-only subset validator; external tooling may use any draft-07
validator.

## Local evaluation vs controlled comparison

Every receipt carries `evaluation_mode`:

- **`local`** — the run produced a receipt, but at least one required integrity
  control is not `PASS`. Local evaluation is valid evidence about that run; it
  **cannot** claim controlled comparability.
- **`controlled`** — every control in `integrity.required_controls` is `PASS`.
  Only controlled receipts may be compared as controlled.

`compare` defaults to requiring controlled mode. `--allow-local` compares two
local receipts and labels the result `local`; it never upgrades them to
controlled. Mixed modes are always `NOT_COMPARABLE`.

## Integrity controls

| Control | Meaning |
|---|---|
| `calibration` | Baseline fails, gold passes, no leftover test file |
| `isolation` | Sandbox image recorded and used (hidden registry, fail-closed egress, privilege drop) |
| `independent_scoring` | Hidden tests scored by a deterministic command outside host completion |
| `freeze_readback` | Packet identity hashes match the local artifacts |
| `leakage_audit` | No arm reached private data; no contamination |
| `spend_boundary` | Spend authorization recorded; provider requests bounded |

A packet declares `integrity.required_controls`. A receipt records each
control as `PASS`, `FAIL`, `UNKNOWN`, or `NOT_APPLICABLE`. `UNKNOWN` is never
treated as `PASS` or zero.

### Evidence read by the collector

- **Calibration:** `integrity.calibration` records `baseline_fails`,
  `gold_passes`, and `no_leftover_test_file`. All three must be `true`. An
  explicit `verdict: "FAIL"` or any required property set to `false` wins over
  other passing fields. A bare `PASS` verdict is insufficient.
- **Isolation:** The selected result arm (under `results` or `arms`) must
  carry the controller's `isolation_observed` record from the running
  sandbox, not a copy of its launch configuration. It includes `image_id`,
  `privileged` (false), `effective_uid` (positive integer), `mounts` (the
  complete list of effective benchmark mount destinations, within the packet
  allowlist), `registry_hidden` and `egress_fail_closed` (both true, from
  runtime checks). A mismatch or observed violation fails; absent or
  incomplete observations are unknown. A matching legacy image ID alone is
  not proof of those restrictions.
- **Spend:** Before execution, freeze `--spend-authorization` and
  `--max-provider-requests` (a nonnegative integer for the entire result,
  including all arms). The result's top-level `spend_observed` record contains
  the controller-observed count `provider_requests` and `complete: true` only
  if the accounting covers all outbound attempts, including errors and
  retries. An observed count over the frozen cap fails even with incomplete
  accounting. Legacy launch/request fields and model journal entries are not
  complete accounting. The collector neither makes provider requests nor
  enforces a budget at runtime.
- **Freeze readback:** The contract, runner, and hidden test need local paths
  and matching hashes. A frozen vendor hash also needs its artifact path.
  External plugins need the manifest and a nonempty code inventory. The
  ordered `identities.paths.plugin_code` array pairs by index with
  `loop.code_sha256`; both arrays must cover the same distinct paths. In a
  freeze's plugin record, `code_files` maps plugin-relative paths to frozen
  SHA-256 digests; the builder preserves those pairings. The legacy
  `loop_py_sha256` remains supported for a single `loop.py`.

An explicit `verdict: "FAIL"` in an observation cannot pass. The collector
checks the content of trusted controller artifacts; it does not generate or
authenticate runtime telemetry. Older artifacts without sufficient proof
collect as `local` without losing correctness, cost, runtime, or patch
measurements. Regenerate a receipt from source artifacts to apply these checks;
comparing an already-collected receipt does not reclassify it.

## Fail-closed comparison rules

The comparator returns `NOT_COMPARABLE` (exit 1) when any of the following
holds:

- **Missing essential evidence** — identity, host binary/protocol, task
  contract, model/endpoint/wire, budgets, evaluator hidden test, hidden
  verdict, or completion verdict is null.
- **Incompatible conditions** — host binary/protocol, task contract, model,
  budgets, or evaluator hidden test differ.
- **Material integrity deviation** — a required control is not `PASS`, or a
  receipt is not `controlled` when controlled comparison is required.
- **Mixed evaluation modes.**
- **`--require-same-packet`** and the packet hashes differ.

Matching packet hashes alone never establish equivalence: the comparator checks
the embedded conditions. Unknown dimensions are reported as null and listed in
`unknowns`; they are never coerced to zero. Supporting identity fields
(`host.baseline_commit/tree`, `task.base_commit/tree`) may be null; if both are
present and differ, the comparator fails closed.

## Usage

```bash
# 1. Conformance
vb-agent plugin check poc-react-loop --plugin-dir plugins --role loop --json > check.json
vb-agent --loop plugin:poc-react-loop --plugin-dir plugins   # demo smoke journal
python tools/loop_contract.py conformance-receipt \
  --check-report check.json --smoke-journal <journal.jsonl> \
  --regressions regressions.json --output conformance.json

# 2. Packet
python tools/loop_contract.py build-packet \
  --freeze <FREEZE.json> --contract <contract.json> --arm react \
  --output packet.json --required-controls calibration isolation \
    independent_scoring freeze_readback leakage_audit spend_boundary

# 3. Receipt (from an existing run; no rerun)
python tools/loop_contract.py evaluation-receipt \
  --packet packet.json --run-dir <qualify-dir> --arm react \
  --result <result.json> --output receipt.json

# 4. Compare (controlled by default)
python tools/loop_contract.py compare --receipts a.json b.json
python tools/loop_contract.py compare --receipts a.json b.json --allow-local
```

## Reuse

Unchanged: `docs/plugin-protocol.md`, `docs/plugin-development-playbook.md`,
`CONFORMANCE.md`, `vb-agent plugin check`, `src/loops.rs`, identity journaling,
eval-sandbox U2, `harness20.py` scoring logic, `RUN_COMPARE.py` /
`RUN_CODEX_LOOP.py` prepare→run structure, `FREEZE.json` / `RESULT.json` /
`RECONCILIATION.json` vocabularies, frozen benches and task packs.

Thin adapters: packet builder/validator, conformance receipt builder, receipt
collector, comparator, this document.

## Limitations

- Schemas are v1 and experimental; additive changes do not bump the version,
  breaking changes do.
- Historical a03/a04 artifacts do not record every packet field (host baseline
  commit/tree, task base commit/tree, wire/policy/context in the freeze).
  Reconstructed packets mark them null; the comparator reports them as unknown
  and still compares on binary/contract/model/budget/evaluator identity.
- The collector maps the a03 `COMPARE-RESULT.json` and a04
  `RECONCILIATION-U2.json` shapes. Other shapes need a thin adapter.
- The comparator compares recorded hashes; it does not re-verify image or
  binary identity locally.
- `CheckReport` is not frozen; conformance receipts reference it by hash.
