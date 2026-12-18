# ADR-0001: Unify reconciliation into a single authoritative state transition

**Status:** Revised v3 — Sol DESIGN REJECT (v2) addressed; pending re-gate
**Context:** Repeated false-COMPLETE bugs despite fail-closed patches
**Date:** 2026-11-09 (v3 revision 2026-11-09 post re-gate REJECT)
**Input HEAD:** `53821133db6a0312635751ad1343ce2c2f5dab52`

> **Sol re-gate on v2:** REJECT. V2 resolved D2/D4/N1/N2 but left F1
> (verify-origin loss) and F2 (unseen-promotion discharge). This v3 is the
> minimal correction; it has not yet been re-reviewed. Do not implement
> until the v3 re-gate accepts.

## Decision (summary)

v2 stands (complete reducer inputs, unconditional projection, coherent seal,
outer overlay, CLI Git). This v3 adds only the two missing rules:

- **F1:** `Verify`-window origin is sticky until successful reconcile.
- **F2:** discharge requires a version-bound coverage witness.

## Why (Sol F1/F2)

- **F1:** Verifier deletes reviewed task-created file, post-window collect
  fails under `Verify` (`src/runtime.rs:576-587`), recovery runs in `Agent`
  (`2039-2049`) and exempts the deletion → `COMPLETE`. v2 keyed exemption on
  *current* phase only.
- **F2:** Staged `target/out.bin` already in initial full snapshot →
  `git diff <initial_tree>` is 0 bytes, yet membership-based discharge
  (`1321-1339, 1821-1828, 1464-1470`) clears promotion debt on empty
  acknowledgement. Generation fencing proves freshness, not coverage.

## V3 contract delta (smallest addition)

### F1 — Verify-origin provenance (sticky, conservative)

```
UncertaintyOverlay {
  unresolved: bool,
  verify_origin: bool,   // true if collection failed while phase == Verify
                         // OR any reconcile/state since last success overlapped Verify
}
```

Rules:

1. On `collect Err` with `phase == Verify`, set `verify_origin = true`.
   Once true, it stays true until a successful `reconcile` clears
   `unresolved`; phase changes never clear it.
2. Reducer deletes: `cleanup_exempt = (not in initial_candidate_ownership
   and phase == Agent and not verify_origin)`. If `verify_origin`, every
   task-created deletion keeps debt.
3. Bootstrap: `prepare` in `Verify`-baseline position sets `verify_origin`
   on failure; `restore` in `Verify` path likewise. *Agent* collect failure
   does not set it.
4. No new phase enum is needed beyond the overlay flag; no provider/loop
   branching. Acceptance: reviewed task file → verifier deletes →
   post-window probe fails → Agent recovery → deletion debt remains, seal
   refuses.

### F2 — Version-bound coverage (distinct from identity/ack)

Three facts, never conflated:

| Fact | Meaning |
|---|---|
| `candidate_identity` (projection hash) | Which candidate state is certified |
| `evidence_coverage` (delivered path/version witness) | What the model actually saw |
| `acknowledgement` (delivery receipt) | That the witness reached the model |

Discharge rule (replaces membership-based `PendingDiff` assignment):

- `pending_diff` may only include paths whose version appears in the
  delivered diff output *or* is explicitly proven visible (e.g. pinned
  base tree does not contain the staged bytes → path is invisible).
- Promotion with empty pinned delta **must** require a full `read_file`
  covering the promoted content, or a synthetic addition/reclassification
  view, before its debt can discharge.
- `PendingDiff/Read` binds `(path, generation, bytes_hash_of_witness)`;
  acknowledgement checks freshness **and** coverage; empty output
  discharges nothing for promotions.
- Seal additionally requires for every debt discharged since last
  reconcile that its witness covered the debt's version (checked via
  `evidence_gen` + coverage map, not just generation equality).

No new observation types are mandated beyond `read_file` + one synthetic
diff view for reclassifications; the rule is backend-agnostic (any evidence
source that can witness path/version satisfies it).

## Preserved v2 (unchanged)

Complete `RunContext` (ownership, pinned refs, immutable
`classify_config`, phase), prev-vs-next effective classification (HEAD-only
moves), frozen Evidence with single HEAD/Index observations, unconditional
projection, atomic adoption with coverage invalidation (F2 coverage now
refines D3), outer overlay, coherent seal with classification-identity
freshness, semantic backend parity (CLI Git retained), honest
quiescent-writer concurrency boundary.

## State transitions

```
Reviewed --collect ok--> Reviewed'
Reviewed --collect err--> Unresolved{preserved, verify_origin |= (phase==Verify)}
Unresolved --collect ok--> Reviewed' (verify_origin cleared only here)
Verify window --deletion--> debt (no exemption, now also across recovery)
Debt --witnessed ack--> cleared; unwitnessed ack--> remains
```

## Alternatives considered

- **Versioned obligations** (obligation embeds projection hash). Rejected as
  larger; coverage witness alone gives the invariant.
- **Require re-verify after recovery.** Rejected; debt + seal gate suffice.
- **Patch-only coverage check.** Rejected: leaves F1 origin loss.

## Implementation scope (gated)

`src/runtime.rs` only: overlay flag, coverage-witness checks in
`PendingDiff` discharge + promotion path, seal version check. Tests: F1 and
F2 witnesses promoted to E2Es plus prior matrix. No backend swap.

## Re-gate requirement

One focused re-review of *this v3* must accept before implementation.
V2 SHA256 (preserved): ADR `ed49d659…`, research `bf5e8c46…`. V3 freezes
below in `ADR-0001-v3-provenance.json`.

## Sources

See `RECONCILIATION_RESEARCH_20261109.md` unchanged (proven mechanisms vs
inspiration) plus F1/F2 witness outputs in scratch.
