# Sol consolidation fixes — report (branch `sol-fixes-20261108`)

Frozen audited source: `073608d8e7aea1c58b7391e0853c0f91758ac0c3` (branch
`codex-port`, tag path unchanged). All work is on `sol-fixes-20261108`
branched from that commit. No provider calls, no benchmarks, no Sol
delegation. Audit: `multi-swe-bench-rust-pilot-20261106-a01/SOL_CONSOLIDATION_AUDIT_20261108.md`.

## Commits

| Commit | Finding |
|---|---|
| `b10d606` | F1 mutation accounting: generic mutation-effects contract |
| `d42c69d` | F2 completion integrity: single candidate-bound completion seal (+ target/ snapshot exclusion, git lock retry) |
| `29c9ffc` | F3 evidence acknowledgement: bind review receipt to delivered bytes (+ stale-lock cleanup) |
| `3ad11e6` | F4 Responses validation: fail-closed parity with Chat |
| `2fcad48` | F5 context/replay: typed Responses replay state vs reasoning state |
| `0703ee0` | Related: verifier UTF-8 panic, V4A grammar/path safety, shell scope claims, generic policy schemas |

Docs: `docs/plugin-protocol.md` (llm.complete fields, F3 history
replacement semantics, F2 seal), `v2-architecture-decision.md`
(consolidation addendum).

## Findings fixed (all with RED-first regression tests)

### F1 — Mutation accounting (b10d606)
Every mutation-capable operation (write_file, apply_patch,
apply_patch_v4a, run_command/run_tests/run_lint, plugin tools) now
reconciles actual filesystem effects via `track_worktree_mutations`
before a new tree is adopted: all changed paths register as review
obligations (not just `args.path`), stale coverage clears, and partial
effects of failed operations register too. Checkpoints re-anchor after
baseline capture and restart-restore so harness build artifacts are not
candidate edits.
Tests (`tests/sol_consolidation.rs`): V4A edit without review → INCOMPLETE;
V4A + git_diff → COMPLETE; shell-created file not absorbed by later
builtin edit; partial V4A registers applied change so git_diff discharges.
Strengthened `tests/cross_capability.rs` to assert verdict + review journal.

### F2 — Completion seal (d42c69d)
`seal_verified_complete` is now the only COMPLETE path (ordinary,
reserve, plugin/native green-tail, ReAct inline green-tail): it
reconciles post-verification mutations as review debt, enforces review
debt, cancellation and wall/tool budgets, and certifies only the exact
reconciled checkpoint tree. Zero tool budget = zero allowance at
certification. Snapshot trees exclude `target/` build output (same class
as the pre-existing Cargo.lock filter) so verifier compiles cannot churn
the certified tree; bounded git index-lock retry added.
Tests: verifier-time mutation blocks COMPLETE (ordinary path); zero tool
budget refuses positive usage; seal unit tests (refuse mutated / certify
clean / refuse zero-budget); snapshot excludes target/.

### F3 — Evidence acknowledgement (29c9ffc)
Pending reads/diffs carry a hash of the exact delivered tool-result
bytes. Acknowledgement requires the provider request's tool message for
that id to carry identical content; history replacement keeping the id but
swapping the evidence (Sol's llm.complete scenario) does not discharge
debt — mismatch is journaled `review_blocked`.
Test (RED pre-fix): tampered git_diff content with same id keeps debt.

### F4 — Responses fail-closed (3ad11e6)
Only `status: completed` accepted; `incomplete` and missing/unknown
statuses are `InvalidResponse`; refusals rejected; duplicate call ids
rejected; missing/null/non-string arguments rejected (Chat parity);
explicit normalized `finish_reason` (`stop`/`tool_calls`); host text-part
arrays (incl. omitted type) survive translation; tool-schema `strict`
preserved; strict provider identity is exact/slash-boundary with object
`name` extraction (`RelaceOther` no longer passes a `relace` pin).
Tests: incomplete/refusal/duplicate/missing-args rejection, explicit
finish_reason, strict prefix/object, schema strict, text arrays.

### F5 — Context/replay (2fcad48)
`CompletionResponse.responses_output` = full verbatim Responses output
(typed transport replay state). `reasoning_details` = reasoning items
only (None for plain turns) = semantic reasoning state. Verbatim replay
keys only on `responses_output`; Chat-origin `reasoning_details` go
through normal translation. Plain Responses turns are truncatable again;
reasoning-bearing turns remain protected.
Tests: text-only turn has no reasoning_details; reasoning items only;
chat reasoning not replayed verbatim; plain turn truncatable; fixture
verbatim replay still passes.

### Related (0703ee0)
Verifier UTF-8 tail panic fixed (char-boundary tail). V4A: blank
context lines valid; `*** End of File` tolerated; `@@` anchors constrain
selection; case-only moves preserve content; move-onto-existing rejected.
Shell scope claim in worker prompt now matches capability (default text
byte-identical); policy-aware schema disclosure probes arbitrary policies
and lists admitted commands (historical texts preserved). Partial V4A
accounting is covered by F1.

## Verification

- Full suite: **204 tests green** (116 lib + 88 integration) in parallel
  mode on the final run; single-threaded runs also green.
- Cross-module composition: native ReAct, plugin loops, Chat and Responses
  parsers, V4A/unified patches, shell policy preset, and configurable
  context policies all exercised by the suite, including new
  cross-capability assertions (verdict, not just schema).
- Frozen baseline untouched: `frozen/` still contains only the
  pre-existing untracked `vb-agent-1e45c63.*` files; rollback = this
  branch's parent chain back to `073608d`.
- No Codex-specific branches, no task-specific fixes, no changed defaults:
  default provider wire (Chat), cargo-only policy text, default worker
  prompt (no shell), and default context policy are byte-identical.

## Known flake (pre-existing, environmental)

Parallel lib runs on this host intermittently fail 2 pre-existing git
snapshot/restore tests with Windows `unable to unlink old 'tmp-index.lock':
Invalid argument` (external holder keeps locks >4s; measured at F1 HEAD
2/6, single test alone 1/6, across thread counts and TMPDIRs). Bounded
retry + stale-lock cleanup reduce impact in real single-Engine runs;
fail direction is closed (marker/refusal, never false COMPLETE).
Single-threaded suite is reliably green.

## Remaining open (deliberately out of scope)

- Journal is append-logged, not tamper-evident; lives in the writable
  worktree (Sol's journaling note). Not hardened here.
- Shell `allow_network` has no in-process enforcement; the shell preset
  delegates isolation to the deployment sandbox by design.
- Loop-triggered verification feedback delivery for plugin loops
  (missing generic observation mechanism; host correctly refuses orphan
  tool messages — pairing validation was not weakened).
- Hot-verifier green-tail failure parity: native ReAct handles
  green-tail failures immediately; plugin path defers to
  `finish.try_complete`. Success paths share the seal; failure-path
  parity would need the observation-delivery mechanism above.
- Encrypted reasoning-state validity against a live Responses endpoint
  remains unproven by fixture replay (unchanged from audit).

## Ready for Sol review

Frozen commit: **docs commit at HEAD of `sol-fixes-20261108`** (code
frozen at `0703ee0`; verify with `git log -1`), parent chain `073608d →
b10d606 → d42c69d → 29c9ffc → 3ad11e6 → 2fcad48 → 0703ee0 → docs`. Scope: `src/{runtime,loops,
provider,tools,verifier,git,types,plugin}.rs`, `tests/`, `docs/`,
`v2-architecture-decision.md`. Stopped before any provider-backed
benchmarks or Sol delegation, per instruction.

## Re-verification batch (Sol found 2×P1 + 3×P2 — all addressed)

Sol re-verification (`SOL_REVIEW_FIXES_20261108.md`, preserved in the
pilot workspace): F3/F5 closed; F1/F2/F4 substantially repaired with the
following open items. Fixed on the same branch, RED-first, no
Sol/benchmark spend in this batch:

| Commit | Issue | Fix |
|---|---|---|
| `20af60a` | P1: `target/` tree exclusion hid tracked/in-scope candidates from accounting, sealing, and restore | Artifact boundary moved to reconciliation-time classification: candidate = tracked ∪ in-scope everywhere (trees contain everything); only untracked, out-of-scope `target/` paths and `Cargo.lock` are artifacts |
| `20af60a` | P1: baseline/restart re-anchoring absorbed surviving source files | Both paths now reconcile through `track_worktree_mutations`: surviving source effects become review debt; build artifacts absorbed |
| `4935104` | P2: cross-turn duplicate/whitespace ids reached side effects (both wires) | `Runtime::complete` validates every incoming batch against retained history before dispatch or retention (`completion_batch_rejected`); both parsers reject whitespace ids; rejected batches never retained |
| `20af60a` (code) + `4935104` (tests) | P2: Git quoted paths broke review identity (`src/é.rs`) | `git diff --name-only -z` / `git ls-files -z` (NUL-exact identities); RED demonstrated by reverting `-z` (integration + unit both failed) |
| `4935104` | P2: arbitrary-policy disclosure probe-guessed (pytest-only advertised as cargo-only) | `run_command` description derived verbatim from the policy manifest (`admitted_commands_of`); no probes, no preset text selection |

RED→GREEN evidence: every new regression test failed before its fix
(tracked-target ×3, baseline debt, restart survival, cross-turn dup,
whitespace ×3 sites, pytest disclosure, unicode ×2 levels) and passes
after; build-artifact absorption preserved (cargo churn still completes;
`untracked_build_output_is_absorbed` unit test). Full suite **220
green** (120 lib + 100 integration); parallel runs still subject to the
documented environmental git-lock flake on 2 pre-existing tests
(single-threaded green).

Frozen state for final Sol verification: branch `sol-fixes-20261108`,
code `20af60a` (P1) + `4935104` (P2), docs at HEAD (verify with
`git log -1`). Scope of this batch: `src/{git,runtime,provider}.rs`
plus tests/docs/report. F3/F5 untouched by this batch.

## Verification-2 batch (commit `5c6a30f`)

Sol verification 2 (`SOL_VERIFICATION2_20261108.md`, pilot workspace):
F3/F5 closed, F1/F2/F4 substantially repaired, with new mechanisms
found in the boundary/batch/path/disclosure contracts. Fixed RED-first:

| Issue | Fix |
|---|---|
| Ignored candidates invisible to snapshots (empty-index `add -A` skips ignored files) | Temp index seeds from the real index; in-scope paths force-included (`snapshot_excluding(..., force_include)`) |
| Rename detection collapsed deletion side | `git diff --no-renames`: both endpoints register |
| Cargo.lock unconditional artifact; trackedness failure fail-open (`ls_files` → empty set) | Lockfile follows the same tracked-or-in-scope rule; `ls_files_all` returns `Option` — failure registers everything |
| Artifact churn reset inconclusive termination | `candidate_tree` identity moves only on candidate changes |
| Surviving untracked file cleanup deadlocked completion | Deleted untracked files need no review; tracked deletions keep debt |
| `tools.execute` RPC bypassed batch validation | `execute_tool` id gate after the ordering check (blank/reuse rejected; fresh host-directed unaffected) |
| Pathspec glob confusion in `is_tracked_rel` | Exact set membership |
| Trim/lossy Git output; quoted status parsing | `git_run_z` untrimmed; `status --porcelain -z` parsing |
| Read ack stored caller alias | `tool_path_arg` normalizes via `lexical_rel` |
| Schema listed shadowed policy entries | Renderer keeps first entry per normalized executable (effective admission) |

RED evidence: ignored ×2, rename, lockfile, glob, inconclusive churn,
deletion cleanup, RPC reuse, alias ack, shadowed disclosure — each
failed pre-fix. One regression caught and fixed during the batch:
gate ordering (order violation must precede id reuse for pending
batches). Full suite **229 green** (125 lib + 104 integration).

Frozen state: HEAD of `sol-fixes-20261108` (verify with `git log -1`);
code commits `5c6a30f` + `5506811`, docs commit `b6aea1a`.
Scope: `src/{git,runtime}.rs` plus tests/docs/report.

## Invariants implementation (commit `cf8fd8d`)

Design: `SOL_INVARIANTS_DESIGN_20261108.md` (revised per Sol design
review: P1×4 provenance/coverage/RPC/envelope, P2×3 selectors,
normalization, admission). Implemented with RED-first regressions for
every counterexample below.

| Sol finding | Implementation |
|---|---|
| Snapshot membership was treated as tracked provenance (artifact promotion) | Provenance = HEAD tree ∪ real index; trees are membership records only |
| Classification changes missed on equal trees | Trackedness transitions re-run classification via per-call provenance sets |
| Deletion debt for initially-untracked candidates + cleanup deadlock | Initial candidate baseline ownership; task-created deletions clear obligation+coverage; tracked deletions keep debt |
| `target/`, renames, lockfiles | `classify()` with generated roots typed file-vs-subtree; descendant-only scope selection; Cargo.lock follows same rule |
| Scope normalization drift (" src " writable but invisible) | One `normalize_scope_entry` shared by admission, snapshot, classification |
| You must enumerate overrides + staged-new in snapshots | Force-include = scopes ∪ overrides ∪ staged-new, literal pathspecs, propagated failures; HEAD init (no inherited index trust); harness metadata (journal + temp index) excluded from trees |
| RPC registry had expected-next exemption; retained-history only | Attempt registry consulted in whole-batch preflight AND execute_tool; consumed always rejects; marked before execution; envelopes bound immutably at acceptance and history-validated (JSON args, Responses replay agreement) |
| Path identity (POSIX backslash, alias acks, status quoting, lossy bytes) | Component-joined identity, Windows-only case canonicalization against tracked set, strict UTF-8 Git channels, porcelain-`-z` status |
| Effective admission false conservative (path-bearing argv0 wrongly omitted) | Renderer renders check's actual normalization (normalized spelling, first-per-executable) with unambiguous tokens |

Full suite **231 green** (127 lib + 104 integration). Regression caught
during the batch: gate ordering (order violation precedes id reuse for
pending batches), and harness temp index entering snapshot trees
(excluded alongside the journal).

Frozen state: HEAD of `sol-fixes-20261108`; code `cf8fd8d`. Scope of
this batch: `src/{git,runtime,tools,main}.rs` plus tests/design/docs/report.

## Contract-first completion batch (after `38e3c50`)

Implemented from the normative contracts in
`SOL_INVARIANTS_DESIGN_20261108.md` §4–§6 and documented in
`CONFORMANCE.md`:

| Area | Change |
|---|---|
| RPC envelope authority | `validate_incoming_batch` rejects consumed, retained, or already-issued ids before dispatch; every received envelope is normalized (`args` + `args_raw`) before binding. `execute_tool` consults `issued_envelopes` independently of transcript history: bound ids execute only as issued; transcript-pending ids without an issued envelope reject; present args/raw disagreement rejects. |
| Responses replay agreement | Incoming batches and history validation now require exact function-call sequence agreement between `tool_calls` and `responses_output` (count, order, id, name, parsed arguments). |
| Snapshot failure | Existing failure paths are covered by generated-sequence conformance checks: a snapshot outage must not advance `current_tree` and must raise the unknown-mutation marker. |
| Verifier identity | `verify` records a verifier run id, plan digest, and candidate projections before/after the verification window. The completion seal refuses certification when candidate identity or the verification plan digest differs from the verified identity. |
| Conformance foundation (historic wording corrected below) | Deterministic xorshift-seeded operation sequences drive the real `Runtime` boundary through issue/withhold/append, exact and mutated dispatch, args_raw mismatch, rebinding, fresh host-directed calls, consumed-id reuse, history replacement, edit/stage/delete, snapshot outage, and tracking. The generated sequences do **not** execute verification, restart, or sealing; those transitions are covered by dedicated hand-written verifier/seal/recovery tests. |

Contract-first tests added include:

- `reissued_unexecuted_id_cannot_rebind_envelope`
- `envelope_binding_survives_transcript_withholding_and_raw_mismatch`
- `responses_replay_sequence_must_match_tool_calls`
- `conformance_generated_sequences_preserve_runtime_invariants`

No new provider calls, benchmarks, Codex-specific logic, or task-specific
exceptions were added. Default behavior remains unchanged except for the
normative rejection cases above.

Validation: single-threaded full suite green — **246 passed, 0 failed**
(133 lib + 113 integration, 12 test binaries). The earlier parallel runs
encountered only the previously documented environmental git index-lock
flake, green when scoped.

## Baseline-acceptance correction after `91a0866`

Closed the fail-open identity-evidence findings without changing the
normative contracts:

| Finding | Closure |
|---|---|
| `git ls-files` failure in `snapshot_excluding_once` silently produced an empty `staged_new` set | `snapshot_excluding_once` now returns `snapshot staged-new enumeration failed: real index lookup failed`; reconciliation and the seal therefore fail closed instead of advancing the checkpoint. |
| HEAD-new enumeration fallback | A missing HEAD in a fresh repository still means an empty committed-name set; a present-but-unreadable HEAD now fails closed. |
| Candidate projection fallback | `ClassificationCtx::projection` returns `Err` when `git ls-tree` fails instead of hashing an empty list. `prepare`, reconciliation, trackedness transitions, and restart reconciliation propagate that failure. |
| Adjacent identity lookups | `apply_tracked_transitions` errors if current-tree membership cannot be listed; unreadable snapshot trees cannot skip submodule scrutiny; baseline candidate ownership lookup failure is now a preparation error. |

Deterministic fault-injection regressions added:

- `snapshot_fails_closed_when_real_index_lookup_fails`: corrupts `.git/index`
  after staging an ignored file and requires the snapshot to fail rather than
  silently omit the staged-new candidate.
- `candidate_projection_fails_closed_for_unreadable_tree`: requires an
  unreadable tree SHA to project as an error, not the empty identity.
- Legitimately empty results remain accepted: a missing HEAD in a fresh
  repository still yields an empty committed-name set, and an empty candidate
  set still projects as the empty identity when its tree is readable.

Validation after the correction: single-threaded full suite green — **248
passed, 0 failed** (135 lib + 113 integration, 12 test binaries).

## Unknown-trackedness re-verification re-closure after `c2817b4`

Sol baseline re-verification at `c2817b4` demonstrated a remaining
false-COMPLETE path adjacent to the `91a0866` corrections: a single
transient classification-time `git ls-files` failure made
`apply_tracked_transitions` return `Ok(false)` (`src/runtime.rs`
1831-1833 at `c2817b4`), the equal-tree caller stored
`last_tracked = None` as a successful no-op, and after recovery the
preserved-reference diff was again skipped (`last_tracked == None`
→ `Ok(false)`), then the recovered set was stored. A staged
artifact-to-candidate promotion (`target/out.bin` staged without a
bytes change) therefore disappeared: no `classification_transition`
event, no review debt, stale `candidate_tree` (`ad1bb35a…` vs fresh
`89f73ef0…`), verifier `PASS`, and `COMPLETE`. The no-fault control
correctly stayed `INCOMPLETE`.

Generic closure (no Codex/task/path special cases):

- `apply_tracked_transitions` returns `Err` (`trackedness_unknown`)
  when `tracked_after` is unknown, preserving `last_tracked` and
  `candidate_tree` and setting `classification_unresolved`. It never
  returns a successful no-op for unknown state.
- Recovery (`last_tracked == None` + unresolved) reconciles
  staged-new candidates against the HEAD tree, registering missed
  promotions as review debt and recomputing the projection; with a
  preserved reference, normal diffing against it achieves the same.
- `track_worktree_mutations` preserves `current_tree`,
  `candidate_tree`, and `last_tracked` on unknown provenance for
  both equal-tree and content-changing paths (previously only the
  snapshot/projection error branches preserved; the equal-tree
  unknown and the content-change unknown poisoned `last_tracked`).
  Snapshot/changed-set/projection failures set the same unresolved
  flag.
- `verify` refuses to execute steps while unresolved (returns
  `FAIL`/`classification-unresolved`); `seal_verified_complete`
  refuses certification while unresolved regardless of debt
  emptiness or verification identity.

RED→GREEN evidence: pre-fix `unknown_trackedness_transition_fails_closed`
failed with `got Ok(false)`; `recovery_after_unknown_trackedness_…`
failed with `recovery must register missed promotion`; the no-fault
control `staged_promotion_without_fault_registers_debt` passed
throughout. Post-fix all 6 tests pass: the 2 RED tests, the control,
`verification_and_seal_blocked_while_classification_unresolved`,
`unknown_failure_recovery_review_completion_lifecycle`
(failure→recovery→reconciliation→review→completion through git_diff
acknowledgement, verify, and seal), and
`unknown_never_silently_completes_property`.

Documentation alignment in this batch: `SOL_INVARIANTS_DESIGN`
§1/§5/§6 and `CONFORMANCE.md` now state the unresolved gate and
correct the generated-harness overclaims — the harness runs
4 seeds × 16 operations and does NOT execute verification, restart,
or sealing; it does NOT check artifact-churn identity; it reports
seed + operation index and does NOT emit an operation-prefix trace
or automated minimization. The historic `SOL_FIXES_REPORT` sealing
claim is corrected in place.

Remaining uncertainties (not silently closed):

- No committed end-to-end test injects a *classification-only*
  `ls-files` failure while allowing the snapshot-time `ls-files` to
  succeed (Sol used an external git shim). Committed tests isolate
  the same code path deterministically by hand-building
  `ClassificationCtx { tracked_after: None }` and by the corrupt-
  index gate test. A shim-based E2E would duplicate Sol's scratch
  harness and is therefore an untested claim here, not a guarantee.
- `is_tracked_rel` `unwrap_or(false)` and
  `canonical_tracked_case` identity fallback on lookup failure keep
  debt (fail-closed, deadlock-safe) rather than returning a
  conservative `true`; they cannot produce false-COMPLETE. They are
  documented as audited-adjacent, not re-hardened.
- Recovery from a lost reference uses HEAD as the baseline when no
  authoritative set was ever established. A demotion (candidate→
  artifact) missed during that window can leave debt (completion
  deadlock) rather than false-COMPLETE; promotions (the Sol case)
  are fully registered.
- The single-threaded full suite remains subject to the pre-existing
  environmental Windows git-lock flake on restore/snapshot tests
  (observed 1 failure in intermittent single-threaded runs, green
  on retry and when scoped); fail direction stays closed.

Validation: single-threaded full offline suite green — **254 passed,
0 failed** (141 lib + 113 integration, 12 test binaries) on the
final run; intermittent flake noted above. No provider calls, no
Sol delegation, no benchmarks in this batch. Scope: `src/runtime.rs`
plus the three normative/historic docs.

## ADR-0001 implementation (Sol-accepted v3)

Unified `collect() -> reconcile() -> adopt()` (see `ADR-0001-single-reconciliation-transition.md` v3, Sol ACCEPT 2026-11-09):
- `RunContext` (ownership, pinned refs, immutable classify config, phase) +
  `ReviewedState` (tree, tracked sets, head identity, prev classification,
  projection, obligations, coverage, `evidence_gen`) + overlay
  (`classification_unresolved`, sticky `verify_origin`).
- Transitions unconditional (index + HEAD) on every reconcile; projection
  recomputes on candidate-affecting paths or after uncertainty; artifact-only
  absorb preserves identity without bumping `evidence_gen`.
- F1: `verify_origin` set on `Verify`-phase collect failure, cleared only
  on successful reconcile; cleanup requires `!verify_origin`.
- F2: `PendingDiff{paths, covered, gen}` — only versions actually exposed in
  delivered output (incl. git C-quoted non-ASCII) discharge; empty pinned
  diff discharges nothing; promotions need full `read_file` / synthetic view.
- CLI Git retained; no new dependencies.

RED->GREEN: `promotion_plus_artifact_churn_registers`, `verifier_deletion_survives_failed_collect_recovery`,
`empty_diff_cannot_discharge_promotion` failed pre-fix; all 3 + `full_read_discharges_promotion`
pass post-fix. Plus HEAD-only promotion, demotion recompute, stale-ack, property
sequences, unborn/empty (9 new lib tests).

Validation: single-threaded offline **263 passed** (150 lib + 113 integration).
Actual E2E (real Runtime/git) except the property suite's reference-index checks
which are stateful sequences over real fixtures; witnesses in scratch are not
counted as acceptance passes. Known limitation: Windows git-lock flake (1-2
intermittent restore/snapshot failures single-threaded, green isolated/retry).
Rollback: `5382113` parent chain.
