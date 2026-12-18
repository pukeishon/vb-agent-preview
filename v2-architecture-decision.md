# v2 — Replaceable loop architecture (decision record)

> **Status (2026-11-13):** historical decision record. The current references
> are `ARCHITECTURE-POLICY.md` (AP-1, ratified), `docs/plugin-protocol.md`,
> `docs/configuration.md`, and `docs/plugin-development-playbook.md`. The
> three line corrections below align this record with the accepted
> implementation at `fcb4dbc`.

## What changed
- `src/runtime.rs` (was `engine.rs`): shared runtime — policy/sandbox, tool
  execution, verifier, journal, budgets, cancellation, checkpoint recovery,
  completion invariants. `Engine` kept as alias of `Runtime`.
- `src/loops.rs` (new): `AgentLoop` trait + `LoopKind` + `create_loop` factory
  + `ReactLoop` (the only implementation; byte-identical ReAct behavior).
- CLI: `--loop react` (default `react`; unknown names are rejected with exit 2 and the supported list).
- `EngineConfig.loop_kind: LoopKind` (default `React`).
- Version 0.2.0; frozen binary `frozen/vb-agent.exe`
  sha256 8c873fd874cbb3997efcf5cc6d05f97e0683f7260a3cad8f8bbd8eec65e133d5.

## Invariants that cannot be cleanly separated (kept in runtime)
- Completion requires verifier PASS **and** post-edit review gate **and**
  final-verification reserve — one predicate set, not the loop's to re-decide.
- Checkpoint restart (failure-signature counting, one restart, restore to
  initial tree) is runtime state; loops only call `handle_verifier_failure`.
- Context truncation, provider retry-once-on-timeout, and cost accounting
  are runtime-owned so every strategy shares one ledger.

## DeepSeek Harness mapping (adapted, not copied)
- `ctx.agentLoop` -> `AgentLoop` trait + `create_loop` (static registry, no
  dynamic plugin loading: Rust-idiomatic and small).
- `ctx.llm` / `ctx.tools` / `ctx.sessions` -> runtime-owned provider,
  ToolExecutor, journal fields.
- Profile/bundle composition -> `LoopKind` selection via CLI/config.
- Capability seams (service definition/provider/consumer) -> runtime methods
  (`complete`, `execute_tool`, `verify`) that loops must drive; no seam
  bypasses journaling or policy.

## Deliberately NOT built
- No new strategies. No FSM/event framework. External strategies are loaded as
  subprocess plugins at run time; there is no built-in registry.
- Adding a built-in strategy = one `AgentLoop` impl + one `LoopKind` variant.
  Adding an external strategy = a plugin (no Rust change).

## Verification
- `tests/loop_equivalence.rs`: 6 new tests (selection default/parse,
  verified fix completes, review gate fires without diff, missing plan
  refuses, step-budget INCOMPLETE, pre-cancelled INCOMPLETE).
- Full suite: lib 16 + integration 16 + loop_equivalence 6 — all pass.
- Pre-existing golden-trace, regression-rejection, green-test-review-gate,
  and process-tree-cancellation tests pass unchanged.

## Consolidation addendum (2026-11-08, branch `sol-fixes-20261108`)

Sol consolidation audit (`SOL_CONSOLIDATION_AUDIT_20261108.md`) found
five contracts that capability composition had weakened. Fixed in
dependency order, each with RED-first regression tests
(`tests/sol_consolidation.rs` plus unit tests):

1. **Mutation-effects contract (F1).** Every mutation-capable operation
   (builtin edits, multi-file V4A, shell, plugin tools) reconciles
   actual filesystem effects against the candidate checkpoint before
   adopting a new tree — all changed paths become review obligations,
   including partial effects of failed operations. Checkpoints
   re-anchor after baseline capture and restart-restore; snapshot
   trees exclude `target/` build output.
2. **Single completion seal (F2).** All COMPLETE paths (ordinary,
   reserve, green-tail, builtin + plugin) go through
   `seal_verified_complete`: post-verification mutation reconciliation,
   review debt, budget/cancellation, then certification of the exact
   verified tree. Zero tool budget is a zero allowance at certification.
3. **Content-bound review acknowledgement (F3).** Pending review
   observations bind to the delivered evidence bytes (hash), not the
   tool-call id; history replacement with tampered content does not
   discharge debt.
4. **Fail-closed Responses (F4).** Only `status: completed` accepted;
   refusals, duplicate call ids, and missing/non-string arguments
   rejected (Chat parity); explicit normalized `finish_reason`; text
   envelopes and tool-schema `strict` survive translation; strict
   provider identity is exact/slash-boundary with object `name`
   extraction.
5. **Typed replay state (F5).** `responses_output` (full verbatim
   output) is transport replay state, separate from semantic
   `reasoning_details` (reasoning items only). Verbatim replay keys on
   `responses_output` only; plain Responses turns are truncatable.

Related fixes: verifier UTF-8 tail panic; V4A grammar (blank context,
`*** End of File`, `@@` anchors) and move safety (case-only moves,
existing targets); shell scope claims in the worker prompt;
generic policy-aware schema disclosure.

Known remaining gaps (deliberately not hardened here): journal is
append-logged, not tamper-evident, and lives in the writable worktree;
shell `allow_network` has no in-process enforcement (deployment
sandbox owns it); loop-triggered verification feedback delivery for
plugin loops; hot-verifier green-tail failure parity between native
and plugin paths.

## Re-verification addendum (2026-11-08, commits `20af60a`, `4935104`)

Sol re-verification found two P1s and three P2s against the above:

- **P1 candidate/artifact boundary.** The `target/` tree exclusion hid
  tracked/in-scope candidates. Now candidate = tracked ∪ in-scope
  *everywhere*; only untracked, out-of-scope build paths (`target/`
  artifacts, `Cargo.lock`) are artifacts, classified at reconciliation
  time (not by tree erasure). Baseline and restart checkpoints
  reconcile through the same boundary: surviving source files become
  review debt; build artifacts are absorbed.
- **P2 pre-dispatch batch validation.** Incoming batches are validated
  against retained history (blank ids, duplicates, cross-turn reuse)
  in `Runtime::complete` before dispatch or retention; both parser
  wires also reject whitespace ids.
- **P2 exact Git path identity.** `git diff --name-only -z` and
  `git ls-files -z`: non-ASCII paths are no longer Git-quoted, so
  review obligations use real paths.
- **P2 manifest-derived disclosure.** `run_command` schema description
  lists the policy manifest's admitted commands verbatim; no probe
  set and no per-preset text selection.

## Verification-2 batch (commit `5c6a30f`)

Sol verification 2 found new mechanisms in the above batch:

- **Snapshot coverage**: temp indexes seed from the real index and
  force-include in-scope paths, so ignored candidates (force-tracked
  or in-scope) are visible to accounting, sealing, and restore.
- **Renames**: `git diff --no-renames` — both endpoints register, so a
  tracked source moved to an artifact path keeps its deletion as debt.
- **Generalized boundary**: `Cargo.lock` follows the same
  tracked-or-in-scope rule; trackedness lookup failure is fail-closed
  (register everything), never "untracked".
- **Candidate identity**: inconclusive-verification bookkeeping keys
  on candidate state only (`candidate_tree`); artifact churn no longer
  resets the terminal gate. Deleted untracked files need no review;
  tracked deletions keep debt.
- **Direct-RPC id gate**: `tools.execute` validates blank/reused ids
  after the ordering check; fresh host-directed calls unaffected.
- **Exact identity end-to-end**: tracked checks are set membership
  (no pathspec globs), Git output is untrimmed, status is parsed
  NUL-exact, read acknowledgement uses normalized path identity.
- **Effective admission rendering**: schema disclosure lists only
  entries that can actually be admitted (first entry per normalized
  executable shadows later ones), matching `PolicyManifest::check`.

Known composition constraint (documented, unchanged principle):
contracts with root-wide scope (`"."`) make build output candidate
debt by definition — scope narrowly (default contracts do).

## Invariants implementation (commit `cf8fd8d`)

Implements `SOL_INVARIANTS_DESIGN_20261108.md` as revised by Sol's
design review: single `classify()` boundary (tracked ∪ overrides ∪
generated∩¬narrow-scope, fail-closed) with HEAD/index provenance and
initial-candidate baseline ownership; candidate projection identity;
snapshot coverage from HEAD init + normalized literal force-include
(scopes, overrides, staged-new) with propagated failures; whole-attempt
RPC registry + immutable issued envelopes + batch preflight;
component-joined portable path identity with strict-UTF8 Git channels;
effective-admission disclosure as `PolicyManifest::check` decides it.
Root-wide scope is practical via declared generated roots by default.
New `EngineConfig` fields `generated_roots` (default `["target/",
"Cargo.lock"]`) and `candidate_overrides` (default `[]`).
