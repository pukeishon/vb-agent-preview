# Design: shared invariants for workspace identity, RPC identity, and portable identity

Status: REVISED per Sol design review (P1×4, P2×3 corrections incorporated). Scope: vb-agent Rust runtime
(`src/runtime.rs`, `src/git.rs`, `src/provider.rs`, `src/plugin.rs`,
`src/tools.rs`, `src/policy.rs`, `src/types.rs`). Target branch:
`sol-fixes-20261108`. This design replaces patch-by-patch contract repair
with three invariant families that make the Sol-reported bug classes
structurally difficult to reintroduce.

## 1. Workspace/artifact identity

### Problem restated
Candidacy is recomputed ad hoc from whatever source is nearest: tree
exclusion (hid tracked candidates), index membership at the wrong time
(staged deletions vanished), whitelisted names (Cargo.lock), and
snapshot blind spots (ignored files) each created a distinct hole.
Root-wide scope conflates write authority with candidate ownership.

### Authoritative state
One classification function, used by every consumer (reconciliation,
seal, restore, inconclusive identity, git_diff discharge):

```
classify(path, ctx) -> { Candidate | Artifact | OutOfScope }
ctx = { tracked_before_tree, tracked_after_index, scope, generated_roots, candidate_overrides }
```

Precedence (first match wins, final):

1. **Tracked** (before ∪ after) → **Candidate**. Covers force-tracked
   ignored files, staged deletions (present in before, even if `git rm`
   removed them from the after index), and staged additions.
2. **Explicit candidate override** (`candidate_overrides` ∈
   EngineConfig) → **Candidate** — always wins over generated.
3. **Declared generated root** (`generated_roots` ∈ EngineConfig,
   component-boundary prefix match; an entry ending in `/` is a subtree
   selector, otherwise an exact-file selector) → **Artifact**, UNLESS a
   scope entry explicitly selects that generated root or a descendant
   within it (exact-or-descendant scope coverage beats the root; merely
   covering it from above — e.g. `src` over `src/cache/` — does NOT).
   Explicit `candidate_overrides` always win, including below a
   generated parent.
4. **Task scope** (`scope_paths`) → **Candidate**.
5. **Default** → **Candidate** (fail-closed: unknown changed state
   registers debt; nothing silently vanishes).

`Cargo.lock` obeys the same rules. Defaults: `candidate_overrides = []`,
`generated_roots = ["target/", "Cargo.lock"]` (documented conventional
build-output roots; user-overridable to `[]`). Under defaults this
reproduces every currently-proven behavior (tracked/in-scope files
register; untracked out-of-scope build churn absorbs) and additionally
makes root-wide scope practical: generated roots win over the
undifferentiated root entry, while tracked files and explicit overrides
stay candidates. Root scope is no longer a trap — but ONLY because
generated roots beat root scope, not because anything is silently
excluded: every generated classification still requires untracked,
non-overridden status, and scope coverage that does not explicitly
select the generated root or a descendant within it.

### Provenance (three distinct facts — never conflated)
- **Committed/index tracking**: real-index membership (`git ls-files`)
  and the before-tree (`git ls-tree <before_sha>`). Snapshot trees are
  membership records, NOT tracked provenance: containing an artifact
  file in a tree never promotes it.
- **Candidate ownership**: previously established candidacy (initial
  candidate baseline + persisted per-path Candidate obligations).
- **Classification change is itself a transition**: staging a file
  (index change without tree change) must re-run classification;
  equal-tree early returns check for trackedness transitions first.

**Unknown trackedness is not a no-op.** A failed real-index lookup
(`tracked_after == None` in the classification context) must fail
closed: `apply_tracked_transitions` returns an error, preserves the
last authoritative tracked set (`last_tracked`) and candidate identity
(`candidate_tree`) unchanged, and sets `classification_unresolved`.
It must never return a successful no-transition result and never
overwrite the preserved set with `None`. While
`classification_unresolved` is set, `verify` must not run its steps
and `seal_verified_complete` must refuse certification regardless of
review-debt emptiness or verification identity.

After recovery, reconciliation diffs the recovered tracked set
against the preserved reference and registers every missed
candidate promotion as review debt, updating `candidate_tree`
through the candidate projection. If no authoritative reference was
ever established (`last_tracked == None` with provenance
unresolved), recovery reconciles staged-new candidates against the
HEAD tree as the last committed baseline. Only a successful
reconciliation with known provenance (membership established, debt
registered, projection computed) clears `classification_unresolved`.
`tmp` index corruption (snapshot outage) is covered by the same
unresolved gate: a `snapshot_tree`/`changed_paths`/projection
failure sets `classification_unresolved` and raises the
unknown-mutation marker, preserving trees and identity.

Deletion net-contribution rule: a file present in the INITIAL candidate
baseline keeps deletion debt (tracked or not). A task-created file
absent from that baseline may be removed without leaving debt — and its
removal clears any existing obligation + coverage (no deadlock).
Create-and-delete within one reconciliation window is unobservable; the
invariant covers net candidate state, not every transient mutation.

**Candidate identity** is a candidate PROJECTION (paths + blob SHAs of
Candidate-classified files in the current tree), not the full tree
SHA: A→B→A content with artifact churn between yields the same identity.

### Lifecycle transitions
- `execute_tool` (mutation-capable, any outcome) → reconcile: snapshot
  (index initialized from HEAD — no inherited index flags/trust — plus
  force-include of NORMALIZED scopes, overrides, and staged-new files;
  selectors literal via `:(literal)` pathspecs; failures on existing
  paths propagate; missing scope paths skipped; journal exclusion stays
  `--ignore-unmatch`) → diff `--no-renames -z` → classify each
  endpoint → register Candidate debt / clear stale coverage / adopt
  tree. Deleted path: keep debt iff it is in the initial candidate
  baseline or tracked in the before-tree (diff-reviewable); otherwise
  skip AND clear any existing obligation + coverage for it (cleanup of
  task-created files never deadlocks).
- `prepare` baseline → reconcile (side effects classified; no blind
  adoption).
- `handle_verifier_failure` restart → restore initial tree →
  reconcile survivors against restored tree (current_tree :=
  initial_tree first; debt registers from the diff).
- `seal_verified_complete` → reconcile → debt empty? → budgets →
  snapshot == current_tree → certify. `candidate_tree` advances only
  on candidate-content changes (registered debt, or a deleted-untracked
  cleanup whose skip also clears existing obligation+coverage) —
  artifact churn never resets inconclusive identity.
- Restore uses checkpoint trees that include ignored candidates
  (seeding), so restore recovers them.

### Counterexamples this must prevent
| Scenario | Expected |
|---|---|
| Force-tracked ignored `target/candidate.rs` edited | debt |
| Ignored in-scope untracked `src/new.rs` | debt |
| `git rm` staged deletion of tracked file | debt (before-provenance) |
| Rename tracked → artifact path | deletion debt (both endpoints) |
| Tracked/in-scope `Cargo.lock` rewritten by verifier | seal refuses |
| Deleting surviving untracked generated file | no deadlock |
| Root scope + declared `generated_roots=[target/]` + cargo traffic | artifact absorbed, COMPLETE possible |
| Root scope + defaults | untracked generated output is Artifact (declared roots beat root scope); tracked/overridden files stay Candidates |
| Unknown trackedness (lookup failure) | everything registers (fail-closed) |

## 2. RPC identity

### Authoritative state
- `executed_call_ids: HashSet<String>` (Runtime) — every dispatched call
  is marked consumed IMMEDIATELY BEFORE invoking the executor, regardless
  of outcome (single choke point: `execute_tool`). Lifetime = one
  **attempt** (attempt uniqueness, not whole-run): reset by `prepare`
  and checkpoint restart ONLY. History replacement, truncation, and
  review clearing NEVER reset it — restoring messages is not a restart.
- **Whole-batch preflight** in `complete()`: each incoming batch is
  validated against retained history AND the attempt registry before
  ANY dispatch (a fresh-A-then-consumed-X batch rejects before A runs) —
  plus parser-level blank/duplicate checks (both wires).
- **Immutable issued envelopes**: at batch acceptance, bind each call's
  id → (name, arguments Value) into an issued-envelope map that lives
  independently of the transcript. `arguments` must parse to a JSON
  object (same parser as provider calls); supplied `args_raw` must
  parse to the same Value (raw bytes preserved for replay; the parsed
  Value executes). Restored ordinary tool_calls and Responses replay
  state are cross-checked for agreement at history validation. Loops
  needing translation must do so through a declared adapter BEFORE
  binding, with fresh ids — no exceptions inside the invariant.
- `execute_tool`, in this order:
  1. **Ordering**: if a batch is pending, only the expected-next id may
     run (`tool_order_violation` contract preserved).
  2. **Envelope binding**: if id == expected-next, the call must match
     the BOUND envelope (name + parsed arguments), else reject.
  3. **Identity gate**: blank id ⇒ reject; consumed id ⇒ reject —
     ALWAYS, including expected-next (a consumed id restored as pending
     is still consumed). Fresh host-directed ids execute normally
     (not delivered, journaled).
  4. Before invoking the executor: insert id into `executed_call_ids`.

### Transitions
Provider batch → validate (history + registry) → bind envelopes →
return for dispatch → per call: order → envelope-match → identity-gate →
mark consumed → execute. Direct RPC → same `execute_tool` path. History
replacement clears pending coverage but never the registry; restart
resets messages AND registry together (consistent attempt boundary).
Truncation cannot unregister an executed id.

### Counterexamples
| Scenario | Expected |
|---|---|
| Later response reuses answered id | rejected pre-dispatch, run INCOMPLETE, no side effects |
| Two direct RPC calls, same fresh id, no pending batch | second rejected |
| RPC with pending id but swapped name/args | rejected |
| Fresh host-directed observation ids | execute (not delivered, journaled) |
| Reuse after checkpoint restart | allowed (new attempt) |
| Ordered batch dispatch A→B | works; B-before-A keeps ORDER_ERROR contract |
| Consumed id restored as pending via history replacement | still rejected (consumed, not pending-exempt) |
| Batch of fresh A followed by consumed X | whole batch rejected pre-dispatch; A never runs |

## 3. Portable path/configuration identity

### Rules (normalize once, propagate everywhere)
- **One scope normalizer** shared by admission (`tools.rs in_scope`),
  force-include snapshotting, and reconciliation: trim whitespace, strip
  a leading `./` (when followed by a real component), drop empty
  components, reject escapes (`..`, absolute, drive/UNC/device forms)
  — invalid entries match nothing. Preserved: empty-list = deny; empty
  string or `"."` = typed ROOT (never dropped, never manufactured from
  `./`). Declared migrations (documented, not silent): `"./src"`
  scopes now match normalized tool paths; `"./"` matches nothing (was
  literal-miss before via `"."` mismatch). The SAME normalized scopes
  feed snapshotting and classification, so `" src "` cannot be writable yet
  invisible.
- **Path identity**: validate the ORIGINAL path first (Windows rejects
  drive-relative/UNC/device forms; POSIX keeps `C:foo`/`a\b` literal) —
  then normalize via `lexical_rel` (platform-aware, escape-rejecting)
  and format from components (never blanket separator replacement, never
  trimming filename whitespace). Git channels are `-z` NUL-exact and
  untrimmed; undecodable UTF-8 path bytes fail closed (Err), never
  lossy-collided. Tracked checks are set membership + exact equality
  (no pathspec globs). On case-insensitive filesystems, acknowledgement
  canonicalizes read paths against the tracked set (a Windows alias
  `SRC/A.RS` acks `src/a.rs`); case-sensitive filesystems keep exact
  identity.
- **Snapshot coverage**: index initialized from HEAD (no inherited index
  flags/trust such as assume-unchanged/skip-worktree cached validity —
  `add -A` is therefore a true rehash of worktree content; if HEAD is
  unavailable, an empty index is equivalent since no committed
  provenance exists yet); force-include covers normalized scopes,
  overrides, AND staged-new files (real-index names minus HEAD tree
  names) so every promised candidate is enumerated; selectors are
  literal via `:(literal)` pathspecs; failures on existing paths propagate
  (snapshot error ⇒ refusal/marker, fail-closed); missing scope paths
  are skipped; journal exclusion keeps `--ignore-unmatch` but its
  OTHER errors propagate. Coverage promise is explicitly bounded:
  ignored files outside scope ∪ overrides ∪ staged-new are not covered
  by enumeration (documented narrowing, not silent vanishing).
  Object boundary: a superproject snapshot records submodule gitlinks
  only — dirty submodule working bytes are unsupported and fail the
  snapshot; symlinks are snapshotted as link blobs while reads follow
  referents (bounded: canonical containment still applies).
- **Config rendering**: disclosure renders EFFECTIVE admission exactly
  as `PolicyManifest::check` decides — first entry per normalized
  executable INCLUDING path-bearing entries (they admit bare commands;
  rendered with the accepted bare spelling), token boundaries via
  JSON-array rendering, prefixes described as permitting additional
  trailing arguments (`[]`/`[[]]` admit any arguments; `[[""]]` requires
  an actual empty argument), empty manifest ⇒ "none". Admission itself
  is untouched.

### Counterexamples
| Scenario | Expected |
|---|---|
| scope `" src "` + ignored `src/new.rs` | writable ⇒ in trees ⇒ debt |
| POSIX `src/a\b.rs` read ack | acks `src/a\b.rs`, never `src/a/b.rs` |
| Leading-space / unicode / glob-char filenames | exact identity end-to-end (incl. status) |
| Manifest `[cargo test][cargo clippy]` | disclosure lists only `cargo test` (effective), execution denies clippy |
| Manifest `C:/tools/cargo.exe` +prefix `test` | admission of bare `cargo test` disclosed as `cargo test` (normalized spelling); check admits it |

## 4. Authoritative envelope issuance (binding rule)

The provider response is not authoritative until `Runtime::complete`
validates it. Before any binding or dispatch:

- Every tool call must have a non-blank id. Ids already consumed in the
  attempt, already present in retained history, or already bound to an
  issued envelope reject the complete batch pre-dispatch. An id is
  bound exactly once per attempt; rebinding is rejected, not
  overwritten, even if the attempted envelope is identical.
- A parsed argument value must be a JSON object. A non-empty
  `args_raw` must parse to the same JSON object as the parsed
  arguments; an empty `args_raw` denotes no raw assertion and is
  normalized to the canonical serialization at binding. No later raw
  string may change the executed arguments.
- `responses_output` is complete replay state, not advisory metadata.
  When present, its `function_call` items must correspond exactly, in
  count/order, to the ordinary `tool_calls` being issued. A missing or
  extra function-call item, a reordered batch, or name/argument
  divergence is a pre-dispatch rejection.
- `execute_tool` consults the envelope registry independently of the
  transcript. A bound id executes only as the exact issued name and
  normalized argument value. A transcript-pending id without an issued
  envelope rejects. Host-directed fresh ids remain an execution path
  only when they have no binding, no pending transcript entry, and no
  consumed entry.

## 5. Snapshot and verifier identity contract

Snapshots are failure-checked evidence, not best-effort convenience:

- `snapshot_tree` failures do not advance the checkpoint or certify a
  tree. In mutation tracking, a snapshot or changed-set failure raises
  the unknown-mutation marker and a journaled snapshot_failed event;
  the sealed path refuses certification on snapshot failure or if the
  snapshot differs from the reconciled checkpoint. Snapshot,
  changed-set, projection, and classification-lookup failures also
  set `classification_unresolved`; verification and sealing are
  refused while unresolved (see §1 provenance).
- Verification is one identified run, not an implicit ambient effect.
  The runtime records a verifier run id, the verification plan digest,
  and the candidate projection before and after the verification
  window. Candidate identity (`candidate_tree`, the candidate
  projection) is authoritative for pre/post-verification comparison;
  the full tree SHA is not substituted for it.
- Mutations during the verification window are harness-side effects.
  They receive no agent-cleanup exemption and are reconciled before
  the verifier result is journaled. A candidate change may leave the
  run unsealed even if the command exits zero; only reviewed candidate
  content whose final snapshot equals the reconciled checkpoint may
  certify through `seal_verified_complete`.
- Restart restores the initial tree and clears RPC attempt state as
  one consistent boundary; surviving files are then re-reconciled so
  unsupported side effects cannot disappear into the restored
  checkpoint.

## 6. Conformance methodology

The contracts above are exercised with deterministic, seed-driven
operation sequences in `CONFORMANCE.md` rather than only with
hand-written examples. The generated harness drives the real `Runtime`
boundary with 4 seeds × 16 operations per seed (issue/append/withhold
call batches, exact and mutated dispatch, args_raw mismatch, rebinding
attempts, fresh host-directed calls, consumed-id reuse, history
replacement, create/edit/stage/delete of a baseline candidate,
snapshot-outage injection via a corrupt temp index, and mutation
tracking). The generated harness does **not** execute verification
steps, checkpoint restart, or completion sealing; those transitions
are covered only by dedicated hand-written verifier/seal/recovery
tests. A failing generated sequence reports its seed and operation
index in the assertion message; the harness does not emit an
operation-prefix trace and does not perform automated minimization —
replay requires re-running the deterministic generator to rebuild
the prefix from scratch. This is a conformance foundation, not an
exhaustive formal proof, and these coverage limits are part of the
normative statement.

## Explicitly out of scope
Previously accepted limitations (journal tamper-evidence/location,
`allow_network` enforcement, plugin loop-verification feedback,
hot-verifier failure parity, live encrypted-state validity, Windows
git-lock contention under parallel load).

## Defaults preserved
Chat wire, cargo-only policy, default scope semantics (narrow contracts),
default worker prompt, default context policy. New config fields default
to behavior-preserving values; existing manifests/contracts keep working
unchanged. No Codex/Cargo/path/task-specific logic in shared code:
`generated_roots`/`candidate_overrides` are fully caller-configured; the
only named defaults are the conventional build-output roots above plus
the existing prompt/schema text.

## ADR-0001 implementation (accepted design v3, Sol-accepted)

Single authoritative publication: `collect() → reconcile() → adopt()`
(`src/runtime.rs`). `RunContext` (ownership, pinned refs, classify config,
phase) + `ReviewedState` (tree, tracked sets, head identity,
prev classification, projection, obligations, coverage, `evidence_gen`) +
`UncertaintyOverlay` (`classification_unresolved`, sticky `verify_origin`).
F1: Verify-phase collect failure sets `verify_origin`, retained until
successful reconcile; cleanup (`!baseline && !tracked`) requires
`phase==Agent && !verify_origin`. F2: `PendingDiff{paths, covered, gen}`
— only paths whose version appears in delivered output (including git
C-quoted non-ASCII) may discharge; empty pinned diff discharges nothing;
promotions need full `read_file` (or synthetic reclassification view).
Transitions are unconditional (index + HEAD) on every reconcile; projection
recomputes whenever candidate-affecting state moved or uncertainty was
present; artifact-only absorb preserves identity and does not bump
`evidence_gen`. CLI Git retained; no new dependencies.
