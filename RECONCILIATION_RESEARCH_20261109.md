# Reconciliation research — Jujutsu, Salsa, Gitoxide/git2, Treehouse (v3)

Date / HEAD: 2026-11-09, `53821133db6a0312635751ad1343ce2c2f5dab52`
(v3 companion; mechanism assessment unchanged from v2.)

## Jujutsu — staged publication only

Centralized `snapshot -> operation -> checkout` shape; `Transaction::commit
-> write + publish` under lock; `TreeState` per-path `(mtime,size)` +
`tree_builder` (docs/working-copy.md, lib/src/transaction.rs,
lib/src/working_copy.rs). Taken: write-then-publish + discard. Not taken:
no-index model, conflict markers, cloud backend. Sol caveat: operation-ID
staleness ≠ arbitrary-FS-write detection; `snapshot()` mutates
`file_states`; racy-timestamp handling makes mtime shorthand inaccurate.

## Salsa — derivation discipline only

Revision, red-green validation, backdating after equality, durability
(book/src/reference/algorithm.md). Taken: projection as pure derived query
with revision stamps; backdating only after equivalence. Not taken:
Salsa library; unregistered external changes are not auto-tracked.

## Gitoxide — value shape verified; cache qualified

`gix-index::State` (`object_hash, timestamp, Version V2/V3/V4, entries,
path_backing, extensions`), checksum, path validation
(gix-index/src/lib.rs). `FsMonitor` serialization-pending and `UNTR`
representation-only at cited revision — not proof of walker correctness.
Taken: versioned value + validation. Not taken: backend replacement.

## git2 — single-index atomicity only

`Index::write` atomic lock, `write_tree` (docs.rs/git2 struct.Index).
Taken conceptually. Not taken: FFI dependency, no cross-resource transaction.

## Treehouse — fencing pattern relevant; no architecture

Pool lease manager: atomic `treehouse-state.json` (temp+fsync+rename /
ReplaceFileW on Windows), `flock`/`LockFileEx`, `healState` quarantine,
`lease_id` ABA fencing (internal/pool/state.go, PRs #55/#68). No candidate
identity or review semantics. Lesson: quarantine until proof, generation
fencing. No dependency.

## Distinguishing fact vs inspiration (v3)

- Proven: jj Transaction staged publish; Salsa red-green/backdating;
  gix State shape + validation; git2 write atomicity; Treehouse fencing.
- Sol qualifications incorporated: see above plus Salsa needs registered
  inputs, git2 single-index only.
- F1/F2 (verify-origin stickiness, coverage-witness discharge) are
  vb-agent-specific inventions with witnesses
  `witness_f1_verify_origin.py`, `witness_f2_coverage.py` (scratch); no
  external analogue claimed.

## Sources

- https://github.com/jj-vcs/jj/blob/main/docs/working-copy.md
- https://github.com/jj-vcs/jj/blob/main/docs/technical/architecture.md
- https://github.com/jj-vcs/jj/blob/main/lib/src/transaction.rs
- https://github.com/salsa-rs/salsa/blob/master/book/src/reference/algorithm.md
- https://github.com/GitoxideLabs/gitoxide/blob/main/gix-index/src/lib.rs
- https://docs.rs/git2/latest/git2/struct.Index.html
- https://github.com/kunchenguid/treehouse
