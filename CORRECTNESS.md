# Correctness correction against frozen 3d947a5

This is implementation orientation, not another mutable project-state record or a replacement for accepted ADR-0001 v3. The controller-owned correction workspace's `STATE.md` owns the workstream status and its detached report owns execution evidence. The ADR's historical “pending re-gate” prose is preserved; use the accepted v3 decision and independent acceptance report as the supplied authority.

## Contracts and implementation

| Contract | Correction |
|---|---|
| Exact path identity | `review.rs` enumerates changed paths with NUL delimiters. Each path is passed as a literal pathspec to its own immutable-tree diff. No header splitting, suffix matching, or textual filename mentions establish coverage. |
| Delivered evidence binds content and identity | Reads use the captured regular-file Git blob, not a later live-file read. Output carries exact path, tree, mode and blob identity. Text diff coverage is associated with the individually selected path and actual hunks. Binary summaries, mode-only summaries and clipped output do not silently certify content. |
| Coverage is not acknowledgement | Pending observations bind path, generation, exact mode/blob/absence version and exact delivered message-content hash. Only uniquely identified, byte-identical evidence in a successful subsequent provider request is acknowledged. Different versions cannot accumulate paged read coverage. Exploratory reads with no review obligation do not become discharged-debt witnesses. |
| Classification is independent of debt insertion | The pure reducer compares prior and collected effective classification and exact versions, computes candidate change independently of set insertion, and always publishes a freshly derived projection. Existing debt cannot suppress re-promotion, generation advancement or witness invalidation. |
| Publication is transactional | Bootstrap, ordinary reconciliation and restore construct local proposals. One adoption path publishes reviewed state only after all fallible evidence collection succeeds. Errors preserve reviewed state behind an unresolved overlay. |
| Verify origin is sticky | Failed verification-window collection, bootstrap and restore retain Verify origin until a successful reconciliation. Recovery in Agent phase cannot relabel a verifier deletion as exempt cleanup. |
| Completion requires actual verification | Starting verification clears old verification authority. A passing run certifies only an unchanged candidate and the exact effective verification plan. Seal reconciles current state and rejects unresolved evidence, stale/absent verification, outstanding obligations or stale discharged-debt witnesses. Reviewing a verifier mutation does not retroactively verify its output. |
| Metadata stays outside the candidate | Snapshot collection resolves HEAD once and enumerates the real index once, using the same provenance for its snapshot and classifier. The exact alternate index and adjacent `.lock` are excluded even for direct snapshot callers; similarly named legitimate files remain included. |

The runtime remains Rust and uses CLI Git. No dependency, provider backend, plugin protocol, installed executable, runtime profile or host registration is changed by this correction.

## Verification

From a checkout containing this correction:

```text
cargo test --offline --locked --lib correctness_tests:: -- --test-threads=1 --nocapture
cargo test --offline --locked --no-fail-fast -- --test-threads=1
```

The focused module exercises the Sol P1/P2 mechanisms plus adjacent negative and positive cases. Existing integration, loop equivalence, provider-validation, plugin and conformance tests remain part of the full suite. The detached controller evidence preserves causal RED, intermediate failures and final runs separately; it does not rewrite historical assertions expecting broken behavior into an unexplained PASS.

## Limits

- The accepted concurrency boundary is a quiescent writer, not a cross-process filesystem transaction or containment guarantee.
- Ignored files outside the promised snapshot enumeration remain ordinary exploration and cannot discharge review debt. Symlink-referent exploration likewise does not witness the symlink's blob content.
- Binary and mode-only paths can remain conservatively unreviewed when no supported complete evidence view exists; summary output is not full content coverage.
- Existing dirty-submodule and journal/network/plugin isolation limitations are not expanded into new guarantees.
- Excluding metadata establishes the malformed-snapshot correction. It does not reconstruct the exact missing cause of the historical restart assertion failure or establish that every Windows restore race is eliminated.
