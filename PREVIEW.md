# Public preview snapshot

This branch is a sanitized, history-free preview of VB-Agent for independent review.
It is **not a release**, not `main`, and not a contest submission.

- Source: integrated `correctness-20261109` at `4c95d77beec4da395f1acc03f9b355da55ad0cf1` (2026-12-16).
- License: Apache-2.0 (see `LICENSE`).
- Contents: the complete source tree at that commit, plus a public `AGENTS.md`,
  `docs/INDEX.md`, `docs/VISION.md`, `docs/ARCHITECTURE.md`, `docs/COMPACTION.md`
  and `docs/extending.md`.
- Sanitization: no private Git history, no credentials, no personal author identity,
  no local absolute paths. The embedded trace-fold fixture is sanitized and its pinned
  hash updated.

## Known limitations

- The plugin protocol is experimental (version 1); `hook` and `provider` roles are
  reserved and not implemented.
- Compaction has unresolved blockers: in-progress tool loops are not compactable,
  reasoning-bearing turns are ineligible, the TraceFold evidence bound is 4 MiB, and
  summary retention/continuity has not been measured live. See `docs/COMPACTION.md`.
- Long-context capacity is the Savant route's declared 4,194,304-token window. Live
  usage above roughly 31k tokens was not yet qualified at this snapshot; a 128k run and
  larger experiments are in progress. Capacity is not validated usage - see the
  long-context section of `README.md`.
- Windows console/PTY tests can fail in restricted environments on the base commit too.
- No prebuilt binaries are published.
