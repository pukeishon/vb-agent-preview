# Public preview snapshot

This branch is a sanitized, history-free preview of VB-Agent for independent review.
It is **not a release** and not `main`.

- Source: `main` at `5022d44` (2026-12-17). Its runtime code is identical to the
  validated `24759ef` that built the `vb-agent.exe` binaries used in the Contextmax
  benchmark below.
- License: Apache-2.0 (see `LICENSE`).
- Contents: the complete source tree at that commit, plus a public `AGENTS.md`,
  `docs/INDEX.md`, `docs/VISION.md`, `docs/ARCHITECTURE.md`, `docs/COMPACTION.md`,
  `docs/extending.md`, and the `contextmax/` benchmark evidence package
  (see `contextmax/RUN-NOTE.md`).
- Sanitization: no private Git history, no credentials, no personal author identity,
  no local absolute paths. The embedded trace-fold fixture is sanitized and its pinned
  hash updated.

## Known limitations

- The plugin protocol is experimental (version 1); `hook` and `provider` roles are
  reserved and not implemented.
- Compaction has unresolved blockers: in-progress tool loops are not compactable,
  reasoning-bearing turns are ineligible, the TraceFold evidence bound is 4 MiB, and
  summary retention/continuity has not been measured live. See `docs/COMPACTION.md`.
- Long-context capacity is the Savant route's declared 4,194,304-token window. The
  Contextmax benchmark exercised it at a 2,520,850-token prompt with committed
  progressive-summary compaction (see `contextmax/RUN-NOTE.md`). Capacity is not
  validated usage - see the long-context section of `README.md`.
- Windows console/PTY tests can fail in restricted environments on the base commit too.
- No prebuilt binaries are published.
