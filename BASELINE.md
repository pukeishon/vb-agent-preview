# v2 baseline (frozen 2026-11-06)

Reproducible reference point for vb-agent after the unified plugin
architecture landed. Rebuild with `cargo build --release` (Windows:
`target/release/vb-agent.exe`); verify with `cargo test` — 69/69 green at
freeze (22 lib + 16 integration + 12 loop_equivalence + 10 plugin_loop +
3 plugin_tool + 6 provider_http, plus doc/empty targets).

## What is frozen

- v2 runtime/loops split (`Runtime` invariants; `AgentLoop` trait; `LoopKind`
  `React` default; `--loop react` uninstallable-equivalent to v1 ReAct).
- Subprocess plugin protocol v1 (`docs/plugin-protocol.md`): `loop` and
  `tool` roles dispatched; `hook`/`provider` reserved.
  - Loop: budgeted host services, host-only completion, forged-receipt
    refusal, journaled RPC stats, identity hashes at spawn.
  - Tool: manifest-declared tools, built-in shadowing refused, one
    subprocess per plugin, startup refusal on load failure, schemas merged
    into model-facing tool list.
- Example plugins: `poc-react-loop`, `poc-batch-loop`, `poc-tool-wordcount`.
- Checkpoint restart no longer clobbers the journal
  (`snapshot_excluding`; regression test in `src/git.rs`).
- `frozen/vb-agent.exe`: the v2 binary used for the 2026-11-06 v1/v2
  behavioral comparison (sha256 recorded in `v1v2-comparison-20261106.md`).
  It predates the tool-role and journal-fix changes; rebuild for a current
  artifact.

## Behavioral reference

`v1v2-comparison-20261106.md` (5-task slice): v1 4/5, v2 4/5, identical
per-task correctness and failure mode (t14 hidden `len_bits` fails in both;
both complete with wrong code — verifier-correctness gap, not a refactor
regression). Full 20-task 16/20 history is in prior session state (OpenRouter
bench, DeepSeek free model).

## Known limitations (not fixed; out of baseline scope)

- Trusted-only plugins (subprocess ≠ sandbox).
- Windows `CREATE_NO_WINDOW` unset for plugin processes (alias-stub quirk).
- Unary provider calls only (no streaming).
- Checkpoint restart journal clobbering fixed; benchmark-journal completeness
  for older runs remains affected.
