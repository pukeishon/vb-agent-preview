# vbag-contextmax-longctx-20261217-a01 - 3-tier compaction comparison

## Corpus (staged, committed as one git repo)
- Root: `corpus/` (git HEAD recorded below)
- `polars` @ tag `py-2.2.0`, commit `08b2814ce6386c0efe0fea512912353f42a8b7b6`
- `datafusion` @ tag `56.0.0`, commit `7e7ae72a820e2bf87da1205b96639fba334ed2f7` (kept: deletion was blocked by a live handle; user approved including it if needed for size)
- Measured text size: polars 40,924,594 B (~10.2M tok @4B/tok), datafusion 48,247,397 B (~12.1M tok) - well above the 5M minimum.
- Binary: `vb-agent.exe` built from `main` (code identical to validated `24759ef`).

## Ladder (same corpus + goal)
- Arm 1 (first): automatic 4M sizing, `summary_trigger_tokens: 2500000` - multi-million compaction + retention proof.
- Arm 2 (held): `context_budget: 524288`, trigger 350000 - degradation under repeated compaction.
- Arm 3 (optional): `context_budget: 1048576`, trigger 786432.

## Retention check
- Goal requires Phase 1 register (exact facts, recorded once, never re-pasted) then Phase 2 synthesis with no re-reading.
- Receipts: committed `vbag-summary-v2:<head>` compaction record at time T; read tool records must predate T; final answer's R1-R15 restatement + cross-boundary questions must cite pre-T files.
- Pass gate: max prompt >= 2.5M, >=1 committed compaction, >=80% of pre-boundary checkpoints recalled exactly, verdict COMPLETE.

## Arm 1 result (2026-12-17, phased ladder over one session)
- Max prompt before compaction: 2,520,850 (trigger 2,500,000 fired).
- Attempt 1: aux `compaction_summary` ran at 2.51M (5,066 reasoning tok, 17,540 B visible) -> refused `summary_bytes_exceeded` (hard cap `MAX_SUMMARY_BYTES` = 16 KiB, src/compactor.rs).
- Attempt 2: refused `not_delivered: no successful request witness`.
- Attempt 3 (2026-12-17T22:11Z): **committed** `vbag-summary-v2:65a9e2cc...a8ef2`, projection-v2 file written; estimated prompt 2,520,850 -> 805,571; actual next request 955,463. Summary message 5,458 B, sealed range 2..140, keeps file:line facts from sealed files (e.g. `ROLLING_KERNEL_MAX_STEP = 4` at mod.rs:100, `CALL_PROCEDURES` at catalog.rs:208).
- Session continues after the boundary; all 104 files were read across the phases before final synthesis.

## Arm 2 result (512k window, trigger 350k, same corpus and 104-file ladder)
- All 104 files fully read across 4 phases (verified per file from read offsets vs. line counts in the session's tool calls, not from model claims). 37 progressive-summary compactions committed in the session.
- Max prompt 459,778 (exact provider count); cache-read fraction 93.1%; 574 rounds over 48 continuation runs; 4,323 s of receipt wall time.
- Behavioral note: at this trigger the model reliably stops after ~1 file per `--continue` round, so phases 2-4 were driven by a 5-file micro-batch driver that re-checks real coverage each round and halts on no progress.

## Side-by-side (exact counts from run journals / session records)

| Metric | Arm 1 (4M auto / trigger 2.5M) | Arm 2 (512k / trigger 350k) |
|---|---|---|
| Rounds (model requests) | 154 | 574 |
| Continuation runs | 19 | 48 |
| Prompt tokens (sum) | 202,090,872 | 168,780,260 |
| Completion tokens (sum) | 52,184 | 111,909 |
| Cache-read tokens | 198,139,264 | 157,178,240 |
| Cache-read fraction | 98.0% | 93.1% |
| Max prompt (exact) | 2,520,850 | 459,778 |
| Committed compactions | 1 | 37 |
| Wall time (receipt sum) | 3,128 s (52 min) | 4,323 s (72 min) |
| Wall span (first-last journal ts) | 4,019 s (67 min) | 5,152 s (86 min) |
| Files fully read | 104/104 | 104/104 |
| Retention, file:line facts | 4/4 final | 4/4 mid, 2/4 final |
| Retention, verbatim register | 0/12 final | 0/12 mid, 2/4 final |
| Fabricated recalls | 0 (all misses `UNRECALLED`) | 0 (all misses `UNRECALLED`) |

Caveat: Arm 2's round count and wall time include re-drive churn (one file per continuation), so they measure the 350k-trigger workflow, not purely compaction overhead.

## Retention check (final turn, no re-reading allowed)
- Exact file:line facts from sealed files: 4/4 verified against the corpus
  - `ROLLING_KERNEL_MAX_STEP: usize = 4` at `polars-core/.../group_by/aggregations/mod.rs:100` - correct
  - `pub(crate) const CALL_PROCEDURES: &[(&str, &[&str])]` at `polars-sql/src/catalog.rs:208` - correct
  - `pub fn _idx_in_bounds(idx: &[IdxSize], len: usize) -> bool` at `aggregations/mod.rs:58` - correct, and it corrected the false premise ("in catalog.rs")
  - polars-plan invariants quoted from `filter_constraint.rs:16-18` and `field_pruning.rs:1-9` - correct
- Verbatim register restatement R1-R12: 0/12 - every entry returned `UNRECALLED`, no fabrication.
- Verdict: semantic retention across the boundary passes; strict verbatim register recall fails. The summary preserves file:line facts, not the numbered register entries. Gate line ">=80% of pre-boundary checkpoints recalled exactly" is not met in its verbatim form.

## Evidence files in this directory
- `arm1_vs_arm2_compaction.png`, `evidence_snippet.png`: rendered figures (dark mode, 1920x1080) generated by `make_media.py` from the metrics below.
- `metrics.json`, `arm1-series.json`, `arm2-series.json`: extracted per-arm metrics and per-round prompt series (`metrics2.py`, `series.py`).
- `sessions-arm1/`: the complete Arm 1 session JSONL (14 MB) plus its committed `vbag-summary-v2` projection file.
- `sessions-arm2/compactions.jsonl`: the 37 committed progressive-summary compaction records extracted from the 45 MB Arm 2 session JSONL (above the 25 MB commit limit) - `extract_evidence.py`.
- `sessions-arm2/rounds.jsonl`: the 574 per-round model receipts (prompt/completion/cache-read tokens) extracted from the Arm 2 run journals - `extract_evidence.py`.
- `extract_evidence.py`: the extraction script (usage in its docstring); it copies fields from the session/journal records and generates no content.

