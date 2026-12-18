# v1 vs v2 behavioral comparison — 5 representative tasks (2026-11-06)

## Setup (identical for both arms)
- Model: deepseek/deepseek-v4-flash via https://openrouter.ai/api/v1 (OPENROUTER_API_KEY from the local .env)
- Budgets: max_steps=24, wall=300s, tool=180s, output=100000 (manifest)
- Verification: same harness20 evaluate() — cargo test --lib + hidden_contract, outside worktree
- Tasks: t01-stack-debug (debug/pass), t06-wordcount-nochange (nochange), t07-intlist-parser-error (single-file edge), t10-event-bus-multifile (multifile), t14-bitset-feature (previously INCOMPLETE)
- v1: vbag-bench-20tasks-20261106-a01/frozen/vb-agent.exe sha256 0010c0b7...653 (run vb-agent-v1cmp-20261106-130722)
- v2: verifiable-backtrack-v2-20261106-a01/frozen/vb-agent.exe sha256 8c873fd8...e133d5, --loop react (run vb-agent-v2cmp-20261106-131129)
- Both frozen hashes re-verified after runs: unchanged.

## Results
| task | v1 verdict | v2 verdict | v1 steps/tokens(pt/ct) | v2 steps/tokens(pt/ct) | notes |
|---|---|---|---|---|---|
| t01-stack-debug | PASS COMPLETE | PASS COMPLETE | 5 / 10517/3745 | 5 / 13202/2282 | both BASELINE->PASS |
| t06-wordcount-nochange | PASS COMPLETE | PASS COMPLETE | 8 / 11323/601 | 3 / 4184/326 | v2 fewer steps (sampling variance) |
| t07-intlist-parser-error | PASS COMPLETE | PASS COMPLETE | 12 / 43055/4167 | 6 / 15015/3015 | both pass incl hidden on this rerun (baseline run had failed hidden — model variance) |
| t10-event-bus-multifile | PASS COMPLETE | PASS COMPLETE | 21 / 67002/5502 | 23 / 105931/26081 | both pass; v2 used more tokens, still within budget |
| t14-bitset-feature | FAIL COMPLETE | FAIL COMPLETE | 4 / 9165/1351 | 6 / 16075/1615 | identical failure: hidden len_bits, visible PASS; agent completes in both |

Score: v1 4/5, v2 4/5. Identical per-task correctness and identical failure (t14 len_bits).
No provider errors, no harness crashes, no timeouts. Verifier verdict sequences identical (BASELINE, PASS) in all 10 runs.
Receipt verdict COMPLETE in all 10 runs (t14 completes but is incorrect — same as v1 baseline behavior where wrong-but-verified code completes).
Step/token differences are sampling variance of the free model (no temperature/seed pinning available), not a systematic v1/v2 effect: direction differs per task.

## Conclusion
Behavioral equivalence holds on this representative slice: same correctness, same failure mode, same journal/verifier invariants (git_diff review gate, review-required counts present where edits occurred). Sample too small for a pass-rate claim; sufficient to reject "v2 refactor changed ReAct behavior" on these five.
