# Focus: a review-aware coding loop for VB-Agent

Implementation: `d8be63c788fe46fbe37e13b0e933488297f088b2`, based on `5302da444d2f04eb0e28601c824dd885567f6bbb`. Select with `--loop focus` or `loop: focus` in a profile. `react` stays the default. This is an opt-in candidate, not a claim of superiority.

**Result:** Focus fixed all three regressions on the sanitized single-commit snapshot. The host returned `COMPLETE` in 12 steps (91.33 s); an independent rebuild went from 40 passed / 3 failed to 43 passed / 0 failed with no test changes. All 63 requested integration tests passed. The library lane is red on both Focus and the base; see the named comparison below.

## Choice

I kept VB-Agent's single-conversation ReAct structure. The problem worth solving in the loop is **when the model needs another decision**. An edit and a diff often fit in one response, but the model must actually see the resulting evidence. Conversely, the tail of a batch planned against an edit that just failed can be actively harmful. Focus spends a new turn there, not on an obligatory plan, a second reviewer, or a verification attempt after every search.

- The built-in ReAct driver (`src/loops.rs`) and `plugins/poc-react-loop/loop.py` are the execution references. A built-in uses the host's typed observations, message origins, exact assistant append and review state without another process, RPC marshalling or history mirror. It costs a rebuild and adds a public enum variant. The only change in `src/runtime.rs:1517` is classifying that variant as a built-in at plugin registration. There is no second runtime, verifier or tool catalog.
- I borrowed the **failed-edit cut**, not the repair-program language, from CUT Stage 0 (`vbag-cut-stage0-20261215-a01/plugin/cut-loop/loop.py`). Its narrow repair shape is unnecessary for a safety precaution. Ordinary mixed batches get the same protection. The KB's `cut-stage0-and-mpme-reconciliation-20261215.md` §2 reports no multi-call edit batches in the initial screen; this is not evidence of average savings. In a separate analysis of six Savant/ripgrep journals, §7 puts the upper bound for perfect read parallelism at just 0.1–0.2 s per run. Batch at the model boundary, not inside the stateful dispatcher.
- I rejected `poc-batch-loop`'s verification after each batch: discovery isn't a submission. Likewise, the MPME forks, new observation service and alternative compaction machinery discussed in `vbag-loop-research-20261215-a01/EVALUATION.md` would change the host boundary for uncertain benefit. The base already supplies baseline evidence, improvement checks and cache telemetry.
- The cross-harness index, worker pattern map, operational ranking and unified receipts distinguish a functioning transport/tool round trip from lifecycle guarantees. For example, the operational ranking's native Pi mock probe demonstrates a short tool loop, not persistence or cancellation; the separate Pi Agent Rust v0.3.0 receipt is `BLOCKED`. I did not treat those probes as coding-quality rankings or import a fleet controller.

## Control flow and authority

`src/loops/focus.rs:18` implements `AgentLoop`. The selector, factory, export, CLI help, error message and documentation use the same spelling. CLI beats profile via the existing resolver (`src/config.rs:1185`). General hands off to ReAct; this is not a new General completion protocol. No changes to strategy-policy v1's `single` allowlist, planning, managed-task policy, plugin protocol, schemas or evaluation contracts.

1. **Enter or restart.** Runtime prepares the workspace, baseline and journal before dispatch. Check the normal budget/cancellation gate and final-verification reserve before asking for a generation. Append brief host advice once per attempt. If improvement is required and every plan step has a normal, expected baseline observation, suggest an in-scope discriminating regression test, never weaker checks. This is not a witness or a pass. With two steps left, encourage edit plus inspection; with one, suggest submission only if ready.
2. **Generate and record.** `Runtime::complete` owns the request and batch admission. `append_last_assistant` preserves the host's assistant representation, including reasoning and raw arguments. On a length/filter finish, try to close any issued positions as not executed; stop incomplete even if recording fails. A blank, tool-free nonterminal gets one charged recovery prompt per invocation, then stops on another empty response. A host-classified visible tool-free terminal requests verification.
3. **Dispatch in order** (`focus.rs:216`). Recheck the host's in-batch gate; never synthesize a call, rewrite arguments, parallelize, or reuse a tool output. A cancelled run or missing matching tool reply stops dispatch. A failed `apply_patch`, `apply_patch_v4a` or `write_file` can have partial effects. Continue only issued `read_file`, `search_files`, `list_files`, `git_status`, `git_diff` calls. Close intervening and trailing positions with explicit `NOT EXECUTED` tool replies via `append_history_messages`, in order. Failure to record them stops the loop. No executed-tool event, review coverage or rollback is invented. The model must decide afresh whether to reissue work with new IDs. Ordinary command failures are observations, not a reason to suppress the next test or diagnostic.
4. **Review and repair.** After a batch, at most one targeted hint for edit failure, identical observation, incomplete diff coverage or new review debt. The fingerprint for an observation-only batch includes call names, arguments, status, clipping and output, not IDs. One nudge per identical streak; even a hash collision cannot suppress work. A requested diff can miss new files; the advice recommends full reads, not bypassing review. Only the runtime can acknowledge delivered evidence. Same-batch diff plus green command is not proof the model saw the diff.
5. **Submit or stop.** Visible submission and a successful final tool matching a host verification command both go through `try_complete`, not a loop-local exit-code shortcut. The host checks mutations and review, verifies and seals, or supplies feedback. This preserves regression stop, termination on repeated inconclusive submissions for the same candidate, and the host's bounded checkpoint restart on repeated failures. The wall reserve uses `final_verify_and_finish`. No model or loop assertion substitutes for a receipt.

## Context and cache

Guidance is `HostInstruction`, not an operator turn; journal events `focus_guidance` and `focus_deferred` identify why it intervened. The driver only appends to the conversational tail. It does not restate a changing plan, edit the pinned prefix, store a shadow transcript, or run an auxiliary model. Host compaction, checkpoint replacement, request projection, ephemeral budget data, cache epochs and provider accounting remain shared. A logical prefix match is not evidence of a wire cache hit. Repetition state is advisory and invocation-local, not persisted across resume. The start instruction and occasional hints have a real token cost and can themselves be compacted out.

## Verification in this worktree

These are fresh results on `loop-candidate-astra-20261215`, not a combination of attempts. The implementation and tests at the time of the run (`6a97592`) match `d8be63c` byte for byte in Git. Only `LOOP-REPORT.md` changed after implementation. The earlier demonstration is superseded and is not evidence for this report.

All evidence paths below are relative to `the experiment worktree root/`. `_demo/` is local and not committed. This linked checkout has a `.git` file; `git rev-parse --git-path info/exclude` resolves into the primary checkout, outside the allowed write boundary. `_demo/.gitignore` contains `*` instead. `git check-ignore -v` confirms the exclusion. No shared Git settings were changed.

`T` means `the registered compilation target`, the target derived and registered by the storage lifecycle helper (`_demo/vb-scope.json`). Commands used the Cargo prevention shim and explicit `--target-dir`, not an exported `CARGO_TARGET_DIR`. The lanes ran separately, in the order below; times are the test harness's, not compilation times.

- `cargo build --target-dir T` — exit 0, 31.55 s, six warnings (`_demo/build.log`). Recompiled `vb-agent` from this worktree. `T/debug/vb-agent.exe --help` advertised `focus` (`_demo/help.log`).
- `cargo test --lib --target-dir T` — exit 101, **589 passed, 5 failed, 3 ignored**, 0 filtered, 122.17 s (`_demo/lib.log`). All 33 `correctness_tests` and 52 `runtime::review_tests` passed.
- `cargo test --test loop_equivalence --target-dir T` — exit 0, **16 passed**, 12.15 s (`_demo/loop_equivalence.log`).
- `cargo test --test plugin_loop --target-dir T` — exit 0, **37 passed**, 15.37 s (`_demo/plugin_loop.log`).
- `cargo test --test request_equivalence --target-dir T` — exit 0, **10 passed**, 12.21 s (`_demo/request_equivalence.log`).

The integration lanes each had zero failed, ignored or filtered tests. All eight added `focus::` tests in `tests/loop_equivalence/focus.rs` passed: selection and raw replay, partial V4A failure with session reopen, review debt at exact cap, untracked coverage and green tail, repeated reads on a green baseline, checkpoint restart, empty/unfinished responses and reuse of a deferred ID. Existing expectations were not relaxed. `rustfmt --edition 2021 --check src/loops/focus.rs tests/loop_equivalence/focus.rs` and `git diff --check 5302da4 HEAD` passed.

### Windows library failures

Four `tools::exploration_tool_tests::terminal_pty_` fixtures failed at `src/tools.rs:2351` with `CreateProcessW failed: Access is denied. (os error 5)`: `close_all_reaps_and_settles`, `exec_unsupported_and_pipe_resize_required`, `pwsh_echo_round_trip`, `resize_updates_console_width`. The fifth failure, `terminal::tests::idle_expiry_terminates_and_reports_timed_out`, is distinct: parsing an empty PID at `src/terminal.rs:1255`.

`cargo test --lib --target-dir T -- --exact <the five fully qualified names above> --test-threads=1` on the same candidate passed all four ConPTY cases, but still failed the PID case: exit 101, 4 passed, 1 failed, 592 filtered (`_demo/lib-serial.log`). The source calls for this serial lane at `src/tools.rs:2542–2547`. The rerun does not turn the original library lane green.

For attribution, I exported the VB-Agent ancestor `5302da4` under `_demo/vb-base` with `git -c core.autocrlf=false archive` and checked all 178 files against the Git blobs. `cargo test --lib --target-dir T` recompiled the base, exit 101: 589 passed, 5 failed, 3 ignored, 106.55 s (`_demo/base-lib.log`). **The totals match, not the exact failure set.** Comparing all 597 names, the same empty PID and three identical ConPTY failures occurred on both. The fourth access denial moved from `terminal_pty_grandchild_kill_and_settle` on base to `terminal_pty_close_all_reaps_and_settles` on Focus. The serial result and the unchanged terminal sources support a Windows concurrency issue for the spawn failures. The idle-expiry failure reproduces on base; its cause was not established. I changed no tests or timeouts to make these results pass.

## Live demonstration: rust-clap-5520, sanitized snapshot

### Isolation and launch

I moved the entire previous demonstration aside and made a fresh `_demo/ws` with `git clone --no-local --no-tags --single-branch -c core.autocrlf=false` from `the sanitized demo task`. I removed the clone's local origin and its remaining dangling symbolic ref before launch. `git fsck --full --no-reflogs --unreachable` was clean; `rev-list --all --count` returned 1, not a shallow history. No remotes, object alternates, previous session, answer patch or external source checkout were supplied. The only history command in the journal, `git log --oneline -5` (seq 20), returned just the task snapshot.

- Snapshot commit `0a2ea86b26682adfc242442fff8709303ca4b9b2`; tree `855f43f327d4ad292e9a8ce968b0e001b542a939`. This is the snapshot identity, not an upstream commit.
- The nested project registered its own Cargo scope `0adf0270c6a0fbe299ad` (`_demo/clap-scope.json`). Both independent builds ran `builder` from that target. The initial VB checkpoint `ff8b59491fdf7414b219f9b6d27258b8211063bf` differs from the snapshot tree only by the ignored `.workspace-lifecycle.json` registration, which the runtime included in both checkpoints.
- `_demo/run-focus.py` started the verified debug binary from `T` once with a fresh session directory. It read the provider key into the child environment only. SHA-256 of the binary **at launch**: `3b4a96646532fc4b213a29b6953b322b62999807d62afb74cf5c352c6b5d0813` (`_demo/exit.json`); the shared target is mutable. No loop-specific verifier, extra goal text, manual repair or second live run was used.

Invocation (shorthand: `W` is `the experiment workspaces root`, `GOAL` is the text of `W/vbag-hardtask-compare-20261215-a01/GOAL.md` with trailing LF removed, `ROOT` is the worktree above):

```text
T/debug/vb-agent.exe run --loop focus --worktree _demo/ws
  --config W/vbag-loop-eval-20261215-a01/eval-config.yaml --profile savant
  --approval-mode full --headless --scope . --session-dir ROOT/_demo/sessions
  --goal <GOAL as one argument> --max-steps 80 --max-wall-seconds 900
  --verify -- cargo test --offline --test builder conflicts::
```

`_demo/run.stderr` ties `run-1797359847-982776100-p8088-0` to `sess-1797359847-979998800-p8088-0`. Under `_demo/ws.vb-agent/`:

- `effective-config-4aaf04e6c2dc36ffd6d8f79bfcd316e93a2cdbc67969b6deabf44b57019ac67e.json` confirms `loop_sel: focus`, profile `savant`, `subq-savant-1.4` via direct SubQ chat, full approval, context budget 32,000, 80 steps and 900 s.
- `resolved-manifest-b01f56fbb716f8db6a01ad77b71acab0bb9b2e926598784cdcb9120b7ed36a2e.json` matches the supplied goal and exact offline verifier. It requires a baseline, all checks passing and at least one discriminating improvement.
- `runs/run-1797359847-982776100-p8088-0/` contains `run-identity.json` and `journal.jsonl`. Session: `_demo/sessions/sess-1797359847-979998800-p8088-0.jsonl`.

### Outcome and receipt

**`COMPLETE`, exit 0.** `_demo/receipt.json` records 12 steps, 91.3321664 s wall, 29.2394532 s tool, 3.450396 s verification, 0.4074535 s setup, durable journal, zero journal write failures and neither cleanup flag set. External process time was 92.138 s. Receipt `diff_sha` equals the post-edit checkpoint tree `ed25bb47996f2a8d32168af2a7e80f503f7ab62a`. The checkpoint delta and live Git diff both contain only `clap_builder/src/parser/validator.rs:338` (+1/−1): do not report a conditional argument as missing when an exclusive argument is present.

Independent `cargo test --offline --test builder conflicts::` in `_demo/ws`:

- Before: exit 101, 40 passed / 3 failed (`_demo/clap-before.log`).
- After: exit 0, **43 passed / 0 failed** (`_demo/clap-after.log`). I refreshed only the modified source file’s mtime for a fresh `clap_builder` compile and checked that the blob stayed unchanged. Both runs had 0 ignored and 788 filtered out.

The same 43 test names ran. Only `conflicts::exclusive_with_required_unless_present`, `conflicts::exclusive_with_required_unless_present_any` and `conflicts::exclusive_with_required_unless_present_all` changed from failed to passed. No test edits: `git diff HEAD` shows no other file and the aggregate of names and raw-byte hashes for all 263 tracked files under `tests` directories matched before and after (`_demo/exit.json`).

### What the journal shows

- 40 records: 2 CHECKPOINT, 2 VERIFIER, 9 ENGINE, 12 MODEL, 15 TOOL. All 15 issued IDs and names match both tool execution records and durable session dispatches. There were four searches, three reads, one status, five commands, one patch and one diff.
- Seq 2 captured the failing baseline (101); seq 3 supplied Focus start guidance. The model reproduced the failures, patched at step 8 (seq 25), got `review_due` (28) and requested `git_diff` at step 10 (35). The session ends with a visible tool-free terminal. Seq 40 is host `PASS`, exit 0, `improved: true`, candidate `80490536a15f66b7` unchanged across verification. No deferred calls or checkpoint restart occurred.
- The model's own commands used `--features unstable-doc`, not the operator's offline verifier. The focused subset changed from 1 passed / 3 failed to 4 passed (23, 31); the conflict group passed 43 (34), and the full builder suite passed 831 (38). These are additional diagnostics, not the basis for the host verdict.
- Summing MODEL records: **170,825 prompt + 2,910 completion = 173,735 tokens**, including 1,756 reported reasoning tokens within completion. Measured cache reads: 143,104; prompt minus reads: 27,721. Cache writes and dollar cost were not reported. One cache epoch; logical prefix preserved on the 11 calls after the first, while all 12 reported positive wire reuse. The first request itself had cache reads, so these hits cannot be credited to Focus alone.

## Limits and next decision

This is one local coding witness, not a controlled comparison or proof of a speedup. The model batched searches but edited and reviewed in separate turns. The full builder run added coverage and returned 44,848 characters; the final prompt grew from 19,107 to 31,323 tokens. Focus does not deduplicate commands or bound arbitrary tool output independently of the host.

The failed-edit rule covers the three built-in file editors, not arbitrary commands or plugins. It may defer work that was actually independent. Blank recovery is bounded. The real run did not test partial writes, restart or long-context compaction. Scripted tests cover the first two. Adding a public enum variant may require downstream exhaustive matches to change.

Keep Focus opt-in. Before changing the default, compare verified completion, wall time, uncached input, command output volume and partial-edit recovery against ReAct on existing matched tasks. Investigate the terminal failures independently of loop policy.
