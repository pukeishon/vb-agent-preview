# Loop Experiments in VB-Agent

Methods, measured results, limitations and invalidated runs for VB-Agent's agent-loop
work. The README carries the short version; this report carries the evidence.

**Scope.** These are engineering experiments on small task sets with one or two attempts
per cell. They are useful for architecture decisions and for finding failure modes. They
are not a statistical ranking of loops, and nothing here establishes that one loop is
generally superior.

**Evidence labels used throughout.**

- **Measured** - a number taken from a host receipt, journal or independently run test.
- **Supported** - a reading consistent with several measured rows, still bounded by n.
- **Hypothesis** - a plausible mechanism that these runs do not establish.

## 1. What is being tested

VB-Agent separates three concerns that are often conflated:

| Concern | Owner | Question |
|---|---|---|
| Capability | host capability profile and tool admission | What is this agent allowed to do? |
| Strategy | `AgentLoop` implementation | How does it approach the task? |
| Topology | orchestration above the run | How do several agents cooperate? |

A loop is a strategy over a shared host. The runtime owns budgets, policy, durable
journaling, review, verification and the completion seal. A loop can decide what to do
next; it cannot declare itself finished, grant itself a tool, or certify its own evidence.

That is the architectural claim these experiments exercise: **the same host invariants
hold while the decision policy changes**, including when the policy is an external
plugin process.

## 2. Evidence standard

- A run is `COMPLETE` only when the host accepts the seal. A patch that fixes the bug but
  cannot show discriminating evidence is `INCOMPLETE`; that is a host-gate outcome, not a
  correctness failure.
- Correctness is scored after the run by the target tests (and hidden tests where the task
  provides them), outside the agent's completion claim. **`COMPLETE` is not correctness,
  and correctness is not `COMPLETE`.**
- Every comparison states its n. Means over three tasks, or over one attempt per cell,
  are descriptive.
- Interpretations are labelled as measured, supported or hypothesis. Preliminary findings
  are never written as established superiority.

## 3. Methodology

### 3.1 Matched conditions

Within an experiment, arms share the host binary, model route, compactor, context budget,
step/wall/tool/output limits and task fixture. Where the task provides a test patch, the
same patched base tree is used for every arm, and the base is checked red before the arms
run. Each arm runs in a fresh clone with its own Cargo target directory in the re-run
matrix, so no arm inherits another arm's build artifacts.

### 3.2 Metrics

| Metric | Meaning | Source |
|---|---|---|
| Steps | model requests in the run | receipt |
| Wall seconds | host wall time for the run | receipt |
| Output tokens | model output, including reasoning where reported | receipt / model records |
| Input tokens | prompt tokens summed over requests | receipt / model records |
| Cached tokens | provider-reported cache reads | model records |
| Tool calls | executed tool calls | journal tool records |
| Truncations | context truncations | receipt counters |
| First edit step | first step that mutated the workspace | journal |
| Sealed | host accepted `COMPLETE` | receipt |
| Target tests | independent post-run test result | controller-side test run |

Wall time includes provider and network latency, not just loop work. Token counts are
provider-reported. Neither is a pure measure of loop policy; both are what an operator
actually pays.

### 3.3 Controls

- **Instruction-matched control.** In the 3x3 matrix, arm B is Flow plus one static line of
  guidance, so a difference between A and B measures the value of that guidance rather
  than of the loop.
- **Treatment separation.** Arm W changes the strategy (Worker) while keeping the host,
  model, budgets and task fixed.
- **Advice telemetry.** `host_advice_queued` is counted per kind, and `advice_omitted`
  records advice dropped for space. A loop that silently loses its own advice would
  otherwise look efficient.
- **Isolation witness.** Each re-run arm records its distinct target directory and a red
  baseline exit before work starts.
- **Fail-closed comparison.** Arms are not upgraded to controlled comparability when a
  required integrity control is missing or unknown.
- **Mechanism isolation vs direct comparison.** The A/B/W matrix isolates mechanisms
  inside one family: A and B are Flow with and without one static instruction, and W
  replaces the advisory mechanism with Worker's edit cycle. It answers an attribution
  question. The direct comparisons - ReAct vs Codex-derived, the four-loop campaign,
  Flow vs Focus, Flow vs Worker in fix mode, Flow vs Focus-Reviewer - put independently
  implemented algorithms on a common host and answer a cost-and-outcome question. Results
  from the two designs are not pooled.

### 3.4 Task set

Small, self-contained Rust repair tasks with baseline-red trees: rust-clap-5520,
rust-clap-5527, rust-fd-590 and rust-ripgrep-2209. They differ in difficulty and in how
localized the fix is. The 3x3 matrix used clap-5527, fd-590 and ripgrep-2209; the review
experiments used clap-5520.

### 3.5 Sources

Per-run `journal.jsonl`, `result.json`, host receipts, verifier logs, matrix drivers and
manifests are retained in the project's experiment records. Numbers below are taken from
those records and from the run reports written at the time. Aggregate rows in the 3x3
section were re-derived from the nine selected `result.json` files before publication.

## 4. Experiments

### 4.1 Matched pair: ReAct vs a Codex-derived loop (2026-11-11)

Task ripgrep-2209, DeepSeek V4.1 Flash, one paid attempt per arm, same host, tools,
evaluator and budgets. Both patches were correct and different from each other and from
the gold fix.

| Metric | ReAct | Codex-derived |
|---|---|---|
| Hidden tests | pass | pass |
| Host verdict | `INCOMPLETE` (wall + review debt) | `COMPLETE` |
| Steps / model calls | 50 | 24 |
| Tool calls | 68 | 34 |
| Host wall | 702.87 s (budget 700) | 410.75 s |
| Prompt / completion tokens | 2,096,650 / 29,951 | 881,159 / 15,391 |
| Reasoning tokens | 24,179 | 12,561 |
| Recorded cost | $0.02554 | $0.01215 |

**Measured:** roughly half the steps, wall, prompt tokens and cost, and the only arm
that sealed.

**Caveats recorded at the time:** n=1 task, n=1 attempt per arm; ReAct's `INCOMPLETE` is
partly budget and partly undischarged review debt; the green-tail trigger did not fire for
ReAct because it ran a wider test command than the contract step.

### 4.2 Five-arm screen (2026-12-15)

Five loop variants, two repetitions per arm, one clap task, Savant, identical budgets.
All ten runs completed and fixed the bug with unmodified tests.

| Observation | Range |
|---|---|
| Steps | 11-44 |
| Wall | 102-305 s |
| Prompt per call | 16.2-36.6 k |
| Cache-read share | 75.5-90.8% |

Mean steps per arm: Codex-derived 13.0 (131.3 s, 503 k prompt), Focus 15.0 (127.6 s,
487 k prompt), the two ReAct controls 16.5 and 27.5. Prompt per call: Focus 16.2 k,
Codex-derived 19.3 k, Coding 22.8 k, ReAct-Astra 20.9 k, ReAct-Neon 36.6 k.

**Supported:** on a one-file fix the irreducible work is small and every loop converges
near it; the largest spread was ReAct's, driven by one run spending 30 of 51 tool calls in
the interactive terminal. Focus and Codex-derived were within noise of each other.

**Not supported:** a ranking. Two reps per arm on one task cannot establish one.

### 4.3 Four-loop x two-model campaign (2026-12-15)

Four loop implementations (codex-native, focus, coding, codex-plugin) against two models
(Savant and DeepSeek V4.1 Flash) on two preserved tasks, one repetition per cell.

Stage 1, clap-5520 (baseline red: 40 passed / 3 failed). Every run completed and fixed the
bug (43/0) with a byte-identical tests tree.

| Model | Loop | Steps | Wall s | Prompt tok | Cache tok | Reasoning tok | Tools |
|---|---|---|---|---|---|---|---|
| Savant | codex-native | 21 | 252.5 | 686,310 | 563,968 | 9,834 | 39 |
| Savant | focus | 13 | 156.5 | 188,532 | 167,680 | 5,075 | 32 |
| Savant | coding | 17 | 255.4 | 422,125 | 334,336 | 4,483 | 26 |
| Savant | codex-plugin | 12 | 113.8 | 222,285 | 170,368 | 3,845 | 22 |
| DeepSeek | codex-native | 11 | 87.5 | 168,477 | 142,592 | 2,976 | 19 |
| DeepSeek | focus | 9 | 33.1 | 139,701 | 110,080 | 1,740 | 17 |
| DeepSeek | coding | 12 | 52.0 | 247,664 | 188,672 | 3,185 | 21 |
| DeepSeek | codex-plugin | 11 | 46.3 | 178,267 | 156,160 | 2,049 | 21 |

The codex-plugin/DeepSeek cell first failed with zero model calls: the provider served a
different backend than the strict pin allowed. The cell was re-run once and completed; the
invalid attempt is preserved as `INVALID-ROUTE-MISS`.

Stage 2, ripgrep-2209 (Savant only, harder, multi-file). All four arms passed both hidden
regression tests but ended `INCOMPLETE` for host reasons.

| Loop | Steps | Wall s | Prompt tok | Cache tok | Seal |
|---|---|---|---|---|---|
| codex-native | 63 | 894.4 (wall budget) | 3,013,623 | 2,865,664 | `INCOMPLETE` |
| focus | 34 | 504.8 | 1,493,532 | 1,351,296 | `INCOMPLETE` |
| coding | 37 | 379.3 | 1,918,708 | 1,802,112 | `INCOMPLETE` |
| codex-plugin | 64 | 881.5 | 4,343,619 | 4,146,560 | `INCOMPLETE` |

Recovery events: context truncations 41 / 21 / 26 / 51; post-edit review requirements
1 / 1 / 1 / 10; inconclusive submissions 1 / 2 / 2 / 1.

**Measured:** 12/12 runs produced the intended fix. **Supported:** the loop ranking was
not stable across tasks - the plugin was cheapest on the easy task and most expensive on
the hard one, while Focus was second on the easy task and cheapest on the hard one.
Changing model moved cost more than changing loop: on the same loops Savant needed
1.4-1.9x the steps and up to 4.1x the prompt tokens of DeepSeek.

**Hypothesis, not established:** structural-verification loops may pay their structure
cost in turns on harder tasks rather than saving them; hint-based Focus grows more slowly.
The plugin's ten post-edit review requirements (versus one elsewhere) suggest an
unconditional post-edit test re-arming review debt, but that needs a second task to
confirm.

**Not supported:** that structural verification compensates for lower reasoning capacity.
No compensation effect appears in these runs.

### 4.4 Focus live witness (2026-12-15)

One local coding witness on the sanitized clap-5520 snapshot, not a controlled
comparison. The host returned `COMPLETE` in 12 steps (91.33 s). An independent rebuild
went from 40 passed / 3 failed to 43 passed / 0 failed with no test changes; all 63
requested integration tests passed.

- 173,735 tokens total (170,825 prompt + 2,910 completion), including 1,756 reasoning
  tokens; 143,104 measured cache reads.
- The library lane was red on both Focus and the base: 589 passed / 5 failed. Four were
  Windows console-host spawn denials and one was an empty-PID terminal case. The base
  reproduced the same totals (the exact failing set differed by one concurrency-dependent
  case). A serial lane passed the four console cases but not the PID case.
- No tests or timeouts were changed to make the lane pass.

**Supported:** Focus can drive a real repair to a sealed completion without a second
reviewer, a plan phase or loop-specific verification. **Not supported:** any speedup claim.

### 4.5 Flow vs Focus pair (2026-12-19)

One run per arm, clap-5520, same prompt, budgets 24 steps / 300 s / 180 s tool / 100 k out.

| Metric | `focus` | `flow` |
|---|---|---|
| Host receipt | `COMPLETE` | `INCOMPLETE` (exit 1) |
| Host verifier | PASS (101 -> 0, improved) | `NO_DISCRIMINATING_EVIDENCE` twice, terminated |
| Hidden tests | 3/3 pass | 3/3 pass |
| Final diff | validator.rs, 1 line | validator.rs, 1 line |
| Steps | 13 | 16 |
| Wall | 87.6 s | 74.5 s |
| Output tokens | 3,511 | 2,297 |
| Tool calls | 20 | 17 |

**Measured:** both arms produced the same one-line fix and passed the hidden tests; the
difference was the host completion gate, not patch quality. **Not supported:** any
promotion or regression claim from one pair.

### 4.6 Reviewer tournament (2026-12-19)

Three review strategies on clap-5520, buggy base, identical review-only prompt, same host
review contract, budgets 24 steps / 300 s / 180 s tool / 100 k out.

| Metric | `flow --review-contract` | `focus-reviewer` strict | `focus-reviewer-relaxed` |
|---|---|---|---|
| Receipt | `INCOMPLETE` | `INCOMPLETE` | `INCOMPLETE` |
| Stop cause | `review_completed` | `budget_exhausted` | `review_completed` |
| Recorded review | `request_changes`, 31 observations | none | `request_changes`, 8 observations |
| Defect identified | yes, validator.rs:272 | no verdict, empty final answer | yes, validator.rs:328-336 plus group branches |
| Steps | 12 | 24 | 14 |
| Wall | 208.1 s | 121.2 s | 99.4 s |
| Output tokens | 11,734 | 6,499 | 6,184 |
| Tool calls | 32 | 33 | 24 |

Transport was clean in all arms: zero multi-attempt requests, pre-header timeouts,
compactions and unknown output usage. The strict arm's budget exhaustion is a valid
phase-gate outcome, recorded and not retried; it is not proof the model cannot review.

Green-candidate re-run on the gold fix (`Approve` path, after the seal fix):

| Metric | `flow --review-contract` | `focus-reviewer-relaxed` |
|---|---|---|
| Receipt | `COMPLETE` | `COMPLETE` |
| Approve seal accepted | yes | yes |
| Recorded verdict | `approve` | `approve` |
| Candidate | same | same |
| Cited observations | 11 | 8 |
| False-positive defects | none | none |
| Steps | 8 | 21 |
| Wall | 178.5 s | 202.2 s |
| Output tokens | 9,757 | 10,429 |
| Tool calls | 20 | 30 |

**Supported:** the host review contract is loop-independent - a Flow strategy and a
Focus-Reviewer state machine can both produce a host-validated verdict, and the seal
accepts an unchanged green candidate from either. **Not supported:** that either review
algorithm finds defects more reliably; n=1 per arm.

### 4.7 Fix pair: Flow vs Worker (2026-12-19)

One run per arm, clap-5520, identical fix-mode prompt, budgets 48 steps / 480 s / 180 s
tool / 100 k out.

| Metric | `flow` | `worker` |
|---|---|---|
| Receipt | `INCOMPLETE` | `INCOMPLETE` |
| Seal | no (`NO_DISCRIMINATING_EVIDENCE` x2) | no (same) |
| Final patch | broader rewrite (68 diff lines incl. reformat) | exact gold one-liner |
| Fixes the real defect | yes | yes |
| Hidden f2p tests | 3/3 pass | 3/3 pass |
| Full visible builder suite | 831 pass | 831 pass |
| First edit step | 6 | 12 |
| Steps | 13 | 16 |
| Wall | 97.5 s | 74.3 s |
| Output tokens | 4,465 | 3,349 |
| Tool calls | 14 | 20 |

Both arms were correct but unsealed because the visible suite is already green at base: a
correct fix cannot show a failing-to-passing transition, so the host terminates the run as
unproven. That structural wall was recorded, not patched - discriminating evidence must
not be weakened. Worker edited later but finished in less wall and fewer output tokens with
the minimal patch.

### 4.8 3x3 matrix tournament (2026-12-19/20)

Three baseline-red tasks x three arms. Binary and settings identical across arms: Savant
route, truncating compactor at a 32k context budget, budgets 48 steps / 480 s wall / 180 s
tool / 100 k output, plain Execute host contract, fresh clone per run, per-arm isolated
Cargo target in the re-runs. Tasks: rust-clap-5527 (gold 1 file, 1+/1-), rust-fd-590
(gold 1 file, 9 lines), rust-ripgrep-2209 (gold 1 file, 70 lines).

Arms: **A** `flow`; **B** `flow` plus one instruction-matched static guidance line;
**W** `worker`. Each task was verified red at the patched base before the arms
(clap 2/2, fd 1/1, ripgrep 2/2 named target tests failing).

| Task | Arm | Receipt | Seal | Target tests | Patch lines (gold) | Steps | Wall s | Out tok | In tok | Cached tok | Tools (run) | Trunc (run) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| clap-5527 | A | `COMPLETE` | yes | 2/2 | 2 (2) | 13 | 253.9 | 3,242 | 210,772 | 175,616 | 23 | 0 |
| clap-5527 | B | `COMPLETE` | yes | 2/2 | 2 (2) | 22 | 152.8 | 3,729 | 388,413 | 354,560 | 36 | 0 |
| clap-5527 | W | `COMPLETE` | yes | 2/2 | 2 (2) | 26 | 229.9 | 5,415 | 909,270 | 814,976 | 43 | 14 |
| fd-590 | A | `COMPLETE` | yes | 1/1 | 45 (9) | 22 | 129.2 | 6,038 | 752,910 | 640,896 | 32 | 10 |
| fd-590 | B | `COMPLETE` | yes | 1/1 | 14 (9) | 13 | 79.2 | 2,409 | 193,340 | 174,848 | 24 | 0 |
| fd-590 | W | `COMPLETE` | yes | 1/1 | 30 (9) | 21 | 187.2 | 7,091 | 299,960 | 261,632 | 26 | 0 |
| ripgrep-2209 | A | `COMPLETE` | yes | 2/2 | 70 (70) | 16 | 170.2 | 4,372 | 327,664 | 257,408 | 23 | 1 |
| ripgrep-2209 | B | `COMPLETE` | yes | 2/2 | 109 (70) | 41 | 257.6 | 12,173 | 1,263,092 | 1,170,176 | 44 | 19 |
| ripgrep-2209 | W | `INCOMPLETE` | no (environment) | 2/2 | 70 (70) | 42 | 401.2 | 10,915 | 1,321,029 | 1,238,144 | 45 | 12 |

Aggregate (in the aggregate tables, `mean` is the per-task mean with one run per task;
`total` is the sum across the tasks in that table):

| Metric (n=3 tasks/arm) | A `flow` | B `flow`+static | W `worker` |
|---|---|---|---|
| Sealed `COMPLETE` | 3 | 3 | 2 |
| Target tests correct post-run | 3 | 3 | 3 |
| Steps, mean | 17.0 | 25.3 | 29.7 |
| Wall s, mean | 184.4 | 163.2 | 272.8 |
| Output tokens, mean | 4,550.7 | 6,103.7 | 7,807.0 |
| Input tokens, mean | 430,448.7 | 614,948.3 | 843,419.7 |
| Cached tokens, mean | 357,973.3 | 566,528.0 | 771,584.0 |
| First edit step, mean | 12.0 | 17.0 | 17.3 |
| Tool calls, total across tasks | 78 | 104 | 114 |
| Context truncations, total across tasks | 11 | 19 | 26 |
| Advice omitted, total | 0 | 0 | 0 |

Matched two-task subset, excluding ripgrep-2209 from **all three** arms because its
Worker run was environment-invalid:

| Metric (n=2 tasks/arm) | A `flow` | B `flow`+static | W `worker` |
|---|---|---|---|
| Sealed `COMPLETE` | 2/2 | 2/2 | 2/2 |
| Target tests correct post-run | 2/2 tasks | 2/2 tasks | 2/2 tasks |
| Steps, mean | 17.5 | 17.5 | 23.5 |
| Wall s, mean | 191.5 | 116.0 | 208.6 |
| Output tokens, mean | 4,640 | 3,069 | 6,253 |
| Input tokens, mean | 481,841 | 290,877 | 604,615 |
| Cached tokens, mean | 408,256 | 264,704 | 538,304 |
| First edit step, mean | 12.0 | 14.5 | 16.0 |
| Tool calls, total across tasks | 55 | 60 | 69 |
| Context truncations, total across tasks | 10 | 0 | 14 |

On the matched subset A and B tie on steps (17.5) while B uses fewer tokens and less wall
time; W costs more on every axis. n=2 per arm: descriptive, not a ranking.

Per-run observations:

- **Correctness saturated.** Every run's patch passes its task's target tests when scored
  independently after the run, including the unsealed worker run.
- **The static line changed nothing measurable.** A and B patches were byte-identical on
  all three tasks. This control argues against "more guidance" as the explanation for any
  A/B difference.
- **Worker was the most economical editor and the most expensive explorer.** It produced
  the exact gold patch on fd-590 and gold-identical patches on clap/ripgrep, but averaged
  more steps, tool calls and truncations. Its advice telemetry was exact per kind
  (`WorkerStart`, `WorkerPatch`, `WorkerVerify`, `WorkerReproduce`) and no advice was
  dropped.
- **Seal rate is one-run-sensitive.** A sealed 3/3; B sealed 3/3 after re-runs; W sealed
  2/3 because of a storage refusal in one verifier step.
- n=1 per cell. **No superiority claim.**

## 5. Cross-experiment synthesis

**Established within this evidence (measured):**

- The same host runtime, tools, verifier, journal and seal run unchanged across native
  loops, a state-machine reviewer and an external plugin loop.
- Loop choice measurably changes steps, prompt tokens, wall time and tool calls on
  matched tasks.
- Structural mechanisms - ordered dispatch, forced review evidence, fail-stop on
  dependent work - changed outcomes where prompt-only guidance did not.
- Model capability moved cost more than loop choice in the two-model campaign.
- Correctness saturated on the small repair tasks: nearly every arm fixed the bug, so
  these tasks discriminate cost and seal behavior, not raw capability.

**Supported but bounded:**

- Focus and the Codex-derived loop land within noise of each other on a clap task.
- A review loop's value is in producing a host-valid verdict with cited observations,
  which both Flow and the relaxed Focus-Reviewer did.
- Worker's advisory nudges trade more turns for more economical patches.

**Not established:**

- Any general loop ranking, or that one loop is superior across tasks.
- That more structure improves the seal rate; the worker arm sealed less often in the
  matrix (for an environmental reason) and took more steps.
- That role-separated review improves pass rates. The observed benefit is integrity and
  auditability - a verifier that cannot edit, and a verdict the host records.
- That reasoning effort modulates loop effectiveness. It could not be varied: at the
  tested commits there was no production caller or CLI/config key for an initial effort.
- That a loop with structural verification compensates for a weaker model.

## 6. Invalidated runs

These are excluded from loop-quality conclusions. They are listed so the record is not
silently cleaned.

1. **3x3 first pass, four B/W arms (clap-5527 and ripgrep-2209).** The host recorded
   `baseline_exit = Some(0)` although the patched tree is verifiably red: an independent
   fresh clone at the same base plus test patch runs the full suite to rc=101 with two
   failures. With a recorded baseline of 0 the host can never see discriminating
   improvement, so those runs were structurally forced to `NO_DISCRIMINATING_EVIDENCE`.
   A-flow in the same tasks recorded 101 correctly, and fd-590 recorded 101 in all three
   arms. The four arms were re-run with isolated targets; the re-runs are the B/W rows
   above. The capture path remains an open host defect.
2. **fd-590 / B, re-run attempt 1.** Aborted with a harness error: `target-not-referenced`
   - the journal did not mention that arm's Cargo target directory. Not a loop result;
   re-run after the isolation check.
3. **ripgrep-2209 / W, re-run.** The verifier's test step exited 86 because the storage
   guard refused a storage-growing build (free space below the configured floor). The
   seal was not accepted. Environment-invalid, not a loop failure; the patch still passes
   the target tests post-run.
4. **codex-plugin / DeepSeek, clap-5520 campaign attempt 1.** Zero model calls: the
   provider served a backend other than the strict pin, and the host refused the response
   (strict provider violation). Preserved as `INVALID-ROUTE-MISS`; one re-run completed.
5. **Flow / Focus pair's Flow arm.** `INCOMPLETE` because the host found no discriminating
   evidence after two submissions. Both patches were correct. This is a valid host-gate
   result, but it does not measure loop quality and is not counted as a Flow failure.
6. **Focus library-lane failures.** Four Windows ConPTY spawn denials and one empty-PID
   terminal case reproduced on the base tree. Environmental; the serial lane passed the
   four console cases and still failed the PID case. Not a Focus defect.
7. **Historical upstream Codex CLI run (context for the Codex-derived loop).** Its wall
   time is unrecoverable (`wall_s: null`; a stale Git index lock broke the export). It is
   cited as context, never as an arm in a comparison.

**Not run, and therefore not evidence either way:** the clap-5873 task (no preserved
fixture), a Luna arm via the Codex subscription (no signed-in registration), and any
reasoning-effort arm (no launch parameter at the tested commits).

## 7. Limitations

- **Small n.** One attempt per cell in the campaign, pairs and matrix; two in the five-arm
  screen. No confidence intervals, no significance tests, no repetition across sessions.
- **One model for the recent work.** Savant for the matrix and review runs; the historical
  pair used DeepSeek. Loop x model interactions are not mapped.
- **Small tasks.** They reward short, localized fixes. Long-horizon degradation, plan
  adherence over many turns and multi-file architecture work are not exercised.
- **Context policy.** The recent runs used a 32k truncating compactor. Token counts are
  dominated by accumulated tool output, so they measure exploration volume more than loop
  overhead.
- **Wall time is not loop time.** It includes provider latency, retries and tool
  execution. Focus at 87.6 s vs Flow at 74.5 s on the same task does not mean Flow is 15%
  faster at deciding.
- **Provider-reported tokens.** Cache reads and reasoning tokens are what the provider
  reports; they were not independently metered.
- **Correctness is narrow.** Target and hidden tests passing is not maintainability, style
  or a judgment that the patch is the best fix. Some correct patches were much broader
  than gold.
- **Seal behavior is a host property.** Several comparisons ended `INCOMPLETE` for host
  reasons (baseline already green, wall budget, review debt, storage refusal). Those rows
  say little about the loop and everything about the gate.
- **The baseline-capture anomaly is unresolved.** Re-runs isolated around it; they did not
  explain it.
- **Experimental loops have few runs.** Worker and Focus-Reviewer have single-digit run
  counts, and the strict reviewer's only recorded outcome is a budget exhaustion.

## 8. Flow v1 decisions and experimental controls

Locked for the first Flow qualification (recorded 2026-12-18/19):

1. **Unknown external outcome:** stop and recover. No blind replay, no Execute
   certification if the effect is uncertain, no session-store redesign in v1.
2. **Ambiguous pre-header timeout:** no extra re-entry inside the runtime for Flow; keep
   bounded adapter retries and measure resilience separately.
3. **Truncated visible output (`length`):** terminal in the first qualification, keeping
   the single blank/reasoning-only recovery.
4. **Exposure:** opt-in `--loop flow` or a profile selector. Focus stays the default. The
   strict strategy-policy registry is unchanged.

Framing: host invariants (tool call to batch binding; execution vs settlement vs durable
persistence) are general, not Flow-only. Runtime integrity work is kept separate from
algorithm changes so an effect can be attributed. Flow's competitiveness against Focus
and ReAct remains a hypothesis until matched evidence exists.

## 9. Reproduction

- Each comparison is driven by the scripts and manifests retained with its experiment
  records; per-run sessions, journals, receipts and verifier logs sit beside them.
- Rebuild the binary from the recorded revision, verify the binary hash, and use the
  manifest's task base and test patch. A fresh clone plus an isolated Cargo target per arm
  is required to reproduce the re-run matrix.
- This preview does not ship the internal task fixtures or drivers. It ships the loop
  implementations and the evaluation contract they are measured against
  (`docs/loop-evaluation-contract.md`).

## 10. Changelog

- 2026-12-19/20: 3x3 matrix tournament; first-pass B/W invalidated and re-run; one
  environment-invalid worker arm.
- 2026-12-19: Flow vs Focus pair; reviewer three-way and green-candidate runs; Flow vs
  Worker fix pair.
- 2026-12-15: Focus witness; four-loop x two-model campaign; five-arm screen.
- 2026-11-11: matched pair ReAct vs Codex-derived loop.
