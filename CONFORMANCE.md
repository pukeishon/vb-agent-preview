# Conformance foundation — normative reference

This document is the contributor-facing contract for the vb-agent runtime
invariants specified in `SOL_INVARIANTS_DESIGN_20261108.md`. It records the
minimum conformance behavior new modules must preserve.

## Runtime contracts

1. **Issued-envelope authority.** A provider tool call becomes executable
   only after `Runtime::complete` validates and binds its envelope. The
   binding is stored in `issued_envelopes` independently of retained history,
   is created once per call id per attempt, and is never overwritten.
2. **Normalized raw arguments.** A non-empty `args_raw` must parse to the same
   JSON object as the parsed argument value. An empty `args_raw` is not an
   assertion; it is normalized to the canonical serialization during
   binding. If `args_raw` is present at dispatch and disagrees, the call is
   rejected.
3. **Complete replay agreement.** A `responses_output` array must have the
   same function-call sequence as ordinary `tool_calls`. Reordering,
   truncation, duplication, or substitution is rejected before dispatch.
4. **Snapshot fail-closed.** `snapshot_tree` is authoritative evidence for
   checkpoints and the seal. Failure or changed-set discovery failure must
   journal a snapshot failure, raise the unknown-mutation marker, and
   refuse certification rather than advance or silently ignore the tree.
5. **Verifier identity.** One verify invocation has one run id and one plan
   digest. The runtime records candidate projections before and after the
   verification window. A candidate mutation during verification is a
   harness-side effect, never clean-up, and must be reconciled before the
   verifier result is journaled. `seal_verified_complete` certifies only a
   reviewed candidate whose final snapshot equals the reconciled checkpoint.
6. **Attempt boundary.** `prepare` and a successful checkpoint restart are
   the only operations that clear `executed_call_ids` and
   `issued_envelopes`. History replacement, truncation, or withholding a
   turn does not clear either registry.
7. **Classification provenance unresolved.** A failed real-index
   (`git ls-files`) classification lookup must fail closed as an error
   (`trackedness_unknown`), preserve `last_tracked`/`candidate_tree`
   unchanged, and set `classification_unresolved`. It must never be
   stored as a successful no-op (`last_tracked = None` with cleared
   obligations). While unresolved, `verify` must not run its steps and
   `seal_verified_complete` must refuse certification. Recovery
   reconciliation must diff the recovered tracked set against the
   preserved set (or against the HEAD tree when no authoritative set
   was ever established), register every missed candidate promotion as
   review debt, and recompute the candidate projection; only that
   successful reconciliation clears `classification_unresolved`.
   Snapshot, changed-set, and projection failures participate in the
   same gate via the unresolved flag plus the unknown-mutation
   marker. `Verify`-phase failures additionally set sticky
   `verify_origin`: cleanup exemption (`!baseline && !tracked`) requires
   `phase==Agent && !verify_origin`, so verifier deletions survive
   recovery. `PendingDiff` carries `paths` plus `covered` (versions
   actually exposed in delivered output, incl. git C-quoted paths) and
   `gen`; acknowledgement clears only `covered` at the current generation
   — an empty pinned diff covers nothing and cannot discharge a promotion;
   promotions discharge via full `read_file` (or synthetic view).

## Operation-sequence conformance harness

`conformance` in the runtime tests drives the real `Runtime` boundary with a
deterministic xorshift PRNG. The default run is intentionally small and
reproducible:

```text
seed = 0x5eed_2026_1108 (and three sibling seeds)
sequence length = 16 operations per seed
operations =
  issue provider batch
  append or withhold the issued assistant turn
  dispatch exact issued calls
  dispatch name/arguments-mutated or args_raw-mismatched calls
  attempt rebinding an issued id
  fresh host-directed calls
  reuse a consumed id
  replace history with the pinned prefix
  create/edit a candidate file
  stage a candidate file
  delete a candidate file
  corrupt the temp index to force a snapshot outage
  track worktree mutations
```

The generated harness does **not** execute verification, restart, or
finalization operations. Those transitions are covered by dedicated
hand-written verifier/seal/recovery tests, not by the generated-sequence
harness.

After each operation the harness checks these observable invariants:

- no consumed id executes;
- a bound envelope never changes;
- a non-empty mismatching `args_raw` never executes;
- `snapshot_tree` failure does not advance `current_tree`;
- edited, staged, and deleted candidate paths appear in review debt for
  the baseline-owned candidate exercised by the harness.

Artifact-only churn preserving candidate identity is **not** checked by
the generated harness (it has no explicit artifact-churn operation or
candidate-identity assertion). It is guaranteed by dedicated
hand-written tests (`untracked_build_output_is_absorbed`,
`inconclusive_survives_artifact_churn`, and the artifact-absorption
regressions in the Sol batch), not by the generated sequences.

## Reproducing a failure

A failing deterministic sequence reports its seed and operation index
in the assertion message (the harness does not emit an operation-
prefix trace and does not implement automated minimization). To
reproduce, re-run the deterministic generator with the reported seed
to rebuild the operation prefix from scratch, construct the same
runtime through the test helpers, apply the rebuilt prefix, and run
the reported operation. To minimize, replay only the rebuilt prefix
until the invariant still fails; do not delete an operation that
changes checkpoint, pending-call, or review state unless the prefix
is rebuilt from scratch. Generated sequences are a conformance
foundation, not a formal completeness proof.

## Web capability plugin & default-fallback contracts (W3)

Normative amendment for Increment W3 (see `docs/plugin-protocol.md` §9 and
`tests/web_w3_conformance.rs`):

1. **Zero-config default fallback with explicit-chain provenance.** When `web`
   is enabled and the operator omits `web.search.chain` / `web.extract.chain`,
   the host synthesizes the default chains (`search_chain_source: "default"`,
   `extract_chain_source: "default"`): `[builtin:ddg_html, plugin:keyless-ring
   (optional)]` and `[builtin:http, plugin:keyless-ring (optional)]`. Native
   defaults remain primary and the bundled ring is invoked only after a
   failover-eligible primary failure. Only vendors whose current first-party
   docs, privacy terms, and usage conditions clearly permit general-purpose
   default anonymous use may be included in the bundled default ring (`exa`
   only; `keenable`, `firecrawl`, and `parallel` fail closed and are excluded).
   Default vs. explicit chains are tracked by configuration provenance, not
   value equality: any operator-authored chain (including one whose backend IDs
   equal the default) is honored verbatim with zero ring injection, reordering,
   or silent optional downgrade.
2. **Provenance-bound bundled discovery, host policy, secret, and drift boundaries.**
   Automatic bundled discovery for `keyless-ring` resolves only from the single
   trusted bundle root (`VB_BUNDLED_PLUGIN_DIR` if explicitly configured, else
   `<exe_dir>/plugins` directly adjacent to the executable — never CWD,
   ancestor directories, or compile-time build-host paths) and fails closed if
   `manifest_sha256` or `code_sha256` does not match the binary's pinned
   bundled identity; explicit `--plugin-dir` / `VB_PLUGIN_DIR` /
   `VB_PLUGIN_PATH` roots retain their existing policy. All web plugin
   dispatches remain subordinate to `WebPolicy` (`allowlist_only`, `fetch_deny`,
   SSRF/IMDS floor, pre-dispatch secret-egress screening), frozen
   `manifest_sha256` / `code_sha256` drift detection, selected-plugin-only
   `api_key_env` pass-through (never forwarding host LLM `secret_envs` or
   `DEFAULT_SECRET_ENVS`), and unconditional stripping of
   `PROBE_ONLY_PLUGIN_ENVS` (`VB_RING_ENDPOINTS_JSON`) in ordinary runtime mode.
   Denied plugin endpoints fail closed before spawn with zero network requests.
3. **Semantic fidelity and failure-path attribution.** Plugins must honor
   `format`, `recency`, `robots_txt`, and byte/result limits or disclose
   truthful per-field `degraded_reasons`. Result `content_kind` is derived from
   the actual response; delegated `final_url` values are reported as
   `delegated_reported` (never host-observed `verified`), omitted `final_url`
   values fail closed under strict policies and surface as `unverifiable` under
   non-strict `public_internet`, and unobserved `redirects`/`ua_retried` are
   recorded as `null`. Ordered `provider_attempts`, `degraded_reasons`, and
   `retry_after_ms` are preserved into `journal.jsonl` and tool outputs on both
   success and failure paths; origin HTTP errors remain non-failover.
4. **Process-tree settlement and non-sandbox honesty.** Web plugin sessions use
   existing `TreeGuard` (`win_job::Job` on Windows, process groups on Unix) and
   C6 `observe_settlement` across normal shutdown, timeout, cancellation, error,
   and drop. Subprocess containment is lifecycle cleanup, not an OS filesystem
   or network sandbox. Web outputs never discharge code-review or verification
   debt.

## Discrete browser capability contracts (W4)

Normative amendment for Increment W4 (see `docs/plugin-protocol.md` §9b and
`tests/web_w4_conformance.rs`):

1. **Non-discharge of candidate review & verification debt.** Browser tools
   (`browser_open`, `browser_navigate`, `browser_snapshot`, `browser_act`,
   `browser_screenshot`, `browser_close`, `browser_eval`) never mutate the
   candidate Git worktree, never create candidate review debt, and never
   discharge code-verification obligations. Profiles, screenshots, spillover
   snapshots, and download quarantine directories are strictly confined outside
   the candidate worktree and `.git/`.
2. **Escalation-only tier gating & panic-free host parameter clamping.**
   Interaction tiers are totally ordered (`T0 < T1 < T2 < T3`) and resolved
   strictly as `effective_tier = max(host_computed_tier, model_declared_risk_tier)`:
   model-declared `risk_tier` may escalate but never de-escalate a structural or
   heuristic `T3` classification (`deescalation_ignored: true` is audited). All
   model numeric parameters (`max_nodes`, `wait_ms`, `browser_eval.timeout_ms`,
   `viewport`, `delta_x`/`delta_y`) are clamped panic-free to `BrowserPolicy`
   and dispatch-time re-sampled run wall budgets (`rem_dispatch`) before wire
   dispatch; `resize_viewport` uses signed relative deltas over honest observed
   viewport state (`1..=10_000`) with unconditionally required `expected_viewport`
   CAS preconditions, at most 2 attempts, and mandatory post-action verification.
3. **Pre-dispatch durable side-effect journaling.** Every `effective_tier` ∈
   `{T2, T3}` browser action (including `browser_eval`) synchronously writes,
   flushes, and calls `File::sync_data()` on `journal.jsonl` via
   `JournalEventSink::append_durable` for `browser_external_side_effect`
   (`phase: "attempt"`) strictly before writing bytes to adapter stdin. A sink
   error aborts with `WEB_BROWSER_JOURNAL_WRITE_FAILED` and zero adapter RPCs; a
   pre-dispatch deadline expiry pairs the attempt with `phase: "failed"`
   (`deadline_expired_before_dispatch`). Durability guarantees process-crash /
   `SIGKILL` / `TerminateProcess` survival after `append_durable` and explicitly
   excludes parent-directory `fsync` on initial file creation and dishonest
   storage write caches on ungraceful power loss.
4. **Pre-admission disposal & fail-closed mid-session terminal semantics.** Any
   pre-admission `browser_open` failure after resource acquisition executes
   explicit, idempotent `browser.close` (when initialized), C6 settlement
   strictly before `profile.lock` release, emits `plugin_settlement` (iff
   spawned) + failed `browser_call` with JSON `null` for `origin`, `url`,
   `final_url_verification`, `network_requests_delta`, and
   `blocked_requests_delta`, never exposes/reuses the provisional `session_id`,
   and emits zero `browser_session_start`/`browser_session_end`. Post-admission
   timeout, cancellation, protocol error, or unexpected adapter exit permanently
   transitions the session to `Terminated` (`WEB_BROWSER_SESSION_TERMINATED`,
   `spawn_count == 1`, zero implicit respawn, ordered C6 settlement before
   `profile.lock` release, `browser_session_end` once).
5. **Bounded live qualification aggregate accounting.** Opt-in live
   qualification enforces one shared monotonic per-run ceiling across all probes
   combined (`aggregate.requests_total <= 15` across all resource types and
   `aggregate.elapsed_ms <= 120_000` by default unless prior explicit manifest
   approval is recorded), aborting fan-out at the aggregate ceiling.

## Contributor rules

- New tool or loop modules must call the shared runtime boundaries rather
  than dispatching, certifying, or snapshotting independently.
- Do not introduce provider-specific exceptions inside the invariant.
- Do not add task-specific allowlists or Codex-specific conditions.
- Default behavior must remain unchanged unless the normative design is
  amended first (as recorded above for W3 web fallback).

## Amendment: General-purpose execution intent (design v3, 2026-12-05)

A third run intent, `General` (CLI `ask`), delivers a host-captured answer
without certification. Invariants:

1. **Intent isolation.** `execution_allowed()` remains Execute-only;
   `general_allowed()` admits only General intent on a normal workspace
   session with no managed attempt. `seal_verified_complete`, `verify`,
   `authorize_verification`, `try_complete`, and
   `final_verify_and_finish` refuse in General exactly as in Planning.
   `finish_general` can never produce `Verdict::Complete`; `GeneralOutcome`
   has no verdict field. `run` on a General runtime and `run_general` on
   an Execute runtime refuse with zero provider calls.
2. **Plan-bearing rejection.** A General contract must have
   `verification == None`; a present plan (CLI or library) is refused
   (`general_plan_present`, exit 2 at the CLI) with zero provider calls —
   never silently ignored. `prepare` skips the plan block and baseline
   verifier capture in General; everything else is shared.
3. **Delivery gate.** `finish_general` requires `general_allowed`,
   a host-appended non-empty final assistant turn (answer captured
   host-side, never loop/plugin-supplied), no pending issued tool calls,
   no cancellation, resolved classification with a successful
   finish-time snapshot, durable journal, and no session write error.
   Refusals record the first host stop cause (first-wins); termination
   mapping: budget gate → `budget_exhausted`, cancel token → `cancelled`,
   provider failure → `provider_error`, session-write/compactor/
   session-kind/rejected-batch/classification → `refused` (+ reason),
   length/empty/pending finishes → `stopped_without_answer`.
   Cancellation never overwrites an existing termination; it sets
   `cancelled` and blocks exit 0. `delivered` is computed only at final
   reconciliation (answered + journal durable + no session write error
   + cleanup settled).
4. **Exit codes (`ask`).** 0 iff `answered && delivered && !cancelled`
   (never implies certified success); 1 for any other completed outcome
   (JSON still printed); 2 for pre-run validation refusals.
5. **Mutation honesty, no leakage.** Policy-authorized edits need no
   review in General, but `track_worktree_mutations` runs (admitted via
   `execution_allowed() || general_allowed()`) and `changed_paths`/
   `diff_sha` are reported; snapshot/classification failure refuses
   delivery instead of reporting a false clean tree. A General run
   leaves no verifier grant, verified tree, plan hash, or persisted
   certification state; later Execute runs baseline or review-debt its
   edits per session shape and must still seal their own plan.
   `capability.call` remains Execute-only in General v1.
6. **Loop compatibility.** `AgentLoop::run` returns
   `LoopOutcome::{Verified, General}`. Plugins learn intent from the
   additive `init.intent` field and deliver via `finish.general`;
   legacy `finish.*` calls in General are refused
   (`refused_wrong_intent`, `hard_stop: false`, nothing stored). The
   protocol version is unchanged (additive method).

## Amendment: Headless programmatic CLI contract (Option A, 2026-12-05)

`--headless`, `--prompt-stdin`, and `run --json` extend existing `run` and
`ask` verbs without adding a new intent, runtime path, protocol version, or
outcome schema. Invariants:

1. **Stdout singularity & stable machine surface.** Under `--headless` (or
   `--json` on `run`/`ask`), every path reaching outcome printing emits
   exactly one pretty JSON document on stdout (`Receipt` for `run` with
   trailing human lines suppressed in both normal and startup-refusal paths;
   `GeneralOutcome` for `ask` with raw answer suppressed). Pre-run exit-2
   refusals emit empty stdout and no `vb-agent-run:` line. The stderr
   `vb-agent-run:` line carries additive `"headless": true` only when
   `--headless` is set (`schema_version` remains `"1"`). Non-headless output
   and defaults remain unchanged.
2. **Pre-run exit-2 refusal set & bounded stdin.** `--headless`,
   `--prompt-stdin`, and `--json` are admitted only on `run`/`ask` (rejected
   on `demo`, legacy replay, and duplicate occurrence). Prompt sources
   (positional, `--goal`, `--prompt-stdin`, `--manifest`) are mutually
   exclusive; conflicts fail exit 2 before stdin read, snapshot, or provider
   calls. `--prompt-stdin` reads at most 16 MiB + 1 byte via `Read::take`,
   UTF-8-validates the bounded buffer, rejects oversize/empty/whitespace/
   invalid-UTF-8 with exit 2 without echoing stdin content, and threads the
   text into existing contract builders with zero bypass of credential
   screening or downstream context-budget enforcement.
3. **No permission escalation.** `--headless` requires resolved `Full` or
   `Smart` command mode and refuses resolved `Ask` (synthesized or explicit)
   pre-run with exit 2 naming `--approval-mode full|smart`. Headless never
   upgrades or synthesizes a more permissive policy; `Smart` off-TTY still
   admits unflagged policy-checked commands and denies flagged ones with
   `APPROVAL_UNAVAILABLE`; `Full` still enforces policy admission
   (`VB_DENY_PROGRAMS`, credential screening).
4. **Preserved exit-code mapping & startup asymmetry.** `run`: 0 iff
   `COMPLETE`, 1 for non-`COMPLETE` receipt, 2 for pre-run refusal (empty
   stdout) or post-identity startup refusal (single JSON receipt printed
   under `--headless`/`--json`, then exit 2). `ask` (General): 0 iff
   `answered && delivered && !cancelled`, 1 for any other constructed
   `GeneralOutcome` (including prepare/loop refusals inside `run_general`),
   2 for pre-run validation or `Engine::new_general` startup refusal (empty
   stdout, no `vb-agent-run:` line).
5. **Headless cancellation & child-cleanup semantics.** Installed only under
   `--headless` in `src/process.rs` (`install_cancellation_watcher`) after
   run-identity publication and shared across all `run`/`run_general` call
   sites. First termination signal (`Ctrl-C`; Unix `SIGINT`/`SIGTERM`) cancels
   the `CancellationToken`, traversing ordered shutdown/reconciliation and
   printing the JSON outcome with exit 1 (`cancelled: true, delivered: false`
   for General; `INCOMPLETE` for Run). Second termination signal exits
   immediately with code 130 (skipping destructors/outcome printing; durable
   journal stands; Windows Job Objects with `KILL_ON_JOB_CLOSE` terminate
   children on handle close; Unix supervisors must terminate the process
   group).
