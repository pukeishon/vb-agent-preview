# Compaction architecture

Status: design record for the implemented compaction mechanisms. Compaction is a history policy
inside the context window; it never widens the window. The context envelope is documented in
`docs/configuration.md` and the long-context section of `README.md`.

## Policy surface

Selected with `--compactor` or the `compactor` config key (CLI beats config). The binding is
run-frozen: the compactor identity, including its target, is part of the descriptor hash and does
not change mid-run.

| Policy | What it does | Status |
|---|---|---|
| `truncate` | Drops the oldest safe prefix, validating the pinned prefix and tool pairing. | default |
| `trace-fold` | Deterministic, provider-free, source-linked projection with exact recovery. | opt-in |
| `progressive-summary` | Model-written summaries of older completed turns. Requires a durable session. | opt-in |
| `plugin:<id>` | A `compactor`-role subprocess under the same frozen-identity contract. | opt-in |

`ContextPolicy::Summarize` is reserved and not implemented; it journals
`context_policy_summarize_unimplemented`. `progressive-summary` is the implemented summary path.

## Contracts and invariants

- **Proposers cannot author messages.** `BoundCompactorV1` proposers select whole units from the
  host-supplied occurrence map. The runtime applies the projection.
- **Evidence is verifiable.** TraceFold projections carry `vbag-projection-evidence` records;
  verification re-renders the projection and asserts
  `recover_exact(&view, &ledger) == origin` byte for byte. Later evidence versions bind the record
  to the session and to the parent dispatch.
- **Bounded.** Serialized working history and its exactly recovered original are checked against a
  4 MiB bound before a TraceFold proposal. Summary text is bounded (16 KiB accepted summary;
  generation ceiling 16,384 tokens on the qualified Savant Chat route, 2,048 elsewhere).
- **Protected material is never folded.** Pinned prefix, sealed summaries, the in-progress turn,
  at least one recent complete turn, reasoning-bearing turns, open-work markers, review-debt tool
  ids and tool call/reply pairs.
- **Contiguous selection.** Only an eligible prefix is selected; an ineligible turn is never
  skipped to summarize a later one.
- **Cache distinctions are preserved.** A logical prefix match is not a wire cache hit. A middle
  rewrite can reduce prefix reuse and set a compaction cache bucket without changing the cache
  epoch.

## Turn segmentation

A logical turn starts at a host-recognized boundary and ends at one terminal assistant response:
tool-free with non-empty visible content. A completed tool batch is not a boundary.

Resolved at this snapshot (covered by tests in `src/compactor.rs`):

- terminal assistant responses are structural boundaries;
- an assistant-led turn is accepted after the pinned goal or a sealed-summary prefix, and only at
  a recognized boundary;
- an empty tool-free assistant is non-counting: it stays inside the unfinished segment and does
  not satisfy recent-turn protection;
- consecutive terminal assistants are not rejected merely for being consecutive;
- host-injected instructions are not user-turn boundaries (origin-aware provenance, WP-7);
- the durable active user turn is host-owned authority and survives projection, restart and
  branching.

## Known blockers

1. **A tool loop is one in-progress turn.** In a single invocation, while the agent is inside a
   tool loop, there can be no eligible unit; progressive summary is a between-turn policy. A run
   can therefore refuse with `no_eligible_unit` instead of compacting.
2. **Reasoning-bearing turns are ineligible.** On a route that always carries reasoning, every
   turn can be ineligible. The Savant Chat route permits summary requests with reasoning fields
  omitted, but the model's own visible history still carries reasoning.
3. **The 4 MiB evidence bound** keeps a multi-megabyte evidence corpus out of the TraceFold arm.
   This is a deliberate limit, not a bug to raise for one experiment.
4. **No live retention result for summaries.** Repeated compaction has not been measured for
   information retention, exact evidence recovery or task continuity. Successful summarization
   alone is not successful compaction.
5. **Summary recall is unverified.** A committed summary and a model that actually used it are
   separate claims.
6. **Resume identity.** F5 requires the exact dispatched parent prefix; the first dispatch after
   resume can legitimately defer (`awaiting_resume_parent`). A session resumed under a different
   default compactor target may refuse - pin the original budget.
7. **Planning intent.** Progressive summary is not admitted for planning intent; managed and
   planning modes remain React-only by host policy.

## Design decisions

- Keep the proposer provider-free; the runtime performs any model summarization through the
  cache-safe fork path.
- Prefer deterministic, exactly recoverable projection over lossy summaries; use lossy summaries
  only with a distinct evidence schema.
- Preserve review debt, skill receipts and open obligations across every projection.
- Treat source is truth: association, a hash match or a citation is never correctness or
  completeness.
