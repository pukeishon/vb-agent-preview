# Vision and design philosophy

VB-Agent is a general-purpose coding and personal agent harness written in Rust. It is meant to be
useful as an everyday agent, not only as a benchmark vehicle: it runs real tasks in real
repositories, keeps durable records, and can be extended without rebuilding the host.

## The problem

Most coding agents conflate three different things: what the model proposed, what the harness
executed, and what was actually verified. That conflation is convenient until it matters - when a
run reports success on an artifact nobody checked, when a resumed session loses the turn it was
working on, or when a "summary" quietly drops the one piece of evidence the task depended on.

## Design philosophy

1. **Separate authority from capability.** The model can propose; only the host can seal. A loop,
   plugin or model can request completion; the runtime checks the exact reviewed artifact, the
   verification plan and outstanding review debt before it agrees.
2. **Evidence over claims.** A verdict must be backed by a journal, a receipt, a diff identity and
   a verifier result. "It worked" is not evidence.
3. **Fail closed.** Unknown roles, protocol versions, backends, malformed evidence and ambiguous
   history are refused with a typed reason, not guessed.
4. **Modular seams, shared invariants.** Loops, tools, compactors, providers and web roles are
   replaceable, but every implementation runs under the same budgets, policy, journaling and
   completion rules. That is what makes them comparable.
5. **Recoverability over cleverness.** Prefer deterministic, source-linked projection with exact
   recovery over a lossy summary when the evidence must survive.
6. **Measure, do not assume.** A larger context window is a capacity, not a demonstrated working
   set. Report what was actually exercised, with tokens, steps and limits.
7. **Honest documentation.** Distinguish implemented, validated, experimental and proposed.

## Long-context vision

The long-context goal is not "keep more tokens". It is to let the agent hold a whole repository or
evidence set in one request when that is genuinely useful, while:
- admitting requests against the real route capacity (window minus output reserve minus safety);
- preserving exact, recoverable evidence instead of a lossy chain of summaries;
- keeping the cache-stable prefix stable so long runs remain economical;
- compacting only what is cold, and proving what was kept.

Savant's large window makes this practical; it does not make it automatic. Whether a strategy
actually works better is decided by paired, controlled measurement, not by the window size.

## What it is not

- Not a benchmark platform first; benchmarks are one way to evaluate it.
- Not a wrapper around one model or one loop.
- Not an unconstrained shell: tools run under a policy, a scope and a budget.
- Not a sandbox in this version: plugins are trusted code.

## See also

- `docs/ARCHITECTURE.md` - how the vision maps to components.
- `docs/REVIEW-CONTRACT.md` - the host guarantees.
- `docs/extending.md` - how to build on the seams.
- `docs/COMPACTION.md` - the context-preservation design and its limits.
