# vb-agent — reusable focused review contract

Include this contract in review packets together with the **exact review target,
diff, task-specific acceptance criteria, project architecture policy AP-1,
and the applicable `docs/plugin-protocol.md`**. This is a review lens, not a
request for a full architecture audit. AP-1 is ratified (2026-11-13 at
`fcb4dbc638e32ff78253bb6c21dc5dbdeba001d0`; the R3.3 amendment is ratified).
The repository's `CONFORMANCE.md` provides additional
runtime contracts. The canonical AP-1 source is
`ARCHITECTURE-POLICY.md` (project knowledge base); when working from a
packet, inspect its included copy rather than assuming access to this path.
Record any conflict or unverified assumption instead of silently resolving it.

## Architectural intent

vb-agent is a **modular experimental agent harness**: providers, tool and loop
policies can be selected or replaced without rebuilding the host for supported
configurations. Plugins control strategy and can request host services; they do
not own correctness authority. The host retains policy admission, issued-envelope
identity and replay, budgets and cancellation, review debt, journaling,
verification and the completion seal. Plugins are trusted user-privilege code;
plugin processes and Job Objects are not a security sandbox.

## Promotion-blocking requirements within the selected scope

- A change must not bypass or weaken a host-owned invariant, forge completion,
  leak secrets, silently change a configured selection, or undermine required
  fail-closed behavior.
- **Plugin check must not certify a protocol behavior the production host
  rejects.** A reproduced checker false acceptance is a promotion blocker,
  however narrow the scenario. Compare the same trace at the checker and the
  real host boundary; a passing checker is not proof of untested behavior.
- The checker can deliberately impose a documented stricter qualification rule
  than production; evaluate that difference separately from false acceptance and
  report its compatibility cost. Preserve supported valid plugin behavior.
- A passing regression suite, reviewer label, or artifact hash alone does not
  prove semantic correctness or architectural compliance. Regressions must
  exercise the intended failure path, with real host controls where applicable.

## Required reviewer output

1. Identify the exact target and scoped changes, evidence actually inspected or
   executed, and any target/provenance or wrapper limits.
2. Report **code correctness** and **architectural-contract compliance** as
   distinct conclusions. Give concrete file/line evidence, input sequence,
   expected versus observed behavior, and impact for each finding.
3. Justify severity against the guarantees above, not only how common a case is.
   Separate reproduced defects, source-demonstrated limitations, unverified
   risks, intentionally stricter checks, and maintainability observations.
4. State whether the scoped promotion criteria are met and name unexercised
   gates. Do not reopen unrelated architecture findings, request broad redesign,
   or equate Job Object lifecycle management with host isolation.
