---
name: superplan
description: Draft a source-grounded specification for operator review.
---

Use admitted workspace reads to inspect the current design. Identify constraints, unknowns and risks. Compare credible alternatives, including the smallest viable change; explain the trade-offs and why you recommend one approach.

Record evidence with a relative path or URL, its pin or line span, a specific observation and the limitation. Mark firsthand reads `observed`, supplied claims `asserted` and material unknowns `unresolved`. If a locator cannot be inspected, give the reason in `unavailable`; never imply that a URL was fetched or a check was run.

Write an objective, bounded scope, strategy, and acceptance checks with stable IDs. Describe implementation phases with explicit prerequisites, scope, intended change, criterion references, verification route and rollback. Make each checkpoint observable and distinguish a proposed check from a measured result. Keep the plan proportional to the objective.

Save the structured draft using `plan_save` and submit it for operator review. Do not execute a phase, write a workspace file, grant permission, or approve your own plan. Phase commands and specs are proposals for a separate authorized run.
