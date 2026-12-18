# Documentation index

This repository is meant to be self-contained: a reader with only this checkout should be able to
understand, review, extend and contribute without the private development history.

Status labels: **implemented** (code path exists and is tested), **validated** (real-run or
qualified-lane evidence), **experimental** (implemented, explicitly not frozen), **proposal**
(design record), **historical** (preserved record, not current authority).

## Start here

- `README.md` - what VB-Agent is, install, quickstart, commands, status.
- `AGENTS.md` - entry point for coding agents: read order, repo map, contracts, validation.
- `docs/VISION.md` - the problem, design philosophy and long-context intent.

## Architecture and invariants

- `docs/ARCHITECTURE.md` - component boundaries, runtime lifecycle and document map.
- `docs/REVIEW-CONTRACT.md` - what the host owns: review, verification, seal.
- `CONFORMANCE.md` - normative runtime contracts new modules must preserve.
- `CORRECTNESS.md` - correctness corrections and contract-to-implementation mapping.
- `BASELINE.md` - the frozen v2 baseline and its verification counts (historical baseline).
- `v2-architecture-decision.md` - the replaceable-loop architecture decision (historical, corrected).
- `ADR-0001-single-reconciliation-transition.md` - the reconciliation transition decision.
- `ADR-0001-v3-provenance.json` - machine provenance for that decision.

## Context and compaction

- `docs/COMPACTION.md` - compaction policies, invariants, segmentation and known blockers.
- `docs/configuration.md` - "Savant long context", compaction and reasoning sections.
- `README.md` - the long-context section: automatic sizing versus validated usage.

## Extension

- `docs/extending.md` - three usage levels, roles, selection, examples, minimal plugin.
- `docs/plugin-protocol.md` - the complete plugin contract (experimental, protocol version 1).
- `docs/plugin-development-playbook.md` - shortest path to a validated plugin.
- `docs/plugin-unified-poc.md` - the original unified-plugin feasibility POC (historical).
- `docs/loop-evaluation-contract.md` - how loops are implemented, validated and compared.
- `docs/strategy-policy.md` - strategy-policy format and host authority.
- `plugins/` - runnable examples: `poc-react-loop`, `poc-batch-loop`, `poc-tool-wordcount`,
  `calc`, `report`, `keyless-ring`, `fixture-web`, `playwright-cdp`.
- `schemas/` - JSON schemas for manifests and evidence.
- `examples/provider-profiles.yaml` - provider profile examples.

## Operations

- `docs/run-cli.md` - the `run` surface, exit codes, manifests and worktrees.
- `docs/commands.md` - `plan`, `task`, `memory`, `plugin check`, `auth siwc`.
- `docs/interactive-cli.md` - the conversational `chat` surface.
- `docs/configuration.md` - every configuration key and its precedence.
- `.github/workflows/ci.yml` - the CI lanes.

## Research and historical records

- `RECONCILIATION_RESEARCH_20261109.md` - Jujutsu, Salsa, Gitoxide, Treehouse assessment.
- `SOL_INVARIANTS_DESIGN_20261108.md` - workspace/RPC/portable identity invariant design.
- `SOL_FIXES_REPORT_20261108.md` - the correction report (historical).
- `v1v2-comparison-20261106.md` - the v1 versus v2 behavioral comparison (historical).
- `LOOP-REPORT.md` - the Focus loop design and its measured witness (sanitized).
- `docs/C5-CANONICAL-JSON-V2.md` - canonical JSON rules.
- `docs/web-w1-forward-constraints.md` - web W1 forward constraints.
- `docs/workshop/mock_host.py`, `docs/workshop/mock_tool_host.py` - protocol host stubs for
  plugin development.

## Source and tests

- `src/` - the implementation; `src/runtime.rs` is the host authority.
- `tests/` - integration and conformance tests.
- `plugins/` - plugin examples.
- `schemas/` - manifest and evidence schemas.

## Where a claim lives

- **Implemented behavior**: the code plus its doc comment and tests.
- **Guaranteed invariant**: `CONFORMANCE.md`, `CORRECTNESS.md`, `docs/REVIEW-CONTRACT.md`.
- **Experiment result**: a dated record with the exact command, artifact path and limitations.
- **Proposal**: an ADR or a design document marked proposal; not implemented.
