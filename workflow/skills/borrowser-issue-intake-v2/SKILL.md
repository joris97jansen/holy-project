---
name: borrowser-issue-intake-v2
description: Investigate an existing Borrowser issue read-only; either intake only or, after independent intake approval, create one implementation plan. Do not use for milestone design or implementation.
---

# Existing issue intake and implementation planning

Determine the requested mode: INTAKE (default) or PLAN (requires independently approved intake). Follow the assigned stage; T3 advances after the recorded independent decision. Use read-only inspection. Request any required remote evidence or approved test evidence through a qualified trusted operation. Preserve current thread context and revalidate it if it changed.

## Evidence before design
- Read the actual issue, milestone and prerequisites. Inspect existing implementation and Cargo/feature boundaries, contracts under `docs/`, `docs/engine-feature-gap-tracker.md`, relevant tests, Makefile and CI as needed. Cite paths/symbols/lines or exact spec sections; distinguish current implementation, intended behavior and speculation. Missing source is a limitation, not proof of a defect.
- Locate ownership by tracing inputs, outputs and state through parser/DOM, URL/addressing, fetch/network, CSS, layout, paint/GFX/input, browser/runtime, conformance/tooling as applicable. Identify established types/interfaces, lifecycle transitions, invariants and known gaps. Check actual standards (WHATWG, CSSWG, IETF, Unicode etc. as appropriate); distinguish normative requirements from deliberate current scope, not merely another engine's observed behavior.
- Inspect local HEAD, the index, worktree and untracked inventory, configured base and exact divergence. Use the approved repository and branch policy. Ask a qualified trusted Git operation for missing remote branch evidence or a required fetch, since fetch may update refs. Preserve unrelated work and keep intake and planning free of Git writes and candidate changes.
- For a concrete evidence gap, request an enabled specialist through the qualified trusted workflow route within its role and issue budgets. Supply issue scope, source SHA/paths, stage and read-only constraints. Compare returned evidence and report conflicts. An unavailable specialist does not block review of otherwise complete evidence.

## Intake mode
Return: actual required outcome and acceptance criteria; prerequisite status and independently-closeable scope verdict; owning subsystems/current code paths/contracts/specs; required invariants/error/security/resource behavior; deliberate exclusions and later boundaries; uncertainty/shortcut risks; likely docs/test/feature-gap implications (consult `$borrowser-test-selector-v2` for likely impact, including whether AWS could be required); Git preflight and proposed branch; decisions requiring approval. Do not specify new APIs, file-by-file implementation order or a final plan. Stop for independent intake review.

## Planning mode
Require accepted intake and binding decisions in thread. Re-read only evidence that is needed; if facts changed materially, report the conflict for independent reconciliation; reserve owner decisions for changes beyond the launch grant. Consult `$borrowser-test-selector-v2` for concrete L1–L4 plan and cloud readiness. Produce one coherent, implementation-ready plan:
1. Map acceptance criteria to proposed behavior, owner and tests; distinguish exact observed source from prospective files.
2. Trace data flow, state/identity, typed Rust interfaces, ownership/lifetimes, errors, resource/cancellation/ordering/security rules where relevant. Reuse existing mechanisms; justify every new abstraction against a current requirement. Avoid duplicated authorities, lossy conversion, unchecked/unbounded work, broad catch-all errors and fake compatibility branches.
3. Explain meaningful alternatives only if they affect correctness/ownership; choose one with evidence. Preserve contracts; identify precise docs and feature-gap status updates only where changed. Explicitly exclude future issue functionality and unrelated refactors.
4. Define deterministic positive/negative/boundary, integration and conformance coverage, baseline strategy and required environments/feature sets. State AWS required/optional/not needed, exact proposed bounded operations, operator authorization and cleanup requirements. Trusted operations own execution.
5. Small implementation order within this issue, checks, branch/base/worktree strategy, material blockers, measurable review-ready definition of done. No commits/publication in implementation authority.
Submit for independent plan review. Only an independently approved exact plan activates the standing bounded implementation grant.
