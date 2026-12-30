---
name: wilson-architecture-review
description: Review an issue-scoped Wilson candidate against acceptance criteria, project boundaries, compatibility and validation evidence.
---

# Review the Wilson candidate

Compare the complete diff from the recorded base with the issue, epic context,
criteria, exclusions and plan. Recheck the [route and evidence](../wilson-test-selector/SKILL.md)
against actual changes. Apply the [project rules](../wilson-implement-issue/references/functional-services.md#project-rules)
and accepted ADRs. For light changes check accuracy, links, configuration semantics,
consumer impact and mandatory evidence. Escalate misclassified changes to full review.

For full review trace actual callers through affected consumers.

- **Ownership** — Thin handlers, application orchestration, domain invariants,
  explicit repository and integration mappings. Inspect schema constraints,
  indexes, migration design, rollback, event and legacy compatibility.
- **Correctness** — Explicit TypeScript contracts, validated input, exhaustive
  mapping, authorization, error and resource handling. Preserve decimal precision,
  signs, units, delivery periods, timezones, DST, dealing windows, state transitions,
  ordering, transaction boundaries, retries, idempotency and concurrency.
- **Angular** — Follow local component, DI, signal and RxJS patterns. Check
  lifecycle cleanup, routing, guards, accessibility, forms, loading, empty and
  error states, races, currency/date formatting and zero versus missing values.
- **Evidence** — Check mixed-version rollout evidence and regression tests at
  the owning layer. Verify documentation, examples, runbooks and ADR updates.
  Flag hardcoded cases, unsafe casts, test-only behavior, duplicated rules,
  unrelated work and complexity with concrete maintenance or correctness costs.

Give each material finding a location, evidence, impact and correction or missing
proof. Distinguish environment blockers from implementation defects.
