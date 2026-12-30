---
name: wilson-architecture-review
description: Review a Wilson implementation for acceptance, architectural ownership, compatibility, tests and maintainability before publication.
---

# Review the Wilson candidate

Compare the complete issue diff with its recorded base, original acceptance
criteria, relevant epic context and implementation plan. Include new, staged,
unstaged and untracked files. Trace behavior through real entry points and
affected consumers. Check each criterion, scope, exclusions and plan changes.

- **Ownership.** Read the relevant app and library guidance and accepted ADRs.
  For backend changes use the DDD guide and documentation routing from
  $wilson-issue-intake. Verify thin handlers, application orchestration, domain
  rules, explicit persistence and integration mappings, and correct dependency
  direction. Preserve documented legacy compatibility and inspect the enum
  conventions when canonical or external representations change.
- **Correctness.** Check explicit TypeScript types, input validation, exhaustive
  mapping, authorization, error and resource handling, performance, and data
  integrity. Verify the applicable business invariants, time and decimal
  behavior, state transitions, ordering, transaction and retry semantics. For
  schema or contract changes, check constraints, migrations, rollout, recovery
  and compatibility for existing API, event and database consumers.
- **Frontend.** Use current Angular configuration and local UI conventions.
  Check data flow, lifecycle and cleanup, permissions, routing, accessibility,
  error and edge states, and contract and formatting semantics across the UI
  surfaces affected by the change.
- **Evidence.** Use $wilson-test-selector. Check deterministic regression
  coverage at the owning layer, real database evidence for persistence changes,
  and mandatory checks. Compare the implementation with affected contracts,
  schemas, docs, examples, runbooks and ADRs. Record a changed decision according
  to the applicable ADR process.
- **Maintenance.** Look for fixtures driving production behavior, one-case
  hardcoding, duplicated business rules, unnecessary abstractions and unrelated
  work. Treat needless complexity as a material finding when it makes the
  actual change harder to verify or maintain.

Report required findings with the location, evidence, impact and correction or
missing validation. Distinguish an environmental limitation from a defect. The
main agent fixes findings and reruns the affected checks. The independent
reviewer follows the read-only reviewer instructions and returns its verdict.
