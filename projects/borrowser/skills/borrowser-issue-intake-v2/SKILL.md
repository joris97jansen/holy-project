---
name: borrowser-issue-intake-v2
description: Investigate an existing Borrowser issue and plan its implementation before editing.
---

# Understand the issue

Read the issue, discussion, linked decisions and milestone if any. Identify
the intended behavior, acceptance criteria, prerequisites and dependencies.
Verify the base and working state. Trace current behavior through real entry
points, Rust types, Cargo features, owning crates and downstream consumers.
Read relevant contracts, tests and `docs/engine-feature-gap-tracker.md`.
Distinguish technical debt that obstructs the issue from unrelated cleanup.

Check applicable WHATWG, CSSWG, IETF, Unicode or other standards. Cite the
section and version for material decisions. Distinguish normative behavior,
Borrowser's supported subset and observations from other engines.

Resolve uncertainty with focused investigation. Plan the smallest change
that satisfies each criterion, in implementation order. Identify affected
paths, APIs, ownership boundaries, data flow, invariants, failure and resource
limits, exclusions and documentation. Use $borrowser-test-selector-v2 to
choose positive, negative and boundary regressions and identify any AWS needs.
Keep the plan in the conversation. When implementing, proceed directly and
revisit assumptions only when new evidence warrants it.
