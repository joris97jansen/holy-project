---
name: borrowser-issue-intake-v2
description: Investigate an existing Borrowser issue and plan its implementation before editing.
---

# Understand the issue

Read the GitHub issue and milestone. Use the supplied snapshot or retrieve
them if absent. Verify prerequisites, dependencies, source base and working
state. Trace current behavior through real entry points, Rust types, Cargo
features, owning crates and downstream consumers. Read relevant contracts,
tests and `docs/engine-feature-gap-tracker.md`.

Check applicable WHATWG, CSSWG, IETF, Unicode or other standards. Cite the
section and version for material decisions. Distinguish normative behavior,
Borrowser's supported subset and observations from other engines.

Plan the smallest change that satisfies each acceptance criterion. Identify
affected paths, APIs, data flow, invariants, failure and resource boundaries,
exclusions and documentation. Use $borrowser-test-selector-v2 to select
positive, negative and boundary checks and identify any AWS needs.
Resolve uncertainty with focused investigation, then proceed directly to
implementation. Revisit assumptions only when new evidence warrants it.
