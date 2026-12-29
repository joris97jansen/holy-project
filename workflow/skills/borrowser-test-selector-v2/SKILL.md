---
name: borrowser-test-selector-v2
description: Select and audit risk-based Borrowser validation from targeted checks through full CI.
---

# Borrowser test selection

Use the current source, Cargo features, Makefile, contracts and CI definitions
to identify the actual commands and environments. Map each changed behavior
and invariant to a check, expected outcome and execution level.

| Level | Evidence |
| --- | --- |
| L1 Targeted | Deterministic regression at the affected entry point, plus relevant negative and boundary cases. |
| L2 Subsystem | Affected package, integration, golden, feature and conformance suites. Include downstream consumers where needed. |
| L3 Runtime | Real runtime or release smoke for visible or runtime behavior, with deterministic inputs and asserted outputs and cleanup. |
| L4 Full CI | Workspace checks, platform or feature matrices, broad conformance, fuzzing and performance where applicable. Use the project's current hosted lanes when authorized. |

For Rust changes include formatting, warnings-denied Clippy on affected
targets and affected package tests. Compare against a baseline when needed to
show causality. Confirm the expected tests and feature variants ran on the
reviewed source. Record actual outcomes, counts and skipped or unavailable
checks. Existing semantic checks and regressions remain required.

Use Borrowser's current conformance documentation for reference-engine
comparisons. If disposable AWS Chromium is needed, identify the exact fixture,
source, purpose, cost bounds and required cleanup using
`docs/conformance/ag4-disposable-aws-chromium-runner.md` in Borrowser.
Live operations require separate authorization. Report capture, comparison and
verified cleanup individually.
