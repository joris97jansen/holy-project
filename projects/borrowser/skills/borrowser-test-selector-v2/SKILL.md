---
name: borrowser-test-selector-v2
description: Select and audit risk-based Borrowser validation from targeted checks through full CI.
---

# Choose checks by risk

Use current source, Cargo features, the Makefile, contracts and CI definitions
to identify real commands. Map each affected behavior and invariant to an
expected outcome. Include downstream consumers and relevant feature variants.
Choose levels by risk and honor mandatory local and publication checks.

| Level | When and what to run |
| --- | --- |
| L1 Targeted | Deterministic regressions at real entry points, including negative and boundary cases. |
| L2 Subsystem | Affected packages, integration, golden, feature and conformance suites. |
| L3 Runtime | For visible or runtime changes, deterministic runtime or release smoke tests with asserted output and cleanup. |
| L4 Full CI | For broad risk or project requirements, workspace checks, platform and feature matrices, broader conformance, fuzzing and performance checks as applicable. |

For Rust changes include formatting, compilation, warnings-denied Clippy on
affected targets and affected package tests. Check feature-disabled behavior
separately where workspace feature unification can hide defects.
Use locked dependencies and offline checks where available. Preserve existing
semantic checks. Verify the expected package, target, features and tests ran.
Check counts, ignored and filtered tests. Manual inspection alone cannot
establish correctness.

Investigate failures. Reproduce suspected existing failures on the original
base under equivalent conditions before attributing them to it. Rerun
affected checks after changes and reuse valid results for unaffected work.
Report failures, retries, skips and unavailable checks. A passing retry alone
does not establish a fix.

Follow current conformance instructions for reference engines. Identify
fixture, source and purpose. Distinguish capture from comparison results.
Use live AWS, credential-dependent external tests or paid infrastructure
only within existing authorization and cost limits. Verify cleanup. Prefer
local, credential-free coverage when it satisfies the contract.
