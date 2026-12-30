---
name: borrowser-architecture-review-v2
description: Check Borrowser correctness, architecture and Rust quality during self-review or independent review.
---

# Inspect the implementation

Trace the complete change from real inputs to observable behavior. Check
the original issue, milestone intent, acceptance criteria, normative
specifications, supported behavior and downstream effects. Challenge scope
creep and confirm the fix belongs in the owning subsystem.

- CSS owns parsing, cascade and computed style. Layout consumes computed
  style and owns layout structures. Paint converts layout and visual data
  into output. Browser and page orchestration own runtime invalidation and
  retained artifacts. Keep debug snapshots as internal regression contracts.
- Inspect Rust ownership, types, fallibility, data flow and invariants.
  Check hostile inputs, determinism, resource bounds, cancellation, cleanup,
  concurrency, hot paths and platform differences where relevant. Check
  for unnecessary copying, repeated work and stale cached results.
- Reject fixture-specific logic, hardcoded answers, silent degradation and
  shortcuts. Challenge duplicated behavior, unnecessary dependencies,
  premature generalization and abstractions without a current requirement.
- Verify regressions would catch the defect. Check affected features,
  conformance, documentation and `docs/engine-feature-gap-tracker.md`.
  A recorded gap cannot satisfy required behavior.

During self-review, fix defects and retest. During independent review,
identify concrete impact and the smallest sufficient correction.
