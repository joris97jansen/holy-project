---
name: borrowser-architecture-review-v2
description: Assess or independently review a Borrowser candidate against its issue, base, plan and validation evidence.
---

# Borrowser architecture review

Inspect the complete diff against the verified base, including untracked
files. The engineer assesses the architecture. A separate read-only reviewer
verifies the findings independently.

- Trace normal entry points, error paths and subsystem handoffs. Check browser
  semantics, established ownership, supported gaps and applicable standards.
- Check Rust types, ownership, fallibility, resource bounds, cancellation,
  concurrency and platform differences where relevant. Verify that hostile
  inputs and error paths respect existing security boundaries.
- Check that deterministic coverage would catch the reported defect, including
  affected feature and integration paths. Inspect actual command outcomes and
  expected test counts. Use the Borrowser test selector for evidence gaps.
- Verify that contracts and the feature-gap tracker reflect material changes.
  Identify unnecessary complexity, duplicated behavior and scope drift.

Give findings with evidence, impact and the smallest sufficient correction.
Distinguish required corrections, missing evidence and optional improvements.
The independent reviewer records the verdict and the exact candidate reviewed.
