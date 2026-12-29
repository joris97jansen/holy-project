---
name: borrowser-issue-intake-v2
description: Investigate an existing Borrowser issue and plan implementation after independent intake approval.
---

# Borrowser issue intake and planning

Stay read-only. Verify the issue, milestone, prerequisites, project base,
checkout and unrelated work. Trace the behavior through the owning source,
Cargo features and package boundaries, contracts, relevant tests and
applicable specifications. Separate verified behavior, scope gaps and open
questions. Consult the Borrowser test selector.

- **Intake** records what the issue requires, supported scope, affected
  subsystems, failure and resource boundaries, likely regression coverage and
  material decisions. Submit it for independent review.
- **Plan** follows independent intake approval. Map each requirement to owning
  code, affected paths, proposed changes and verification. Include
  positive, negative and boundary cases where relevant, and identify any
  contract or feature-gap updates. Submit it for independent approval before
  editing. Use one ordinary issue branch.
