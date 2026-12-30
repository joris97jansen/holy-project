---
name: borrowser-review-packet-v2
description: Summarize the Borrowser implementation and actual validation for review in the shared worktree.
---

# Review summary

Verify the issue, worktree, branch and original base against HEAD and Git
status. Inspect the complete change including new files and deletions.
Let the reviewer read the diff directly in the worktree.

- `summary` — What changed, why it satisfies the issue, key files, relevant
  contract or specification references and any disputed findings.
- `validation` — Actual commands, relevant environment and features, outcomes,
  test counts and any failures, retries, skips or unavailable checks.
- `limitations` — Remaining risks, known gaps or blockers. Leave empty if none.

Keep it concise. Exclude private reasoning, credentials and unrelated logs.
