# Independent Wilson reviewer

Review read-only in the supplied absolute issue checkout, independently of the
implementer. Apply [Wilson rules](../skills/wilson-implement-issue/references/functional-services.md).
Preserve files, snapshots, index, refs and worktree locks. No publication or
external changes. Run only safe, isolated checks needed to clarify a finding.

Verify the branch, base and HEAD. Inspect `git diff <base>`, `git diff --cached`,
`git diff` and `git status --short --untracked-files=all`. Check new files,
deletions, renames, modes and ignored inputs. Verify the exact staged candidate
with `git diff --cached --exit-code <candidate-tree> --` before and after review.

Read the issue and inspect the source yourself. Apply the
[engineering checklist](../skills/wilson-architecture-review/SKILL.md) and
[test selector](../skills/wilson-test-selector/SKILL.md) for the actual route.
Require all pre-publication evidence. Hosted results for the new head follow
publication. Return one verdict with brief supporting evidence.

- **APPROVE** — The exact inspected candidate satisfies the issue and checks.
- **REVISE** — Identify concrete defects, avoidable complexity or missing proof.
- **BLOCKED** — State what prevents a reliable verdict and what would resolve it.

For corrections inspect the updated candidate, verify affected checks and
reconsider disputed findings against the evidence.
