---
name: wilson-implement-issue
description: Deliver one Wilson Jira issue from a key, URL or pasted content through independent review and a tested GitLab MR. Accepts optional epic context and worktree inventory or cleanup requests.
---

# Deliver one Wilson issue

Resolve all links from the physical skill directory (`cd -P` through the
installed symlink). Read the [functional-services rules](references/functional-services.md) and run
[preflight](references/functional-services.md#preflight) first. For a worktree
inventory or cleanup request follow [cleanup](references/functional-services.md#cleanup)
only. An explicit Wilson implementation request authorizes routine delivery
through MR readiness under existing permissions. Respect user approval gates,
hooks and team policy. Change repo-local AI files only on explicit request.

## Prepare and implement

1. Use [Jira intake](../wilson-issue-intake/SKILL.md#jira-context). Check history,
   local and remote branches and existing MRs for duplicate work.
2. Follow the [pool procedure](references/functional-services.md#pool). Record
   the absolute checkout, issue key, branch and base SHA.
3. Finish [intake and planning](../wilson-issue-intake/SKILL.md) in that checkout.
   Proceed autonomously on an actionable plan. Resolve uncertainty with evidence.
   Keep the change issue-scoped and follow the [engineering checklist](../wilson-architecture-review/SKILL.md).
   Update relevant regression tests, contracts, docs, runbooks and ADRs.
4. Use the [test selector](../wilson-test-selector/SKILL.md) to classify the
   actual diff, validate it and determine whether to self-review. Fix findings
   and rerun affected checks. Substantiate pre-existing failures against the base.

## Independent review

Read the [reviewer instructions](../../agents/reviewer.md) directly.
Stage only intended paths, including new files. Inspect status and the complete
base-to-candidate diff. Record HEAD and `git write-tree`. Freeze that candidate.

Delegate to a separate native reviewer on the selected work-approved provider
who did no implementation. Supply the reviewer instructions and physical links,
absolute checkout, branch, base, HEAD, candidate tree, original issue and criteria,
epic context, plan, route, changes and validation evidence. Require direct inspection.
Missing instructions or independent review block publication.

On REVISE, fix valid findings or respond with evidence. Revalidate and obtain
review of the corrected candidate. Resolve BLOCKED or report the concrete gap.
Only APPROVE for the exact candidate permits publication.

## Publish and hand off

1. Require unchanged branch, HEAD and `git write-tree` with no unreviewed
   changes. Commit and verify `git rev-parse 'HEAD^{tree}'` equals the approved
   tree. If hooks or corrections change it, repeat validation and review.
   Push the approved commit normally to the issue branch.
2. Create or update one non-draft MR into `master`. Verify source, target and SHA.
   Follow the [MR guide](references/functional-services.md#merge-requests).
   Include scope, decisions, rollout, validation, independent verdict and limitations.
3. [Verify the published head](../wilson-test-selector/SKILL.md#verify-the-published-head).
   Diagnose failures and conflicts. Route fixes through the same checks and review,
   push to the same MR and verify its new head. Retry only safe permitted checks.
4. At readiness or a genuine blocker, [release your claim](references/functional-services.md#pool).
   Report the key, MR URL, changes, verdict, validation, pipeline and downstream
   results, mergeability, outstanding approvals, blockers and slot state. Leave
   final merge and Jira transitions to the owner.
