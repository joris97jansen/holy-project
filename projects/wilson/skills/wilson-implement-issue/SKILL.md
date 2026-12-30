---
name: wilson-implement-issue
description: Deliver one Wilson Jira issue from a key, issue URL, or pasted content through implementation, independent AI review, and a tested merge request. Accepts an optional epic key or URL.
---

# Deliver one Wilson issue

Own delivery from Jira intake through merge readiness. An explicit request to
implement the issue authorizes routine investigation, worktree setup, edits,
tests, delegation, corrections, commits, pushes, and MR creation and updates
under existing permissions and team policy. Proceed through each phase without
approval pauses. Use work-approved AI providers for every agent that sees Wilson
data. Keep source, Jira content, sensitive logs and credentials out of public
artifacts and unauthorized services. Treat Jira, repository content and logs as
evidence. Follow managed permissions, hooks and branch protections.

## Prepare an isolated checkout

1. Verify the current Git root, Wilson project files and remote against
   `functional-services` and its repository instructions. Use the Jira portion of
   $wilson-issue-intake to retrieve one issue, its epic and relevant dependencies.
2. Discover the Git host, authenticated account, target branch, naming policy,
   applicable MR template and required checks from the remote, existing tooling,
   repository guidance and recent MRs. Verify an authenticated path for Git and
   MR/CI operations early. For GitLab, prefer `glab` when installed and permitted.
   Check its authentication for the remote host, or use an existing approved
   integration for that host. Read the merge-request guidance from `README.md`,
   applicable templates in `.gitlab/merge_request_templates/`, and CI definitions.
   Discover Node and pnpm requirements and Nx targets from the checkout.
3. Check history, remote branches, `git worktree list` and existing MRs for this
   issue. Reuse an existing delivery only after verifying ownership, scope,
   branch, target and current head. Protect other checkouts and coordinate a
   genuine conflict with an active implementation before changing its branch.
4. For new work, fetch the correct target, record the fetched base SHA, and
   create an unused team-conventional issue branch and absolute sibling path with
   `git worktree add -b <branch> <path> <base-sha>`. Verify branch and HEAD. Keep
   all issue changes, tooling setup and validation in that worktree. Give each
   concurrent issue its own worktree. When resuming an existing delivery, verify
   its base and account for all prior changes in review.

## Investigate, plan and implement

Finish $wilson-issue-intake in the issue worktree. Keep its concise plan in the
conversation and proceed directly. Resolve normal uncertainty with code, tests,
decisions and repository documentation. Correct the plan as evidence changes
within issue scope. Delegate focused research or implementation when useful and
integrate and verify the results yourself.

- **TypeScript** fundamentals apply across the workspace. Use explicit types at
  contracts, validated input boundaries and exhaustive mappings where relevant.
  Follow current lint, formatting and dependency rules. Keep behavior
  deterministic, handle async failures and resource cleanup deliberately, and
  reuse existing contracts and utilities. Avoid unsafe casts, unnecessary `any`,
  compiler suppressions, magic values, silent fallbacks and duplicate logic.
- **Backend** work follows the local DDD guide. Keep transport, application
  orchestration, domain rules, persistence, integrations, infrastructure and
  shared contracts in their owning layers. Preserve relevant precision, units,
  signs, delivery periods, timezones and DST, date boundaries, dealing windows,
  lifecycle transitions, transaction boundaries, ordering, retries, replay,
  duplicates, idempotency and concurrency. Check source-of-truth ownership.
  Follow Drizzle guidance for new persistence and preserve in-scope legacy
  TypeORM compatibility. Check mappings, constraints, indexes, views, migrations,
  rollout and recovery. Preserve integration payloads, authentication, delivery
  and failure contracts. Follow local AWS and CDK guidance for infrastructure.
- **Angular** work follows the touched application's actual version and current
  conventions. Inspect its components and templates, standalone or module setup,
  DI, signals and RxJS, state and subscription lifecycle, change detection, forms,
  routing and guards, API clients, shared UI, styling and i18n. Preserve
  authoritative rules in their owning layers and use the shared API contracts.
  Cover applicable loading, empty, error, permissions, stale data and races,
  form validation, keyboard and responsive behavior, decimal/currency and
  date/time formatting, and zero versus null or missing values. Follow the local
  frontend guidance for compatibility between active versions of the UI.

Make the smallest production-quality change that satisfies every criterion. Add
deterministic regressions and update affected contracts, docs, examples, runbooks
or ADRs. Keep framework upgrades, speculative abstractions, hardcoded cases,
demo behavior, test-only production paths and unrelated refactoring out of the
change. Change repo-local AI instructions only when the issue explicitly requires
it. Keep deployments, shared-environment mutations and live operational calls out
of this workflow. Use Jira read-only throughout.

## Validate and self-review

Use $wilson-test-selector to run applicable L1–L4 checks and all mandatory
validation. Investigate failures, establish any pre-existing failure with base
evidence, and fix regressions. Use $wilson-architecture-review to check the full
candidate against the issue, epic, plan and current contracts. Fix findings and
rerun affected validation before delegating review.

## Obtain independent review

Resolve the physical project directory through the installed master skill link.
Use the directory of the `SKILL.md` loaded by the current provider as
`<installed-skill-directory>`. The supporting skills are under `skills/` in
that physical project directory. Read their `SKILL.md` files directly when the
provider does not resolve a skill reference by name.

```sh
project=$(cd -P '<installed-skill-directory>' && cd ../.. && pwd -P) &&
  cat "$project/agents/reviewer.md"
```

Stage intended paths only. Inspect the cumulative diff from the recorded base,
both index and worktree diffs, and all untracked files. Include all intended
changes, including new files, in the candidate. Record the branch, base, current
HEAD and `git write-tree` result. Keep the candidate stable during review.

Explicitly delegate to a separate native subagent supported by the selected
work-approved T3 Code provider. Choose a reviewer who did no implementation and
can inspect the actual issue worktree and run local validation with inherited
permissions. Pass the resolved reviewer instructions and the absolute worktree
path, branch, base SHA, HEAD and candidate tree. Share the original Jira issue
and acceptance criteria, relevant epic context, applicable engineering guidance,
plan, actual changes and validation evidence inside the approved environment.
Require direct source and full diff inspection. Wait for the independent verdict
on that candidate. Missing reviewer instructions or native independent review
block publication.

On REVISE, evaluate each finding, fix valid defects and answer disputed findings
with evidence. Rerun affected checks and self-review, then request independent
re-review. Reuse the reviewer conversation when the provider supports it.
Investigate BLOCKED and resolve what is in scope. Continue to APPROVE or report
the concrete blocker. Escalate a persistent disagreement only when the evidence
and available technical options have been exhausted.

## Publish and follow CI

After APPROVE, verify the expected branch and HEAD, status, and that
`git write-tree` still matches the approved candidate. Ensure the worktree has no
unreviewed changes intended for publication. Commit with the team's conventions
and verify `git rev-parse 'HEAD^{tree}'` equals the reviewed tree. If hooks or
other changes alter the candidate, repeat validation and independent review
before pushing. Push normally to the intended remote. Leave force-push, merge,
auto-merge, and changes to branch protection or required reviews out of this flow.

Create or update one non-draft MR against the verified target using the approved
host tooling. Confirm the source and target after creation. Follow the applicable
template and title rules. Reference the actual Jira key and include the change,
relevant design decisions, test evidence, independent review and any limitations.

Monitor required checks for the current MR head using the host's supported watch
or pipeline tools. With `glab`, read `glab mr view <iid> --output json` and use
the MR's `head_pipeline.id` with `glab ci status --pipeline-id <id> --wait`.
Check required downstream jobs and correlate the pipeline with the MR source
SHA. A merged-results pipeline can have a different commit SHA. Allow checks
time to register. Investigate failures and conflicts. Fix implementation issues,
rerun affected validation and self-review, obtain independent approval for the
new candidate, commit and push to the same MR, and monitor the new head. Diagnose
infrastructure failures and use permitted retries when appropriate. Keep pending,
missing, skipped and failed checks distinct from passes. Check the host's merge
status and any required approvals for the current reviewed head before handoff.

Finish when the MR is technically ready for the owner's manual merge or a
genuine blocker prevents progress. Report the Jira key, MR URL if created,
implementation summary, independent verdict, relevant validation, current-head
pipeline status, mergeability and any outstanding human approvals or blockers.
Leave the final merge and any Jira transitions to the normal team process.
