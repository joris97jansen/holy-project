---
name: wilson-issue-intake
description: Retrieve and investigate one Wilson Jira issue and its epic, then plan the smallest implementation and validation from repository evidence.
---

# Investigate and plan one Wilson issue

## Jira context

Accept a Jira key, an issue URL, or pasted issue content, with an optional epic
key or URL. Extract keys from URLs and use the existing `jira-onprem` MCP
connection. Call `jira_get_issue` for the requested issue. Read the summary,
description, acceptance criteria, applicable custom fields, relevant comments,
attachment metadata and linked issues exposed by the tool. Use `jira_myself`
to diagnose authentication when needed.

Use the explicit epic when supplied. Otherwise look for the epic link or follow
parent keys with `jira_get_issue` to the epic. Resolve issue keys across project
boundaries. Fetch the epic and investigate relevant dependencies or blockers by
key. Use `jira_search_issues` only for missing relationships or additional
context that materially affects the issue. If available data leaves the epic or
an essential criterion unclear, record the gap. A parent or epic provides context
for this issue's scope. Limit Jira calls to reads. If Jira is unavailable, use
pasted issue and epic details and retain the actual issue key for the MR.

## Repository evidence and plan

- Confirm the worktree and base. Record expected and observed behavior,
  affected users or systems, available reproduction evidence, prerequisites,
  and testable acceptance criteria. Separate facts, hypotheses and unknowns.
  Resolve uncertainty through code, tests, history and documented decisions.
- Find applicable `AGENTS.md`, Copilot instructions, README files, ADRs and
  local skills from the repository root through the affected apps and libraries.
  Follow the current engineering guidance for each project. Use the existing
  backend skills as engineering references. This skill and the master skill own
  the autonomous handoff and timing of delivery steps.
- Trace the narrowest real execution path from trigger through owning layers,
  shared libraries, APIs, events, persisted state and downstream consumers. Name
  the source of truth and relevant compatibility, operational and docs impact.
- For Energy Dealing backend work, start with
  `apps/energy-dealing-backend/README.md` and `docs/domain-driven-design.md`
  under that app. Use its issue-intake skill's `references/documentation-routing.md`
  for topic-specific docs and accepted ADRs. Read `docs/enums.md` for enum or
  legacy conversion, `docs/drizzle.md` for persistence and `docs/testing.md` for
  validation. Read paths relative to their Wilson worktree, app or document.
- For Energy Dealing frontend work, inspect `apps/energy-dealing-frontend`
  instructions, the matching entry point, dependencies and adjacent tests. For
  Wilson 2.0, consult `apps/energy-dealing-backend/docs/wilson2.0/frontend-app.md`
  and verify it against the current workspace and code. Check the shared API
  model library and consumers whenever contract shape or semantics change.

Keep a concise plan in the conversation with scope and exclusions, files and
symbols, ownership and architectural consequences, implementation order,
invariants and compatibility, deterministic regression cases, validation layers,
and docs or contract updates. Use $wilson-test-selector to identify evidence at
the owning layer. Continue through the master skill as soon as the plan is
actionable. Raise only missing evidence or decisions that genuinely block safe
delivery.
