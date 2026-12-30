---
name: wilson-issue-intake
description: Retrieve one Wilson Jira issue and its epic, trace affected consumers and plan implementation and validation from repository evidence.
---

# Investigate one Wilson issue

Use the [Wilson rules](../wilson-implement-issue/references/functional-services.md).
Keep standalone intake read-only.

## Jira context

Accept a key, URL or pasted content and optional epic. Extract the key and use
`jira-onprem`'s `jira_get_issue` for the issue, explicit epic or linked parent
chain and relevant dependencies, including cross-project links. Read criteria,
custom fields, comments and attachment metadata. Use `jira_search_issues` only
for missing context and `jira_myself` for access diagnosis. On outage work from
pasted details, retaining the actual issue key. Record gaps. Epic context never
expands scope.

## Evidence and plan

- Confirm checkout and base. Capture expected versus observed behavior, impact,
  reproduction, prerequisites and testable acceptance criteria. Separate facts,
  hypotheses and unknowns. Check tests, history and accepted decisions.
- Read applicable `AGENTS.md`, `.github/instructions/`, README files and ADRs. Use
  [project rules](../wilson-implement-issue/references/functional-services.md#project-rules)
  for backend workflow boundaries, UI version and contract ownership. Trace real
  entry points through storage, APIs, events and downstream consumers.
- Record a short plan in the conversation with scope and exclusions, files and
  symbols, ownership, sequence, invariants, compatibility, documentation impact,
  regression cases and the [validation route](../wilson-test-selector/SKILL.md).
  Raise only decisions that genuinely block safe delivery.
