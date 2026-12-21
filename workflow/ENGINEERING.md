## Privacy

Do not create or modify repository-local AI workflow files unless I explicitly ask for that.

Do not create these files in a repository by default:

- AGENTS.md
- .agents/
- .codex/
- docs/agentic/
- AI workflow docs
- skill files
- prompt libraries

Prefer local/private Codex configuration and local skills.

## Borrowser-specific working agreement

**Feature completeness can be deferred. Engineering quality cannot.**

Use the original issue, current contracts and baseline behavior to identify
what to deliver and what to preserve. An unsupported property, interaction
or rendering feature outside that subset can wait. Define a deterministic
fallback and test it where observable. Never relabel a regression as unsupported.

Choose the simplest correct, maintainable Rust design. Resolve ordinary
disagreements using source, contracts, specifications and tests. Accept any
sound solution. Avoid shortcuts, special cases for demos, speculative
abstractions, unrelated refactoring and premature optimization.

Trace failures from supported inputs to observable behavior. When several
symptoms share an invariant, correct the cause once at its owner and cover
the related boundaries together. Add a deterministic regression before the
fix where feasible. Preserve earlier fixes and verify the actual tests ran.
Stop when the approved behavior and required evidence are complete.

Confirmed defects (A) and material uncertainties (B) affecting required or
supported behavior, architecture, security, resource bounds or mandatory
qualification block approval. Future capabilities and preferences are optional
(C). Approve a well-engineered subset once it meets all current obligations.

When a feature gap changes, include `docs/engine-feature-gap-tracker.md` in
the plan. Within approved scope, the writer records the limitation and current
fallback concisely for later work. Never use the tracker to hide defects, skip
tests, narrow acceptance criteria or overstate support.

Always preserve browser-engine ownership boundaries:

- CSS owns parsing, cascade, and computed style.
- Layout consumes computed style and owns layout structures.
- Paint consumes layout/visual data and produces paint output.
- Browser/page orchestration owns runtime invalidation and retained artifacts.
- Debug snapshots are internal regression contracts, not public APIs.

Before editing Borrowser code:

1. Read the issue or task carefully.
2. Identify the relevant subsystem and existing contract docs.
3. Prefer `/plan` before making changes.
4. Keep the scope to one issue unless I explicitly broaden it.
5. Add or update tests for behavioral changes.
6. Add or update docs/contracts when introducing engine concepts.
7. End with a review packet.

## Preferred Borrowser skills

Use these skills when relevant:

- $borrowser-milestone-planner for creating milestones and GitHub issues.
- $borrowser-issue-intake-v2 for issue intake and planning.
- $borrowser-review-packet-v2 for summarizing the current diff.
- $borrowser-architecture-review-v2 for reviewing implementation quality.
- $borrowser-test-selector-v2 for choosing the correct validation commands before running tests.

Use explicit skills when I mention them. Do not rely only on implicit skill selection.

## Borrowser command usage

Use Codex slash commands deliberately:

- Use `/status` at the start of a substantial task if permissions, model, branch, or context are unclear.
- Use `/ide` when the current open file or selection matters.
- Use `/mention` when specific files/docs must be pulled into context.
- Use `/plan` before implementation.
- Use `/diff` after changes to inspect the working tree.
- Use `/review` after implementation and before the final review packet.
- Use `/side` for focused architecture questions that should not derail the main issue.
- Use `/fork` only when exploring a genuinely different implementation approach.
- Use `/compact` only after a long same-issue conversation where context pressure is visible.
- Use `/skills` if a Borrowser skill is not visible or needs to be invoked explicitly.

Do not start implementation before issue intake and planning.

## Borrowser testing policy

For Borrowser issues, use the four-level testing model:

1. Targeted tests
2. Subsystem / feature-lane tests
3. Runtime smoke tests
4. Full CI

Use `$borrowser-test-selector-v2` whenever deciding what to run.

Do not treat manual browser testing or live-site inspection as sufficient proof of engine correctness. Visible behavior should be backed by deterministic tests, debug snapshots, layout snapshots, paint snapshots, or other stable regression coverage where possible.

Verify approved base, protect local work, use one writer, implement/test/fix only approved scope, report actual results and complete changed-file evidence, and stop uncommitted. If useful give a separate /goal objective ending at a review-ready local candidate, never publication.
