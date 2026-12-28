# Engineering workflow contract

The explicit launch of one issue starts the standing authorization described in
[the engineering contract](ENGINEERING.md). T3 continues each role in its
original conversation. Independent intake approval advances to planning.
Independent plan approval authorizes the workflow to grant native Codex editing
to the engineer after qualification, for the approved paths and stage only.
Revoke write access before local qualification or review. Failed local checks
return to the original engineer. Implementation review, architecture assessment
and independent architecture review use the exact resulting candidate and
original roles.
Any change to candidate identity invalidates all prior candidate approvals.
Reapply required qualification and review after any repair. Reuse an unaffected
result only with the independent reviewer's explicit source and coverage
justification. Routine in-scope decisions proceed under the standing grant.

## Stage permissions

This table declares the required policy. Native execution and unattended editing
remain capability-blocked. The [qualification checklist](../docs/hs15-qualification.md)
describes the behavioral evidence required to enable them.

| Stage | Role and reads | Candidate and Git writes | Commands and tests | Approval or handoff |
|---|---|---|---|---|
| Intake | Engineer reads issue, pinned source and dependency evidence | None | Restricted inspection | Submit intake |
| Intake review | Reviewer independently reads source, intake and requirements | None | Restricted inspection | Reviewer approves or returns findings |
| Planning | Engineer reads accepted intake, source and contracts | None | Restricted inspection | Submit exact plan and checks |
| Plan review | Reviewer reads plan, source and validation obligations | None | Restricted inspection | Reviewer approves exact scope and checks |
| Implementation | Engineer reads accepted plan and current candidate | Original engineer edits exact approved paths with qualified native Codex tools. Git writes denied. | Only qualified, stage-scoped tools | Engineer submits resulting candidate and evidence |
| Corrections | Original role reads findings and scoped evidence | Same qualified engineer grant for approved implementation corrections only. Git writes denied. | Same stage limits | Independent review of changed evidence and candidate |
| Local qualification | Trusted runner reads exact candidate; roles read retained results | Candidate and agent Git writes denied; bounded build outputs outside candidate | Approved literal argv, environment and timeout | Results bound to source and rejected on missing/failed mandatory checks |
| Implementation review | Reviewer reads full candidate and results | None | Restricted inspection | Independent candidate verdict |
| Architecture assessment and review | Engineer assesses; reviewer independently traces actual candidate | None | Restricted inspection | Independent architecture verdict on exact candidate |
| Specialist investigation | Workflow-invoked advisory role reads only assigned source and evidence | None | Restricted inspection | Advisory findings only |
| Publication and PR readiness | Roles read sanitized evidence and report readiness | HS17 publisher alone updates Git metadata and remote state for approved candidate | HS17 owns GitHub operations and hosted evidence | Independent readiness verdict; owner alone merges |

All agent tool routes stay within the qualified boundary. Agents cannot access
credentials, private provider state, other role state, workflow authority,
unapproved network or local administration routes. The workflow supplies issue,
branch and standards evidence through trusted operations. Agents can inspect local
refs within scope. Trusted Git operations own fetches that update refs, and T3
owns its checkpoint objects and refs. The trusted runner executes approved tests.
Separately authorized trusted operators handle credential-dependent execution
and return sanitized evidence.

Blanket Full access is prohibited. T3's thread runtime mode operation is a
candidate for a trusted stage transition. HS16 must qualify the effective mode,
same-conversation continuity and write revocation, including pending work and
resume. The execution boundary must prevent out-of-plan writes. Checking the
diff detects scope violations and complements that boundary. A missing or
unqualified control blocks the stage.

Specialists are disabled by default and optional for approval. Either primary
role may request an enabled specialist for a concrete evidence gap. A qualified
workflow route enforces read-only access, allowed evidence, per-role and
per-issue limits and no recursion. Native delegation, browser and publication
tools stay unavailable until their routes are qualified. Verify enforcement
through behavior beyond the installed instructions.

## Inputs and outputs for HS16 and HS17

HS16 consumes the immutable package's engineering contract, per-role prompts,
resolved model selections, project rules, skills, specialist definitions and
budgets. Supply issue and base identity, project, role, stage, plan/candidate
identities, permitted evidence and remaining budgets for each turn. Use T3
thread handles, run records, structured results and supported Codex execution
metadata. Bind the role, original conversation, provider and selected model to
completed execution, relevant reported settings and the required qualification
evidence. Reject missing mandatory evidence, mismatches, stale approvals and
unqualified routes. Recover with T3 persistence and checkpoints.
An engineering assessment or specialist finding supplies evidence. Only the
independent reviewer issues the review verdict on the exact candidate.
Only material scope changes or exceptional blockers require an owner decision.

HS17 consumes the exact independently approved candidate, approved plan and
local evidence. It owns publication credentials, trusted Git and GitHub
operations, exact-head and integration CI evidence, and draft readiness. Repairs
return to the original engineer and repeat qualification and independent reviews.
HS17 determines whether the authorized PR can be marked ready. Only the human
owner merges.
