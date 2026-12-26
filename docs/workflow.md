# Engineering workflow

Holy ships the [Borrowser WorkflowV2 reference](../workflow/WORKFLOW_V2.md). One owner grant covers routine, bounded engineering work. The server checks authorization throughout. A label alone grants no execution authority.

| Phase | Evidence required to progress |
| --- | --- |
| Intake | Original requirements, dependencies, contracts, relevant source and independent intake approval |
| Plan | Independently approved editable paths, prerequisites, qualification commands and any baseline selections |
| Implementation | Exact candidate, command logs, manual acceptance evidence and independent implementation approval |
| Architecture | Read-only architecture inspection, complete review packet and independent approval of that tree |
| Publication | Authorized branch and commit, verified tree, draft PR with closing reference |
| Hosted review | Required checks on the actual integration and an independent premerge verdict |
| Closeout | Owner merge, verified integration and linked issue closure |

Both roles retain their original conversations. Read-only specialists can investigate ownership, specifications and regressions. For changes within the original issue an independently approved amendment can add paths and checks. A writer cannot authorize its own scope. An implementation change invalidates candidate-bound approvals.

**A** identifies a defect. **B** identifies material uncertainty or missing required evidence. Both block approval. **C** is optional. Preserve supported behavior and deterministic fallbacks. For Borrowser, record unsupported features in `docs/engine-feature-gap-tracker.md` when in scope. Never use a deferral to waive a required behavior, test or architecture boundary.

## Adapt the reference

1. Replace project-specific requirements in [ENGINEERING.md](../workflow/ENGINEERING.md) and [WORKFLOW_V2.md](../workflow/WORKFLOW_V2.md). Keep the ordered fenced prompts, placeholders and verdict vocabulary consumed by [workflow_v2.py](../scripts/workflow_v2.py).
2. Adapt the [skills](../workflow/skills/), their references and [specialist instructions](../workflow/agents/) to the target repository. Keep the four V2 skill IDs and three specialist IDs and their file layout. Keep specialists read-only. The AWS reference is specific to Borrowser. External operations always need separate authority.
3. Review both roles and the policy, qualification examples, candidate and publication sections of [config.toml](../workflow/config.toml). Match package names and acceptance evidence to the project. Rust checks use direct Cargo subcommands and the runner's offline configuration. Commands must pass the dispatcher's existing allowlist. Use a compatible Cargo lockfile, toolchain and [Actions contract](configuration.md#actions-contract).
4. Validate the definitions and review the diff. Start with one bounded issue and verify the actual tests, permissions, PR and closeout before scheduling more work. This reference does not provide arbitrary language runtimes or CI adapters.

## Optional local Codex use

Preserve existing personal settings. From the Holy checkout, link only missing entries into the user's Codex home.

```sh
home="${CODEX_HOME:-$HOME/.codex}"
mkdir -p "$home/skills" "$home/agents"
for path in workflow/skills/* workflow/agents/*.toml; do
    target="$home/${path#workflow/}"
    if [ ! -e "$target" ] && [ ! -L "$target" ]; then ln -s "$PWD/$path" "$target"; fi
done
```

With the checkout on `PATH`, use `holy codex` or `holy codex --role reviewer` inside the target checkout. This verifies the links and subscription access, then starts a new local session at Standard speed. Delegation is available in the read-only review session. Link any nested definitions at the same relative path under `$CODEX_HOME/agents`. Local review requires that Codex's active configuration layers discover only the reviewed definitions, with no separate role declarations or specialist model defaults. Use a separate Codex home for Holy if your personal setup uses those settings. Only start an authorized local session. Controller replacement needs neither a local Codex login nor these links.
## Dispatcher evidence during intake and planning

In delegated intake and planning, the dispatcher supplies native and declared prerequisites and checks the capabilities required by the proposed qualification commands. A planner or independent reviewer can request a same-repository prerequisite lookup or a qualification runner observation. The dispatcher verifies written issue references against repository and milestone metadata. A closing PR and merge ancestry establish integration. The agents establish whether the prerequisite belongs in the plan.

`REQUEST_EVIDENCE` continues the current read-only conversation with a protected receipt. `REVISE` returns correctable findings to the planner. `BLOCKED` records a condition that prevents safe progress. An owner question identifies a decision that needs owner authority. The independent reviewer must still approve the exact artifact. An approved plan can wait for an open prerequisite before implementation.

Use a general qualification selector for readiness of the proposed commands. For a particular runner property, use a selector such as `{"kind":"qualification","capabilities":["ipv4_loopback"]}`. The runtime prompt lists the supported names. Each name selects a fixed dispatcher check. Only the qualification runner gets the checks profile. The writer, independent reviewer and hosted CI each retain their own execution boundaries.

A named requirement from either conversation follows the plan through correction and reassessment. Holy checks it against each proposed plan and its qualification commands. The independent plan reviewer can explicitly retire a requirement on approval when the validated qualification scope that introduced it has been replaced. The protected approval records that decision. Restoring an original qualification command restores its applicable requirements, including in an amendment. Before the first writable submission, Holy checks the plan’s measured command readiness and all applicable named capabilities against the reviewed source and current runner. When previously successful measurements expire while a plan waits, the original worker can refresh the evidence once and return the same plan to its independent reviewer. A failed measurement, changed runner or exhausted allowance appears in `holy inspect` with the supported action. A writable turn already submitted keeps its existing native reconciliation path.

The dispatcher accepts up to four selectors per request and two supplemental rounds per stage. It can return existing applicable observations to the requesting conversation for bounded reassessment. Missing measurements require collection. An unresolved repeat consumes the remaining allowance and eventually stops with the protected evidence available for inspection. Collection uses planning time, takes the nonblocking qualification lock when a probe needs it, and defers under resource pressure. A correction reserved by an independent `REVISE` is charged once. The replacement plan goes back to the original independent reviewer with the applicable evidence.

Discovery and delivery share the recovery allowance of the same evidence reservation. A resource deferral or a GitHub quota reset retains that allowance.

Each measurement has an outcome, observation time and protected provenance. Runner observations expire after 30 minutes. Different sources, configurations, policies or runner identities can make a receipt inapplicable earlier. An authorized baseline-inventory continuation can use the original review after Holy verifies the recollected inventory on the same base and runner. If that review's evidence expires, Holy measures again under the activated revision and sends the results to the independent reviewer. Historical native submissions are checked against the protocol and receipts available when submitted. Cargo readiness includes command and component resolution and locked offline workspace dependency resolution where applicable. Socket communication is measured separately. Candidate qualification and hosted CI require their own passing evidence.

## Workflow stops and recovery

| Condition | How work proceeds |
| --- | --- |
| In-scope engineering finding or missing baseline evidence | The appropriate original role receives the finding or supplement. A changed artifact needs fresh independent approval. |
| Open prerequisite or constrained resources | The dispatcher rechecks integration or capacity. The original slot and candidate reservation remain applicable. Other eligible work can progress. |
| Temporary GitHub read failure after a completed review | The original worker verifies the saved response and native conversation, repeats the authority check and commits the decision once. Inspect shows the scheduled reassessment or the reason recovery stopped. |
| Interruption between verified turns | An eligible read-only successor can resume within the recorded retry and time limits. A pending native submission must be reconciled with its original conversation. |
| Failed qualification | Inspect the command, tree and manifest. An engineering defect follows the correction path. An eligible infrastructure rerun follows the exact preflight and execution procedure in [operations](operations.md). |
| Publication or hosted CI interruption | Reconcile the reserved branch, PR, tested integration and execution. Changed readiness requires fresh evidence and independent review. |
| Product decision, changed authorization or exhausted allocation | Inspect the bound decision and available action. Only the owner can change authority or authorize an eligible extension. |
| Incompatible configuration, integrity failure or uncertain external effect | Inspect the specific binding and protected evidence. Keep the attempt until the exact state can be verified. For a supported retained checkpoint, use the reviewed continuation procedure. |
