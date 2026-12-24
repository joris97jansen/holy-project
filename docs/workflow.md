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

The dispatcher accepts up to four selectors per request and two supplemental rounds per stage. Duplicate requests stop with an explanation. Evidence collection uses the existing planning time allocation. Planner corrections use the correction budget. Qualification probes use the qualification lock and defer when it is busy. The Cargo probe checks the lockfile and offline workspace dependency resolution with all features enabled. A receipt records an observation of the qualification runner. The implementation and review shells have their own restrictions, and candidate qualification and hosted CI still require their own passing evidence.
