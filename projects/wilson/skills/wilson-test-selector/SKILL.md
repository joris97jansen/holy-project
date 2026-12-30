---
name: wilson-test-selector
description: Choose Wilson checks for the complete diff, verify affected Nx targets and audit GitLab CI through merge readiness.
---

# Choose Wilson validation

Use the [project rules and safety limits](../wilson-implement-issue/references/functional-services.md).
Resolve targets from `nx.json`, project manifests, plugins, Jest configs and
`pnpm nx show project <project> --json`. Configuration wins over prose.
Root `.github/instructions/shared/general.instructions.md` is stale on test
targets, `--test-file` and ESLint. Wilson's inferred `lint` runs oxlint.

## Required on both routes

From the checkout root run `pnpm nx show projects --affected --base="$base"`
without `--head` to include local changes. Check the complete diff and consumers
too. For API changes include the model library **and both apps** even if Nx
misses a consumer. Inspect a recent relevant MR's `dte-run` trace (e.g.
[apps](https://gitlab.essent.nl/integration/functional-services/-/jobs/49964942),
[libraries](https://gitlab.essent.nl/integration/functional-services/-/jobs/49951870)).
Use `glab ci trace <job-id>` and compare actual project/target rows with this minimum.

| Every affected project | Mandatory Nx targets |
| --- | --- |
| All | `lint`, `stylecheck`, `typecheck-cacheable` |
| Frontend and libraries | `test` |
| Backend | `docker-test`, `update-swagger` |

Run `pnpm nx run <project>:<target>` for each applicable pair. For Swagger use
`UPDATE_SWAGGER_VALIDATE=true pnpm nx run energy-dealing-backend:update-swagger`
to compare the checked-in spec without rewriting it. Include additional required
jobs. Investigate missing targets and CI drift. Record commands, results and gaps.
Missing required evidence blocks readiness. Skips and empty suites never count.

## Select the route

- **Light** — only docs or non-runtime configuration. Check affected links,
  examples, syntax or schema plus the mandatory checks above and hosted CI.
  One independent review. Skip extra suites and separate self-review.
- **Full** — everything else, including production, runtime configuration,
  mixed or uncertain scope. Self-review then independent review.

Reclassify whenever the diff changes. Expand full validation by risk.

1. **L1** — Focused success, failure and boundary tests. Append `--testFile=<spec>`
   to the owning Jest target, e.g. `pnpm nx run energy-dealing-frontend:test --testFile=src/app2`.
   Check discovery and scope coverage to the focus area only for this run.
   Keep the full required target and its coverage thresholds.
2. **L2** — Run mandatory project checks and relevant builds. In fresh or stale
   checkouts build shared packages before Angular. Run
   `pnpm nx run-many -t build-package --projects=energy-dealing-api-models,energy-dealing-shared`
   then `pnpm nx run energy-dealing-frontend:buildng`. Nx follows `^build-package`.
   Frontend `build` synthesizes CDK. Use the actual Angular version and each
   app's `src/testing/README.md` for factories.
3. **L3** — Prove [contract compatibility](../wilson-implement-issue/references/functional-services.md#project-rules),
   events, persistence and UI behavior as affected. Backend `docker-test` starts
   Testcontainers for all specs. Use real isolated PostgreSQL for SQL, views,
   constraints, transactions and concurrency. The root Jest preset excludes
   `*.integration.spec.ts`. Back browser checks with deterministic tests.
4. **L4** — Check affected dependents, required CI and downstream results.

## Verify the published head

1. Read `glab mr view <iid> --output json`. Match `sha` to the pushed commit and
   use `head_pipeline.id`. Verify pipeline SHA or the source parent for merged
   results. Wait with `glab ci status --pipeline-id <id> --wait`.
2. Even on success, use the MR's numeric project ID and page through
   `glab api --paginate "projects/$project/pipelines/$id/jobs?include_retried=true"`
   and `glab api --paginate "projects/$project/pipelines/$id/bridges"`.
   Follow each `downstream_pipeline.project_id` and `id` recursively to completion.
   Check `dte-run` against the required targets. Investigate and report **all**
   failed jobs, including `allow_failure: true`. Distinguish superseded attempts
   and optional manual jobs from blockers, missing results and active failures.
3. Re-read the MR, `detailed_merge_status`, conflicts and
   `glab api "projects/$project/merge_requests/$iid/approvals"` in the original
   MR project. Repeat verification on head or pipeline changes. Report policy
   and approval blockers. Pipeline success alone never establishes readiness.
