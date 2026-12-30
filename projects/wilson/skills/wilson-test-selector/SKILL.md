---
name: wilson-test-selector
description: Select and verify risk-based Wilson validation using the actual Nx, Angular, PostgreSQL and hosted CI targets in the issue worktree.
---

# Choose Wilson validation

Start with the acceptance criteria and diff. Identify owning Nx projects and
consumers of changed contracts. Read the root `package.json`, toolchain pins,
`pnpm-workspace.yaml`, `nx.json`, app `project.json`, test configuration and
app/host CI definitions. Discover inherited and inferred targets as well as
explicit ones. With dependencies available, `pnpm nx show project <project>`
can help confirm them. Use the pinned toolchain and the repository's existing
install and Nx commands from the issue worktree.

| Level | Select based on affected behavior |
| --- | --- |
| L1 | Run focused deterministic tests for success, failure and boundaries. Use the actual runner's spec or test filter. Cover changed domain, service, handler, mapper, UI or adapter logic at its owning layer. |
| L2 | Run the affected app or library's test, type checking, lint and build targets as applicable. Include Angular component and service coverage with local test helpers and API factories. |
| L3 | Exercise changed API/event and frontend/backend contracts, database behavior, or infrastructure synthesis. For visible UI changes use practical browser or end-to-end checks when available and relevant, backed by deterministic tests. |
| L4 | Run applicable affected-project and shared-consumer suites, mandatory repository checks and the hosted MR pipeline, including required child jobs. |

- For the Energy Dealing backend read `apps/energy-dealing-backend/docs/testing.md`
  and verify targets against current Nx and Jest configuration. Use the configured
  `docker-test` lane when required. Check that the selected target actually
  discovers the spec, especially integration suffixes. Confirm real isolated
  PostgreSQL coverage for changed SQL, views, mappings, constraints, migrations,
  transactions or database concurrency. Mocks are useful for service orchestration
  and adapter behavior. Prove persistence against the database itself.
- For the frontend read matching `.github/instructions/` files and the app's
  test and build configurations. Check the installed Angular version and use
  the app's targets. Keep local UI checks on safe fixtures or an isolated stack.
- Check the code and configuration behind commands before running them. Use local
  isolated databases and fixtures. Keep deploys, migrations, seeds and mutating
  tests away from shared environments and production. Keep live trading and
  operational integrations out of default validation.

Run the narrowest meaningful checks first, then expand with risk and policy.
Skip unrelated expensive suites. Cover every mandatory lane. Record exact
commands, outcomes and remaining evidence gaps. Diagnose failures and demonstrate
any claimed pre-existing failure against the base. Missing database, CI or other
required evidence blocks claiming the change is ready.
