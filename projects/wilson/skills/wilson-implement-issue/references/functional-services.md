# Wilson in functional-services

Use work-approved tools and providers. Protect source, Jira data, logs and
credentials. Keep Jira read-only. Never start or retry deploy jobs, merge,
enable auto-merge, force-push or run migration targets. Use isolated fixtures.
No live operations, shared mutations or protection bypasses.

## Preflight

Verify `~/essent/code/functional-services` and `origin`
(`gitlab.essent.nl/integration/functional-services`). In the actual shell compare
`node --version` with `.nvmrc` and `pnpm --version` with `packageManager` in
`package.json`. Run `glab auth status --hostname gitlab.essent.nl` and
`git ls-remote origin refs/heads/master`. Report missing tools, mismatches and
access failures **at the start**, without exposing tokens. Resolve before
dependent steps. Recheck the toolchain inside the selected slot. With fnm,
`fnm exec --using="$(cat .nvmrc)" pnpm --version` tests the pinned runtime.

## Worktree safety

Use `git worktree list --porcelain -z` from the main checkout. For every path
record branch or detached HEAD, SHA, lock reason and active agent/session.

- Verify ownership and activity via agent sessions and local processes. Reject
  locked, busy, uncertain or mid-operation slots even if Git reports clean.
- Require empty `git -C "$slot" status --porcelain=v1 -uall --ignore-submodules=none`.
  Inspect ignored files for local data (e.g. `.env`) without reading secrets.
- Compare `git ls-remote --heads origin` with local remote refs. When current,
  `git -C "$slot" rev-list --count HEAD --not --remotes=origin` counts local-only
  commits. Otherwise pass only verified live tip SHAs after `--not`. Never infer
  zero from absent upstream, tracking master or a deleted source branch.
  An exact GitLab MR source SHA also proves that tip was pushed, even after
  branch deletion. If proof is incomplete report unknown and skip.
- Page through `glab mr list --all --source-branch "$branch" --output json`.
  Match project, source, target and actual tip. Report MR ID and state or
  none/unknown. For detached HEAD look up MRs by commit. Closed alone proves nothing.

## Pool

Run `git fetch origin` and `base=$(git rev-parse origin/master)`. Before picking
a slot, check `git worktree list --porcelain -z` for `branch refs/heads/$branch`.
Never use `--ignore-other-worktrees`. Never move or remove a checkout to free the branch.

1. If the delivery branch is checked out, use that absolute path as `$slot`
   even outside the pool. Resume in place only after the checks and claim below.
   If locked, dirty, in use, otherwise unsafe or unclaimable, report the path
   and reason and stop. Never fall back to another slot for that branch.
   If the branch has no checkout, choose or create only
   `functional-services.worktrees/agent-1` or `agent-2` beside the repo.
2. Before claiming any existing checkout, apply [worktree safety](#worktree-safety)
   and require zero unpushed commits. Never reset, clean or stash to make room. Claim with
   `git worktree lock --reason "$issue" "$slot"` using the Jira key. Create
   only a missing, unregistered pool slot, already locked with
   `git worktree add --detach --lock --reason "$issue" "$slot" "$base"`.
   Existing locks (even the same key) or failed claims mean taken. Recheck
   branch, HEAD, safety and ownership after claiming, allowing only your new lock.
   If neither pool slot is available for new work, report why and stop.
3. For a new issue choose an unused branch and run
   `git -C "$slot" switch --no-track --no-overwrite-ignore -c "$branch" origin/master`.
   Verify HEAD equals `$base` and no upstream is set. Push with tracking only to
   the issue branch. For an existing delivery verify ownership, scope, target
   and MR head before resuming the pushed branch. Set `$base` to its original
   review base so earlier changes remain in scope.
4. Keep changes and validation in the slot. Preserve `node_modules` and `.nx/cache`.
   Compare Node/pnpm versions, lockfile, workspace manifests, patches and install
   settings with the last successful install. Only for missing, stale or broken
   dependencies run `pnpm install --prefer-offline --frozen-lockfile` and record
   the successful inputs privately per slot.
5. Hold through review and CI. At handoff or an abandoned claim, stop your
   workers, verify you still own the lock and run `git worktree unlock "$slot"`.
   Preserve and report unfinished work. Never unlock another agent's slot.

## Cleanup

On request, list **every** worktree with path, branch, HEAD, lock/activity,
dirty state, unpushed count, MR and eligibility using [worktree safety](#worktree-safety).
Preserve the main checkout and pool. Propose only clean, idle, unlocked linked
checkouts with no unpushed work or valuable ignored data. Use the live master
SHA from preflight for `git merge-base --is-ancestor "$head" "$master"`.
For a squash merge instead match HEAD to the merged MR's exact source SHA
and verify its squash commit in master. Skip open MRs and inconclusive evidence.

Wait for explicit confirmation of the listed paths regardless of creator.
Recheck all evidence and unchanged HEAD immediately before each
`git worktree remove "$slot"`. Stop on refusal or drift. Never force, prune,
delete branches or remove directories manually.

## Project rules

- **Backend** — In `apps/energy-dealing-backend` read `README.md` and
  `docs/domain-driven-design.md`. Route topic docs and accepted ADRs via
  `.agents/skills/energy-dealing-backend-issue-intake/references/documentation-routing.md`.
  Use `docs/enums.md` for legacy conversions, `docs/drizzle.md` for persistence
  and `docs/testing.md` for coverage. New persistence uses Drizzle. Preserve
  legacy TypeORM mappings. Autonomous Wilson delivery uses `.agents/skills`
  as engineering references. When the backend workflow is explicitly invoked,
  honor separate intake and plan approvals, the deviation gate, pre-staging
  stop and read-only review. Never assume approval for the next stage.
- **Frontend** — `apps/energy-dealing-frontend/src/main.ts` bootstraps `app` or
  a separate `app2` under `/v2`. Follow the backend's `docs/wilson2.0/frontend-app.md`
  and current code. Never import `src/app` into `src/app2`. Lazy-load pages
  without the base prefix, avoid trailing slashes, use full-page links across
  UIs and scope global styles under `.app2`. Before using SOUR-2873 guidance,
  verify `glab mr view 51805 --output json` shows merged into master and both
  frontend files exist at the issue base. Only then consult
  `.github/instructions/shared/wilson2-ui.instructions.md` and, for new pages,
  `.agents/skills/wilson2-add-page/SKILL.md`.
- **Contracts** — Trace API changes through `libs/models/energy-dealing-api-models`
  (Zod schemas, types, enums and shared rules), `libs/energy-dealing-shared`,
  backend routes/handlers and Angular services, state and affected screens.
  The apps deploy independently. Check old frontend with new backend and new
  frontend with old backend, including both UI generations where relevant.
  If only one order works, test it and state the required deployment order in
  the MR. If neither works, require a compatible transition before publication.

## Merge requests

Follow `docs/hyperhub/way-of-working/merge-requests.md`, `commitlint.config.js`,
`.gitlab/CODEOWNERS` and applicable templates. Use the real key in
`type(scope): description (SOUR-1234)`. For breaking changes, including API
client breaks or required developer setup, use `type(scope)!: description (SOUR-1234)`
and explain required actions in the body. Apply the [CI checks](../../wilson-test-selector/SKILL.md).
