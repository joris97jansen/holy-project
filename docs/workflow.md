# Engineering workflow

Holy ships the [engineering contract](../workflow/ENGINEERING.md), [stage and permission contract](../workflow/WORKFLOW_V2.md),
and instructions for one persistent engineer and a separate independent reviewer.
An explicit issue launch authorizes routine work within the approved scope and budgets.
T3 owns workflow execution and conversation persistence. Codex supplies native
editing, tool execution and supported sandbox enforcement. After qualification,
the engineer edits in the original conversation during authorized implementation
and correction stages. The independent reviewer approves scope and reviews the
exact candidate. Only the owner merges. Native execution remains capability-blocked
pending the [qualification checklist](hs15-qualification.md).

## Dedicated engineering package

Use an existing Python environment with the configuration dependencies in
`requirements-config.txt`, including PyYAML for skill metadata.
Select a separate physical profile directory per project with one leading slash
and no symlink components, outside Git and personal profile roots. The installer
reads the project profile, deployment bindings, published assets and dedicated
profile ownership records. It can check explicitly supplied skill discovery
roots for duplicates. Provider authentication stays outside the installer.
Offline installation does not qualify execution.

```sh
holy_profile="/absolute/dedicated/profile/borrowser"
python -IB scripts/holy-package.py preview --destination "$holy_profile" \
  --project profiles/borrowser.toml --deployment inventory/hetzner.example.toml
python -IB scripts/holy-package.py install --destination "$holy_profile" \
  --project profiles/borrowser.toml --deployment inventory/hetzner.example.toml
python -IB scripts/holy-package.py inspect --destination "$holy_profile"
python -IB scripts/holy-package.py remove --destination "$holy_profile"
```

For an upgrade, preview and install again from the reviewed release with the same
destination and updated inputs. The manifest shows installation, replacement
and removal paths. Unchanged files are left untouched. Conflicting unmanaged
files, modified or missing owned files, bad sources, personal profile aliases,
symlinks and Git markers at any affected parent directory stop preflight.
Preview, install, upgrade and removal check the affected paths against the
physical targets of personal profile aliases, including dangling aliases and
aliases pointing inside the dedicated destination. Removal also verifies
tracked bytes before changing files and leaves unrelated files and directories
in place. Run package changes with
the profile inactive and one installer at a time. Individual file writes are
atomic; after a machine or I/O failure use inspection to identify drift before
attempting recovery.

The Borrowser contract requires all four shipped skills. It also uses
`workflow/BORROWSER.md` for `engineering/PROJECT.md` when the profile omits
`workflow.project_rules`, including profiles from HS14. An explicit project rules
asset takes precedence. Missing or invalid rules stop preflight. Other projects may
select a subset if its referenced skills and packaged supporting files remain
present. Managed skills require an explicit matching name and a nonblank YAML
description. An upgrade that would remove a required definition or reference
leaves the installed assets and manifest in place.

| Installed path | Contents |
| --- | --- |
| `engineering/ENGINEERING.md`, `engineering/WORKFLOW_V2.md` | Generic methodology, approval and permission contract |
| `engineering/roles.json` | Two primary prompts, resolved model selections, project limits, tests and specialist eligibility |
| `engineering/specialists/*.toml` | Advisory `architecture_scout`, `spec_conformance` and `regression_reviewer` definitions |
| `engineering/PROJECT.md` | Project-specific rules when selected, including Borrowser browser-engine and Rust qualification requirements |
| `skills/<id>/SKILL.md` and supporting files | The four selected Borrowser skills and the test selector's AWS conformance reference |
| `docs/hs15-qualification.md`, `holy-engineering-manifest.json` | Qualification boundary and package ownership hashes |

Specialist definitions are delivered to HS16 as data. They are outside native
Codex agent discovery, so installing the assets does not register unqualified
delegation routes. For each enabled specialist, the workflow may accept a
concrete evidence request from either primary role, within its per-issue and
per-specialist limits. Definitions are read-only and advisory.

The Codex 0.175.0 user layer still discovers `$CODEX_HOME/skills`. Scope the
dedicated home to that project's provider process when HS18 or HS20 supplies
the runtime. Codex also scans `$HOME/.agents/skills` and applicable project
roots. Do not place Holy's Borrowser copies there. Pass additional effective
skill directories as repeated `--discovery-root /absolute/.../skills` values
to check duplicate discovery, including the selected runtime HOME and project
roots. A native discovery run must still verify the complete search path,
including managed roots. Use a separate profile for the Python example with
`profiles/example-python.toml` and `inventory/existing-linux.example.toml`.
These profiles do not require changing a developer's personal settings.
[Codex pinned skill search roots](https://github.com/openai/codex/blob/rust-v0.175.0/codex-rs/ext/skills/src/host_roots.rs) ·
[Codex pinned skill metadata parser](https://github.com/openai/codex/blob/rust-v0.175.0/codex-rs/skills/src/parser.rs)

## Role selection

The [Borrowser profile](../profiles/borrowser.toml) requests the following.
The deployment maps the `codex` slot to the desired instance. HS14 continues
to resolve this mapping. Legacy projects with no specialist entries inherit
disabled specialists and bounded engineering defaults.

| Role | Model | Effort | Tier | Specialist budget |
| --- | --- | --- | --- | --- |
| Engineer | `gpt-6.2-sol` | `high` | `default` (Standard) | May request a bounded investigation |
| Reviewer | `gpt-6.2-sol` | `xhigh` | `default` (Standard) | May request a bounded investigation |
| `architecture_scout`, `spec_conformance`, `regression_reviewer` | Inherited from engineer | `low` | `default` | Disabled; one invocation each if enabled, two across the issue |

An optional specialist can inherit the engineer or reviewer's model selection.
Set `provider_slot`, `model`, `effort`, or `service_tier` on that specialist to
override individual values. Enable only the investigation actually needed.
Low effort and the invocation budgets bound additional work without assuming
availability of a second model. Operators can select a smaller qualified model
through configuration alone. No implicit tier changes, substitutions, provider
billing changes or credit purchases occur during packaging.

Existing HS14 project and deployment files remain valid. For packaging, a custom
`role_prompts` asset must contain `[engineer]` and `[reviewer]`, with one
`instructions` string per role. An omitted asset uses the shipped prompts.

`--catalogue` optionally checks a supplied JSON snapshot of instance capabilities,
for example `{"example-team-codex":{"gpt-6.2-sol":{"efforts":["low","high","xhigh"],"service_tiers":["default"]}}}`.
An active explicitly selected nonstandard tier requires a matching catalogue.
A catalogue check validates declared combinations. Live qualification must
verify the intended instance/account and available model/options, use a real
supported execution record to confirm completion and relevant reported settings,
and repeat affected checks after drift. Local records can show requested and
reported settings. Billing and backend entitlement require separate provider
evidence. Missing mandatory evidence blocks qualification.

## Integration ownership

- [HS16](https://github.com/joris97jansen/holy-project/issues/42) consumes the resolved roles,
  prompts and policy. It owns the T3 workflow, trusted stage transitions, exact-path
  enforcement and candidate-bound evidence. Native editing and unattended execution
  require behavioral qualification.
- [HS17](https://github.com/joris97jansen/holy-project/issues/43) owns isolated publication,
  CI repair and verified PR readiness. Merge stays with the owner.
- [HS18](https://github.com/joris97jansen/holy-project/issues/44) calls the same package
  interface from the local setup and launcher, supplies the project and provider home,
  and validates actual discovery before permitting a launch.
- [HS20](https://github.com/joris97jansen/holy-project/issues/46) calls the same interface
  for the host profile and owns the service, protected storage and native execution
  boundary on the dedicated Linux host. The Mac and phone can connect as clients.
  macOS also supports local development and package qualification.

## Regression cases carried forward

The [pinned release](legacy-recovery.md#retrieve-and-check-the-release) contains the original fixtures and assertions. Run them with Python 3.13 and Git. The HS10 suite and both selected `test-hs5.py` cases run directly from the extracted archive. For native HS10 cgroup checks, pass `--native-root PATH` on Linux with an isolated, delegated cgroup v2 subtree. See the [pinned contributor guide](https://github.com/joris97jansen/holy-project/blob/949bea786f459adcabdd07449a67e59b1073c1d4/CONTRIBUTING.md#local-checks).

Both `test-hs12-installation.py` and `test-hs12-upgrade.py` archive HS9 objects through `seed_hs9()`. The upgrade suite also archives HS10. The installation suite needs PyYAML and `ansible-playbook` beside the Python interpreter. Install those public dependencies in the active virtual environment with `python -m pip install 'ansible-core==2.20.12' PyYAML`. The optional `python -B scripts/test-retained-workflow-staging.py -v` uses the same dependencies and runs directly from the extracted archive.

| Case | Expected invariant and pinned test |
| --- | --- |
| HS10, resource pressure and simultaneous claimants | Insufficient headroom defers only the affected work. Competing claims respect shared limits and leave a subsequent opportunity after release. Run `python -B scripts/test-hs10-linux.py -v`. Native cgroup tests need an isolated delegated Linux subtree. |
| HS12, completed response before authority read failure | Resume the same authorized checkpoint and original conversation without duplicating a turn, granting new scope or resetting budgets. Run `python -B scripts/test-hs5.py -v HS5Tests.test_temporary_github_read_resumes_after_completed_intake_turn`. |
| HS12, evidence across plan changes | An independent review binds the exact plan and required capabilities. Requirements survive corrections and return when an amendment restores the command that required them. Run `python -B scripts/test-hs5.py -v HS5Tests.test_capability_obligation_survives_two_independent_corrections` and `python -B scripts/test-hs12-upgrade.py -v`. |
| HS12, interrupted replacement or mixed programs | Verify original evidence with its own protocol and require a coherent runtime before replacement. Unknown bytes fail closed and partial replacement preserves authority. Run `python -B scripts/test-hs12-installation.py -v` and `python -B scripts/test-hs12-upgrade.py -v`. |

### Run the history-dependent suites

Start in the existing Holy checkout with its ancestor history available and `release` set to the extracted directory from the recovery guide. The temporary Git wrapper routes only archive requests from that directory to the existing repository. Git commands in the tests' disposable repositories keep their normal behavior.

```sh
(
  set -eu
  export HOLY_TEST_GIT=$(command -v git)
  export HOLY_TEST_REPO=$(git rev-parse --show-toplevel)
  export HOLY_TEST_RELEASE=$(cd "$release" && pwd -P)
  git cat-file -e 'b648bf4027f182bc8b1976f261a4439875ca55db^{commit}'
  git cat-file -e '6dab827f083a2e62ed73492c6e261f61ee277ff1^{commit}'
  shim=$(mktemp -d)
  trap 'rm -rf -- "$shim"' EXIT
  cat > "$shim/git" <<'SH'
#!/bin/sh
if [ "$1" = archive ] && [ "$(pwd -P)" = "$HOLY_TEST_RELEASE" ]; then
    exec "$HOLY_TEST_GIT" -C "$HOLY_TEST_REPO" "$@"
fi
exec "$HOLY_TEST_GIT" "$@"
SH
  chmod 0700 "$shim/git"
  export PATH="$shim:$PATH"
  cd "$HOLY_TEST_RELEASE"
  python -B scripts/test-hs12-installation.py -v
  python -B scripts/test-hs12-upgrade.py -v
)
```

The current [rollback exercise](legacy-recovery.md#disposable-verification) proves controller retrieval and read-only inspection using a synthetic checkpoint. The original cases remain useful for qualifying future runtime and workflow changes.
