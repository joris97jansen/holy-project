# Engineering workflow

The Borrowser engineering assets remain under [`workflow/`](../workflow/). Start with [ENGINEERING.md](../workflow/ENGINEERING.md) for ownership boundaries and [WORKFLOW_V2.md](../workflow/WORKFLOW_V2.md) for the phase and evidence requirements. The [Borrowser project profile](../profiles/borrowser.toml) selects the roles, models and qualification settings. The [role prompts](../workflow/config.toml), [specialist definitions](../workflow/agents/) and [skills and references](../workflow/skills/) preserve the engineering instructions. Dispatcher-specific wording in those assets refers to the previous runtime.

The principles carry forward into later packaging and integration work. An independent reviewer approves scope before implementation, checks the exact candidate and qualification evidence, and requires fresh evidence for changes to source or integration. The repository owner decides whether to merge. Deterministic tests and exact command outcomes support review. Mandatory coverage and unresolved uncertainty block approval.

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
