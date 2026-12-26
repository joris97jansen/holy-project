# Configuration and GitHub Actions

Holy serves **one public GitHub repository per installation**. Use a separate deployment and ledger for another project. Never point a server with history at another repository.

## What goes where

| Location | Contents |
| --- | --- |
| [inventory/example.yml](../inventory/example.yml) | Public shape of infrastructure variables. Copy privately and fill in the cloud resource IDs, public keys, storage UUIDs and SSH arguments. |
| [inventory/target.example.json](../inventory/target.example.json) | Public schema example. Replace every sample identifier in the private copy. |
| [workflow/](../workflow/) | Reviewable project instructions, skill references, specialist definitions, models, correction budgets and prompts. Adapt these to your project before approval. |
| `~/.config/holy-server/` | Private SSH config, known hosts, inventory and target. Use mode 0700 on the directory and 0600 on private files. |
| Server | Protected settings, tokens, sessions, evidence, worktrees and grants. See [Security](../SECURITY.md). |

The CLI uses `INVENTORY` or `~/.config/holy-server/inventory.yml`. Make requires an exported `INVENTORY`. Both read `target.json` beside that file. SSH always uses `~/.config/holy-server/ssh_config`. Keep real deployment data and credentials out of the checkout, including encrypted copies.

### Host resource policy

`holy_hs5_available_mib` defaults to 3072 and remains the minimum host `MemAvailable` for starting an intensive operation. Separately, the service and its ancestors must have hard headroom for the operation. The shared slice and each service default to a 2304 MiB throttling target and a 2816 MiB hard limit. Linux `memory.high` is an operating target and pressure signal. `memory.max` is the hard constraint.

An unprofiled intensive operation runs without another intensive claim in the shared budget. Its estimate uses the smallest applicable soft target and hard headroom, with a 640 MiB minimum for source handling and process overhead. An operator can supply measured peak growth in the optional `holy_hs5_workload_memory_mib` map for `agent`, `qualification`, and `git`. Use whole MiB and include workspace preparation and source checks in the measurement. Profiles allow overlap if combined claims fit. They remain subject to the host floor, hard limits, and qualification serialization. A workload that is structurally too large remains visibly deferred until the workload or the reviewed settings change.

Bounded publication reserves 640 MiB in addition to the 64 MiB coordination allowance. The estimate budgets two concurrently active subprocesses at the 256 MiB per-process Linux address-space ceiling and two 64 MiB buffers for coordinator-side evidence handling. Bounded Git list output is limited to 2 MiB. Blob size is checked against 4 MiB before reading into the coordinator, allowing for base64 expansion and JSON serialization. GitHub responses are capped at 8 MiB each. Responses over 2 MiB or with more than 65,536 JSON structural separators require a bounded claim before decoding. An operation above the bounded Git envelope needs a separate intensive claim.

The limits enforced on output, individual processes and object sizes are independent of the reservation estimate. The local Ubuntu ARM64 cgroup fixture exercises reconstruction, diff enumeration, blob inspection and encoding, simulated upload and responses, hosted discussion, protected receipt verification, and oversized-blob escalation. Its cgroup peak includes the Python coordinator and Git subprocesses. Target repository shapes, transport behavior, and the production systemd service require separate qualification before treating 640 MiB as an empirically validated aggregate envelope.

## Identify your target

Use the GitHub API or repository settings to obtain these values. The IDs are integers. Verify them before granting publication authority.

| Field | How to select it |
| --- | --- |
| `repository`, `repository_id`, `base_branch` | Exact `full_name`, `id` and `default_branch` from `GET /repos/OWNER/REPO`. Use a simple branch name such as `main`. |
| `merge_owner` | GitHub login of the human who will merge the PRs. |
| `workflow`, `workflow_id` | YAML filename under `.github/workflows/` and numeric workflow ID from `GET /repos/OWNER/REPO/actions/workflows`. Use the workflow ID, never a run ID. |
| `required_check`, `actions_app` | Exact check name and `app.id` from check runs on a known PR head. Require that check from that app in the base branch ruleset. |
| `qualification` | `actions` for the contract below. `borrowser` retains the reference project's complete job, step, provenance, streaming, instrumentation and artifact checks. |

An optional private `daybreak_blue` object accepts one positive `issue` number and an exact `model` identifier. For that issue, the private entry selects the model for both roles while preserving their efforts and Standard speed. Omit it unless the account and model advertise the access program.

## Codex models and speed

Edit `[implementation]` and `[reviewer]` in [workflow/config.toml](../workflow/config.toml). Each role takes an exact Codex model ID and its own `effort`. The shipped settings are `gpt-6.2-sol` with `high` for implementation and `xhigh` for independent review. Choose models and efforts available on your ChatGPT account. Holy accepts `none`, `minimal`, `low`, `medium`, `high` and `xhigh` when the selected model advertises them. Keep `service_tier = "default"` for Standard processing. Holy disables Fast and Ultrafast for managed work.

Specialists inherit the coordinating role's model, reasoning effort and speed. Holy validates every TOML definition under `workflow/agents/`, including nested files, and requires unique names and read-only specialist definitions. Keep `model`, `model_reasoning_effort` and `service_tier` out of those files. Holy hides model and effort overrides from the spawn tool and disables spawn speed overrides. Codex 0.175.0 still accepts model and effort fields at the native handler if supplied outside the advertised schema, so the dispatcher also rejects reported specialist mismatches. The separate implementation and reviewer conversations use the approved configuration revision on every managed turn, including resumption.

Use `./holy config validate` to see the local role settings and source digest offline. With a local ChatGPT login, add `--check-models` to check allowance, zero spendable credits and every configured model, effort and access program, including the private issue override if present. This opens no turn. Use a CLI version compatible with the deployment. For the deployment, use `./holy config show` and `./holy config diff`, then `./holy health` at the stopped, idle checkpoint to run the same checks against the server account. `./holy approve ISSUE` shows the settings for that issue before asking for confirmation. Confirm disabled automatic credit reload separately.

To select another model for a workflow definition, review and activate a revision with that role's settings. For an exceptional workload you can explicitly select `gpt-6.3-astra` in the same TOML, if available. At an idle checkpoint, activate that reviewed revision and authorize only the intended workload. After it finishes, roll back to the previously activated compatible revision. Model-only edits use the existing `config apply` and `config rollback` commands. Follow the [idle activation and rollback procedure](operations.md#change-the-installation).

## Actions contract

Use an existing qualification workflow that runs on PR creation, synchronization and reopening. The required job must run on draft PRs. Every job in the `actions` profile must succeed. Holy verifies all required checks, the Actions run, candidate head, test merge tree and ordered parents. Give the required job a unique name. Emit its checkout identity exactly once and upload a nonempty artifact tied to the integration and run attempt. Preserve the logs for independent review.

For example, the following illustrates the contract for a Rust repository. Keep the project's actual mandatory checks. Review and pin third-party actions according to your supply-chain policy. Use [pull_request](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#pull_request) with the default test merge checkout.

```yaml
name: CI
on:
  pull_request:
    types: [opened, synchronize, reopened]
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  qualify:
    name: Qualification
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 2
          persist-credentials: false
      - name: Record integration
        if: github.event_name == 'pull_request'
        run: |
          echo "integration_commit=$(git rev-parse HEAD) integration_tree=$(git rev-parse HEAD^{tree}) parents=$(git show -s --format=%P HEAD)" | tee integration.txt
      - uses: actions/upload-artifact@v4
        if: github.event_name == 'pull_request'
        with:
          name: holy-integration-${{ github.sha }}-${{ github.run_attempt }}
          path: integration.txt
          if-no-files-found: error
      - run: cargo fmt --all -- --check
      - run: cargo clippy --all-targets --locked -- -D warnings
      - run: cargo test --locked
```

Keep the entire workflow under independent repository protection. Never give PR code deployment secrets. An integration refresh can close and reopen the same draft. The reviewer must inspect the new evidence before readiness returns.

## Bind and compare

`./holy config validate` computes a source digest from the definitions, canonical target JSON and dispatcher programs. `./holy config diff` compares hashes and workflow TOML against the server. An installed revision additionally covers runtime and machine settings. Compare like with like. Never use an installed revision as the argument to `config apply`.

Changes to the target, dispatcher or machine settings require an idle Ansible installation. Definition-only changes use the existing staged apply. See [safe activation](operations.md#change-the-installation).
