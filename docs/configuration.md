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

## Identify your target

Use the GitHub API or repository settings to obtain these values. The IDs are integers. Verify them before granting publication authority.

| Field | How to select it |
| --- | --- |
| `repository`, `repository_id`, `base_branch` | Exact `full_name`, `id` and `default_branch` from `GET /repos/OWNER/REPO`. Use a simple branch name such as `main`. |
| `merge_owner` | GitHub login of the human who will merge the PRs. |
| `workflow`, `workflow_id` | YAML filename under `.github/workflows/` and numeric workflow ID from `GET /repos/OWNER/REPO/actions/workflows`. Use the workflow ID, never a run ID. |
| `required_check`, `actions_app` | Exact check name and `app.id` from check runs on a known PR head. Require that check from that app in the base branch ruleset. |
| `qualification` | `actions` for the contract below. `borrowser` retains the reference project's complete job, step, provenance, streaming, instrumentation and artifact checks. |

An optional private `daybreak_blue` object accepts one positive `issue` number and an exact `model` identifier. Omit it unless the account and model advertise the access program. It grants no policy exception. Other issues use the two roles in [config.toml](../workflow/config.toml). Use only available subscription models and supported reasoning efforts. Standard service is required.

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
