# Contributing to Holy

Start with the problem, supported environment and a small reproduction. Read
[AGENTS.md](AGENTS.md), the [workflow](docs/workflow.md) and any affected
operational instructions. For security concerns use
[private disclosure](SECURITY.md#report-privately).

## Local checks

Use Python 3.13, Git, Make and the
[controller environment](docs/installation.md#1-prepare-the-controller).
Install the public dependencies before running the offline checks.

```sh
. .venv/bin/activate
make deps
python -m pip install ansible-lint yamllint
make check lint
make test
```

`make check` parses the public inventory and checks Ansible syntax.
`make config-test` tests configuration, local Ansible checks and engineering
package generation. The full suite uses rsync 3 and Restic for an isolated
capture and restore. Use offline checks for repository changes. Provisioning
and deployment require separate authorization.

## Before opening a PR

- Include the problem, changed behavior, relevant tests, limitations and any
  compatibility or rollback considerations.
- Keep secrets, live deployment settings, operator evidence and real transcripts
  outside Git. Use synthetic fixtures. Install the optional hook with
  `pre-commit install`.
- Inspect tracked and new files locally. With Gitleaks v8, run
  `gitleaks git --redact=100 --log-opts="--all --full-history" .` and
  `gitleaks dir --redact=100 .` on a clean publication tree. Include untracked
  source in the review and investigate alerts privately. [Gitleaks](https://github.com/gitleaks/gitleaks)

## Licensing

The [MIT License](LICENSE) covers original Holy software and documentation.
Submit material you have the right to contribute under those terms. Identify
third-party material, its source and license, and preserve required notices.

Third-party software installed or invoked by Holy, including Ansible and its
collections, Codex, Git, Rust and Restic, follows its own licenses and service terms.
