# Contributing to Holy

Start with the problem, the supported environment and a small reproduction. Read [architecture](docs/architecture.md) and [the workflow](docs/workflow.md) before changing an execution boundary. For security concerns use [private disclosure](SECURITY.md#report-privately).

## Local checks

Use Python 3.13, Git, Make and the [controller environment](docs/installation.md#1-prepare-the-controller). The playbooks support Ansible Core 2.20.x. Install the public dependencies before running the offline checks.

```sh
. .venv/bin/activate
make deps
python -m pip install ansible-lint yamllint
make check lint
```

On Linux with Git, rsync 3 and Restic installed, run `make test`. To run individual checks use `python -IB scripts/test-backup-capture.py -v` for the local Restic restore and `python -IB scripts/test-legacy-recovery.py -v` for read-only inspection using a disposable legacy controller fixture. The second test also runs on macOS and requires the pinned commit in local Git history. Use `git fetch --unshallow` when working from a shallow clone. The archived [HS10 and HS12 regression cases](docs/workflow.md#regression-cases-carried-forward) remain available for the legacy release.

`make check` parses only the public inventory and performs Ansible syntax checks. Never run provisioning or deployment as a substitute for tests.

## Before opening a PR

- Include the problem, changed behavior, relevant tests, limitations and any compatibility or rollback considerations.
- Keep secrets, live deployment settings, operator evidence and real transcripts outside Git. Use synthetic fixtures. Install the optional `pre-commit` hook with `pre-commit install` if available.
- Inspect tracked and new files locally. With [Gitleaks](https://github.com/gitleaks/gitleaks) v8, run `gitleaks git --redact=100 --log-opts="--all --full-history" .` and `gitleaks dir --redact=100 .` on a clean publication tree. Include untracked source in the review. Investigate every alert privately.
- Preserve the approval, source identity, role separation, qualification and owner-merge guarantees. Document any necessary administrative action. Exclude real logs, sensitive diffs and deployment output from the PR.

## Licensing

The [MIT License](LICENSE) covers original Holy software and documentation, including the reference workflow. Submit only material you have the right to contribute under those terms. Identify any third-party material, its source and its license, and preserve required notices.

Holy installs or invokes third-party software separately, including Ansible and its collections, Codex, Git, Rust and Restic. Their licenses and service terms continue to apply. Keep upstream notices with any components you redistribute. Never include a developer environment, downloaded binary archive, dependency cache, provider data or a target repository in a source release.
