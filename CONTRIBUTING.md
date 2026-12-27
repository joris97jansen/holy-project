# Contributing to Holy

Start with the problem, the supported environment and a small reproduction. Read [architecture](docs/architecture.md) and [the workflow](docs/workflow.md) before changing an execution boundary. For security concerns use [private disclosure](SECURITY.md#report-privately).

## Local checks

Use Python 3.13, Git, Make and the [controller environment](docs/installation.md#1-prepare-the-controller). The playbooks support Ansible Core 2.20.x. The reference controller uses 2.20.12.

```sh
. .venv/bin/activate
python -m pip install 'ansible-core==2.20.12' ansible-lint yamllint
make check
make lint
python -B scripts/test-hs5.py -v
```

The dispatcher suite uses disposable Git fixtures, synthetic approvals and simulated external responses. It needs no GitHub credentials or Codex account. For backup changes also run `python3 -B scripts/test-backup-capture.py -v` on Linux with Git, rsync 3 and Restic. It performs a local restore using test data. Report native-only checks separately.

For retained-runtime changes run `python -B scripts/test-retained-workflow-staging.py -v`, `python -B scripts/test-hs12-installation.py -v` and `python -B scripts/test-hs12-upgrade.py -v`. The latter two use the archived HS9 commit from local Git history, disposable program sets and synthetic protected state. Test an actual supported Linux service installation separately before a production upgrade.

Run `python3 -B scripts/test-hs10-linux.py -v` for deterministic policy and multiprocess admission checks. To include native cgroup v2 validation, pass `--native-root PATH` for an existing isolated, delegated Linux cgroup subtree with the memory controller enabled for its children. The native test creates private nested cgroups and induces memory exhaustion only in a disposable child. Use the supported Ubuntu systemd environment when qualifying service integration and report container kernel results separately. The tests need no network, production service, or external credentials.

Use `./holy config validate` with a private copy of [the target example](inventory/target.example.json) beside your inventory. This is offline validation. Never run provisioning, deployment or workload commands as a substitute for tests.

## Before opening a PR

- Include the problem, changed behavior, relevant tests, limitations and any compatibility or rollback considerations.
- Keep secrets, live deployment settings, operator evidence and real transcripts outside Git. Use synthetic fixtures. Install the optional `pre-commit` hook with `pre-commit install` if available.
- Inspect tracked and new files locally. With [Gitleaks](https://github.com/gitleaks/gitleaks) v8, run `gitleaks git --redact=100 --log-opts="--all --full-history" .` and `gitleaks dir --redact=100 .` on a clean publication tree. Include untracked source in the review. Investigate every alert privately.
- Preserve the approval, source identity, role separation, qualification and owner-merge guarantees. Document any necessary administrative action. Exclude real logs, sensitive diffs and deployment output from the PR.

## Licensing

The [MIT License](LICENSE) covers original Holy software and documentation, including the reference workflow. Submit only material you have the right to contribute under those terms. Identify any third-party material, its source and its license, and preserve required notices.

Holy installs or invokes third-party software separately, including Ansible and its collections, Codex, Git, Rust and Restic. Their licenses and service terms continue to apply. Keep upstream notices with any components you redistribute. Never include a developer environment, downloaded binary archive, dependency cache, provider data or a target repository in a source release.
