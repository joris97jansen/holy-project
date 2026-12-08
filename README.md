# holy-project

This is the Ansible repository for `holy-server`, an affordable Hetzner Cloud
host intended to run Codex continuously to develop The Borrowser and, eventually,
Continuum.

## Repository layout

| Path | Purpose |
| --- | --- |
| `cloud.yml`, `local.yml`, `server.yml` | Refuse calls to the retired cloud, workstation and server playbooks. |
| `bootstrap.sh` | Refuses calls to the retired bootstrap script. |
| `tasks/update_packages.yml` | Reusable Ubuntu apt maintenance tasks for a future playbook. |
| `.ssh/`, `vars/` | Historical Ansible Vault files preserved for a separately approved migration. |
| `Makefile` | Local syntax checks and the macOS clipboard command for reviewing changes. |
| `.gitignore` | Common local credential, authentication and development paths to exclude from Git. |
| `.pre-commit-config.yaml`, `scripts/` | Optional pre-commit hook that checks for Vault headers on protected files. |

## Local workflow

Work from the repository root with Git, Make, Bash and `ansible-core` on your
`PATH`. The clipboard command uses `pbcopy` on macOS. To enable the optional
Vault header check, install `pre-commit` and run `pre-commit install`.

Run `make check` to check Git whitespace, shell syntax and Ansible playbook
syntax locally. Then review `git status --short` and `git diff HEAD`, and open
any untracked files. On macOS, `make cuc-diff` copies unstaged changes and
untracked files that Git reports after applying its ignore rules. Inspect the
copied diff before sharing it. A diff can still contain secrets in tracked files
or at paths the ignore rules miss.

Store real credentials, local authentication state and encryption recovery
material outside the repository checkout. The Vault hook checks only the file
header. Verify encryption validity and recoverability separately.

## Deployment status

Deployment is pending. Until the replacement playbooks and inventory are
available, use the local workflow above and leave the historical Vault files
in place. The package maintenance tasks are currently unused.

The intended workflow is to review the inventory and the Ansible changes,
verify the target host and private access, and run the approved playbook from
an operator workstation. Subsequent issues will establish the Hetzner x86-64
Ubuntu LTS host, Tailscale, OpenSSH with hybrid post-quantum key exchange,
LUKS2 engineering storage and automatic security updates. They will also add
non-root Codex sessions in tmux, the Borrowser development environment,
encrypted backup and recovery, and continuous execution of approved Borrowser
GitHub issues.
