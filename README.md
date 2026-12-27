# Holy

Holy provides Ansible host management, encrypted engineering storage, backup and recovery, and a version-controlled engineering workflow. The reference host is Ubuntu 24.04 x86-64 on Hetzner Cloud.

Holy is preparing to use T3 Code for agent execution, persistent workflows and remote access. The current release provides the infrastructure and engineering assets. T3 Code installation and integration are planned in the [migration roadmap](https://github.com/joris97jansen/holy-project/issues/38). For an existing dispatcher deployment, use the [pinned recovery procedure](docs/legacy-recovery.md).

## Start with offline checks

Use Git, Make and Python 3.13. Install the public dependencies once, then run the checks without deployment settings or credentials.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
make deps
python -m pip install ansible-lint yamllint
make check lint
```

On Linux with rsync 3 and Restic installed, run `make test` for a disposable backup restore and legacy controller recovery. The recovery test needs the pinned commit in local Git history. See [Contributing](CONTRIBUTING.md) for individual commands.

## Install and operate

Follow the [installation guide](docs/installation.md) for a new host. The five infrastructure targets require an explicit private inventory and separate operator authorization. See [configuration](docs/configuration.md), [operations](docs/operations.md), and [backup and recovery](docs/recovery.md). Infrastructure and hosted storage may incur costs.

[Architecture](docs/architecture.md) describes the repository layout. [Engineering workflow](docs/workflow.md) explains the retained practices, roles and skills.

Read [Security](SECURITY.md) before granting access. Holy's original software and documentation are available under the [MIT License](LICENSE). See [third-party terms](CONTRIBUTING.md#licensing).
