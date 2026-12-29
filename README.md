# Holy

Holy is a configuration, engineering and deployment layer around T3 Code for
remote software engineering on Hetzner. Borrowser is the reference project.
Ansible currently provisions and secures Ubuntu 24.04 x86-64 hosts, configures
encrypted engineering storage, installs pinned Codex and development tooling,
and sets up encrypted backups. This repository also holds the engineering
methodology, role prompts, skills and project configuration.

[Holy v1](https://github.com/joris97jansen/holy-project/milestone/2) will add
[native T3 installation and Mac/mobile access](https://github.com/joris97jansen/holy-project/issues/54),
[a version-controlled T3 engineering workflow](https://github.com/joris97jansen/holy-project/issues/55)
and [acceptance on a real Borrowser issue](https://github.com/joris97jansen/holy-project/issues/56).
The current assets can be generated and inspected offline. T3 installation and
autonomous execution are planned.

## Preview configuration offline

Use Git and Python 3.13. Install the public Python dependencies once, then
preview the synthetic deployment without connecting to a provider or host.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-config.txt
python -B scripts/holy-config.py preview \
  --project profiles/borrowser.toml \
  --deployment inventory/hetzner.example.toml \
  --credentials inventory/credentials.example.toml
```

Substitute `inventory/existing-linux.example.toml` to preview an existing Linux
host. Use the [configuration guide](docs/configuration.md) to prepare private
files and the [workflow guide](docs/workflow.md) to inspect the engineering package.

## Install, operate and recover

Follow the [installation guide](docs/installation.md) for a new infrastructure
host. It covers the separate `make provision`, `make configure`, `make storage`,
`make development` and `make backup` operations and their approvals.
Use [host operations](docs/operations.md) for routine maintenance and reboot
and [backup and recovery](docs/recovery.md) for restore, controller replacement
and existing dispatcher deployments.

See [Contributing](CONTRIBUTING.md) for offline checks and [Security](SECURITY.md)
for access and disclosure practices. Holy uses the [MIT License](LICENSE).
