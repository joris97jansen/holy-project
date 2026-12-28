# Holy

Holy provides Ansible host management, encrypted engineering storage, backup and recovery, and a version-controlled engineering workflow. The reference host is Ubuntu 24.04 x86-64 on Hetzner Cloud. T3 Code service and workflow integration are tracked in the [roadmap](https://github.com/joris97jansen/holy-project/issues/38). For an existing dispatcher deployment, use the [pinned recovery procedure](docs/legacy-recovery.md).

## Preview a project offline

Use Git and Python 3.13. Install the public Python dependencies once, then validate and preview both synthetic examples without Ansible, T3 or connected accounts. An offline environment can install the same requirements from a prepared wheelhouse.

```sh
git clone https://github.com/joris97jansen/holy-project.git
cd holy-project
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-config.txt

umask 077
cfg="$(mktemp -d)"
cp inventory/hetzner.example.toml "$cfg/hetzner.toml"
cp inventory/existing-linux.example.toml "$cfg/existing-linux.toml"
cp inventory/credentials.example.toml "$cfg/credentials.toml"

python -B scripts/holy-config.py validate \
  --project profiles/borrowser.toml --deployment "$cfg/hetzner.toml" --credentials "$cfg/credentials.toml"
python -B scripts/holy-config.py preview \
  --project profiles/borrowser.toml --deployment "$cfg/hetzner.toml" --credentials "$cfg/credentials.toml"
python -B scripts/holy-config.py validate \
  --project profiles/example-python.toml --deployment "$cfg/existing-linux.toml" --credentials "$cfg/credentials.toml"
python -B scripts/holy-config.py preview \
  --project profiles/example-python.toml --deployment "$cfg/existing-linux.toml" --credentials "$cfg/credentials.toml"

sed 's/^machine_class = "cx33"$/machine_class = "cx43"/' "$cfg/hetzner.toml" > "$cfg/larger.toml"
python -B scripts/holy-config.py diff \
  --project profiles/borrowser.toml --deployment "$cfg/larger.toml" --credentials "$cfg/credentials.toml" \
  --against-deployment "$cfg/hetzner.toml"
```

The samples use synthetic identities. The preview shows declared settings, masks private fields and does not resolve connected account or host state. The diff reports the requested `cx33` to `cx43` change. Existing Linux is preview-only until HS19. See [configuration and migration](docs/configuration.md).

## Run repository checks

Use `make config-test` for the configuration suite. For the full checks install the normal dependencies once, then run them offline.

```sh
make deps
python -m pip install ansible-lint yamllint
make check lint
make test
```

The full tests use rsync 3 and Restic for a disposable backup restore and Git history for legacy recovery. See [Contributing](CONTRIBUTING.md).

## Install and operate

Follow the [installation guide](docs/installation.md) for a new host. The five infrastructure targets require private configuration and separate operation authorization. See [architecture](docs/architecture.md), [operations](docs/operations.md), [backup and recovery](docs/recovery.md), and the [engineering workflow](docs/workflow.md).

Read [Security](SECURITY.md) before granting access. Holy's original software and documentation are available under the [MIT License](LICENSE). See [third-party terms](CONTRIBUTING.md#licensing).
