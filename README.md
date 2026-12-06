# holy-project

An Ansible-managed foundation for a small, reproducible remote engineering host. The first target is Borrowser. The intended names are `holy-project`, `holy-server` and `holy-firewall`. `holy-orchestrator` is reserved for later work.

## Current release boundary

RD1 provides **offline repository validation**. `local.yml`, `cloud.yml`, `server.yml` and `bootstrap.sh` refuse deployment. The old web-hosting tasks are retired from the current tree. Existing servers, firewalls, workloads and credentials are outside the repository migration.

RD9a defines the [foundational cryptographic policy](docs/security-policy.md) for private administrative SSH, storage, key custody and recovery. The [SSH qualification runbook](docs/runbooks/ssh-qualification.md) describes the separate disposable Ubuntu lane and the native Apple client prerequisite. Live enforcement and recovery remain downstream acceptance gates.

### 1. Prepare a validation environment

On a native arm64 Mac, start with Git and an available Python 3.12 or newer for the tooling helper. Use a short private directory outside the checkout and your home directory. The helper installs the exact locked controller separately from the bootstrap Python.

```bash
BOOTSTRAP_PYTHON=/absolute/path/to/python3
RD1_ENV=$(mktemp -d /private/tmp/holy-rd1.XXXXXXXX)
export RD1_ENV
"$BOOTSTRAP_PYTHON" -I scripts/rd1_tools.py acquire --root "$RD1_ENV"
"$BOOTSTRAP_PYTHON" -I scripts/rd1_tools.py install --root "$RD1_ENV"
```

Acquisition downloads public, integrity-pinned artifacts. Installation uses the verified local bundle. The [offline validation runbook](docs/runbooks/offline-validation.md) covers a transferred bundle, platform qualification, dependency refresh and recovery from an incomplete setup.

### 2. Validate a local candidate

```bash
"$RD1_ENV/venv/bin/python" -I scripts/validate.py suite --root "$RD1_ENV" --candidate
"$RD1_ENV/venv/bin/python" -I scripts/check_secrets.py --index
```

The suite checks the staged tree, unstaged work and nonignored untracked candidates. The second command checks the complete effective Git index, as the pre-commit hook does. The suite requires isolated execution and reports an unavailable platform lane as incomplete. Native Linux x86-64 uses the GitHub-hosted Ubuntu qualification definition with an isolated, credential-free filesystem and network namespace.

### Copy a candidate diff on macOS

From the repository root, run `make cuc-diff` to copy a zero-context diff of unstaged tracked changes and nonignored untracked files. Staged-only changes are excluded. The command requires Bash, `pbcopy`, and the repository's supported `python3`. It uses the checkout’s usual index and repository configuration, outside inherited Git overrides and global config files. Repository Git filters cause refusal because they can change bytes after scanning. The RD1 candidate secret check must pass before copying. The scanner recognizes specific secret formats. Review the diff before sharing it.

### 3. Review boundaries before publication

Read the [migration record](docs/rd1-migration.md) and [runbook index](docs/runbooks/README.md). Review a source-bound candidate manifest, full diff and actual check results. Hosted qualification is a separate step on the published candidate. Publication, live provisioning, credential migration and AWS execution each require their own authorization.

## Proposed first host

`holy-server` starts with **Hetzner CX33**, native x86-64 Ubuntu 24.04 LTS in Nuremberg if available, four shared vCPUs, 8 GB RAM, 80 GB system disk and one 100 GB encrypted engineering volume. Start with one active implementation agent, sequential review when needed and at most one heavy workload. Actual allocation, prices and workload suitability are later acceptance evidence. The working estimate is €21.20 per month before VAT, or €25.65 including Dutch VAT, using indicative volume and backup rates.

The accepted design keeps hybrid post-quantum administrative SSH on private connectivity, strict host identity verification, operator-unlocked LUKS2 storage, independent encrypted backups and separate authority for work, review, administration and AWS. A reboot leaves the engineering volume locked until the operator unlocks it. AWS qualification retains Borrowser's existing AG4 controller. These are downstream requirements. [Migration and capacity gates](docs/rd1-migration.md)
