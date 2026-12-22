# Holy

**Approve an issue, disconnect your laptop and come back to a reviewed pull request.**

Holy runs a pair of persistent Codex conversations on a Linux server. One implements the issue. The other reviews the plan, source and test evidence independently. A dispatcher enforces the approved scope, runs checks and manages the draft on GitHub. You decide whether to merge.

Use Holy when the work takes longer than a terminal session, or when moving plans, review comments and test logs between agents has become a job in itself. Work and evidence stay on the server across controller disconnects.

## How it works

```mermaid
flowchart TD
    accTitle: Holy issue and pull request lifecycle
    accDescr: The owner approves work over SSH. Two separate conversations exchange evidence through the dispatcher. GitHub runs CI. Only the owner merges.
    Owner["Owner · Holy CLI"] -->|SSH approval| Dispatcher["Dispatcher · protected ledger"]
    Dispatcher <-->|Plan and changes| Writer["Implementation conversation"]
    Dispatcher <-->|Evidence and verdicts| Reviewer["Independent reviewer"]
    Dispatcher <-->|Exact candidate and results| Tests["Offline qualification"]
    Dispatcher -->|Draft PR| GitHub["GitHub Actions"]
    GitHub -->|Hosted results| Dispatcher
    Dispatcher -->|Approved PR| Ready["Ready for review"]
    Ready -->|Owner merges on GitHub| Closed["Verified closeout"]
```

Two issues can progress concurrently in isolated worktrees. Only one local qualification runs at a time. A failed review can trigger bounded corrections. A changed integration requires fresh evidence before readiness returns.

## Get started

The reference installation uses a Mac controller, Hetzner Cloud, Ubuntu 24.04 x86-64, encrypted storage, Restic on S3, a ChatGPT subscription and a public GitHub repository. The included [Borrowser workflow](docs/workflow.md) targets Rust. Adopting another project requires matching engineering instructions, local dependencies and a compatible Actions workflow.

Clone the repository and open its root directory. With Python 3.13, Git and Make installed, these checks run without connecting to a deployment.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
make deps
make check
./holy --help
```

Follow [installation](docs/installation.md) for a new server, or [controller recovery](docs/recovery.md) to reconnect to an existing one. Infrastructure and hosted services may incur costs. Holy requires included Codex usage with automatic credit reload disabled.

Choose and validate the implementation and reviewer roles in [Codex model settings](docs/configuration.md#codex-models-and-speed).

## A day with Holy

For example, open issue #123 describing a parser fix and its acceptance tests. Apply `holy-server-ready` on GitHub. On a commissioned controller, check the installed configuration before authorizing work.

```sh
./holy status
./holy config diff
./holy approve 123
./holy inspect 123
```

Confirm the displayed issue and grant once. If admissions are paused, check the reason before using `./holy resume`. The writer proposes a plan. After independent approval, Holy qualifies the changes, obtains implementation and architecture approval, opens a draft and checks hosted CI. A final independent review must pass before the PR leaves draft. Merge it yourself on GitHub. Holy verifies the result and releases the slot.

| Command | Use it to |
| --- | --- |
| `./holy queue` | See approved work and dispositions |
| `./holy logs 123` | Find review and qualification evidence |
| `./holy question 123` | Inspect a decision that needs the owner |
| `./holy pause` | Pause admissions without stopping the services |

## Documentation

[Installation](docs/installation.md) · [Configuration and CI](docs/configuration.md) · [Architecture](docs/architecture.md) · [CLI](docs/cli.md) · [Engineering workflow](docs/workflow.md) · [Operations](docs/operations.md) · [Backup and recovery](docs/recovery.md)

Read [Security](SECURITY.md) before granting access and [Contributing](CONTRIBUTING.md) before sharing changes.

## License

Holy's original software and documentation are available under the [MIT License](LICENSE). [Third-party terms](CONTRIBUTING.md#licensing) apply separately.
