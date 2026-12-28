# Architecture

Holy uses a trusted controller with Ansible and a separately administered Ubuntu server. The controller resolves a project profile and private deployment and credential references and uses pinned SSH host keys with separate administrator and engineering identities. Hetzner is the reference provider. The encrypted volume houses the unprivileged engineering account and the private backup staging area.

| Path | Responsibility |
| --- | --- |
| `config/` and `profiles/` | Versioned schema, release defaults and explicit project policy. |
| `inventory/` | Synthetic deployment and credential-reference examples. Actual settings stay outside Git. |
| `playbooks/` and `tasks/` | Provisioning and host checks, SSH and firewall hardening, verified storage, manual development tools, and scheduled backup. |
| `playbooks/templates/` and `playbooks/files/` | Managed system configuration, guarded shell, backup unit and timer, capture filter and example S3 policy. |
| `scripts/` | Configuration validation and projections, backup capture and Git coverage, sandbox probes and local tests. |
| `workflow/` | Engineering principles, role and model configuration, skills, references and specialist definitions. |

## Infrastructure and recovery

The storage guard checks the expected disk, encrypted mapping and mounted filesystem before the engineering shell or backup uses it. The engineering login has no sudo grant. The development playbook supplies standalone Codex, Rust tooling and the managed manual engineering policy. Its sandbox probe checks workspace writes and denies access to synthetic credentials, Git metadata writes and network connections.

The backup service verifies credential files on the encrypted volume, briefly freezes the engineering user slice, stages allowed files and verifies Git worktree coverage. After thaw it validates staged SQLite databases and uploads via Restic. It records the capture time and confirmed snapshot ID. Recovery checks the actual snapshot, including worktrees and local session state. See [backup and recovery](recovery.md).

## Transition

The legacy dispatcher combined a controller CLI, worker services, custom Codex transport, admission and scheduling, workflow state and GitHub publication. That deployment is maintained through its [pinned source and recovery procedure](legacy-recovery.md). The current development and backup playbooks refuse to replace the policy or capture tooling if they detect a retained legacy installation or state.

The [T3 Code roadmap](https://github.com/joris97jansen/holy-project/issues/38) assigns workflow execution, persistent state and client connectivity to T3 Code. Holy will supply host installation and recovery plus the versioned engineering policies used by that workflow.
