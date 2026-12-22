# Architecture

The controller is an SSH client with an Ansible checkout. Neither role runs on the controller. Once admitted, work continues when the laptop sleeps.

| Boundary | Responsibilities | Durable state |
| --- | --- | --- |
| Controller | Owner commands, deployment and comparison | Private inventory, target settings, host trust, SSH access and the reviewed source |
| Server | Supervise workers, enforce budgets and grants, serialize qualification | Root-owned settings, revision store and generation checkpoint |
| Encrypted volume | Git worktrees, Codex state, evidence and approvals | Engineering home and protected ledger under `/srv/engineering` |
| GitHub | Issues, rules, PRs and hosted qualification | Source, integration evidence and the owner's merge |
| Backup destination | Encrypted snapshots independent of the host | Filtered engineering home and protected operations records |

## One issue, two conversations

[The dispatcher](../scripts/holy-hs5.py) checks requirements, grants and dependency ancestry. Its workers use an execution lock and a separate qualification lock. Each issue has a pinned source base and branch. Overlapping paths inform both plans. They can still proceed together. If the base advances, Holy evaluates the integration before trusting any earlier result.

[The runtime](../scripts/hs5_runtime.py) speaks to the official Codex app-server over private stdio. The writer gets development permissions only during implementation. Planning, independent review, architecture and specialist work use read-only source views. The dispatcher supplies artifacts and command logs to the other role. It preserves separate thread identities and verifies native history before recovering an interrupted response.

## Proving what ran

The coordinator captures Git trees, modes, patches and command outcomes. It reconstructs the tree for offline qualification without the writer's Git metadata or build products. Source is read-only. Only designated build output is writable. An approved baseline comparison runs against the original base when required.

The worker services mount a separately hashed Codex policy read-only. Only dispatcher checks select `holy-checks`, which inherits the qualification filesystem rules. The pinned Linux sandbox uses a private network namespace per command and a required managed proxy with an empty domain allowlist, upstream forwarding disabled and SOCKS disabled. Tests can use loopback within that namespace. The writer and read-only review profiles keep networking disabled.

Each worker maps its protected scratch directory to `/hq` in its service mount namespace. Cargo builds keep their ordinary build temporary directory. The native Cargo runner gives test processes a private `/hq/runtime`, which the dispatcher verifies inside the checks sandbox before running any approved command. The worker recreates the directory between runs. Its checks-only rule also suppresses Codex's synthetic `.git` marker in that disposable directory. Git metadata protections on source and other roots stay in force.

[Publication](../scripts/hs5_publication.py) binds an authorized commit to the issue branch and draft. A restart can reconcile a completed write against that exact target. Updates fast-forward the branch. Hosted results must match the candidate head, workflow, check suite and integration. A regenerated synthetic merge is equivalent only with identical ordered parents and Git tree. The record keeps the actual tested commit.

The host-local generation checkpoint detects stale ledger restores. It does not replace the encrypted backup. Keep the [controller and server recovery procedures](recovery.md) separate.
