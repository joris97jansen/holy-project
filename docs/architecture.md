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

## Resource admission

The dispatcher verifies infrastructure before progressing work and evaluates memory when selecting an operation. Bounded metadata covers issue and PR polling, CI observation, and verified closeout. Bounded publication covers exact-source checks and upload of a candidate within the publication envelope. Fetches, integration reconstruction, qualification, hosted evidence preparation, and Codex session launch have separate intensive admission boundaries.

Both workers share a resource lock held for local counter reads and a protected claim update. Each claim identifies the boot, controller process start, and supervised cgroup. For the host and each finite ancestor of the incoming worker, fresh headroom must cover new demand and outstanding claims that share that scope. Host headroom is `MemAvailable`. Cgroup headroom is `memory.max - memory.current`. The two are checked separately. Nonmetadata operations also reserve 64 MiB for coordination for the life of the claim. Metadata takes a 64 MiB claim while the operation is in progress.

Headroom already reflects materialized usage. A live, dedicated worker cgroup can earn credit for the smaller of its anonymous-memory growth since admission and one supervised child's current anonymous RSS. The worker identity, members and charge must agree on both sides of the headroom sample, the coordinator's anonymous RSS must be unchanged, and the leaf must have a single active claim. Charge that cannot be attributed under those conditions receives zero credit. A child's memory release restores the corresponding outstanding demand until the claim ends. Shared ancestor growth and file cache never earn credit.

For example, at 1,600 MiB of shared headroom, two 1,000 MiB demands plus two 64 MiB coordination allowances need 2,128 MiB if neither has materialized. An attributable 600 MiB in the first worker leaves 1,528 MiB to cover, so both can fit if the other scopes also have room. If the second worker's own cgroup has less than 1,064 MiB free, the shared headroom cannot admit it. At 96 MiB of headroom, one metadata operation can start and a second waits.

The workers take the qualification lock without waiting before making a qualification claim. The resource coordination lock is released before taking the ledger lock or launching work. Nested source checks use the containing claim when its category covers their cost. External reads and writes, Git, inference, and qualification execute outside the resource coordination and ledger locks. A claim stays live while the process or its supervised cgroup can still be running work. A clean service restart can retire its own orphaned claim after verifying that it has no descendants. Another worker retires an orphaned claim when its cgroup empties. Boot identity invalidates claims after reboot. The kernel's hard limits still enforce runtime memory limits.

The ledger retains issue resource waits and completed handoffs. A pending wait supplies the earliest retry time and does not reserve memory. Existing queue order and worker affinity still apply. A recently eligible older worker receives the next conflicting opportunity for a limited time. A successful operation can close its wait, and a different operation starts a separate episode.

An unclaimed approval can have separate worker retry deadlines. A leaf constraint or unavailable worker observation affects that worker's evaluation. A verified host-wide or shared constraint applies to both. The protected admission transaction binds the winning worker and closes redundant queue waits. Later deferrals follow that attempt's existing affinity.

Each poll verifies infrastructure. The dispatcher repeats those checks after publication, before admitting a new independent attempt or intensive phase, and at consequential GitHub mutations and acceptance. The mutation checks revalidate the protected grant after external verification. Readiness conversion and its protected checkpoint share a narrow metadata claim. Hosted polling verifies the current run and attempt with their head, base, tested integration, jobs, required checks and artifacts before exemption from the CI deadline. A new pending run or missing current verification is subject to the original deadline.

Positive metadata that supersedes a readiness decision is committed before full replacement verification. Draft withdrawal has its own metadata admission and is reconciled from GitHub after interruption. A known invalidation prevents automatic merge acceptance. An autonomous replacement of an already-ready execution gets one replacement deadline, and a later qualifying execution and independent review must establish fresh readiness. A temporary observation outage keeps the last protected decision.

Readiness holds a compact projection of the reviewed artifact names, IDs, and digests. Polling compares applicable live artifacts before full CI verification. A changed identity, explicit reassignment of a reviewed artifact, or a distinct competing artifact invalidates readiness. Listing order is irrelevant. Missing, expired, malformed, or repeated identical rows leave the prior decision intact when they supply no confirmed contradiction. An incomplete page can supply an individual contradiction. Only complete applicable evidence can support a new decision. Older records derive artifact identities from the hash-verified hosted report within the existing metadata read bound. An authorized retry after an artifact contradiction requires a newer CI execution and fresh independent review.

A reviewed qualification job ID remains visible through stale-suite filtering. Its head, Actions app, suite and name are checked independently of its current result. The existing job fingerprint can confirm an unchanged name against either outcome allowed in completed hosted evidence: success or the explicitly permitted skipped job. An unavailable result therefore preserves an unchanged identity but cannot hide a confirmed identity change.
