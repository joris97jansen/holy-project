# RD1 architecture and migration record

[RD1 issue #1](https://github.com/joris97jansen/holy-project/issues/1) · [RD milestone](https://github.com/joris97jansen/holy-project/milestone/1)

## Approved sources and current boundary

- `joris97jansen/holy-project` default branch `main`, approved base `ae3ae567b3fa423f603f572e56f9c2ed70d1bde4`, tree `b403d215441559a5fb3d7c2d1085ad6f6d6de513`.
- `joris97jansen/borrowser` default branch `master`, requirements reference `371c6c14063f6d4ccb12537632708f6c10dd4d29`, tree `e75159ca9d8d3c3d9c5995146e978b9ac476d931`. Borrowed contracts come from committed objects. Ongoing local Borrowser work is outside this issue.

Ansible remains the primary configuration manager. `local.yml`, `cloud.yml` and `server.yml` retain their names and are static localhost refusal guards. `bootstrap.sh` similarly refuses execution. The removed legacy tasks and header-only credential check remain available in Git history. Repository retirement does not change installed software, server or firewall state, active workloads or access on an existing host. RD2 owns any authorized live transition and recovery validation.

`examples/desired.example.json` and the closed v1 schema express explicitly reviewed intent, including `data_volume_gb` within 10–10,000 GB and an x86-64 selection from `cx33`, `cx43` and `cx53`. A schema pass does not establish provider availability, suitability, authorized costs or permission to resize. Reject unknown or duplicate fields, unsupported platform choices, and values outside the capacity contract.

Only desired state is represented in RD1. RD2's read-only discovery owns observed provider identity and freshness. A future planner owns proposals bound to exact source, desired state, observations, operation identity, changes, cost and expiry. The operator owns authorization for the exact plan identity and scope. The authorized executor owns receipts and unresolved recovery state. Each record has distinct validation and lifecycle requirements. The RD1 workflow has only offline qualification authority.

## Credential migration and cryptography

RD1 preserves exactly the following mode-`100644` paths, using raw SHA-256 checks in the index, candidate and commit views.

| Path | SHA-256 |
| --- | --- |
| `.ssh/id_rsa_local` | `0ae229c5fc3ce954bbf8415ee6015030c1a2d2abca6c3ecf111ed09dc8ed5d69` |
| `.ssh/id_rsa_local.pub` | `8f85732bdc5b1cb3d10c325df46e1737f224fb3a4a13413eaae3725560b3025c` |
| `vars/cloud.yml` | `c4d82925a7e5caf56ad710657fc3e16d3a38f9f0b1f85df951d5927cbf7e42d7` |
| `vars/local.yml` | `e4ff0ac04a895ebd7cb9f46efef0fc9693a7dfd1e15ace1fd166a27e0f82e24e` |

A Vault header identifies a format. It establishes neither authenticity nor continued recoverability. The scanner enforces precise exceptions and rejects recognizable Vault headers in standalone and inline values, including quoted JSON and YAML, and YAML Vault tags. It detects supported service-token formats in content and in path components and rejects recognized private-key formats and credential-file conventions. Bare environment variable names remain valid. Diagnostics identify rejected paths by hash. RD1 supports bounded UTF-8 repository inputs and rejects nonregular or unscannable Git entries. Encodings that obscure a marker and unrecognized credentials remain outside these lexical checks. RD2 removes the four exceptions together with their files only after separately verified recovery and migration. Credential replacement or revocation needs its own authorization. Public history retains the prior blobs.

Maintain private administrative connectivity with maintained OpenSSH, strict host identity and enforced hybrid post-quantum key exchange. Keep that SSH installation separate from AG4's pinned client. Use high-entropy secrets and distinct least-privilege administrator, implementation, review, builder and AWS authority. Prefer one LUKS2 engineering volume with AES-256-XTS, operator-mediated unlock and independent off-host key recovery. Keep confidential persistent state on that volume, and exclude rebuildable caches from independently encrypted backups as appropriate. Maintain a versioned crypto policy and migration path. Full system-disk encryption, automated key release and PQ signature migration are separate decisions. Measure encryption overhead before changing capacity. Capacity pressure leaves encryption, key derivation and sandboxing requirements in force.

A reboot leaves protected jobs stopped while the volume is locked. The operator unlocks and inspects a recoverable checkpoint before explicitly resuming a session. Memory and in-flight work cannot be recovered by reattaching a terminal. Require separate threat analysis and approval for unattended unlocking.

## Capacity and spending

The initial candidate is `holy-server` on Hetzner CX33 in Nuremberg, Ubuntu 24.04 LTS on native x86-64, four shared vCPUs, 8 GB RAM and 80 GB system NVMe. Attach one 100 GB encrypted engineering volume. CX43 and CX53 are future candidate upgrades. CX23 can be evaluated for disposable infrastructure tests. Eligibility as a development host requires its own measurements. Confirm availability, location, image, specs and current quote during authorized RD2 preflight. An unavailable CX33 calls for an operator decision. Keep ARM64 and higher-priced substitutions outside the initial approval. [Hetzner shared cloud plans](https://www.hetzner.com/cloud/cost-optimized/)

The working model is €8.49 compute, €0.50 IPv4, €5.72 for the 100 GB volume and €6.49 for independent encrypted backup storage per month. That totals €21.20 before VAT and approximately €25.65 at 21% Dutch VAT. Add-on rates are indicative. Actual quote, usage and tax treatment require preflight. This is a budget estimate without allocation or spending authority. [Hetzner billing](https://docs.hetzner.com/cloud/billing/faq/)

Distinguish vCPU, memory and storage capacity, provisioned identities, active implementation sessions and active heavy workloads. Begin with one active implementation agent, sequential independent review when needed, and one resource-intensive job at a time. Two isolated implementation identities may exist even when only one can run actively. Derive budgets from measured host constraints and reserve administration and recovery capacity on both disks. Admit protected jobs only after verifying the expected encrypted mount. A failed mount must not redirect sensitive writes to the system disk. Measure compilation and linking peak memory, Cargo duration, CPU contention and pressure stalls, OOM events, storage usage and growth, Docker and Chromium resource consumption, interactive responsiveness, and backup and restore throughput. Investigate storage warnings near 70% and refusal of new heavy work near 85%, accounting for expected allocation, inodes and recovery reserves. These are candidate thresholds for later operational qualification.

A Hetzner Volume can expand from 10 GB up to 10 TB and cannot shrink in place. System-disk expansion can prevent a later downgrade to a plan with a smaller disk. Prefer keeping the system disk unchanged during an authorized CPU/RAM rescale when feasible. Expanding a data volume requires separately verified identity checks, LUKS mapping growth and filesystem growth. A change can require quiesced workloads, verified backups and downtime. Authorization binds the resource, capacity, price and rollback expectations. [Volume FAQ](https://docs.hetzner.com/cloud/volumes/faq/) · [Server rescale limits](https://docs.hetzner.com/cloud/servers/faq/)

## Downstream issue acceptance

| Owner | Acceptance amendment |
| --- | --- |
| RD2, provisioning and access | Verify the CX33 quote, x86-64 image, access and precise volume identity without automatic resource substitution. Verify operator unlock, administrative capacity and separately approved recovery and legacy credential migration before retiring historical ciphertext. [RD2a #4](https://github.com/joris97jansen/holy-project/issues/4) · [RD2b #5](https://github.com/joris97jansen/holy-project/issues/5) |
| RD3, development and credential-free AG4 | Bound workloads on actual RAM, CPU and encrypted storage. Measure compiler/linker, Docker and Chromium peaks and durations. Retain the strict native executable and artifact preparation contracts and credential-free validation. Heavy qualification runs sequentially at the initial capacity. [RD3 #6](https://github.com/joris97jansen/holy-project/issues/6) |
| RD4, persistent isolated engineering | Qualify one active implementation session, independent sequential review when needed, and any provisioned but idle second identity. The same protections apply through CLI, tmux, SSH, VS Code Remote SSH, editor terminals and services, user systemd and resumed sessions. Disable any route that bypasses the intended boundary. Use disposable fixtures before the recovery gate. [RD4 #7](https://github.com/joris97jansen/holy-project/issues/7) |
| RD5, recovery and live acceptance | Before admitting valuable workloads, restore a checkpoint into an isolated recovery target using independently held decryption material. Retain evidence for uncommitted source, recoverable session artifacts and AWS operation records. Hetzner server snapshots and backups exclude the attached Volume. Measure throughput, recovery reserve and outage expectations. Targeted AG4 acceptance needs separate operator approval, a protected artifact and credentialed process tree, temporary credentials, durable records and verified specific-resource teardown. [RD5a #8](https://github.com/joris97jansen/holy-project/issues/8) · [RD5b #9](https://github.com/joris97jansen/holy-project/issues/9) · [Hetzner backup coverage](https://docs.hetzner.com/cloud/servers/backups-snapshots/faq/) |

The roadmap uses #4 for RD2a. The duplicate #3 and #4 were both open at review. RD2b #5 references #4 and RD3 #6 still references #3. Duplicate resolution and dependency reconciliation belong to the issue owner. [Duplicate #3](https://github.com/joris97jansen/holy-project/issues/3) · [RD2a #4](https://github.com/joris97jansen/holy-project/issues/4) · [RD2b #5](https://github.com/joris97jansen/holy-project/issues/5) · [RD3 #6](https://github.com/joris97jansen/holy-project/issues/6)

Cryptographic policy and later migration stay with RD9a and RD9b. Review, orchestration and mobile controls remain separate work. [RD9a #2](https://github.com/joris97jansen/holy-project/issues/2) · [RD9b #13](https://github.com/joris97jansen/holy-project/issues/13) · [RD6 #10](https://github.com/joris97jansen/holy-project/issues/10) · [RD7 #11](https://github.com/joris97jansen/holy-project/issues/11) · [RD8 #12](https://github.com/joris97jansen/holy-project/issues/12)

### Borrowser follow-ups for independent review

| Existing milestone lane | Proposed issue and evidence gate |
| --- | --- |
| AG4 native AWS transport | **Qualify a patched OpenSSH client for EICE.** Assess CVE-2026-60002 for the pinned upstream client. Require exact provenance, strict host identity, native EICE streaming and process-owner cancellation and cleanup. [CVE](https://ubuntu.com/security/CVE-2026-60002) |
| AG4 AWS CLI and EICE trust | **Refresh the AWS CLI pin and qualify both TLS paths.** Assess the Comodo AAA trust anchor in pinned 2.37.13. The first checked tag with the AWS removal was 2.38.4. Verify ordinary Botocore and independent CRT EICE trust, executable identity, native local EICE behavior, SSO flags and recovery compatibility. [AWS bulletin](https://aws.amazon.com/security/security-bulletins/2026-150-aws/) |
| AG4 controller synthesis | **Refresh Python and Node synthesis pins.** Assess Python 3.12.16 after pinned 3.12.15, and Node 22.23.4 CA and 22.23.5 security fixes after pinned 22.23.3, against the protected process tree. Verify packages and exact version provenance, offline hash-locked synthesis and semantic template equivalence. [Python](https://www.python.org/downloads/release/python-31216/) · [Node](https://nodejs.org/en/blog/release/v22.23.5) |
| AG4 pinned AWS guest | **Requalify the pinned Noble guest after the CA update.** Assess the September 23 image and October 13 package snapshot against the October 20 CA update. Require reviewed package identity, bootstrap, guest-wrapper, capture and disposal evidence in the appropriate synthetic, native and authorized live lanes. [Ubuntu advisory](https://ubuntu.com/security/notices/USN-8944-1) |
| AG2/AG7 local Chromium and downstream AG4 wrapper | **Refresh the Chrome for Testing reference.** Assess rendering-path fixes after pinned 155.0.8059.39. Version 158.0.8127.107 was an available review candidate. Keep the existing macOS support boundary. Verify archive and CDP identities, baseline-relative identical corpus comparison, native sandbox and process cleanup and real guest-wrapper qualification. [Chromium releases](https://chromereleases.googleblog.com/2026/12/) |

Borrowser owns advisory applicability, pin changes and source-bound qualification. An unresolved material exposure blocks its affected live lane. AG4 owns its temporary-credential operation, authorized process tree, artifact promotion, cleanup-only recovery and targeted teardown. RD1 performs neither AWS login nor AWS operations. Review automation, orchestration and mobile controls remain later work.

## Qualification and review

Record the actual candidate digest, platforms, tool identities, test commands and results in the external review bundle. Distinguish an implemented candidate from local qualification, pending Linux runtime or hosted evidence, and later issue acceptance. The pre-publication boundary is an unstaged candidate reviewed against the approved base. Any change to its bytes requires regenerating the candidate evidence. Publication and hosted workflows have their own approval boundary.
