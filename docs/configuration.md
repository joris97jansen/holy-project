# Configuration

Holy uses one versioned TOML project profile, one private deployment file and one private credential-reference file. The [v1 schema](../config/schema-v1.json) documents required fields and supported types. Unknown fields and versions fail validation. The [release defaults](../config/defaults.toml) supply the reference SSH policy and the pinned Codex, Rustup and Restic versions and checksums.

| Owner | Settings |
| --- | --- |
| Project profile | Repository and base branch, workflow ID and version, issue branch prefix, role slots/models/efforts, path ceiling, scoped validation commands, retry and concurrency limits, hosted CI evidence and requested publication mode |
| Private deployment | Profile selection, host and provider identities, platform, network, accounts and protected storage, checkout placement, backup destination and retention, artifact overrides and administrator approvals |
| Private credential references | SSH config and public-key file locations, controller token environment variable name, protected backup credential source and optional future publication grant |
| Holy release and invocation | Fixed templates, supported platform and network invariants, artifact origins and operation-specific authorization |

Keep private files outside the checkout in an operator-controlled directory and set mode 0600. The private file values override only defaults of the same ownership domain. Invocation switches authorize actions. They do not override settings. The resolver projects options explicitly into the existing Ansible tasks. Holy disables the Ansible vars plugin that loads adjacent `group_vars` and `host_vars` files. Provider tokens pass through the controller environment. Protected backup files remain under the approved encrypted mount and are passed only to their service via systemd credentials.

Controller paths are relative to the file declaring them. Workflow assets are relative to the reviewed Holy release. The service home derives from the mount and service user, and `paths.checkout` is relative to that home. Checkout and controller SSH paths support spaces. The reference mount is an absolute path below `/srv` or `/mnt` without spaces. SSH destinations and allowed paths need literal values. The supported Hetzner apply tuple is Ubuntu 24.04 x86-64, public IPv4 and IPv6, and SSH on IPv4 TCP 22 with the original ingress CIDR. Existing Linux supports offline preview. Applying a different network policy requires HS19.

## Change settings

| Change | Edit |
| --- | --- |
| Repository | Set `repository.host`, `owner`, `name`, and `id` in a versioned profile. Set its CI workflow, producer and required checks and select its merge owner. |
| Base branch | Set `repository.base_branch` and use the CI contract of that branch. |
| Checkout | Set `paths.checkout = "checkouts/Release Candidate"` in the deployment. |
| Hardware | Set `hetzner.machine_class = "cx43"` with the intended region and run the [README diff](../README.md#preview-a-project-offline). An existing server with drift needs separately reviewed reconciliation. |
| Provider account | Set `provider_instances.codex` to the desired T3 instance. For a cloud account select its `hetzner.token_env` and supply its verified resource and host identities. |
| Agent models | Edit the engineer and reviewer `model` and `effort` independently. Availability is checked during later T3 qualification. The reference uses standard service tier with GPT-6.2 Sol High for engineering and Extra High for review. |
| Tool artifacts | Under `deployment`'s top-level `tools` table, set the tool's `version` and `sha256` together. The supported archive and download origin follow the existing release conventions. |

## Administrator approval

Review the package names and the repository identity. Obtain the normalized request digest with `python -B scripts/holy-config.py requirements-digest --project PATH`. Put the reviewed digest in the private `development.requirements_sha256` field. A changed package request or repository requires a new approval. Keep the approved package sources on the host. A profile cannot supply privileged commands, package URLs, service settings, or template data.

Borrowser requests three public TLS fixtures. If configuring its backup, independently verify each public fixture's bytes and put its SHA-256 under private `backup.public_fixture_sha256` with the exact source path as the key. A synthetic example digest is suitable only for its synthetic fixture. Capture requires tracked, matching files in the selected checkout or its linked worktrees and preserves generic credential exclusions and Git coverage checks. Choose a checkout location included by the backup filter. Capture verifies an existing configured checkout and its Git metadata in staging before upload.

Retention describes the intended S3 policy for the operator. Holy does not apply retention maintenance. The service receives the target region and Restic URI derived from the same bucket and prefix.

## Local and hosted qualification

`policy.allowed_paths` is an upper bound expressed as literal paths or directory prefixes ending in `/`. The engineer still proposes exact changed files, including both names of a rename, and the independent reviewer approves those files and any amendment. Protected paths and human merge authority remain mandatory.

The Borrowser profile records the PR prerequisite jobs, the two gates, the optional timing lane, required steps and all evidence families. The [current CI workflow](https://github.com/joris97jansen/borrowser/blob/8500dcd1624ae45eee3d2fc1898f1de12d90cb48/.github/workflows/ci.yml) and [historical publisher](https://github.com/joris97jansen/holy-project/blob/949bea786f459adcabdd07449a67e59b1073c1d4/scripts/hs5_publication.py#L351-L375) define what HS17 must verify:

- Match the required check, Actions producer, suite, workflow, head, base, run and attempt. Require all named PR prerequisites and the two final gates. The dedicated AG4 timing job may skip on a PR. The exact-head streaming job may skip on the base push used for diagnostic comparison.
- Verify the executing workflow blob, integration SHA/tree and ordered base/head parents. Bind exact-head streaming independently. Its artifact name still contains the integration SHA and run attempt, as does the integration guard's.
- Require the streamed artifacts, AJ9 debug/release, AJ10 debug/release, CSS instrumentation, and AG2. Bind every required artifact to the current run, head, attempt, ID and digest. CSS names carry run ID, attempt and integration in that order. CSS, AJ9 and AJ10 also publish qualified evidence identities through their jobs.
- Verify the AG2 ZIP digest. Require bounded environment, native status/log, conformance, AG4.1 witness status/log and result records, plus an empty remaining-artifacts file. The witness must report complete extraction and agree with the retained and source byte counts. Verify the native process results and cleanup witness. Keep the separate credential-free AG4 job mandatory.

The profiles use synthetic numeric identifiers. Verify the actual identities and credentials through the applicable roadmap issues. Publication starts disabled. An `owner-review` request requires a private `[publication]` grant with matching `host`, `owner`, `name`, `repository_id`, `base_branch` and `branch_prefix`. HS17 owns the isolated adapter and live checks.

## Migrate HS13

Map the private inventory's server type, location, resource IDs, public keys, SSH config, disk UUIDs and volume size to the new deployment and references. Keep the existing hostname, users, mapper and mount for an existing host. Split the old Restic URI into S3 region, bucket and prefix and preserve the explicit timer setting. Verify the SSH policy, storage guard and current Codex seeds before applying. Review unexpected existing settings privately and reconcile them before the dependent operation. The synthetic migration fixtures compare projected host settings and rendered protections against HS13.

For one transition release, pass `INVENTORY=/absolute/path/to/inventory.yml` to the same Make target without TOML selectors. The adapter accepts only the documented single-host inventory, including a single `-F` SSH configuration reference. It uses the HS13 defaults and the same apply preflight. Use `CREATE=1`, `CONSOLE_VERIFIED=1`, or `REPAIR_PROTECTION=1` for the corresponding authorized operations. Arbitrary `ARGS` and combinations of legacy and TOML flags are rejected. Transition compatibility retires by HS19.

For the former dispatcher, map `repository`, `repository_id`, `base_branch` and `merge_owner` into the project repository and publication tables. Map `workflow`, `workflow_id`, `actions_app`, `required_check`, and `qualification` to `ci`. Map models and effort from the historical combined workflow TOML into roles, and move retry, limits and authored identity to their respective profile sections. The active workflow files contain retained prompts and engineering guidance. Existing dispatcher runs, approval records and private issue-specific overrides stay with the [pinned legacy recovery process](legacy-recovery.md).
