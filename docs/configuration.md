# Configuration

Holy uses a version-controlled project profile, a private deployment TOML
file and a private credential-reference TOML file. The
[schema](../config/schema-v1.json) rejects unknown fields.
[Defaults](../config/defaults.toml) set the reference SSH policy and tool
versions and checksums.

| File | Settings |
| --- | --- |
| [Borrowser profile](../profiles/borrowser.toml) | Repository identity and base, issue branch prefix, role settings, selected skills and project rules, allowed paths, correction limits, validation commands and development dependencies |
| [Hetzner deployment example](../inventory/hetzner.example.toml) | Project selection, machine class, region, resource IDs, accounts, SSH and storage identity, checkout location, backup destination and retention |
| [Existing Linux example](../inventory/existing-linux.example.toml) | Offline validation and preview for a host with a stable disk device path |
| [Credential reference example](../inventory/credentials.example.toml) | Locations of the pinned SSH configuration and public keys, the token environment variable name, and the protected backup credential source |

Keep private files outside the checkout with mode `0600`. Set `PROJECT`,
`DEPLOYMENT` and `CREDENTIALS` to the three selected files when using the
[installation commands](installation.md). SSH configuration and public key
paths resolve relative to the credential-reference file. The checkout path
is relative to the engineering home on the encrypted volume. The administrator
and engineering account use separate SSH identities.

The applied host profile supports Ubuntu 24.04 x86-64 on Hetzner, public IPv4
and IPv6, and the reference IPv4 TCP/22 ingress policy. Changes to a commissioned
resource or layout require separate reconciliation. Keep the recorded host,
account, mapper, mount, volume and filesystem identities for an existing
installation. Set a tool override with both `version` and `sha256` under the
tool's deployment table, using the existing release archive conventions.

Use `validate` and `preview` with the [README arguments](../README.md#preview-configuration-offline).
Use `diff` with the same arguments and at least one of `--against-project`,
`--against-deployment` or `--against-credentials` to compare declarations.
The output masks private fields. The commands only read local files.

## Administrator approval

Review the repository identity and requested packages. Run
`python -B scripts/holy-config.py requirements-digest --project PATH` and set
`development.requirements_sha256` to the reviewed digest in the private
deployment. A changed repository identity or package request requires fresh
approval. Ansible accepts the documented operation flags and generates its
inventory from the reviewed inputs.

Borrowser's backup configuration requests three public TLS fixtures. The example
deployment uses synthetic SHA-256 values. Replace them in
`backup.public_fixture_sha256` with independently verified digests for the public
fixture bytes in the actual Borrowser checkout. Capture checks their source paths,
tracked status and bytes in the selected checkout or its linked worktrees and
preserves the credential exclusions. Keep the checkout within the backup filter. Use the
[backup guide](recovery.md#configure-server-backups) for retention and credentials.

## Update previous configuration

For private YAML inventory, copy the TOML examples and map the verified
server type, location, resource IDs, SSH settings, public keys, volume size
and UUIDs. Map the Restic URI to region, bucket and prefix and preserve the
explicit timer setting. The previous controller and migration guide are
available at the [last release with the YAML adapter](https://github.com/joris97jansen/holy-project/blob/36702e28a1d058c5cf941a4bebb1ba2a27fd2580/docs/configuration.md).

For existing TOML, keep the host, storage and backup settings. Remove
`provider_instances` from the deployment and any `publication` grant from
credential references. Bring custom project profiles into line with the
[Borrowser profile](../profiles/borrowser.toml), keeping their actual
repository identity and package request. Validate and compare the private
settings before applying. See [legacy deployments](recovery.md#legacy-deployments)
for a dispatcher installation or retained runtime state.
