# Backup and recovery

| Situation | First action |
| --- | --- |
| New laptop, healthy server | Reconnect using the original pinned SSH access |
| Server reboot, intact disks | [Unlock and verify the volume](operations.md#authorized-reboot) |
| Lost server or damaged data | Restore a verified snapshot into isolation and audit it before cutover |

## Replace a controller

Restore the reviewed project profile, private deployment TOML, private credential-reference TOML, SSH configuration, pinned host keys and authorized key providers. Keep the two private TOML files outside the checkout with mode 0600. Set `PROJECT`, `DEPLOYMENT` and `CREDENTIALS` to the recovered files. Relative controller references in the credential file resolve from its directory. Repoint them as needed, and update any absolute `IdentityFile` and `UserKnownHostsFile` paths in the restored SSH configuration. Preserve verified aliases and host pins. If the original pin is unavailable, verify the host key independently through the [provider console](installation.md#2-establish-the-host).

Run `python -B scripts/holy-config.py preview --project "$PROJECT" --deployment "$DEPLOYMENT" --credentials "$CREDENTIALS"` and compare the selected configuration with your private recovery record. From the trusted replacement controller, verify the configured SSH host and administrator before maintenance. Run `ssh -F "$ssh_config" -o BatchMode=yes "$admin_alias" 'id -un && sudo -n id'` using the resolved SSH configuration path and the deployment's SSH alias, then verify the recorded resource IDs and storage identities. If no approved login works, use independent console recovery and separately authorize key replacement.

For the HS13 inventory transition, restore the original private YAML inventory and the separate pinned SSH configuration. Use the explicit `INVENTORY` selector and update the documented `ansible_ssh_common_args` `-F` path. Migrate to TOML before the compatibility path retires in HS19. See [configuration migration](configuration.md#migrate-hs13).

For a running dispatcher use the [pinned legacy recovery procedure](legacy-recovery.md#inspect-an-existing-deployment).

## Keep independently recoverable

Use a private encrypted backup and independent password manager accessible after loss of **both** machines. Test retrieval on another trusted device. Keep keys separate from encrypted data.

| Keep | Why |
| --- | --- |
| Exact source, controller dependency versions, project profile, private deployment and credential references | Reconstruct the controller and verify the intended host and configuration |
| SSH configuration, pinned public key, both private key providers and passphrases | Restore administrator access and separate engineering access |
| Provider account recovery, MFA, console credentials, resource IDs, host and disk identities | Verify identity without trusting a new network endpoint |
| LUKS2 header backup, primary and recovery passphrases, mapping and filesystem UUIDs | Recover an intact encrypted disk |
| Restic repository URI, recovery password, bucket and object versions, recovery and maintenance access | Restore despite loss of the server's writer credential |
| GitHub and ChatGPT account recovery and access policy records | Reissue excluded credentials through their legitimate providers |
| Installed source, protected OS settings and backup snapshot records | Verify the installation and recover data outside normal capture |

Do not rely on the deployment copy to reconstruct the controller. A server snapshot excludes the controller checkout, provider accounts, most OS settings, credentials and build caches. Back up unpublished work separately before considering the laptop disposable.

## Configure server backups

Use the [S3 policy example](../playbooks/files/backup-s3-policy.json) with a dedicated bucket. Substitute the deployment's `backup.region`, `backup.bucket` and `backup.prefix` for `AWS_REGION`, `BUCKET_NAME` and `BACKUP_PREFIX`. Use the deployment's `object_lock_days` and `incomplete_upload_days` for the corresponding policy durations. Apply the separate policy sections to the correct principals after reviewing cost and retention.

- Enable public access blocking, bucket-owner-enforced ownership, versioning, HTTPS and the specified Object Lock retention. Leave data expiration disabled. Old packs may still be required.
- Keep the writer permissions boundary and policy on the server identity. Keep recovery and maintenance access off-host. Reserve version deletion for separately approved maintenance.
- Using off-host maintenance access and `RESTIC_REPOSITORY` set to the private URI, run `restic init` **only for a new repository**. Use `restic key add` for a separate routine password. Keep the independent recovery password available off-host.
- With `backup.enabled = false` run `make backup` to install the runner. In an unrecorded root Bash session with storage unlocked, install only the routine credentials on the new host.

```bash
(
  set -e
  umask 077
  /usr/local/bin/holy-engineering-shell --check
  # Substitute your verified deployment mount for /srv/engineering.
  dir=/srv/engineering/.holy-backup-credentials
  for name in restic-password aws-access-key-id aws-secret-access-key; do
    IFS= read -rs -p "$name: " value
    printf '\n'
    test -n "$value"
    temp=$(mktemp "$dir/.credential.XXXXXXXX")
    printf '%s\n' "$value" > "$temp"
    unset value
    mv -T -- "$temp" "$dir/$name"
  done
  /usr/local/sbin/holy-engineering-backup --check-credentials
)
```

Run `sudo systemctl start holy-backup.service` and check the result and snapshot independently. Set `backup.enabled = true` in the private deployment and rerun `make backup`. Verify `systemctl list-timers holy-backup.timer` and `sudo systemctl status holy-backup.service holy-backup.timer`. The timer follows the configured calendar. Keep the actual URI and schedule in the protected recovery copy of the private deployment. Reapplying an incomplete inventory can stop scheduled backups.

The runner briefly freezes the engineering slice for local capture, checks worktree coverage and SQLite integrity, then uploads encrypted data after thaw. Review the [generic filter](../playbooks/files/backup-filter) and approve any exact public fixtures through [the deployment](configuration.md#administrator-approval). It excludes common credential paths but cannot recognize secrets in source or session text. Test restores periodically. Keep snapshots private.

## Full server disaster recovery

Use a separate, trusted recovery environment and an empty restore directory. Stop other repository writers during verification. Use read-only recovery access, the off-host Restic credentials and a specific snapshot ID. Reject a missing, incomplete or unexpected snapshot.

```sh
restic --no-lock snapshots
restic --no-lock check --read-data
restic --no-lock ls "$SNAPSHOT_ID"
restic --no-lock restore "$SNAPSHOT_ID" --target "$RESTORE_DIR" --verify
```

Inspect `engineering/` and the managed Codex policy copy in `operations/requirements.toml`. Verify ownership, modes, Git trees and worktree links, staged and unstaged changes, local sessions and databases. Use `git worktree repair` in the restored primary checkout to repair links to relocated linked worktrees and `git fsck --full` to check Git data. A snapshot can predate recent work. If the repository was tampered with, preserve version listings, reconstruct a separate point-in-time copy from known-good object versions and repeat full verification. Never overwrite the original during investigation.

On an authorized replacement host, establish verified storage and the engineering account first. Restore `engineering/` to the verified engineering home while sessions and the backup timer are stopped. Confirm original owner and permissions, then compare the captured managed policy with the reviewed Ansible policy. Restore the required identity and repository access separately. Verify Git, sessions and a fresh backup before restoring the normal schedule.

For snapshots containing `operations/hs5/`, use the [legacy disaster procedure](legacy-recovery.md#restore-or-recover-a-stopped-deployment). The current playbooks preserve legacy installations by refusing to replace their development policy or backup capture.
