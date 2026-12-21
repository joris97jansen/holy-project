# Backup and recovery

| Situation | First action |
| --- | --- |
| New laptop, healthy server | Reconnect using the original pinned SSH access |
| Server reboot, intact disks | [Unlock and verify the volume](operations.md#resource-and-storage-checks) |
| Lost server or damaged data | Restore a verified snapshot into isolation and audit it before cutover |

## Replace a controller

The workers, conversations, approvals and counters live on the server. They can keep running. A replacement controller needs only the matching Holy source, Python, an SSH client and authorized access to inspect work.

1. Retrieve the exact reviewed release or independently backed-up source. Check the release digest against a separately retained record. A clone alone omits unpublished changes and untracked files.
2. Restore `~/.config/holy-server/` with permissions 0700, private files 0600. Restore the admin key or its hardware provider. Adjust absolute `IdentityFile`, `UserKnownHostsFile` and inventory `ansible_ssh_common_args` paths for the new home. Preserve the verified host alias and pin. If you have lost the pin, verify the host key independently through the [provider console](installation.md#2-establish-the-host).
3. From the checkout load the key locally. Only use the following inspection commands. Use Python 3.13 from your installed environment.

```sh
export INVENTORY="$HOME/.config/holy-server/inventory.yml"
ssh-add ~/.ssh/holy-admin
ssh -F ~/.config/holy-server/ssh_config -o BatchMode=yes holy-admin 'id -un && sudo -n id'
python3.13 -I -S -B holy status
python3.13 -I -S -B holy queue
python3.13 -I -S -B holy config show
python3.13 -I -S -B holy config validate
python3.13 -I -S -B holy config diff
```

4. Check the worker states, admissions, hold, backlog, expected issues, installed source and registered revision. Compare `./holy inspect 123` for a known issue with your retained records. Active work may progress during these reads. Investigate configuration differences on the controller. Never apply the local checkout to make a mismatch disappear.
5. For future maintenance rebuild the environment using [installation step 1](installation.md#1-prepare-the-controller) without copying over private files. Check `ansible-inventory -i "$INVENTORY" --host holy-server` privately. It displays deployment data. Recreate local Codex links only if needed.

Stop here. No provisioning, login to Codex, storage operation, service restart, `initialize`, `reconcile`, `resume`, policy activation, retry or reapproval belongs to laptop recovery. If no approved login works, use independent console recovery and separately authorize any key replacement.

## Keep independently recoverable

Use a private encrypted backup and independent password manager accessible after loss of **both** machines. Test retrieval on another trusted device. Keep keys separate from encrypted data.

| Keep | Why |
| --- | --- |
| Exact source, controller dependency versions, private inventory and `target.json` | Reconstruct the controller and compare the program and definition hashes |
| SSH configuration, pinned public key, both private key providers and passphrases | Restore administrator access and separate engineering access |
| Provider account recovery, MFA, console credentials, resource IDs, host and disk identities | Verify identity without trusting a new network endpoint |
| LUKS2 header backup, primary and recovery passphrases, mapping and filesystem UUIDs | Recover an intact encrypted disk |
| Restic repository URI, recovery password, bucket and object versions, recovery and maintenance access | Restore despite loss of the server's writer credential |
| GitHub and ChatGPT account recovery, required token scopes, policy records and model entitlement | Reissue excluded credentials through their legitimate providers |
| Installed revision, settings, toolchain and vendor inputs, backup snapshot records, exceptional decisions and any legacy Vault passwords | Audit the deployment and recover private records outside normal capture |

Do not rely on the deployment copy to reconstruct the controller. A server snapshot excludes the controller checkout, provider accounts, the OS settings and generation checkpoint, most credentials and build caches. Back up unpublished work separately before considering the laptop disposable.

## Configure server backups

Use the [S3 policy example](../playbooks/files/backup-s3-policy.json) with a dedicated bucket in `eu-central-1`. Replace `BUCKET_NAME` privately. The inventory value is `s3:https://s3.eu-central-1.amazonaws.com/BUCKET_NAME/holy-server`. Apply the separate policy sections to the correct principals. Review cost and retention before creating any resources.

- Enable public access blocking, bucket-owner-enforced ownership, versioning, HTTPS and the specified Object Lock retention. Leave data expiration disabled. Old packs may still be required.
- Keep the writer permissions boundary and policy on the server identity. Keep recovery and maintenance access off-host. Reserve version deletion for separately approved maintenance.
- Using off-host maintenance access and `RESTIC_REPOSITORY` set to the private URI, run `restic init` **only for a new repository**. Use `restic key add` for a separate routine password. Keep the independent recovery password available off-host.
- With `holy_backup_schedule: false` run `make backup` to install the runner. In an unrecorded root Bash session with storage unlocked, install only the routine credentials on the new host.

```bash
(
  set -e
  umask 077
  /usr/local/bin/holy-engineering-shell --check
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

Run `sudo systemctl start holy-backup.service` and check the result and snapshot independently. Set `holy_backup_schedule: true` in the inventory and rerun `make backup`. Verify `systemctl list-timers holy-backup.timer` and `sudo systemctl status holy-backup.service holy-backup.timer`. The timer is hourly. Keep the actual URI and schedule in the protected recovery copy of the inventory. Reapplying an incomplete inventory can stop scheduled backups.

The runner briefly freezes the engineering slice for local capture, checks worktree coverage and SQLite integrity, then uploads encrypted data after thaw. Review the [filter](../playbooks/files/backup-filter) when adapting a project. It excludes common credential paths but cannot recognize secrets in source or session text. Test restores periodically. Keep snapshots private.

## Full server disaster recovery

Use a separate, trusted recovery environment and an empty restore directory. Stop other repository writers during verification. Use read-only recovery access, the off-host Restic credentials and a specific snapshot ID. Reject a missing, incomplete or unexpected snapshot.

```sh
restic --no-lock snapshots
restic --no-lock check --read-data
restic --no-lock ls "$SNAPSHOT_ID"
restic --no-lock restore "$SNAPSHOT_ID" --target "$RESTORE_DIR" --verify
```

Inspect `engineering/` and `operations/hs5/`. Verify ownership, file modes, Git trees and worktree links, staged and unstaged changes, candidate patches, ledger, protected evidence, conversations and databases. Compare with current issue, PR and CI state. An hourly snapshot can predate an approval, push or review. If the repository was tampered with, preserve version listings, reconstruct a separate point-in-time copy from known-good object versions and repeat full verification. Never overwrite the original during investigation.

### Authorized disaster cutover

1. Keep workers and the backup timer stopped. Retain the verified restore in isolation. On a **blank replacement host**, install the matching OS, accounts, protected storage, development tools and backup runner first. Run the matching reviewed `make hs5` **before** placing any restored ledger. It installs the settings, programs, units and checkpoint directory. Skip initialization and startup.
2. If the original ledger is already present, never move or delete it to evade the installation guard. Recover missing programs, settings and revision files from the independently retained matching installation instead. The guard requires a working status read on a host with history.
3. Restore `engineering/` to `/srv/engineering/holy-engineer/` and root-only `operations/hs5/` to `/srv/engineering/.holy-hs5/`. Verify the original identities and modes. Rebuild the protected Rust inputs and reauthenticate separately. Do not copy a generation number into place.
4. The snapshot excludes transient locks and the OS checkpoint `/var/lib/holy-hs5/generation`. Status can fail until reconciliation. The administrative `reconcile` operation deliberately pauses the queue, clears active grants and marks running work interrupted with zero remaining time. It is **never** a controller repair. Run this command on the admin connection only with separate authorization for disaster recovery.

   ```sh
   sudo systemd-run --pipe --wait --collect --quiet \
     --slice="user-$(id -u holy-engineer).slice" \
     /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py reconcile
   ```

5. Audit the restored history against newer external activity. Recover the matching definitions and check the registered revision, access and fresh backups. A pending publication, candidate or uncertain turn requires reconciliation with its evidence. Keep workers stopped until the restore and any new authority are verified.
