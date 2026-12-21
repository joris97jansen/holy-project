# Operations

## Run the queue

1. Check `./holy status` and `./holy queue`. Resolve any hold before resuming. Use `./holy config diff` to verify the intended deployment.
2. Select an open issue with clear acceptance criteria. Check prerequisites and existing PRs. Apply the GitHub label `holy-server-ready`. Run `./holy approve 123` with its number and confirm the displayed authorization once.
3. When workers are already healthy and admissions are open, no further start command is needed. Otherwise follow the startup sequence below. Check `./holy inspect 123` before disconnecting.
4. Review the non-draft PR, source and current checks on GitHub. Only the configured owner merges. Wait for automatic acceptance, linked issue closure and slot release. A second PR may return to draft for integration requalification.

## Start stopped workers

With admissions paused, a verified configuration and no unresolved hold, start one service at a time from the admin shell. With two workflows start the peer first, since starting the primary also requests the peer. Check that the peer stays active and its journal shows no startup failure before starting the primary. With one workflow only the primary remains running.

```sh
sudo systemctl start holy-hs5-peer.service
systemctl is-active holy-hs5-peer.service
sudo systemctl start holy-hs5.service
systemctl is-active holy-hs5.service holy-hs5-peer.service
```

On the controller verify `./holy status`. After checking both workers, the queue, grants and absence of a hold, run `./holy resume`. Verify status again.

## Change the installation

An upgrade is separate from controller recovery. Keep the previous reviewed source, inventory, target and revision information retrievable.

1. With the new checkout on the controller, export `INVENTORY`. Run `make check`, `./holy config validate`, `./holy config show` and `./holy config diff`. Review the changes **before** replacing programs.
2. Let outstanding issues finish and close. Check for queued approvals, draft reconciliation, active attempts, pending decisions and manual reservations. Wait for an idle checkpoint without unresolved bindings. Run `./holy pause --stop` and confirm both services are inactive and the ledger is paused.
3. For program, unit or target setting changes run `make hs5` once. Skip this step for definition-only changes. When upgrading from the original single-project installation, the new loader requires the new definitions. Proceed directly to activation. Do not query or run old definitions with new programs.
4. Use `./holy config apply --revision "$SOURCE"` with the reviewed **source** digest. Check `./holy config show`, `./holy config diff`, `./holy health` and `./holy status` against your records. Verify GitHub access, storage, backup freshness, ChatGPT models and allowance. Confirm the account's automatic reload setting separately.
5. On failure keep both workers stopped. A definitions-only rollback uses `./holy config rollback --revision "$OLD_SOURCE"` with a compatible installed runtime and settings. A runtime downgrade needs its matching reviewed programs and settings. Never restore an older ledger to roll back code. Start the workers only after verification.

## Investigate a stop

Check `./holy logs 123`, `./holy inspect 123` and, if offered, `./holy question 123`. On the admin connection inspect `sudo journalctl -u holy-hs5.service -u holy-hs5-peer.service -n 50` and `systemctl show holy-hs5.service holy-hs5-peer.service -p ActiveState -p ControlGroup`. Keep output private. Identify remaining processes before recovery. Never kill unidentified tasks or clear a hold to force progress.

This example reads the first workflow artifact on the admin connection. Substitute the actual issue number, attempt number and recorded filename.

```sh
sudo -n /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py evidence 123 1 workflow-1.json
```

The dispatcher checks session history and source bindings before replay. Missing evidence, changed authorization or an uncertain writer can block progress. Use the [CLI](cli.md) only for the actual pending decision.

## Resource and storage checks

The reference policy allows two workflows, two implementation slots and one local qualification. Shared limits default to 150% CPU, 2304 MiB memory pressure, 2816 MiB maximum and zero swap. Admission requires 3072 MiB available RAM, 20 GiB encrypted free space and a healthy backup no older than 90 minutes. Defaults are ten cumulative hours of implementation and review, six hours of local qualification and five-minute polling. Correction limits are in [config.toml](../workflow/config.toml).

For an authorized reboot, first drain the queue, pause and stop workers and close engineering sessions. Record the backup timer state. For a scheduled installation run `sudo systemctl disable --now holy-backup.timer` and let any backup in progress finish. Stopping an enabled timer alone can let it fire before manual unlock on the next boot. Verify console access, recovery keys and the exact device. Unmount `/srv/engineering` before closing the mapping.

After boot, verify the recorded volume and LUKS UUID, then on the admin connection use the recorded numeric ID.

```sh
sudo cryptsetup open "/dev/disk/by-id/scsi-0HC_Volume_${VOLUME_ID}" holy-engineering
sudo mount /srv/engineering
sudo /usr/local/bin/holy-engineering-shell --check
```

Confirm the mounted filesystem UUID matches the inventory and the engineering login works. Restore the previously enabled schedule with `sudo systemctl enable --now holy-backup.timer`. Check the timer and a fresh successful snapshot before starting either worker. See [recovery](recovery.md) for missing or damaged storage.
