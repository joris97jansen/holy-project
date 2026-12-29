# Host operations

Use the configured administrator SSH connection with a verified host key. The commands below illustrate the reference mount and mapper. Substitute the private deployment's verified mount, mapper and volume ID. Keep a working provider console login available for SSH, firewall and storage changes. Use [the legacy recovery procedure](recovery.md#legacy-deployments) for a dispatcher deployment.

## Resource and storage checks

Run these checks on an authorized infrastructure host. Keep snapshot IDs and backup logs private.

```sh
sudo /usr/local/bin/holy-engineering-shell --check
findmnt --mountpoint /srv/engineering
df -h /srv/engineering
free -m
systemctl list-timers holy-backup.timer
sudo systemctl status holy-backup.service holy-backup.timer
sudo cat /srv/engineering/.holy-backup/last-success
```

The last-success record contains capture epoch, snapshot ID and added packed bytes. Compare the epoch against the expected backup schedule and verify the snapshot independently. If capture reports a thaw failure, check the engineering slice's freezer state and the private capture logs before restarting the timer. The backup unit retains CPU, memory and I/O controls. Size engineering work for the available storage and memory.

## Authorized reboot

Close engineering sessions and record the backup schedule. If the timer was enabled, disable it temporarily with `sudo systemctl disable --now holy-backup.timer` and let an in-progress backup finish. An enabled timer can fire after reboot before manual unlock. Verify console access, recovery keys and the exact device. Unmount `/srv/engineering` before closing the mapping.

After boot, verify the recorded volume and LUKS UUID, then on the admin connection use the recorded numeric ID.

```sh
sudo cryptsetup open "/dev/disk/by-id/scsi-0HC_Volume_${VOLUME_ID}" holy-engineering
sudo mount /srv/engineering
sudo /usr/local/bin/holy-engineering-shell --check
```

Confirm the mounted filesystem UUID matches the inventory and the engineering login works. Restore the previously enabled schedule with `sudo systemctl enable --now holy-backup.timer`. Check the timer and a fresh successful snapshot. See [recovery](recovery.md) for missing or damaged storage.
