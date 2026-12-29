# New installation

These instructions cover a new infrastructure host with an encrypted engineering volume. For an existing host, see [controller replacement](recovery.md#replace-a-controller). Maintain an existing dispatcher deployment from its [pinned release](recovery.md#legacy-deployments).

## 1. Prepare the controller

Use a recent Mac with Git, Make, Python 3.13 and OpenSSH with `sntrup761x25519-sha512@openssh.com` in `ssh -Q kex`. Start at the repository root. Use a new private configuration directory. The copy commands deliberately refuse to replace existing files.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
make deps
make check
umask 077
cfg="$HOME/.config/holy"
mkdir -p "$cfg"
cp -n inventory/hetzner.example.toml "$cfg/deployment.toml"
cp -n inventory/credentials.example.toml "$cfg/credentials.toml"
export PROJECT="$PWD/profiles/borrowser.toml"
export DEPLOYMENT="$cfg/deployment.toml"
export CREDENTIALS="$cfg/credentials.toml"
ssh_config="$cfg/ssh config"
python -B scripts/holy-config.py preview \
  --project "$PROJECT" --deployment "$DEPLOYMENT" --credentials "$CREDENTIALS"
```

Replace the synthetic values with your private [host configuration](configuration.md). For initial provisioning, omit the unallocated server, firewall and volume IDs. Set the credential reference's `token_env` to `HCLOUD_TOKEN` for the commands below. Choose a dedicated Hetzner project with independent console access and account recovery. Generate two passphrase-protected Ed25519 keys, one for the administrator and one for the service user. Register only the admin public key with Hetzner. Put its key ID in the deployment and both public key paths in the credential references.

Throughout this guide, commands using `holy-admin`, `holy-engineer`, `holy-engineering`, or `/srv/engineering` illustrate a reference layout. Substitute the corresponding configured admin user and SSH alias, service user and SSH alias, mapper, and mount point in operator commands. The private SSH configuration must agree with the deployment's admin alias and user.

## 2. Establish the host

Review the cost, placement, capacity and public IPv4 TCP/22 ingress. Use the configured host aliases. Supply a project-scoped read/write `HCLOUD_TOKEN` privately in the controller environment for creation.

```sh
make provision CREATE=1
unset HCLOUD_TOKEN
```

Match the server, firewall and volume IDs in the Console. Save them in the private deployment file. Use `make provision` with a read-only token for subsequent audits. After an interruption inspect existing resources before attempting creation again.

From the authenticated [Hetzner console](https://docs.hetzner.com/cloud/servers/getting-started/vnc-console/), establish a recovery password for `holy-admin`, test a separate console login with `sudo -n id` and lock any temporary root password. Obtain the host key independently using `cat /etc/ssh/ssh_host_ed25519_key.pub` and `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Put `holy-server ssh-ed25519 BASE64_FROM_CONSOLE` in `~/.config/holy/known_hosts`. Compare its fingerprint with `ssh-keygen -lf ~/.config/holy/known_hosts`.

Set the guide's ssh_config variable to the same path as the private OpenSSH configuration in `ssh.config_file`. Replace the address, account names, aliases, and key paths. Use your chosen host-key alias consistently in the pinned known-hosts file.

```sshconfig
Host holy-admin
  User holy-admin
  IdentityFile ~/.ssh/holy-admin
Host holy-engineering
  User holy-engineer
  IdentityFile ~/.ssh/holy-engineer
Host holy-admin holy-engineering
  HostName SERVER_PUBLIC_IPV4
  HostKeyAlias holy-server
  UserKnownHostsFile ~/.config/holy/known_hosts
  GlobalKnownHostsFile /dev/null
  HostKeyAlgorithms ssh-ed25519
  StrictHostKeyChecking yes
  UpdateHostKeys no
  IdentitiesOnly yes
  ForwardAgent no
```

Load the admin key with `ssh-add ~/.ssh/holy-admin`. Keep the console open while checking a new login and applying the host firewall.

```sh
ssh -F "$ssh_config" holy-admin 'id -un && sudo -n id'
make configure CONSOLE_VERIFIED=1
ssh -F "$ssh_config" holy-admin 'sudo ufw status verbose'
```

Verify a new pinned key login succeeds and root SSH, password authentication and an untrusted host key fail. Keep the console available for recovery.

## 3. Initialize encrypted storage once

Use only the exact, newly created raw Volume recorded in the private deployment.
Independently match its numeric ID, current attachment and size in Hetzner
Console. On admin SSH, open a root Bash session with `sudo -i`.
Use the following block only after explicit initialization approval for that
ID. It exits the subshell on a failed check or if any signature is detected.

```bash
(
  set -euo pipefail
  read -r -p 'Approved new Hetzner Volume ID: ' volume_id
  [[ "$volume_id" =~ ^[1-9][0-9]*$ ]]
  device="/dev/disk/by-id/scsi-0HC_Volume_${volume_id}"
  [[ -b "$device" ]]
  disk=$(readlink -e "$device")
  lsblk -o NAME,PATH,SIZE,TYPE,FSTYPE,MOUNTPOINTS,SERIAL "$device"
  read -r -p "After checking the ID, size and attachment, type INITIALIZE-$volume_id: " approval
  [[ "$approval" == "INITIALIZE-$volume_id" ]]
  [[ "$(readlink -e "$device")" == "$disk" ]]
  [[ "$(lsblk -nr -o TYPE "$device")" == disk ]]
  [[ -z "$(lsblk -dnro MOUNTPOINTS "$device")" ]]
  signatures=$(wipefs --no-act --noheadings --output TYPE "$device")
  [[ -z "$signatures" ]]
  probe_status=0
  blkid -p "$device" || probe_status=$?
  [[ "$probe_status" == 2 ]]
  [[ ! -e /dev/mapper/holy-engineering ]]

  cryptsetup luksFormat --type luks2 --cipher aes-xts-plain64 \
    --key-size 512 --pbkdf argon2id "$device"
  cryptsetup open "$device" holy-engineering
  signatures=$(wipefs --no-act --noheadings --output TYPE /dev/mapper/holy-engineering)
  [[ -z "$signatures" ]]
  mkfs.ext4 /dev/mapper/holy-engineering
  cryptsetup luksAddKey --pbkdf argon2id "$device"
  cryptsetup open --test-passphrase "$device"
  cryptsetup luksUUID "$device"
  blkid -s UUID -o value /dev/mapper/holy-engineering
)
```

Enter secrets only at the cryptsetup prompts. Test the separate recovery passphrase. Back up the LUKS2 header off-host using `cryptsetup luksHeaderBackup`. Record the volume ID and both UUIDs independently and fill in the private deployment. On interruption inspect the existing header, mapping and filesystem before continuing. Never repeat formatting to repair an existing installation.

From the controller run `make storage` then `make development`. The playbooks verify the mount, provision the engineering home and install the development tools. Confirm `holy-engineer` has no sudo grant. Log in using `ssh -F "$ssh_config" holy-engineering`. In a private terminal run `codex login --device-auth` then `codex login status` using the subscription account. Confirm included allowance, zero spendable credits and disabled automatic reload.

## 4. Verify the host and configure backups

Complete [backup setup](recovery.md#configure-server-backups) and verify a successful capture. Use the [operations checks](operations.md#resource-and-storage-checks) to confirm storage, capacity and backup freshness.
