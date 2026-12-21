# New installation

Already have a running server? Use [controller replacement](recovery.md#replace-a-controller). The procedure here creates infrastructure, formats a new volume and initializes a new ledger.

## 1. Prepare the controller

Use a recent Mac with Git, Make, Python 3.13 and OpenSSH with `sntrup761x25519-sha512@openssh.com` in `ssh -Q kex`. Start at the repository root. Use a new private configuration directory. The copy commands deliberately refuse to replace existing files.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
make deps
make check
umask 077
export INVENTORY="$HOME/.config/holy-server/inventory.yml"
mkdir -p "$HOME/.config/holy-server"
cp -n inventory/example.yml "$INVENTORY"
cp -n inventory/target.example.json "$HOME/.config/holy-server/target.json"
```

Complete the [target configuration](configuration.md) before deploying. Run `./holy config validate`. Record the reviewed source digest privately. Choose a dedicated Hetzner project with independent console access and account recovery. Generate two passphrase-protected keys with `ssh-keygen -t ed25519`, one each for `~/.ssh/holy-admin` and `~/.ssh/holy-engineer`. Back them up securely. Register only the admin public key with Hetzner. Put both public keys and the registered key ID in the private inventory.

## 2. Establish the host

Review the cost, placement, capacity and public IPv4 TCP/22 ingress. Use the inventory's fixed host aliases. Supply a project-scoped read/write `HCLOUD_TOKEN` privately in the controller environment for creation.

```sh
make provision ARGS='-e holy_create=true'
unset HCLOUD_TOKEN
```

Match the server, firewall and volume IDs in the Console. Save them in the inventory. Use `make provision` with a read-only token for subsequent audits. After an interruption inspect existing resources before attempting creation again.

From the authenticated [Hetzner console](https://docs.hetzner.com/cloud/servers/getting-started/vnc-console/), establish a recovery password for `holy-admin`, test a separate console login with `sudo -n id` and lock any temporary root password. Obtain the host key independently using `cat /etc/ssh/ssh_host_ed25519_key.pub` and `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`. Put `holy-server-hs2 ssh-ed25519 BASE64_FROM_CONSOLE` in `~/.config/holy-server/known_hosts`. Compare its fingerprint with `ssh-keygen -lf ~/.config/holy-server/known_hosts`.

Create `~/.config/holy-server/ssh_config` from this example. Replace the address and adjust key paths. Put `ansible_ssh_common_args: '-F /absolute/path/to/ssh_config'` beside `ansible_host` in the private inventory.

```sshconfig
Host holy-admin
  User holy-admin
  IdentityFile ~/.ssh/holy-admin
Host holy-engineering
  User holy-engineer
  IdentityFile ~/.ssh/holy-engineer
Host holy-admin holy-engineering
  HostName SERVER_PUBLIC_IPV4
  HostKeyAlias holy-server-hs2
  UserKnownHostsFile ~/.config/holy-server/known_hosts
  GlobalKnownHostsFile /dev/null
  HostKeyAlgorithms ssh-ed25519
  StrictHostKeyChecking yes
  UpdateHostKeys no
  IdentitiesOnly yes
  ForwardAgent no
```

Load the admin key with `ssh-add ~/.ssh/holy-admin`. Keep the console open while checking a new login and applying the host firewall.

```sh
ssh -F ~/.config/holy-server/ssh_config holy-admin 'id -un && sudo -n id'
make configure ARGS='-e holy_console_verified=true'
ssh -F ~/.config/holy-server/ssh_config holy-admin 'sudo ufw status verbose'
```

Verify a new pinned key login succeeds and root SSH, password authentication and an untrusted host key fail. Keep the console available for recovery.

## 3. Initialize encrypted storage once

Use only the exact, newly created raw Volume recorded in the inventory.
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

Enter secrets only at the cryptsetup prompts. Test the separate recovery passphrase. Back up the LUKS2 header off-host using `cryptsetup luksHeaderBackup`. Record the volume ID and both UUIDs independently and fill in the private inventory. On interruption inspect the existing header, mapping and filesystem before continuing. Never repeat formatting to repair an existing installation.

From the controller run `make storage` then `make development`. The playbooks verify the mount, provision the engineering home and install the development tools. Confirm `holy-engineer` has no sudo grant. Log in using `ssh -F ~/.config/holy-server/ssh_config holy-engineering`. In a private terminal run `codex login --device-auth` then `codex login status` using the subscription account. Confirm included allowance, zero spendable credits and disabled automatic reload.

## 4. Commission backups and offline inputs

Complete [backup setup](recovery.md#configure-server-backups) and verify a successful capture. On the controller run `make hs5` with the private inventory exported. Both services must be stopped. This installs the coordinator and policies. It does not initialize the ledger or submit work.

Prepare Rust inputs as an unprivileged operator on a trusted build machine. Use a clean checkout of the reviewed target base, an empty Cargo home and verified Rust 1.92.0 for Linux x86-64 with rustfmt and Clippy. From the project root run `cargo vendor --locked --versioned-dirs "$staging/vendor"` with `staging` set to an empty staging directory. Review the lockfile, vendored sources and tool provenance. The isolated runner supports a crates.io vendor seed. Install these inputs on the host while stopped.

| Destination | Required contents |
| --- | --- |
| `/usr/local/lib/holy-hs5/rust-1.92.0` | Complete toolchain with executable tools in `bin/` |
| `/srv/engineering/.holy-hs5-qualification/vendor` | Versioned vendor tree for the approved lockfile |
| `/srv/engineering/.holy-hs5-qualification/vendor-lock.sha256` | Only the SHA-256 of `Cargo.lock`, root-owned mode 0600 |

Keep tools and vendor data root-owned, readable and unwritable by the engineering account. A changed lockfile needs a new reviewed seed. See [security](../SECURITY.md) for installing the separate coordinator credential.

## 5. Start with an empty ledger

Initialize once from the admin SSH connection. First confirm that this is a new installation with no previous ledger or checkpoint.

```sh
sudo systemd-run --pipe --wait --collect --quiet \
  --slice="user-$(id -u holy-engineer).slice" \
  /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py initialize
```

From the controller set `SOURCE` to the reviewed SHA-256 from validation. Activate the definitions and check the reported results.

```sh
./holy config apply --revision "$SOURCE"
./holy config show
./holy config diff
./holy health
./holy status
```

Resolve any discrepancy before authorizing a real issue. Follow [operations](operations.md) for sequential startup, approvals and monitoring.
