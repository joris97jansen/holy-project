# holy-project

Ansible configuration for `holy-server`, a persistent Hetzner Cloud host for
future Borrowser and Continuum development. HS2 configures the host, direct
OpenSSH access, updates and encrypted engineering storage. Codex, development tooling,
persistent sessions and production backups belong to later issues.

| Path | Purpose |
| --- | --- |
| `inventory/example.yml` | Public example to copy outside the checkout. |
| `playbooks/`, `tasks/` | Provision, configure and mount engineering storage. |
| `ansible.cfg`, `requirements.*`, `Makefile` | Controller settings, dependencies and entry points. |
| `cloud.yml`, `local.yml`, `server.yml`, `bootstrap.sh` | Guards for the retired entry points. |
| `.ssh/`, `vars/` | Historical Vault files. Leave these untouched. |
| `.pre-commit-config.yaml`, `scripts/` | Optional legacy Vault header check. |

## Deployment status

`holy-server` is deployed on a Hetzner CPX22 in Helsinki (`hel1`) with two
shared AMD x86-64 vCPUs, 4 GB RAM, an 80 GB OS disk, and Ubuntu 24.04 LTS AMD64.
It has one Primary IPv4, one Primary IPv6, the `holy-firewall` Cloud Firewall,
and an attached 100 GB `holy-engineering` Volume. The confirmed monthly quote
on 8 December 2026 was €27.48 including 21% VAT.

The initial and post-migration live cloud audits made zero changes.
Independent Hetzner Console recovery was verified. The Cloud Firewall and
UFW have the public IPv4 TCP 22 rule. Pinned admin SSH succeeded after the
change and negotiated `sntrup761x25519-sha512@openssh.com`. The repeat host
configuration made zero changes. Independent external IPv4 HTTP/HTTPS and
IPv6 ingress tests are pending.

The engineering Volume uses LUKS2 with AES-256-XTS and two Argon2id keyslots.
The recovery passphrase test passed and the off-host header backup was verified
by hash. The non-root engineering account logged in with its home and SSH key
authorization on the encrypted ext4 mount. The repeat storage run made zero
changes. After a controlled reboot, admin SSH worked, the Volume stayed locked,
and engineering SSH was rejected. The underlying mountpoint was empty and
unwritable by engineering. A fresh Hetzner Console login with sudo verified
independent recovery. Interactive unlock and verified UUID mounting restored
engineering SSH. Post-recovery storage configuration made zero changes.
Post-reboot SSH policy, host firewall and security update checks passed.

The public inventory uses an illustrative `cx33` in `nbg1`. Set the approved
type, location, and capacity in the private inventory, and confirm image
availability, quota, VAT, and the full quote in the target project before
ordering. Provisioning uses the selected type and location exactly.

## Prepare the Mac and accounts

1. Use Python 3.12 or 3.13 on the Mac and an OpenSSH client whose `ssh -Q kex`
   includes `sntrup761x25519-sha512@openssh.com`. This is the hybrid choice
   for Noble's maintained OpenSSH 9.6p1. Prefer ML-KEM on a future server
   release once both endpoint binaries support it. Review
   [OpenSSH's PQ guidance](https://www.openssh.org/pq.html) and
   [Ubuntu's OpenSSH documentation](https://ubuntu.com/server/docs/service-openssh/).
2. Prepare a dedicated Hetzner Cloud project and Console login with MFA and
   independent account recovery. Prepare a fresh project-scoped API token
   with read/write access for creation and authorized protection repairs.
   Use a read-only token for ordinary audits. Supply
   `HCLOUD_TOKEN` from your password manager or a hidden terminal prompt
   in the controller environment. Unset it when finished. Keep the token,
   private keys, live inventory, fingerprints and recovery material outside
   the checkout. Never put secrets in CLI arguments, cloud-init or playbook
   output.
3. Generate two passphrase-protected Ed25519 keys with `ssh-keygen -t ed25519`.
   Use `~/.ssh/holy-admin` and `~/.ssh/holy-engineer` or equivalent private
   paths. Register only the admin **public** key in the dedicated Hetzner
   project and record its numeric ID. Keep both private keys on the Mac.
4. Confirm the Mac can make outbound IPv4 SSH connections on TCP 22.
5. Prepare a fresh high-entropy LUKS passphrase and a separate high-entropy
   recovery passphrase. Keep both accessible independently of holy-server.

From the checkout on the Mac:

```sh
python3.13 -m venv .venv
. .venv/bin/activate
make deps
make check
python -m pip install ansible-lint yamllint
make lint
```

`make check` is the default and uses the public example for syntax checks.
`make cuc-diff` copies unstaged changes and untracked files on macOS. Inspect
the result before sharing it.

## Deploy and establish trust

Create an owner-only private inventory outside the checkout.

```sh
umask 077
mkdir -p "$HOME/.config/holy-server"
cp inventory/example.yml "$HOME/.config/holy-server/inventory.yml"
export INVENTORY="$HOME/.config/holy-server/inventory.yml"
```

Fill in the approved type, location and Volume capacity, the two public keys
and the registered key ID. The Hetzner Firewall and UFW allow public IPv4
connections on TCP 22. SSH requires an authorized key. Both firewalls deny
other unsolicited inbound TCP and UDP connections, including SSH over IPv6.
Use one operator for cloud changes in the dedicated project.

After approval of the resources, costs, ingress policy and credential use:

```sh
make provision ARGS='-e holy_create=true'
```

Record the firewall, server and Volume IDs in the private inventory from
Hetzner Console. The playbook creates resources with create-only requests
and starts the server after checking the firewall and applying protections.
Subsequent `make provision` is read-only. It uses those exact IDs and checks
placement, capacity, attachments, protections and the exact firewall rule.
It stops on drift.

After an interrupted run, inspect the Console and compare the project
activity, creation time, configuration and attachment of every created object.
Record only IDs you can independently attribute to the approved run. If all
IDs are recorded and protections are missing, explicitly approve the repair
and run `make provision ARGS='-e holy_repair_protection=true'` with a
read/write token. If resources are still missing, explicitly retry creation
with `holy_create=true`. Include `holy_repair_protection=true` only if missing
protections on the recorded resources were also approved for repair. Where the
server was left off, audit the resources before manually starting it in the
Console. Treat an unexplained resource or ID mismatch as a stop condition.

Use the [Hetzner browser console](https://docs.hetzner.com/cloud/servers/getting-started/vnc-console/)
with a separately authenticated Console session. Use **Rescue → Reset Root
Password** when necessary to gain a console login. Log in through the browser
console, set a fresh password for `holy-admin` with `passwd holy-admin`, then
verify that account can log in and run `sudo -n id` from a new console session.
Lock the temporary root password with `sudo passwd -l root` after verification.
Store the admin console password in the operator's password manager. Its use
is limited to local console login by the SSH policy.

In the authenticated browser console, get the server's Ed25519 host public
key and fingerprint:

```sh
cat /etc/ssh/ssh_host_ed25519_key.pub
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

Copy the exact key type and base64 from that console into the Mac's
`~/.config/holy-server/known_hosts` as a line of the form
`holy-server-hs2 ssh-ed25519 BASE64_FROM_CONSOLE`. Compare its fingerprint with
`ssh-keygen -lf ~/.config/holy-server/known_hosts`. Use the same host key pin
for all aliases. A key change requires a fresh authenticated Console check.

Set the following in a dedicated `~/.config/holy-server/ssh_config`, substituting
the server IPv4 from the Console. Add
`ansible_ssh_common_args: '-F /absolute/path/to/ssh_config'` next to
`ansible_host` in the private inventory. Load the admin key into the Mac's
SSH agent for Ansible or configure an equivalent local key provider.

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

Verify a fresh admin SSH login over IPv4. Keep the tested
Hetzner Console session available while you enable the host firewall.

```sh
ssh -F ~/.config/holy-server/ssh_config holy-admin 'id -un; sudo -n id'
make configure ARGS='-e holy_console_verified=true'
```

Once UFW is active with the intended policy, routine `make configure`
verifies it without requiring console confirmation again. An unexpected or
obsolete rule causes a failure before any UFW changes.

## Verify SSH and inbound policy

On the Mac, use the SSH aliases and pin from above. Keep the verified Console
session available and run these checks from fresh connections.

```sh
ssh -F ~/.config/holy-server/ssh_config -v holy-admin 'id -un; sudo -n id'
ssh -F ~/.config/holy-server/ssh_config -o KexAlgorithms=curve25519-sha256 holy-admin true
ssh -F ~/.config/holy-server/ssh_config -l root holy-admin true
ssh -F ~/.config/holy-server/ssh_config -o PubkeyAuthentication=no \
  -o PreferredAuthentications=password,keyboard-interactive holy-admin true
ssh -F ~/.config/holy-server/ssh_config -o HostKeyAlias=holy-server-untrusted-test holy-admin true
```

Check the positive client's negotiated KEX and confirmed pin. Expect the
classical-only request to fail with no matching KEX, and root and password
tests to fail after establishing host identity. The untrusted alias should
fail host-key verification. Hybrid KEX protects session key establishment.
The Ed25519 host and user signatures are classical.

Run `make provision` to audit the exact cloud rule. Check `sudo ufw status verbose`,
`sudo ufw show raw`, `sudo nft list ruleset`, and `sudo ss -lntup`. Over
IPv4, confirm TCP 22 reaches the pinned OpenSSH service and that an
unauthorized client cannot authenticate. Check that TCP 80 and 443 are
unreachable. Over IPv6, test that all three ports are unreachable after
checking the test network's IPv6 connectivity to an independent service.
If the client network intercepts HTTP or HTTPS, use a short server-side
packet capture to check whether the probes reached the server.

To migrate a host with the earlier source-restricted policy, keep the
independently authenticated Console open. Add
`sudo ufw allow from 0.0.0.0/0 to any port 22 proto tcp` on the host. Set the
Cloud Firewall to one inbound TCP 22 rule with source `0.0.0.0/0`. Verify
a fresh pinned SSH login before deleting the redundant individual IPv4
rules from UFW. Run `make provision` and `make configure` to verify both
firewalls.

If access fails or a check reports drift, use the Console. Compare the
attached cloud firewall with `sudo ufw show added` and
`sudo ufw status verbose`. Check `sudo sshd -T`,
`systemctl status ssh.socket ssh.service` and `sudo journalctl -u ssh`.
Ubuntu's SSH socket activation is supported on port 22.

## Initialize and mount the engineering Volume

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

Enter unlock and recovery material only at the cryptsetup prompts. Use the
recovery passphrase for the test. The 512-bit XTS key contains two 256-bit AES
keys. For recovery from LUKS metadata damage, keep a `cryptsetup luksHeaderBackup`
copy in secure off-host storage along with the recorded Volume ID and UUIDs.
If interrupted after LUKS formatting, use the existing header. Inspect the
exact mapper and filesystem signatures before authorizing any remaining
initialization step separately.

Record the LUKS and ext4 UUIDs in the inventory. Then run `make storage` from
the Mac. It verifies the LUKS2 header, cipher, PBKDF, mapping and filesystem
identity before mounting at `/srv/engineering`. The engineering home and its
SSH key are inside that mount. The underlying directory has no engineering
home and is root-owned. The engineering account has no supplementary groups.
It receives its own SSH key with no forwarding and no access to admin, cloud,
AWS or Codex credentials from provisioning.

Use `ssh -F ~/.config/holy-server/ssh_config holy-engineering` to connect after
mounting. Check `id` and `findmnt /srv/engineering`. As admin, read the output
of `sudo -n -l -U holy-engineer` for any command grants. From the engineering
session, verify that `sudo -n id` is denied. Verify `swapon --show`
is empty and `findmnt --mountpoint /tmp` and `findmnt --mountpoint /var/tmp`
show tmpfs. Userspace core dumps are disabled. Keep workload files
and credentials under the encrypted home and avoid putting secrets in commands
or system logs. Encryption protects the attached Volume at rest. The OS disk
and normal system logs are outside that boundary, and an unlocked Volume is
accessible to a compromised running host or hypervisor.

## Maintain, reboot and recover

Ubuntu security updates run via the standard apt timers. Reboots are
operator-controlled. Use `make configure` to reapply host policy and update
packages. Review `systemctl list-timers 'apt-*'`, `sudo unattended-upgrade --dry-run`
and `/var/log/unattended-upgrades/`. Check `/run/reboot-required` after updates.

Before a controlled reboot, end engineering sessions and stop workloads.
Unmount with `sudo umount /srv/engineering` and close with
`sudo cryptsetup close holy-engineering`. If unmount reports busy, identify and
stop the processes before proceeding. Reboot via `sudo systemctl reboot`.
Verify administrative SSH and independent Console access after boot, and
verify engineering SSH fails while the mount is absent. Unlock interactively:

```sh
sudo cryptsetup open /dev/disk/by-id/scsi-0HC_Volume_VOLUME_ID holy-engineering
sudo mount /srv/engineering
findmnt --mountpoint /srv/engineering
```

The stable provider by-id path names the encrypted device. The fstab entry
names the ext4 UUID with `noauto`. Use the exact mapper name `holy-engineering`
when unlocking or closing the Volume. Admin SSH and Console access work
independently of the Volume. Protected work can resume after the operator
unlocks and mounts it. If SSH access is unavailable, use the Console, or
the [Hetzner root password reset](https://docs.hetzner.com/cloud/servers/how-to-rescue/reset-password/)
and Console login when needed. Restore access by checking the two firewalls
and the SSH service.

Plan any capacity change as separate maintenance. Confirm the approved
target, cost and recovery copy. Use Hetzner Console to rescale compute with
the desired OS disk behavior. Volume sizes only grow. After approved cloud
growth, extend the open LUKS mapping with `cryptsetup resize holy-engineering`
and extend ext4 with `resize2fs /dev/mapper/holy-engineering` after checking
the device and filesystem. Update inventory to match the verified result.
Re-run `make provision` to verify the resource identities and capacity after maintenance. Provisioning
has no resize, rebuild, replacement or deletion path.

HS2 is accepted after recording live resource capacity, a clean repeated
provision/configure/storage run, the SSH and public ingress checks, LUKS and
account checks, security update status, independent Console access and a
controlled reboot with manual storage recovery.
