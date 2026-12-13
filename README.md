# holy-project

Ansible configuration for `holy-server`, a persistent Hetzner Cloud host for
Borrowser development. HS2 configures the host, direct OpenSSH access, updates
and encrypted engineering storage. HS3 provides a persistent Codex workflow
with tmux. Live commissioning verified the interactive sandbox and a
disposable edit-and-test run during complete client disconnection.

| Path | Purpose |
| --- | --- |
| `inventory/example.yml` | Public example to copy outside the checkout. |
| `playbooks/`, `tasks/` | Provision the host, configure storage and software, and install engineering backups. |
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

Once a controlled reboot is authorized, verify pinned admin SSH, an
independent Hetzner Console login with sudo, and access to the off-host
LUKS recovery material. End engineering sessions and stop workloads.
With HS4 installed, record whether the timer was enabled, disable it
temporarily, and wait for any active backup to finish. Take a final manual
backup and refresh the independent recovery manifest for that snapshot.

```sh
systemctl is-enabled holy-backup.timer
sudo systemctl disable --now holy-backup.timer
sudo systemctl start holy-backup.service
systemctl is-active holy-backup.timer holy-backup.service
systemctl show "user-$(id -u holy-engineer).slice" -p FreezerState
sudo test ! -e /run/holy-backup/frozen-slice
ps -u holy-engineer -o pid,etimes,comm
```

Verify the new recovery point off-host. Proceed once both units are idle,
the engineering slice has thawed, and no engineering processes remain.

```sh
sudo umount /srv/engineering &&
sudo cryptsetup close holy-engineering &&
sudo systemctl reboot
```

If unmount reports busy, identify and stop the processes before proceeding.
After boot, verify admin SSH and Console access. Use pinned engineering SSH
to try interactive login and a non-interactive command. Both should be
rejected while the Volume is locked. An explicit
`sudo systemctl start holy-backup.service` should
fail storage preflight. Use `findmnt --mountpoint /srv/engineering` and
`sudo ls -A /srv/engineering` to confirm the unmounted OS directory stays
empty. Unlock interactively:

```sh
sudo cryptsetup open /dev/disk/by-id/scsi-0HC_Volume_VOLUME_ID holy-engineering
sudo mount /srv/engineering
sudo /usr/local/bin/holy-engineering-shell --check
sudo /usr/local/sbin/holy-engineering-backup --check-credentials
```

The stable provider by-id path names the encrypted device. The fstab entry
names the ext4 UUID with `noauto`. Use the exact mapper name `holy-engineering`
when unlocking or closing the Volume. Admin SSH and Console access work
independently of the Volume. Verify the last-success marker still identifies
the recorded recovery point, then verify engineering login and resume a
persisted disposable Codex session in a new tmux session. Run a manual
backup and check the new marker. If the timer was enabled before the test,
run `sudo systemctl enable --now holy-backup.timer` and check its next run
and the backup journal.
If SSH access is unavailable, use the Console, or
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

## Install or update the development environment

After review and authorization for live configuration, use the existing pinned
admin connection and private inventory on the Mac. Follow the [unlock
procedure](#maintain-reboot-and-recover) if the engineering Volume is locked.
Stop engineering workloads before updating tooling. Run `make storage` before
the first HS4 development update to install the guarded engineering login shell.

```sh
export INVENTORY="$HOME/.config/holy-server/inventory.yml"
make development
```

The playbook requires the open LUKS2 mapping and filesystem recorded in the
inventory, mounted at `/srv/engineering`. Ubuntu Noble's signed APT repositories
provide Git, GitHub CLI, tmux, Bubblewrap, measurement tools and Borrowser's
Linux build dependencies. The playbook loads Ubuntu's AppArmor profile for
`/usr/bin/bwrap`. It seeds Codex's native managed policy in
`/etc/codex/requirements.toml`, then tests it as `holy-engineer` with
synthetic credential files and a disposable tmux socket. Existing TOML is
preserved. If provisioning reports conflicting settings, reconcile the
reported keys with the templates and rerun. Remove legacy `sandbox_mode`
and `sandbox_workspace_write` settings when migrating a user config.

Codex 0.175.0 and Rustup 1.29.1 come from checksum-pinned upstream Linux
releases. Update the version and corresponding SHA-256 together in
`playbooks/development.yml`, review the upstream release, and rerun the playbook.
Rustup selects Rust and its components from Borrowser's `rust-toolchain.toml`
when prepared in the checkout. The initial inspected pin is Rust 1.92.0 with
`rustfmt`, `clippy` and `rust-analyzer` on native AMD64. Repeat checkout
preparation after the repository pin changes.
Re-run the commissioning checks after tooling updates. [Codex release](https://github.com/openai/codex/releases/tag/rust-v0.175.0) · [Rustup release](https://blog.rust-lang.org/2026/09/01/Rustup-1.29.1/) · [OpenAI Linux sandbox setup](https://learn.chatgpt.com/docs/sandboxing#prerequisites)

## Connect and authenticate

Use the Mac Terminal or VS Code's integrated terminal with the existing pinned
SSH alias. Use a login shell so the storage check and engineering environment
run before you start tools. VS Code Remote SSH requires a separate integration
decision because SSH forwarding is disabled.

```sh
ssh -F ~/.config/holy-server/ssh_config holy-engineering
```

As `holy-engineer`, enable device-code login in ChatGPT security settings or
have the workspace admin permit it. Use the URL and one-time code presented in
the terminal and confirm the account in the browser. Run login outside tmux or
any recording session. Sign out with `codex logout` when retiring access.
[OpenAI authentication](https://learn.chatgpt.com/docs/auth)

```sh
codex login --device-auth
codex login status
```

For GitHub, create an expiring fine-grained token restricted to
`joris97jansen/borrowser`. Set **Contents**, **Metadata**, **Issues**,
**Pull requests**, **Actions**, and **Commit statuses** to **Read-only**.
Grant zero account permissions. This scope supports Borrowser's existing
engineering and qualification workflows and is available for future HS5 use
after its own authorization. Publication and merging still require separate
approval. Use the hidden prompt below. GitHub CLI stores the token in
`$GH_CONFIG_DIR/hosts.yml` inside the private encrypted home. Check file
permissions without printing its contents. Revoke expired or retired
credentials in GitHub and run `gh auth logout --hostname github.com`.
[GitHub token permissions](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) · [GitHub CLI login](https://cli.github.com/manual/gh_auth_login)

```bash
if read -rsp 'Borrowser read-only GitHub token: ' borrowser_token; then
    printf '\n'
    printf '%s\n' "$borrowser_token" | gh auth login --hostname github.com \
        --git-protocol https --with-token --insecure-storage &&
        gh auth setup-git --hostname github.com
fi
unset borrowser_token
gh auth status --hostname github.com
gh api repos/joris97jansen/borrowser --jq .full_name
```

Keep admin keys, infrastructure credentials and personal auth caches off the
engineering host. Future publication requires separate approval. Use an
authorized operator checkout or a short-lived repository-scoped credential
with only the permissions the approved publish step needs. Keep write
credentials out of the running agent session.

## Work on Borrowser in tmux

Clone with full history. Read Borrowser's README, toolchain file, Makefile
and CI workflows from the checkout. Provision only approved existing personal
instructions in `$CODEX_HOME/AGENTS.md` and skills in `~/.agents/skills` if
needed. Verify the skills and their local dependencies on Linux. Follow
Borrowser's intake, planning, dedicated branch, implementation, independent
ChatGPT review and source-bound qualification steps. Obtain separate
authorization for publication, merging and AWS operations.

```sh
gh repo clone joris97jansen/borrowser "$HOME/borrowser"
cd "$HOME/borrowser"
# Prepare the approved checkout or worktree after creating the issue branch.
(
    set -e
    unset RUSTUP_TOOLCHAIN
    rustup install --no-self-update
    RUSTUP_AUTO_INSTALL=0 rustup show active-toolchain
    test "$(rustc -vV | sed -n 's/^host: //p')" = x86_64-unknown-linux-gnu
    rustup target list --installed | grep -Fx x86_64-unknown-linux-gnu
    cargo fmt --version
    cargo clippy --version
    rust-analyzer --version
    cargo fetch --locked
)
```

Confirm that Rustup reports the checkout's `rust-toolchain.toml` as the active
source and that preparation succeeds before launching Codex. The proxies under
`~/.local/share/rust-proxies/bin` dispatch to toolchains in `$RUSTUP_HOME`.
Cargo keeps its writable dependency cache in `$CARGO_HOME`.

```sh
tmux new-session -A -s borrowser
# In the pane, change to the prepared branch or worktree before starting Codex.
codex --no-daemon
```

Use `--no-daemon` with Codex 0.175.0 for fresh and resumed sessions. The
embedded app server runs from the pinned installation under `~/.local/opt`,
which the command sandbox can read. The shared background server's executable
under `$CODEX_HOME/packages` is outside the sandbox's readable paths.
[Codex CLI options](https://learn.chatgpt.com/docs/cli/reference)

Keep worktrees under the engineering home. Verify `holy-development` and
operator approvals via `/status`. Ordinary commands have workspace, Cargo
cache and encrypted scratch write access. Git metadata is protected. The
profile keeps the memory-backed tmux socket and credential files outside
ordinary command access and disables command networking. The Codex client
itself can authenticate and refresh credentials. Command shells inherit the
environment from the checked login instead of rerunning its mount check inside
the sandbox. Use the operator shell for
GitHub access and dependency downloads. Explicitly approved out-of-sandbox
commands run with the engineering account's access, which may include its
credentials. Keep secrets out of command arguments and the launch environment.
[Codex permission profiles](https://learn.chatgpt.com/docs/permissions)

Use one engineering workload at a time. Cargo, Borrowser's Clippy targets
and Rust test harnesses default to one worker. Review commands that explicitly
override parallelism.

Detach with `Ctrl-b d` and exit SSH. Reconnect using the same alias, run
`tmux ls` and `tmux attach-session -t borrowser`, and inspect the pane and
repository diff. Reply to an approval prompt only after reviewing the
requested action. To stop, interrupt the active turn with `Ctrl-c`, run
`/exit`, and exit the pane shell when work has stopped. If the CLI has
exited, run `codex --no-daemon resume` from the same checkout and select the
session, or pass its ID to `resume`. tmux survives client disconnects. After a
server reboot, unlock the Volume and start a new tmux session to inspect and
resume persisted work.

If engineering login fails, check the mount and UUID from the pinned admin
connection. If Codex's sandbox fails, inspect the installed `bwrap` and
AppArmor profile before starting work. If a build runs out of space or is
killed, check the encrypted scratch directory, filesystem usage, and the
kernel journal before retrying. Keep swap disabled. HS4 covers backups and
recovery. Complete its required recovery verification before using the server
for valuable unattended work.

## Commission HS3 and record measurements

1. Apply `make development` and repeat it to check idempotence. From a fresh
   engineering login record `id`, `codex --version`, `gh --version`,
   `tmux -V`, `rustup --version`, and installed APT versions and origins with
   `dpkg-query -W` and `apt-cache policy` for the playbook's package list.
   Verify `sudo -n id` is denied and audit effective grants as admin with
   `sudo -n -l -U holy-engineer`. Inspect the engineering account's credential
   locations and environment variable **names** for unexpected admin, AWS,
   Hetzner or forwarded agent access. Record the playbook's positive and
   negative diagnostic probes. They exercise the named Linux sandbox with
   synthetic state.
2. Verify the token expires, selects only `joris97jansen/borrowser`, grants
   read-only access to Contents, Metadata, Issues, Pull requests, Actions, and
   Commit statuses, and has zero account permissions. Confirm authenticated
   reads of repository metadata, contents, issues, pull requests, workflow
   runs, and commit statuses without printing credentials. Authenticate Codex
   and clone as above. Record Borrowser's commit and tree, then record
   `rustc -vV`, `cargo -V`, `rustup component list --installed` and
   `rustup target list --installed` from the checkout. Use `findmnt -T` on the
   checkout, its target directory, `$CODEX_HOME`, `$GH_CONFIG_DIR`,
   `$CARGO_HOME`, `$RUSTUP_HOME` and `$TMPDIR` after they exist. They should all
   resolve to the encrypted Volume.
   Check that `/tmp` and `/var/tmp` remain tmpfs and `swapon --show` is empty.
3. Before starting a workload, record `vmstat 1 11`, `free -m`, and
   `df -h / /srv/engineering /tmp /var/tmp`. Use a private evidence directory
   under the encrypted home. After fetching dependencies, run the application's
   debug build and the focused addressing lane sequentially:

   ```sh
   evidence=$(mktemp -d "$HOME/hs3-acceptance.XXXXXXXX")
   /usr/bin/time -v -o "$evidence/build.time" cargo build --bin borrowser --locked --offline
   /usr/bin/time -v -o "$evidence/test.time" cargo test -p addressing --locked --offline
   /usr/bin/time -v -o "$evidence/conformance.time" env CARGO_NET_OFFLINE=true make conformance-addressing
   ```

   Record exit status, duration and peak process RSS for each. Sample
   `vmstat 1` during the runs and record engineering-account cgroup
   `memory.current` and `memory.peak` from
   `/sys/fs/cgroup/user.slice/user-$(id -u).slice/` where available. The cgroup
   peak may include earlier work and filesystem cache. During Codex work, also
   sample `ps -C codex -o pid,etimes,pcpu,rss,comm`. Repeat the disk and tmpfs
   readings, and use `du -sh` for the checkout, caches and scratch directory.
   These builds and tests provide HS3 commissioning evidence. Borrowser's
   full qualification runs through its existing GitHub Actions and any
   separately approved conformance lanes.
4. Create an isolated local branch from the recorded commit. In the interactive
   session, verify the active profile and review mode with `/status`, run a
   focused offline command, and confirm a write to a new file such as
   `$HOME/hs3-approval-probe` requests operator approval. Deny the request
   and confirm the file is absent. This checks the interactive policy and
   approval path.
   Assign one small
   disposable task such as adding a deterministic addressing regression case
   and running its targeted Cargo test offline. Start it in tmux, record the
   pane PID and UTC time, and close every Mac SSH connection to the server
   while the turn is in progress. On reconnect, compare the SSH journal's UTC
   disconnect and reconnect times with the Codex session's timestamped edit and
   test records. Inspect the diff and test outcome in the same tmux session.
   Verify attachment from both terminal clients. If an approval interrupts the
   run, confirm it waits safely and obtain a run with actual edit and test
   activity inside the disconnected interval. Keep the disposable branch local.

### Initial CPX22 measurements

With one Cargo worker and no swap, the offline debug build took 12m 41s and
peaked at 1,471 MiB process RSS. The addressing tests took 34s (51 passed) and
the focused conformance lane took 8m 32s (22 passed, 2 unsupported). Idle RAM
use was 441 MiB. The lowest available memory sampled during those runs was
2,547 MiB, and the kernel recorded no OOM events.

Codex added a disposable regression and passed all 52 addressing tests while
the MacBook was disconnected. That 28.1s turn used 2.26 CPU seconds in the
Codex process and peaked at 253 MiB sampled RSS. Reattachment worked from
Mac Terminal and VS Code's integrated terminal. At closeout the OS disk used
2.1 GiB and the encrypted Volume used 7.0 GiB. Keep one engineering workload
at a time on the current CPX22.

## Engineering backups and disaster recovery

The approved HS4 destination is a dedicated AWS S3 Standard bucket in
Frankfurt. See [commissioning results](#commissioning-results) for the
live qualification status. Restic 0.20.0
comes from the checksum-pinned upstream release. TLS authenticates the
endpoint and protects transport. AWS Signature Version 4 authenticates the
scoped writer. Restic uses AES-256-CTR for client-side encryption,
Poly1305-AES for integrity, and salted scrypt to derive the keys that protect
the repository master key in each key file. Object Lock and IAM control
deletion independently. AES-256 provides a margin against known generic
quantum search. The SSH hybrid KEX setting does not govern the backup TLS
connection. [Restic design](https://restic.readthedocs.io/en/stable/100_references.html#design) · [Installation](https://restic.readthedocs.io/en/stable/020_installation.html)

### Destination and credentials

December 2026 list rates below use €1 = $1.088 and 21% VAT. The existing
server is €27.48/month. Actual charges depend on rates, tax, versions,
requests and restored bytes.

| Destination | Incremental cost and recovery trade-off |
| --- | --- |
| AWS S3 Standard, Frankfurt | About €0.68–€1.36/month for 25–50 GiB before requests, including VAT. PUT/LIST cost $0.0054 per 1,000 and GET $0.00043 per 1,000 before VAT. Ingress is free and the first 100 GB/month of internet egress is free across eligible AWS services and regions. The first paid tier is $0.09/GB before VAT. IAM can limit lock deletion to a separate prefix. Version history survives writer overwrites, and Object Lock can protect those versions even from maintenance identities for a fixed period. [Frankfurt rates](https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/AmazonS3/current/eu-central-1/index.json) · [S3 pricing](https://aws.amazon.com/s3/pricing/) |
| Backblaze B2, Amsterdam | About €0.12–€0.31/month including VAT at 25–50 GB. The first 10 GB are free, paid storage is $6.95/TB before VAT, and egress is free up to three times average stored data and $0.01/GB thereafter. HTTPS, scoped keys and Object Lock are available. Confirm that the proposed key permits Restic's lock handling and denies deletion of repository versions before adopting this backend. [B2 pricing](https://www.backblaze.com/cloud-storage/pricing) · [B2 Object Lock](https://www.backblaze.com/docs/cloud-storage-object-lock) |
| Hetzner Storage Box BX11, Germany | €3.87/month including VAT for 1 TB, with included traffic. Pin the verified SFTP host key. The storage login can delete or replace the live repository. Provider-controlled read-only snapshots can preserve earlier views within the schedule and slot limits. It shares the provider with holy-server. [Storage Box pricing](https://www.hetzner.com/storage/storage-box/) · [Snapshot controls](https://docs.hetzner.com/storage/storage-box/snapshots/) |

AWS separates the provider and location from holy-server. A compromised
writer could read data, upload bogus backups, shadow good objects and
generate storage and request charges. Restore from independently recorded
provider versions in that case. Object Lock applies per object version from its upload date.
Restic deduplication can leave current snapshots relying on older packs,
so keep the version-deletion restriction in force and leave data expiration
disabled. [S3 Object Lock considerations](https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html)

After separate authorization, configure the destination off-host using the
[reviewed policy and bucket configuration](playbooks/files/backup-s3-policy.json).
Replace `BUCKET_NAME` privately. Each IAM entry is a separate policy document.

1. Enable S3 Block Public Access, bucket-owner-enforced ownership, versioning,
   default SSE-S3 and Object Lock with 14-day **compliance** retention. Require
   HTTPS in the bucket policy. Leave current and noncurrent data expiration
   disabled. The lifecycle rule aborts incomplete multipart uploads after
   seven days. Set a €5/month backup-resource billing alert and monitor
   versions. Use the equivalent billing currency and account for tax when
   setting the threshold. AWS Budgets notifications can lag charges and
   do not cap spending. [AWS Budgets](https://docs.aws.amazon.com/cost-management/latest/userguide/budgets-managing-costs.html)
2. With the off-host maintenance identity, run `restic init` at the
   `holy-server/` prefix using an independently generated recovery password.
   Use `restic key add` to add a separate routine password. Generate both
   with at least 256 bits of randomness. Keep the two passwords and AWS
   recovery and maintenance access in the operator's independent recovery
   store alongside the inventory, host trust records, and LUKS material.
   The separate recovery identity needs bucket and version listing and
   object and version reads. Reserve destructive grants for maintenance.
3. Use same-account dedicated identities. Attach `writer` as the routine IAM
   policy and permissions boundary. Keep the bucket policy deny-only and
   avoid any additional grants to the writer. Attach `recovery` to the
   off-host recovery identity and combine it with `maintenance_additions`
   for the off-host maintenance identity. Grant
   `approved_version_deletion_only` separately for authorized permanent
   deletion. Bucket setup and IAM administration use a separate operator
   identity. [IAM permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
4. The pinned Restic S3 client lists from prefixes ending with a slash,
   uses object HEAD and GET for reads, computes Content-MD5 for uploads,
   and removes locks with ordinary DeleteObject. It selects a 200 MiB
   multipart part size. Its upload path creates, uploads parts, completes
   or attempts to abort the initiated upload. The writer has scoped
   PutObject and AbortMultipartUpload. Off-host maintenance can inspect
   incomplete uploads and their parts. A killed process may leave one
   until the lifetime rule aborts it. Qualify both single-part and multipart
   operations on the actual locked bucket. [Pinned backend](https://github.com/restic/restic/blob/v0.20.0/internal/backend/s3/s3.go) · [S3 API permissions](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-with-s3-policy-actions.html)

Run `make backup` with scheduling disabled to create the credential
directory on the verified Volume. Install three single-line root:root
mode `0600` files named `restic-password`, `aws-access-key-id` and
`aws-secret-access-key` under root:root mode `0700`
`/srv/engineering/.holy-backup-credentials`. For example, from a private
root Bash session with the Volume unlocked and the backup timer stopped:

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

`holy-backup-storage.service` checks the host mount and the ownership,
mode and device of the credential sources before the backup service
starts. systemd's `LoadCredential` copies them into a temporary read-only
service credentials directory before setting up the backup mount
namespace. The runner checks the actual mounted device again inside that
namespace before it uses the copies. The persistent sources sit outside
the engineering home and its backup. `/etc/holy-backup` holds the filter.
The engineering account cannot read either credential location. Host root
can obtain routine material while the Volume is unlocked. Pause backups
before credential rotation or storage changes. [systemd credentials](https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html#LoadCredential=ID:PATH)

To rotate an AWS writer key, replace the files, verify a backup and revoke
the old key off-host. Revoke a suspected stolen key immediately. Changing a
Restic password changes a wrapper around the master key. Someone with the
master key can still read data encrypted under it, including previously
copied data. After master-key compromise, initialize a new repository and
use new credentials. Preserve the old repository separately for incident
recovery. [Restic threat model](https://restic.readthedocs.io/en/stable/100_references.html#threat-model)

### Capture and scheduling

The engineering shell checks the actual mounted device, raw LUKS UUID,
mapping dependency, ext4 UUID, and filesystem root for interactive and
non-interactive logins. Use that guarded shell for admin-launched engineer
commands. The backup service checks the same identities, pins the mount in
a private namespace and rejects nested mounts. Keep the underlying
mountpoint empty. After a reboot, work remains unavailable until the
operator unlocks and mounts the Volume.

The service freezes the systemd engineering user slice during the rsync
copy and Git coverage check in root-only scratch on the same Volume.
The backup unit requires the engineering user slice and starts after it.
This keeps the slice available through capture and cleanup when no
engineering processes are running.
Those two operations share a 90-second timeout. The freeze and thaw
requests each have a separate 10-second timeout, and each timeout has a
two-second kill grace. Checks around the copy and systemd stop cleanup
can extend the suspension beyond 90 seconds. The journal measures from
the initial freeze request through confirmed thaw, including cleanup
after a killed capture. Unresponsive kernel I/O or systemd can delay
recovery beyond those deadlines.
The slice thaws before database checks and upload. A detected engineering
process outside the slice or a Git transaction lock fails the capture. Use
the usual SSH/tmux entry points and schedule root-launched maintenance
outside captures. Files and rollouts are captured at a process-pause point.
An application can still have buffered writes or an interrupted edit, as
after a crash. For a deliberate checkpoint, finish the turn and Git
operations first. The service copies selected SQLite files with their WAL
or rollback journals, then checkpoints and quick-checks only the staged
copies. [systemd freezer](https://www.freedesktop.org/software/systemd/man/255/systemctl.html) · [Codex SQLite layout](https://github.com/openai/codex/blob/rust-v0.175.0/codex-rs/state/src/sqlite.rs)

See `playbooks/files/backup-filter` for exact rules. The backup includes
repositories, linked worktrees, Git metadata, staged, unstaged and untracked
work, private evidence and approved skills under the engineering home.
Keep each primary repository, worktree and required Git object store there.
The capture also includes a reference copy of managed Codex policy. The
filter excludes common secret stores, GitHub CLI credentials, shell history,
Cargo download caches, Rust and Codex installations, and disposable
caches. It skips a default Cargo `target` directory only when the parent
has a Cargo manifest and Cargo's cache tag is present. Source directories
called `target` are otherwise included. The three public TLS fixtures in
`crates/net/testdata` are included with all worktree edits. Other
`.pem`, `.key`, `.p12` and `.pfx` files remain excluded by default.
Sockets and devices are skipped. The
Codex allowlist retains config, instructions, rules, skills, rollouts,
session index and the pinned state, goal, memory, queue and thread history
databases. Client auth, daemon packages, and diagnostic logs are excluded.
Review the allowlist on Codex upgrades and requalify resumption. Secrets
entered into workspaces, Git history, config or conversations can still be
backed up. Reauthenticate after recovery.

The capture checks every copied Git worktree against its source index
and non-ignored untracked paths, and checks that its Git and common
metadata directories were staged. A tracked or non-ignored file that
would be omitted fails the run. Review the encrypted capture log for
the path and either relocate genuine auth material to an excluded
store or review a precise filter exception for engineering data. A
repository beneath an intentionally excluded directory is outside
scope. Keep source repositories and external Git object stores within
the included home or qualify their recovery separately. Run the
disposable regression with `python3 scripts/test-backup-capture.py`
using rsync 3 and the pinned Restic executable on PATH or in `RESTIC_BIN`.

After approval, use the pinned admin connection and private inventory.
Run `make storage`, `make development` and `make backup`. Set
`holy_backup_repository` to
`s3:https://s3.eu-central-1.amazonaws.com/<bucket>/holy-server`.
`holy_backup_schedule` defaults to false. With the destination initialized
and credentials installed, run a manual backup. Complete native failure
qualification and independently restore the backup through a successful
targeted test and actual Codex resumption. Then set the schedule to true,
rerun `make backup`, and verify a timer-triggered backup.

```sh
sudo systemctl start holy-backup.service
sudo systemctl status holy-backup-storage.service holy-backup.service holy-backup.timer
systemctl list-timers holy-backup.timer
sudo journalctl -u holy-backup-storage.service -u holy-backup.service --since today
```

The timer coalesces overlapping starts and attempts catch-up after a missed
calendar run. Start a manual backup after unlock if the catch-up failed
while locked. The service uses one Restic reader, 75% of one CPU, a
768 MiB memory ceiling, idle I/O priority, and an 8 MiB/s upload limit.
Each capture reads and stages the selected files before Restic deduplicates
uploads. Allow space for a second copy of selected files and the cache. An hourly
recovery point is the target in healthy operation. Capture and upload times,
outages, and locked storage can extend that interval. See the
[commissioning results](#commissioning-results) for measured resource
use and outstanding recovery checks. Only exit zero with a snapshot ID
advances the success marker. Restic exit 3 can leave a partial snapshot.
If an interrupted run leaves a repository lock, verify no backup or
maintenance is active before using `restic unlock` from the recovery
environment with lock-removal permission. Avoid removing active locks.

### Integrity and maintenance

Keep all completed snapshots initially for at least 14 days. After that,
retain at least seven days of hourly history and independently verified
weekly points as space permits. Run `restic check --read-data` from the
recovery environment with the writer quiesced. For read-only credentials,
use `restic --no-lock check --read-data` within that window. The journal
records run outcomes. The encrypted root-only directory
`/srv/engineering/.holy-backup` has the last attempt's private diagnostics.

Before removing anything, stop the timer, let the current backup finish,
and compare snapshot IDs with provider object version creation times and
your off-host recovery record. Keep a known-good point even after long
outages. Investigate unknown snapshots before deleting. Use `restic forget
--dry-run <ids>` before approving `restic forget <ids>`. Review
`restic prune --dry-run` before using `restic prune` to reclaim unreferenced
data. Use the off-host maintenance identity. S3 may retain noncurrent
versions after prune. Permanently delete them only after verifying the
remaining repository and required version history. Avoid automated
expiration based on client timestamps or tags.
[Restic append-only retention guidance](https://restic.readthedocs.io/en/stable/060_forget.html#security-considerations-in-append-only-mode)

### Restore and resume

In the independent recovery environment, verify the expected encrypted
mount and use a new directory on it for the target, cache and scratch.
Set `RESTIC_REPOSITORY` and supply the independent password through
`RESTIC_PASSWORD_FILE` or the prompt. Use the approved recovery identity.
Quiesce the writer for the check and choose a previously verified full
`SNAPSHOT_ID`.

```sh
restic --no-lock snapshots
restic --no-lock check --read-data
restic --no-lock ls "$SNAPSHOT_ID"
restic --no-lock restore "$SNAPSHOT_ID" --target "$RESTORE_DIR" --verify
```

Use `--include '<exact path from restic ls>'` for one file.

#### Reconstruct from version history

After an independently verified backup, pause both writer and maintenance
and record the bucket, prefix, Restic repository ID from `restic cat config`,
full snapshot ID, and expected Git and Codex evidence off-host. Record the
full provider key-to-version mapping while the repository is quiescent.
Include the snapshot object's version and every then-current config, key,
index, snapshot and pack version, including packs first uploaded for older
snapshots. Keep this manifest with the verified snapshot ID independently
of holy-server. Refresh it for each point designated for disaster recovery.
Compare it with maintenance plans before permanently deleting versions.

Collect the mapping with the read-only AWS identity, using the AWS CLI's
automatic pagination. Keep these records in the off-host recovery store.
The current delete markers remain part of the evidence. A key whose latest
entry is a delete marker has no current object to copy. A deleted snapshot
cannot be recorded as the verified point.

```bash
aws s3api list-object-versions --bucket "$bucket" --prefix holy-server/ --output json > "$record/versions.json"
jq '{
  objects: [.Versions[]? | select(.IsLatest) | {Key, VersionId, LastModified}],
  deleted: [.DeleteMarkers[]? | select(.IsLatest) | {Key, VersionId, LastModified}]
}' "$record/versions.json" > "$record/manifest.json"
jq -e --arg key "holy-server/snapshots/$SNAPSHOT_ID" \
  '.objects[] | select(.Key == $key and (.VersionId | type == "string"))' "$record/manifest.json"
```

After a suspected compromise, revoke the writer key. Use the exact version
IDs from the independent manifest, regardless of which versions or delete
markers are now current. Set `REBUILT_REPO` to a new directory on the
verified encrypted recovery filesystem and set `REPOSITORY_ID` from the
independently recorded Restic configuration. Use the recovery identity
for versioned GETs and keep the original bucket intact for investigation.

```bash
(
  set -euo pipefail
  umask 077
  mkdir -- "$REBUILT_REPO"
  jq -r '.objects[] | [.Key, .VersionId] | @tsv' "$record/manifest.json" > "$record/objects.tsv"
  while IFS=$'\t' read -r key version; do
    [[ "$key" == holy-server/* && -n "$version" && "$version" != null ]]
    rel=${key#holy-server/}
    [[ "$rel" == locks/* ]] && continue
    [[ "$rel" =~ ^(config|(keys|index|snapshots)/[a-f0-9]{64}|data/[a-f0-9]{2}/[a-f0-9]{64})$ ]]
    path="$REBUILT_REPO/$rel"
    mkdir -p -- "${path%/*}"
    aws s3api get-object --bucket "$bucket" --key "$key" --version-id "$version" "$path" >/dev/null
  done < "$record/objects.tsv"
  export RESTIC_REPOSITORY="$REBUILT_REPO"
  restic cat config | jq -e --arg id "$REPOSITORY_ID" '.id == $id'
  restic check --read-data
  restic restore "$SNAPSHOT_ID" --target "$RESTORE_DIR" --verify
)
```

Compare the recovered repository ID with the record and verify the restored
engineering state. A date alone can be ambiguous if versions share a
second or uploads interleave. Use the version IDs for a qualified point.

Restore the main repository and linked worktrees together. Prefer the
same canonical home path and engineering UID on an isolated recovery
host. After relocation use `git -C <primary> worktree repair <restored-worktree>`
for each moved worktree. This writes Git pointers, so run it with the original
workspace inaccessible and all arguments inside recovery. Compare remote identity, `git fsck --full`,
`git worktree list --porcelain`, refs, stashes, `git diff --cached --binary
--full-index`, `git diff --binary --full-index`, untracked file hashes, and
modes with off-host evidence.

After complete server loss, re-establish independent Console access and
pinned SSH, commission replacement storage through HS2, and use HS3 to
install tooling and managed policy. Import verified files with engineering
processes stopped, keeping the replacement SSH authorization. Reconcile
restored Codex settings and rules with the managed policy, reinstall the
checkout's toolchain and dependencies, and reauthenticate. Run a focused
Borrowser test. In the recovered worktree, use
`codex --no-daemon resume <session-id>`. Prefer the original absolute
engineering home and worktree paths, since the SQLite index can refer to
rollouts by their original paths.

If recovering at a different path, retain the verified restored databases.
In the isolated Codex configuration set `sqlite_home` to an empty directory
on the encrypted recovery filesystem. Define a recovery permission profile
there and select it explicitly on resume. The read-only rehearsal used:

```sh
codex --no-daemon resume \
  -c 'default_permissions="hs4-recovery"' \
  -c 'approvals_reviewer="user"' \
  -a on-request --cd "$RECOVERED_WORKTREE" "$SESSION_ID"
```

Backfill can reconstruct the index from the restored rollouts. Preserve
the original databases for state fields stored only in SQLite. Review
the last turn, prior approvals and pending commands before issuing new
instructions.

After SSH disconnection, reattach to the running tmux session. After
Codex termination, resume the persisted session. After an interrupted
build or test, inspect the workspace and command output, then rerun the
specific approved command when its effects are understood. Keep approvals,
publication, cloud operations, and issue selection operator-controlled.

### Health and commissioning

Inspect load and memory with `uptime`, `top` and `free -h`. Inspect OOMs with
`sudo journalctl -k -g 'Out of memory|oom-kill'`. Check the expected mount
before inspecting `df -h / /srv/engineering`. Use
`loginctl user-status holy-engineer`, `ps -u holy-engineer -o pid,etimes,pcpu,rss,comm`,
and `tmux ls` from the engineering login for running work. Inspect
`systemctl --failed`, the backup service result and journal, and the
[apt and reboot checks](#maintain-reboot-and-recover).

Treat a missing marker, negative age or age over 90 minutes as unhealthy.
A failed service also needs investigation while the previous point is fresh.

```sh
sudo /usr/local/bin/holy-engineering-shell --check &&
sudo bash -ec '
  read -r captured snapshot packed < /srv/engineering/.holy-backup/last-success
  age=$(( $(date +%s) - captured ))
  printf "Snapshot %s  Age %s seconds  New packed bytes %s\n" "$snapshot" "$age" "$packed"
  ((age >= 0 && age <= 5400))
'
```

For live acceptance, use a disposable repository with the exact bucket
settings and policies. Demonstrate successful backup and lock cleanup,
and interrupt an upload before retrying. Exercise an upload above the
multipart threshold under an approved test budget. Confirm the writer
gets AccessDenied for ordinary deletes outside locks, version-specific
deletes including locks, writes to config and keys, and retention changes.
Independently verify versioning and compliance retention.

Create disposable Borrowser work with commits,
staged and unstaged edits, untracked files and a real disposable Codex
session. Record the expected Git state, permissions, hashes and session ID
off-host. Take a first backup, change the fixture and let the timer take a
second. Measure wall time, freeze duration, unit CPU time, memory peak,
minimum available RAM, filesystem use, network byte deltas, and packed
growth. Use `systemctl show holy-backup.service -p CPUUsageNSec -p MemoryPeak`,
`ip -s link` and samples during the run. Read the unit's journal for CPU
and memory accounting if systemd has already released its cgroup. Verify a restore without the
original workspace or Volume and time it through the targeted test and
actual Codex resumption. Check billed usage before increasing retention.

Record a verified point using the version manifest. With the disposable
writer, shadow at least one referenced data pack, its index, and the
recorded snapshot object. Include a pack reused from the first backup
in the second. Exercise a delete marker on disposable data through the
maintenance identity. Reconstruct the entire repository from the
off-host manifest with the recovery identity. Run
`restic check --read-data`, restore the recorded snapshot, and compare
Git history, working-tree changes and Codex state. Use only disposable
data for destructive or shadowing tests.

After separate reboot approval, follow the
[controlled reboot procedure](#maintain-reboot-and-recover). Test incorrect
identity only in an isolated disposable mount namespace. Interrupt a
disposable capture and confirm the user slice thaws, including after a
forced kill. Confirm engineering processes resume after capture and upload
failures, and confirm only a complete backup advances the success marker.
If cleanup leaves the slice frozen, stop the timer and service and
run `sudo /usr/local/sbin/holy-engineering-backup --cleanup` from the
admin login. It thaws the recorded slice and removes staged scratch.
If needed, thaw manually with `sudo systemctl thaw user-$(id -u holy-engineer).slice`.
Record results privately. HS4 and the independent HS2 ingress checks
retain their own acceptance status.

#### Commissioning results

The corrected guards selected the visible LUKS-backed filesystem in the
actual service mount namespace. Isolated tests rejected a missing mount,
a wrong device, an incorrect filesystem root on the same device, and a
nested mount. The underlying OS mountpoint stayed empty. The pinned
engineering login and a fresh linked-worktree tmux pane passed after the
correction. A disposable Codex process was terminated during a read-only
command. The same session resumed and completed a new read-only turn.

The first protected manual backup completed in 14.22 seconds. The
engineering slice took 4.58 seconds from the freeze request to confirmed
thaw. The service used 6.44 CPU seconds, with a 348 MiB peak and at least
3.13 GiB of available host memory. The staged copy peaked at about
135 MiB, and the Restic cache used 1.42 MiB. The interface sent 39.0 MiB
and received 0.75 MiB. Restic reported 38.5 MiB of new packed data.
Capture rejection, an outside-slice process, service stop, forced
termination, a temporary endpoint failure and interrupted upload all
preserved the previous success marker. Engineering resumed, and a
subsequent manual incremental backup succeeded.

An off-host read-only recovery identity passed `restic check --read-data`
and restored the verified snapshot to an independent encrypted filesystem
in 7.07 seconds. The restored worktree matched the expected Git state,
including staged and unstaged TLS edits and untracked source. It passed
51 focused Borrowser tests in 34.99 seconds. The genuine Codex rollout
and SQLite state verified, excluded authentication files were absent,
and the exact S3 object-version manifest was retained off-host. The
separate disposable S3 qualification reconstructed an entire repository
after pack, index and snapshot shadowing and verified the recorded
snapshot with `restic check --read-data`.

After a fresh ChatGPT sign-in, the isolated recovery test rebuilt the
Codex index and explicitly selected the read-only macOS recovery profile.
The same session resumed and read the expected file from the recovered
worktree in 9.29 seconds. The rehearsal took 31 minutes 12 seconds from
starting the off-host restore through the completed session turn,
including the sign-in wait and path troubleshooting.

The installed timer fired at 22:00 CET on 10 December 2026. A second
start request joined the running systemd job. The incremental backup
completed, including cleanup, in 8.36 seconds and suspended engineering
for 2.79 seconds. It used 5.45 CPU seconds and had a 214 MiB service
memory peak. The encrypted cache used 3.95 MiB and Restic reported
1.23 MiB of new packed data. The capture was 60 minutes and 24 seconds
after the previous successful point. The marker was fresh and the
engineering slice resumed. The scheduled run added 1.32 MiB to retained
S3 versions. A separate bounded manual increment through the same unit
measured 3.16 GiB minimum available RAM, 136 MiB peak staging, 2.29 MiB
sent and 84 KiB received. S3 held 50.1 MiB across current and historical
versions after both tests. The monthly estimate uses 25–50 GiB of retained
storage.

The hourly RPO is a target in normal operation. The independent recovery
identity passed `restic check --read-data` and restored the scheduled
snapshot in 6.94 seconds, including the disposable incremental file.
The off-host manifest records 17 exact object versions. A version-specific
S3 read matched the snapshot hash, and the previous checkpoint's versions
were still present. Compromise recovery uses the latest independently
verified version manifest. The cost allocation tag is active. The €5
monthly notification requires a privately configured recipient.

The final pre-reboot backup attempt exposed an idle-slice race. Systemd
stopped the unused engineering slice before the runner could freeze it.
The backup failed before capture and left the previous success marker
intact. The installed cleanup cleared the recovery record and staging
with a temporary dependency on the slice. The reviewed dependency was
then deployed. An actual coverage failure with an empty engineering
slice thawed and cleared staging while preserving the previous marker.
The next idle backup activated and froze an empty cgroup while the backup
ran in the system slice. It completed in 8.08 seconds, with a 2.73-second
freeze-to-thaw interval, 5.10 CPU seconds and a 217 MiB service memory
peak. The slice returned to inactive after cleanup. The independent
recovery identity checked and restored the final pre-reboot snapshot
in 7.06 seconds and verified its 24-version recovery manifest.

The controlled reboot on 11 December 2026 changed the boot identity and
restored pinned administrative SSH. With the timer disabled and the
Volume locked, both forms of engineering SSH were rejected. A manual
backup attempt failed at storage preflight before the service loaded
credentials. The OS mountpoint stayed empty and the off-host S3 object
version mapping was unchanged.

The operator logged in through the independent Hetzner Console and
entered the passphrase at the manual unlock prompt. The original LUKS2
device, ext4 mount, encrypted credential directories and pre-reboot
success marker verified. Both forms of engineering SSH worked again.
The same Codex session resumed in a fresh tmux pane and completed an
ordinary command under the managed profile in 11.50 seconds. All 51
focused offline tests passed in 3.67 seconds with one worker. The Git
history, refs, stash, linked worktree, staged and unstaged changes, and
untracked files matched the pre-reboot record.

The manual post-reboot backup took 12.33 seconds, with a 6.94-second
freeze-to-thaw interval and 5.60 CPU seconds. Its independent restore
took 7.03 seconds. When the original hourly timer was enabled again,
its persistent catch-up run started at 08:12 CET and finished in
7.81 seconds, with a 2.56-second freeze-to-thaw interval and 5.03 CPU
seconds. The success marker advanced, cleanup completed and the
next regular run was set for 09:00 CET. The catch-up run added
1.25 MiB to retained S3 versions, bringing the measured total to
53.9 MiB. The timer observer missed the catch-up run's memory, network
and staging peaks. The bounded manual measurements above cover
those resources for a separate incremental run.

The independent recovery identity passed `restic check --read-data`
and restored the catch-up snapshot in 7.07 seconds. The off-host
manifest records 31 exact object versions and the version-specific
snapshot read matched its hash. The preceding verified checkpoints
remained available. This completes the controlled reboot qualification.
The off-host rehearsal verified recovery on macOS, and the reboot
verified recovery on the existing Linux server. Complete Linux
reprovisioning has not been rehearsed.

## Continuous Borrowser issue execution

HS5 prepares one candidate at a time for independent review. The proposed
service is disabled on installation. Installation and live commissioning
require separate authorization after independent implementation review.

### Authorization and qualification

The operator selects Borrowser issues and applies `holy-server-ready`.
The label makes an issue discoverable. Each issue also needs a protected
approval recording the exact title and body digest, prerequisites, local
qualification argv and remaining gates. Withdraw the label or the approval to
invalidate admission. A requirements edit requires a fresh approval. During an
attempt the service checks operator controls once a second and GitHub at the
poll interval. It rechecks authorization before qualification and review
readiness.

The dispatcher uses unauthenticated, paginated reads against the fixed public
Borrowser repository. It checks quota headers after each response and reserves
capacity before spending an execution attempt. A quota hold records the reset
time and leaves the attempt and candidate intact. The existing
engineering token stays in its current store. Native GitHub dependencies and
written prerequisites both need an issue-to-PR entry. The prerequisite issue
must be closed as completed, linked to the merged PR, and its merge commit
must be an ancestor of the selected master. The dispatcher checks the
existing engineer checkout for branch conflicts and leaves it available for
operator work. The separate `~/hs5-source` Git repository fetches into
`refs/holy-hs5/master`. Each attempt uses a linked worktree under
`~/hs5-worktrees` and an issue branch such as `feat/123-approved-slug`.

The public limit is 60 requests per hour per originating IP. With five-minute
polls and one-page responses, an idle queue with no outstanding approvals
uses zero requests. Outstanding approvals without a labeled match use about
12 per hour. A first independent attempt uses 16 fixed requests plus one per
active poll. Two sequential 30-minute attempts use about 45 before any
additional idle polls. Each prerequisite adds nine requests across selection,
prelaunch, and readiness checks. A full two-candidate backlog of open issues uses 24 per
hour and skips discovery and master fetches. A closed candidate incurs a
baseline fetch and demand-driven PR evidence lookups. Each extra page costs an
additional request. Public reads cover the initial bounded issues on an
otherwise quiet IP. Quota contention and extra pages can defer admission or
interrupt qualification before it can become review-ready.

If native measurements show routine contention on the host's public IP,
review a separate credentialed admission change. The smallest fallback is
the existing repository-read token supplied to the root coordinator through
a protected systemd credential. The current workflow requires no token.

Use the existing pinned connection and an administrator shell. In the
examples, `123` and the qualification commands are placeholders.

```sh
ssh -F ~/.config/holy-server/ssh_config holy-admin

hs5() { sudo /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py "$@"; }
hs5write() {
    sudo systemd-run --pipe --wait --collect --quiet \
        --slice="user-$(id -u holy-engineer).slice" \
        /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py "$@"
}
hs5 revision 123
hs5write approve < /path/to/owner-reviewed-123.json
hs5 status
```

An example of the operator-owned JSON follows. The revision is copied from
`hs5 revision` after reviewing the printed requirements. An empty
`prerequisites` object records that the operator verified independence.

```json
{
  "issue": 123,
  "slug": "approved-slug",
  "revision": "64-lowercase-hex-digits-from-hs5-revision",
  "prerequisites": {"100": 321},
  "commands": [["cargo", "fmt", "--all", "--", "--check"], ["make", "conformance-addressing"]],
  "remaining": ["Independent architecture review", "GitHub Actions qualification on the reviewed PR"],
  "ignored_inputs": []
}
```

Pick required commands from the actual issue and approved Borrowser
qualification plan. Command names are limited to `cargo`, `make`, `python3`,
`bash` and `git` and passed as explicit argv. Qualification uses the managed
`holy-qualification` profile. The dispatcher reconstructs the captured Git
tree without filters or Git metadata and verifies its bytes, file modes and
symlinks. Qualification sees read-only reconstructed source, a fresh encrypted
output directory, and the protected Rust toolchain and vendor store. Command
networking and access to the engineering home are denied. Implementation
Cargo configuration, wrappers, registry sources and build products stay outside
the qualification environment. Unapproved source or ancestor Cargo configuration
blocks the lane. Git-history checks and work that changes the toolchain or
requires source writes or credentials need separate qualification.

Declare ignored reproduction files in `ignored_inputs`. Only the files captured
in the Git tree participate in qualification. Approved ignored inputs travel
as bytes in the protected, HS4-captured candidate patch even if the original
working file was filtered from capture. Symlinks may resolve only to captured
files. Discarded build output can be regenerated. Local results still depend
on the reviewed commands and candidate-controlled tests and carry each
recorded hosted or operator gate.

### Controls and evidence

```sh
hs5 status
sudo journalctl -u holy-hs5.service -n 50
hs5write pause
hs5write resume
hs5write cancel 123
hs5write withdraw 123
hs5write retry 123
hs5 evidence 123 1 qualification-1.log
hs5 packet 123 1 review.json
```

Pause stops admission and lets the active turn finish. Cancel terminates the
attempt and keeps its workspace and Codex session. Retry requires an exact
saved thread and the same approved requirements, base and qualification plan.
One retry may use the remaining time from the original budget. Inspect an
interrupted creation without a saved thread manually. The service records
failed and interrupted attempts and leaves their worktrees in place.

For a human approval request, stop `holy-hs5.service` and run
`hs5write manual-begin 123`. The durable reservation blocks admission.
From the pinned engineering login, open tmux, enter the printed workspace
and run `codex --no-daemon resume THREAD-ID`. Inspect pending commands and
apply the usual approval policy. Finish the turn and leave Codex and any
builds before running `hs5write manual-end` from the admin login. Use the same
piece of work for independent review or authorize a bounded dispatcher retry
as appropriate. Resume admissions only after the manual workload ends. Pause
and stop HS5 before starting other manual Borrowser implementation work.
The reservation is the interlock. Process-name scanning catches common
visible Codex and Rust processes as a secondary check. It cannot identify
arbitrarily named commands or enforce exclusive work for someone bypassing
the reservation procedure. Use the stored method, turn and item identifiers
to locate the operator request in the private session. The ledger excludes
raw approval command arguments and free-form reasons.

Packets are private. Copy the summary, requirements, candidate patch and
relevant qualification logs over the pinned SSH connection. The same command
can retrieve `staged.patch` and `unstaged.patch` for index reconstruction.

```sh
ssh -F ~/.config/holy-server/ssh_config holy-admin \
  'sudo /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py packet 123 1 review.json' > review.json
ssh -F ~/.config/holy-server/ssh_config holy-admin \
  'sudo /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py packet 123 1 candidate.patch' > candidate.patch
```

Submit the selected packet files through the established independent review
workflow. Publication, hosted qualification and merge still use their
existing authorization gates. Review-ready work occupies backlog capacity
until a linked PR with the tested source tree has been accepted into master
or the operator records a disposition.

```sh
hs5write dispose 123 --reason "Independent review rejected the original candidate"
hs5write dispose 124 --merged-pr 1512 --reason "Reviewed corrections were merged"
```

The first form records rejection. The second verifies that the issue was
completed, the PR is linked and merged, and the integration commit is an
ancestor of current Borrowser master. It records the superseding head and
integration identities alongside the original qualified tree. The original
workspace, session, and packet remain available. Neither disposition transfers
qualification to the replacement or makes the original issue eligible for
another automatic attempt. Both release a backlog slot without a service
restart. If a restored snapshot predates a disposition, reconcile and record
it again from the retained evidence before resuming.

### Local authority, limits and recovery

Systemd supervises the dispatcher and descendants in the engineering user
slice. The root coordinator verifies the mounted machine, owns the ledger
and sends process signals. It starts Git, Codex and qualification programs
with the engineering UID and a clean environment. A root-owned verified copy
of the pinned Codex package supplies the executable and its helpers. The
coordinator uses `CAP_CHOWN` to hand the freshly created output, Cargo home,
temporary and home directories to the engineering UID and GID after writing
the protected Cargo configuration. The source remains coordinator-owned.
Cleanup uses the existing DAC override without chmod on engineer-owned
directories. The coordinator keeps the narrow bounding set, and child
processes have no effective, permitted, or ambient capabilities. The
private stdio connection starts one persistent thread per attempt. It records
a human approval or unsupported request before interrupting the turn.
Unknown or malformed protocol output, source drift and unsafe process
cleanup block qualification.

The defaults are one active issue, 90 minutes of implementation, 30 minutes
of local qualification, one explicit retry, five-minute polling, 150% CPU,
2.25 GiB memory pressure threshold, 2.75 GiB maximum and zero swap. Admission
requires at least 3 GiB available host RAM, 20 GiB free encrypted storage and
capacity for up to two review-ready candidates. The thresholds leave room
for SSH and HS4 under the commissioned workloads. Inspect unit CPU and peak
memory for each attempt and investigate OOMs or timeouts before changing
limits in the private Ansible inventory. Use `holy_hs5_available_mib` to tune
the 3 GiB admission threshold after native measurement. HS5 adds no provisioned compute
or S3 resources. GitHub public quota and ChatGPT usage limits can delay
work. The service records its hold or backoff in the ledger.

HS4 captures engineering worktrees, Git metadata and Codex sessions under the
engineering home. During the same freeze, the capture helper copies the
root-protected `/srv/engineering/.holy-hs5` into `operations/hs5`. It validates
ownership, type and device and excludes transient locks and replacement
files. Operator ledger changes run in the same freezer slice. OS-disk
`/var/lib/holy-hs5/generation` is a host-local checkpoint. An older restore or
a crash between the checkpoint and ledger replacements requires explicit
reconciliation. The service never infers completion from a stale lock, PID
or restored issue state.

Restore to an isolated path using the HS4 procedure. Check the ledger,
packets, source digests, Git worktrees and Codex sessions against each other
and the current GitHub issue and PR state. Inventory any newer work that
could be missing from the snapshot before authorizing more work. For a live
restore, stop the dispatcher and follow the HS4 maintenance procedure.
Restore the protected `operations/hs5` files to `/srv/engineering/.holy-hs5`
with their recorded ownership and permissions. Run `hs5write reconcile`.
This retains attempt history, pauses processing and clears old approvals.
Reapprove current requirements only after the audit, then resume explicitly.
An hourly snapshot can omit later admissions, changes or completed
candidates. Treat any missing history as an operator decision. Keep the
manual LUKS2 unlock after reboot.

### Native commissioning after authorization

Prepare the offline Rust inputs before the first genuine issue. As an
unprivileged operator, use a clean staging directory, the official verified
Rust 1.92.0 AMD64 toolchain, and the approved clean Borrowser baseline. Install
its Rustfmt and Clippy components. Run `cargo vendor --locked --versioned-dirs
--manifest-path "$approved_checkout/Cargo.toml" "$staging/vendor"` with a
fresh Cargo home and a fixed toolchain. Verify the approved lockfile SHA-256
and vendor provenance. With HS5 stopped, install the toolchain under
`/usr/local/lib/holy-hs5/rust-1.92.0` and the vendor tree under
`/srv/engineering/.holy-hs5-qualification/vendor`. Keep both root-owned,
readable by the engineering account and unwritable by it. Store the single
approved lockfile digest in root-only
`/srv/engineering/.holy-hs5-qualification/vendor-lock.sha256`. The scratch
and dependency files outside HS4 are rebuildable. A new lockfile requires
review and a separately prepared vendor seed. One seed serves all candidates
using that lockfile.

1. Preserve the existing HS4 schedule setting in the private inventory.
   Apply the reviewed HS4 capture extension with `make backup` and verify a
   fresh backup. Supply `holy_hs5_instructions_file` as a private local path
   to the approved engineering instructions and run `make hs5`. Keep the unit
   disabled. Provision the approved Borrowser skills privately through the
   HS3 workflow. Confirm the installed checksums and effective policy with
   `systemd-analyze verify /etc/systemd/system/holy-hs5.service`. From the
   admin shell run `hs5write initialize` to create the paused ledger.
2. On native Ubuntu with disposable source and synthetic credentials, run
   the HS3 sandbox checks and confirm the protected toolchain version and
   an offline build with the chosen vendor seed. Check workspace write for
   implementation, source write denial for qualification, Git link and
   common-directory writes, credential reads, tmux access and blocked egress.
   From a sandbox command probe the dispatcher and app-server PID visibility,
   signals, tracing, stdio descriptors and cgroup controls. Confirm the
   dispatcher and children participate in the HS4 slice. Repeat with the
   actual installed pinned binary and genuine ChatGPT sign-in using an
   explicitly authorized disposable turn.
   In disposable native AMD64 Linux with a `holy-engineer` test account, run
   the fixture with the rendered unit's capability mask. It checks output
   handoff, zero child capabilities, source write denial, and cleanup after
   both exit outcomes.

   ```sh
   unit=/path/to/rendered/holy-hs5.service
   caps=$(sed -n 's/^CapabilityBoundingSet=//p' "$unit" |
     awk '{for (i=1;i<=NF;i++) {sub(/^CAP_/,"",$i); printf ",+%s",tolower($i)}}')
   sudo setpriv --no-new-privs --bounding-set="-all$caps" \
     /usr/bin/python3 scripts/test-hs5.py capability-boundary "$unit"
   ```
3. Exercise timeout, cancellation of detached descendants, held ledger lock,
   stalled approval input, quota backpressure, pause, manual
   reservation, exact-thread retry, and systemd stop and restart. Test mount
   rejection, stale backup, CPU and memory accounting, freeze and thaw during
   active work, and restoration of a disposable ledger, worktree and packet.
   Fill the backlog with disposable candidates, verify that different merged
   trees stay review-ready, then record a disposition and confirm automatic
   admission resumes.
   Verify missed-snapshot admission pauses and confirm the remaining
   headroom with the backup service active.
4. Obtain approval for two independently closeable Borrowser issues with
   bounded local qualification. Approve both revisions and label the issues
   only after authorization. Start the service and resume processing using
   pinned SSH, then disconnect the Mac. Reconnect after both candidates have
   completed. Verify the second began automatically, work never overlapped,
   and each has a different branch, worktree, session and source-bound packet.
   Restart and confirm that the service does not repeat either issue.
