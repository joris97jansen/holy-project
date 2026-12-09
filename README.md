# holy-project

Ansible configuration for `holy-server`, a persistent Hetzner Cloud host for
Borrowser development. HS2 configures the host, direct OpenSSH access, updates
and encrypted engineering storage. HS3 provides a persistent Codex workflow
with tmux. Live commissioning verified the interactive sandbox and a
disposable edit-and-test run during complete client disconnection.

| Path | Purpose |
| --- | --- |
| `inventory/example.yml` | Public example to copy outside the checkout. |
| `playbooks/`, `tasks/` | Provision the host, configure it, mount engineering storage and install development tooling. |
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

## Install or update the development environment

After review and authorization for live configuration, use the existing pinned
admin connection and private inventory on the Mac. Follow the [unlock
procedure](#maintain-reboot-and-recover) if the engineering Volume is locked.
Stop engineering workloads before updating tooling.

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
