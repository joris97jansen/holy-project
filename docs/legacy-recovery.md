# Recover the legacy dispatcher

The final supported legacy source is Git commit `949bea786f459adcabdd07449a67e59b1073c1d4`.
It includes the HS12 recovery implementation and the HS10 resource controls. Verify the commit
against Holy's upstream history and compare it with the operator's independently retained release
record. A deployment with different program bytes or site-specific patches needs its own recorded
matching release. See the [pinned source tree](https://github.com/joris97jansen/holy-project/tree/949bea786f459adcabdd07449a67e59b1073c1d4).

## Retrieve and check the release

Run these commands from a Holy Git checkout with the pinned commit in its history. If the commit is
missing from a shallow checkout, fetch the upstream history first. Use a separate private directory
for operator recovery and keep the current checkout intact.

```sh
legacy=949bea786f459adcabdd07449a67e59b1073c1d4
git cat-file -e "$legacy^{commit}"
release=$(mktemp -d)
git archive --format=tar --output="$release/legacy.tar" "$legacy" &&
  tar -xf "$release/legacy.tar" -C "$release" &&
  rm "$release/legacy.tar"
```

Use the archived `holy` controller with its matching `workflow/` definitions and all four runtime
files from `scripts/`, `holy-hs5.py`, `hs5_runtime.py`, `hs5_publication.py` and `workflow_v2.py`.
The deployed copies are under `/usr/local/lib/holy-hs5/`. The same revision contains the worker
unit templates, `playbooks/hs5.yml`, `retained-runtime.py` and `stage-retained-workflow.py` used for
the original installation and supported checkpoint continuations.

- Controller inspection uses Python 3.13, OpenSSH and the pinned administrator login. For authorized
  installation, use Git, Make, the pinned tree's `requirements.txt` and `requirements.yml`, and the
  operator's recorded dependency versions. The reference runtime requires Ubuntu 24.04 x86-64,
  systemd with cgroup v2, the verified LUKS2 engineering volume and checksum-pinned Codex 0.175.0.
  The Borrowser qualification lane also needs the matching Rust 1.92.0 toolchain and reviewed vendor
  seed for the exact Cargo lockfile. See the [pinned installation guide](https://github.com/joris97jansen/holy-project/blob/949bea786f459adcabdd07449a67e59b1073c1d4/docs/installation.md).
- Restore private `inventory.yml`, `target.json` beside it, and `ssh_config` with pinned host keys.
  The controller uses `INVENTORY` to find `target.json`, and reads SSH configuration from
  `~/.config/holy-server/ssh_config`. The target JSON records repository identity, base branch,
  merge owner, Actions IDs, required check and qualification profile. The server's root-owned
  `/etc/holy-hs5/settings.json` records that target with the machine limits and managed policy
  digests. Keep the active symlink, registered revisions, definition manifests, requirements TOML and
  runtime checksums. See the [pinned configuration guide and target fields](https://github.com/joris97jansen/holy-project/blob/949bea786f459adcabdd07449a67e59b1073c1d4/docs/configuration.md#identify-your-target).
- Retain the protected ledger, generation anchor, grants, receipts, pending operation records,
  attempt and candidate identities, worktrees, native session bindings and original evidence. Keep
  private controller files, passwords, excluded credentials, provider recovery information and
  any host-only installation records independently recoverable. See [recovery records](recovery.md#keep-independently-recoverable).

From the recovered source, with the private inventory path already exported, run
`python3.13 -IB holy config validate` offline. Compare its **source** digest with your record for
the same definitions and target. The **installed revision** additionally binds machine settings and
runtime policy. Neither digest is the Git commit ID. Compare the four archived files with the
installed program digests as a complete set. Compare the registered installed revision and policy
checksums with the operator record, including the attempt's bound revision. A retained attempt can
bind an older definition set than the current active one.

## Inspect an existing deployment

For authorized operator access, first verify the host key independently and load the original
administrator identity. From the recovered directory, use the same private inventory and known
host configuration. Capture output privately. Substitute the retained issue number for `ISSUE`.

```sh
python3.13 -IB holy status
python3.13 -IB holy queue
python3.13 -IB holy config diff
python3.13 -IB holy inspect "$ISSUE"
```

`config diff` compares the local and served file and program hashes. To read the installed revision
and registration map privately, use the pinned `holy-admin` alias and run
`sudo -n /usr/bin/python3 -I /usr/local/lib/holy-hs5/holy-hs5.py configuration` on that host. Check the
anticipated grants, attempt ID, stage, remaining budgets and evidence. `inspect` can temporarily claim
diagnostic resources. Running workers can advance independently of a controller inspection.

Controller replacement ends after verification. Installation, policy activation, queue changes and
worker starts require separate authorization. For a subsequently authorized operation, use the
[pinned CLI reference](https://github.com/joris97jansen/holy-project/blob/949bea786f459adcabdd07449a67e59b1073c1d4/docs/cli.md)
and [pinned operations guide](https://github.com/joris97jansen/holy-project/blob/949bea786f459adcabdd07449a67e59b1073c1d4/docs/operations.md).

## Restore or recover a stopped deployment

Restore a verified snapshot to isolation first. Legacy snapshots include `operations/hs5/` when the
protected state was present. They exclude the OS-side `/var/lib/holy-hs5/generation`, transient
locks, the installed configuration and selected credentials. Keep matching OS records separately.
Use the [pinned disaster recovery procedure](https://github.com/joris97jansen/holy-project/blob/949bea786f459adcabdd07449a67e59b1073c1d4/docs/recovery.md#full-server-disaster-recovery)
for the legacy layout, including the original backup capture playbook. On an authorized blank
replacement host, install the reviewed legacy runtime before restoring any ledger. A host with an
existing ledger requires its matching programs and configuration and must pass the installer guard.

Keep workers stopped on mixed or unknown program bytes, a missing or mismatched generation anchor,
an uncertain native turn or publication, missing evidence, or a stale snapshot relative to GitHub.
Compare with protected receipts and external state before deciding how to proceed. Reconciliation is
a separately authorized disaster operation that pauses admissions, clears active grants and marks
running work interrupted with no remaining time. It cannot safely resume an ambiguous turn. Never
initialize over retained history, synthesize a generation anchor, replace an older ledger to roll
back code, or apply a new policy to conceal a mismatch. Definition-only rollback requires a
previously registered source and compatible program bytes and settings. Runtime rollback requires a
review of the exact installed and retained bindings.

## Disposable verification

With Python 3.13 and the pinned commit in local history, run
`python -IB scripts/test-legacy-recovery.py -v` from the current Holy checkout. The test extracts
the previous controller with its programs and fixtures, creates an approved planning checkpoint
with synthetic evidence, and verifies the local and fixture definition and program hashes. It
exercises the archived controller's `inspect` command through a test transport that only accepts
that exact command. It compares the ledger, generation anchor, retained evidence and fixture
engineering files before and after, and verifies the diagnostic claim is released. The checkpoint
precedes implementation worktree creation. The exercise uses no deployment, credentials or network
connection.
