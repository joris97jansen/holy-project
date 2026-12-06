# RD1 offline validation

## Prepare a controller

Use Git and Python 3.12 or newer for the setup commands. Native macOS arm64 uses the included sandbox launcher. Native Linux x86-64 uses Ubuntu 24.04 in the disposable, credential-free filesystem and process boundary defined in [the workflow](../../.github/workflows/validate.yml). A normal Linux shell, a changed `HOME`, or a network namespace by itself is insufficient.

On the Mac run the commands below from the repository root. Set `BOOTSTRAP_PYTHON` to an existing interpreter. All tools and caches are installed in the private directory. Keep it outside the checkout and outside the operator home, which the Mac sandbox denies at runtime.

```bash
BOOTSTRAP_PYTHON=/absolute/path/to/python3
RD1_ENV=$(mktemp -d /private/tmp/holy-rd1.XXXXXXXX)
export RD1_ENV
"$BOOTSTRAP_PYTHON" -I scripts/rd1_tools.py acquire --root "$RD1_ENV"
"$BOOTSTRAP_PYTHON" -I scripts/rd1_tools.py install --root "$RD1_ENV"
"$RD1_ENV/venv/bin/python" -I scripts/validate.py suite --root "$RD1_ENV" --candidate
```

1. `acquire` performs public HTTPS requests to the locked release publishers and PyPI. The Galaxy download can follow its public artifact-delivery redirect. The helper uses the native Python wheel profile. Downloads must match committed hashes before extraction or installation.
2. If the workstation cannot reach those endpoints under approved network controls, use `acquire` on an approved workstation of the same target platform. Transfer its `bundle/` directory into a fresh private `RD1_ENV` and run `install`. An incomplete transfer or incorrect platform fails. Preserve ordinary TLS validation and the committed artifact manifest.
3. `install` verifies the transferred or acquired archive hashes, wheel hashes, and the exact Galaxy dependency closure. It uses no package index during installation. It verifies installed requirements and collection manifests. A failed install removes the partial installation created by that attempt and retains the acquired bundle. A completed tool root is reusable. Use a fresh root after a lock change, or if integrity is uncertain.
4. `suite` verifies exact tool versions, scans the selected Git bytes and uses a frozen scratch projection. It uses the literal `localhost,` inventory, a fixed Ansible config and a clean environment. A guarded public entry point deliberately refuses execution. The suite treats the documented refusal exits as positive assertions.

Mac validation requires a working `/usr/bin/sandbox-exec`. The controlled validation subprocess blocks IP sockets and access to the operator home while permitting private Unix RPC within scratch. It denies writes outside scratch. Repository discovery and the initial scan happen before that subprocess. Run the documented launcher with reviewed RD1 source. General-purpose execution of arbitrary candidate code and operator commands outside the launcher are outside this isolation claim. An unavailable or incompatible profile blocks this runtime lane.

On Linux, the workflow uses fresh mount, PID, network and IPC namespaces with a separate root, read-only source and installed tools, and an unprivileged process with `no-new-privs`. It verifies that the IPC namespace differs from the runner's before entering the jail. A fresh, private 64 MiB `tmpfs` at `/dev/shm` is root-owned, mode `1777`, and mounted `nosuid,nodev,noexec`. The namespace owns its lifetime. The worker checks the effective mount and uses the installed Python to create and close a fork-context `SimpleQueue` and exchange a small payload within a ten-second deadline. That probe must succeed before the Ansible guards run. The separate IPC namespace isolates System V IPC and POSIX message queues, and the fresh filesystem provides the private POSIX semaphore path used by Ansible.

The local workflow policy check binds both parsed shell bodies to the exact reviewed UTF-8 bytes via SHA-256. Changes to a body and its digest require independent review. This static check complements the source-bound run on a GitHub-hosted Ubuntu runner, which requires separately authorized publication. No live infrastructure or credentials are inputs to either lane. [RD1 #1](https://github.com/joris97jansen/holy-project/issues/1)

## Check the bytes being reviewed

```bash
"$RD1_ENV/venv/bin/python" -I scripts/check_secrets.py --index
"$RD1_ENV/venv/bin/python" -I scripts/check_secrets.py --candidate
```

- Index validation reads the entire effective staged tree. An optional installed pre-commit hook uses this mode. With an explicit verified `RD1_ENV`, `"$RD1_ENV/venv/bin/pre-commit" run rd1-secret-policy` checks it before any hook installation. The hook configuration uses no external pre-commit repository.
- Candidate validation reads staged bytes, actual tracked working bytes and nonignored untracked candidates. Ordinary deletions are visible as missing working entries. The supported source is a regular full checkout, with a regular Git directory and index. Unsupported object storage, flags or filesystem entries fail closed.
- Commit validation uses `--commit <full-oid>` with the same scanner. It reads a complete local Git tree and ignores worktree content. Hosted PR evidence refers to the tested merge SHA. Push evidence refers to the pushed SHA.

A failure reports a rule and an opaque path identifier. Inspect the candidate privately. Keep raw credentials, local inventories, decryption material and private keys outside the repository and review bundle. The [migration record](../rd1-migration.md) describes the four historical exceptions and their expiration gate.

Review the exact publication paths against the approved inventory. Additional operator files stay in the local working tree and are still scanned in candidate mode. A review patch represents the expressly reviewed paths. Prepare publication from the approved base and reviewed patch in a clean checkout after authorization.

## Interpret results

Each mandatory check reports its actual status and expected result. The guarded playbooks return `2` with normal execution, `--check` or ordinary tag selection. `--skip-tags always` can leave an empty successful invocation. Syntax checks also succeed for the inert guards. `bootstrap.sh` returns `64` even when invoked with `--help`. A structural change that adds live behavior is rejected before the test launcher calls Ansible.

A fixture, archive, package or isolation error is a qualification failure. Recover by restoring the verified artifacts or running an authorized native disposable lane. Summaries distinguish resolver evidence, a native Mac pass, a native Linux pass, and an actual hosted result. Individual unexpected subprocess statuses propagate to the caller. A record of a command or a workflow definition does not establish that it ran successfully.

Controlled child commands retain at most 64 KiB of combined output in memory and continue draining excess output. A failed command emits a fixed diagnostic for recognized multiprocessing initialization or permission errors, with a numeric errno where available. Other failures are reported as unclassified, with an explicit notice if capture reached its cap. Qualification still requires the expected refusal status and message. Raw output is neither logged nor uploaded.

The synthetic suite requires every explicitly declared test identity. It reconciles discovered cases, executed cases and their individual structured outcomes. Executed counts include cases attempted and completed by unittest, including cases recorded as skipped. The pass count includes only success callbacks for cases with no other outcome. A skip, expected failure, unexpected success, failure, error, fixture error, absent case or invalid result receipt blocks qualification. Raw child output and exception details stay out of validation diagnostics.

## Refresh locks deliberately

Run this on each matching native platform using a verified Python build. For the initial profile, the input set was bounded by `2026-12-04T20:00:00Z`. A review for future version changes also reviews the new cutoff and public artifact digests. Use a fresh report path and the appropriate platform-specific lock destination.

```bash
"$RD1_ENV/python/bin/python3.13" -I -m pip --isolated install \
  --dry-run --ignore-installed --only-binary=:all: --no-cache-dir \
  --index-url https://pypi.org/simple \
  --uploaded-prior-to 2026-12-04T20:00:00Z \
  --report "$RD1_REPORT" -r toolchain/requirements-controller.in

"$BOOTSTRAP_PYTHON" -I scripts/rd1_tools.py lock-report \
  --report "$RD1_REPORT" --output "$RD1_PLATFORM_LOCK"
```

Set `PIP_CONFIG_FILE=/dev/null` and a private home for the resolver process to keep ambient pip settings out. Review native wheel identities and hashes before accepting the regenerated lock. The initial Linux lock selects Linux x86-64 wheels from a cross-platform resolver report and is subject to the native Linux install gate. Keep both locks in sync with the approved direct requirements. Collection upgrades must review and pin the full declared collection dependency closure before any installation. The current two collection artifacts declare none.
