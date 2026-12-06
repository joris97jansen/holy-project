# RD9a SSH qualification

Use a reviewed full checkout. The policy, executable capabilities, effective configuration and observed protocol behavior are separate evidence. See [the security policy](../security-policy.md) for custody and deployment requirements.

## Network-denied portable suite

Run the [RD1 procedure](offline-validation.md) using the existing locks. The frozen projection includes the RD9a workflow, policy, schema, documentation, lock, scripts, tests and Makefile. The mandatory list contains the original 53 cases and 12 RD9a cases. It requires all 65 to run and pass. Validate the candidate and effective index separately.

```bash
BOOTSTRAP_PYTHON=/absolute/path/to/python3
RD1_ENV="$(mktemp -d /private/tmp/holy-rd9a-rd1.XXXXXXXX)"
"$BOOTSTRAP_PYTHON" -I -B scripts/rd1_tools.py acquire --root "$RD1_ENV"
"$BOOTSTRAP_PYTHON" -I -B scripts/rd1_tools.py install --root "$RD1_ENV"
"$RD1_ENV/venv/bin/python" -I -B scripts/validate.py suite --root "$RD1_ENV" --candidate
"$RD1_ENV/venv/bin/python" -I -B scripts/check_secrets.py --index
git diff --check
```

The Mac worker separately checks Apple `/usr/bin/ssh` version, exact required algorithms and effective configuration using synthetic paths with no IP access. The launcher verifies the maintenance release and Apple signature and binds the executable hash to the isolated worker. The structured receipts record macOS product and build, native architecture, OpenSSH version, executable SHA-256, Apple-signature and maintenance outcomes, observed capabilities and effective-profile validation. Both provenance and capability checks must pass for native Apple acceptance. At review on 6 December 2026 Apple listed patched baselines macOS 27.2.1, Tahoe 26.7.3 and Sequoia 15.8.3. Recheck Apple maintenance at admission. If trust cannot be verified or the Mac is behind a maintenance release, record PENDING and repeat on a patched Apple-signed system with successful provenance verification. The portable suite is still useful diagnostic evidence. The Mac check starts no daemon and opens no SSH connection. Live interoperability is a separate RD2b gate. [Apple maintenance](https://support.apple.com/en-us/100100) · [Apple signed system volume](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web)

## Native disposable protocol lane

Use a credential-free, disposable native Ubuntu 24.04 x86-64 controller with its own local Docker engine. A Mac client, an emulated Linux guest or a remote Docker context is diagnostic evidence only. The launcher checks controller and engine identity before protocol execution. No port mappings, host namespace sharing or engine socket enter the qualification fixture.

```bash
RD9A_ENV="$(mktemp -d /tmp/holy-rd9a-ssh.XXXXXXXX)"
/usr/bin/python3 -I -B scripts/qualify_ssh.py acquire --root "$RD9A_ENV" --candidate
/usr/bin/python3 -I -B scripts/qualify_ssh.py qualify --root "$RD9A_ENV" --candidate
```

The exact root filesystem and signed package inputs live in [the qualification lock](../../toolchain/rd9a-noble-amd64.lock.json). Initial lock construction verifies the official OCI manifest, configuration and content, authenticates the Canonical Noble snapshot metadata using the distribution archive keyring, and derives the full package set from the pinned base. Review and seal that separately from subsequent runs. Acquisition consumes the reviewed identities, downloads verified public artifacts and leaves the bundle in private scratch. Qualification verifies the same bundle, installs offline in a private disposable image with package service startup suppressed, then matches installed packages, executable bytes and resolved linked libraries against the lock. The controller and its dedicated local Docker daemon are trusted. Use an otherwise credential-free controller with reviewed daemon registry settings, public CA trust, and default seccomp and AppArmor. The controller freezes the selected source. It requests the pinned platform manifest from Docker Hub with explicit empty registry authentication over the local Engine API. Registry acquisition never invokes the Docker CLI pull path or its automatic credential-helper discovery. The controller rejects registry proxies, mirrors and insecure external registries. [Docker Engine API](https://docs.docker.com/reference/api/engine/version/v1.48/#tag/Image/operation/ImageCreate) · [Docker CLI credential-store discovery](https://github.com/docker/cli/blob/v28.0.0/cli/config/config.go)

The anonymous image pull has three acceptance checks. The local Engine response must have a single bounded Content-Length or valid chunked framing, including the zero chunk and complete trailer terminator. The full Docker JSON progress stream must contain the pinned manifest digest followed by the success status for the requested image's familiar reference. An error record anywhere in the stream fails the pull. The 180-second deadline is checked before accepting the response, and its timer is cancelled and joined. Independent image inspection then verifies the manifest, configuration, root-filesystem identity, platform and expected image configuration before package acquisition. [Moby 28.0.4 classic pull](https://github.com/moby/moby/blob/v28.0.4/distribution/pull_v2.go#L85-L130) · [Moby 28.0.4 containerd pull](https://github.com/moby/moby/blob/v28.0.4/daemon/containerd/image_pull.go#L128-L142) · [HTTP/1.1 framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1)

The snapshot download worker receives only a lock-derived public artifact list, APT configuration, the packaged Mozilla public CA roots and an empty write destination. Its read-only pinned image runs with a non-root identity, no capabilities, no-new-privileges and default seccomp and AppArmor. It has outbound networking for public snapshot downloads, no inbound publication, and no operator home, checkout, credential files, credential environment or Docker socket. It verifies TLS peer and host, refuses redirects and verifies every downloaded size and hash. The launcher checks worker settings and a synthetic host-only canary, verifies the returned inventory, and checks the signed archive chain independently before installation. Only the trusted controller can access the local Docker socket. The public base image remains in the disposable controller cache until controller teardown. The derived fixture image is removed after qualification. A lock discrepancy stops the lane. A newer package or snapshot requires a reviewed refresh.

The protocol container has a read-only root and frozen source, private read/write tmpfs, loopback-only networking, separate PID and IPC namespaces, default seccomp and AppArmor, and no-new-privileges. The root monitor uses only reviewed capabilities. `AUDIT_WRITE` requires native evidence of necessity and an approved scope. Package setup, PAM fixtures and account setup are inside the disposable environment. Its temporary listener binds only numeric IPv4 loopback on an unprivileged port. The production-equivalent profile uses the canonical mappings. Comparator configurations exist only inside this fixture. [Docker loopback driver](https://docs.docker.com/engine/network/drivers/none/) · [OpenSSH privilege separation](https://github.com/openssh/openssh-portable/blob/V_9_6_P1/README.privsep)

| Case | Required behavior |
| --- | --- |
| P1 | Platform, package, executable, isolation, privilege separation and positive named-user control |
| P2 | Exact effective client/server config, first-value Include and Match behavior, additive KEX rejection, environment controls and account-specific key sources |
| P3 | Initial strict hybrid KEX, Ed25519 host and user identity, ChaCha AEAD and fixture response |
| P4 | AES-GCM and mandatory second completed approved exchange with verified post-rekey payload |
| P5 | Healthy policy server refuses the classical-only client during KEX |
| P6 | Policy client refuses a healthy classical-only server during KEX |
| P7 | Unknown pinned identity fails before authentication without adding trust |
| P8 | Incorrect or changed pinned identity fails before authentication without replacing trust |
| P9 | Unenrolled key and root login fail with usable positive comparator fixtures |
| P10 | Password and keyboard-interactive fallback fail, with a working comparator askpass canary |
| P11 | Supported but prohibited host and user signature algorithms fail at their distinct stages |
| P12 | Independently sourced replacement trust and device enrollment succeed, and old pin and key fail |
| P13 | Dead listener is detected as infrastructure failure and the fixture is cleaned up |
| P14 | Alternate key and trust sources fail to authorize, and host-key expansion is refused |
| P15 | Fresh handshake despite a reusable comparator connection, working proxy and authentication-agent controls, and denied credential forwarding |

Negative probes require the relevant successful comparator with the same executable identities, environment, listener/account prerequisites and synthetic trust. A status code alone does not establish a rejection stage. The harness keeps bounded diagnostics in memory, emits bounded observations and refusal classifications, and discards private material. Receipts cover actual negotiated KEX, strict KEX, host and user algorithms, directional cipher, integrity and compression, initial exchange and rekey, authenticated identity, comparator outcomes and cleanup where applicable. An unsuccessful positive exchange fails the lane. Require all 15 identities to execute and pass, then verify listener, process and fixture cleanup. Record the source, policy, schema, lock, package, executable and runner identities and the structured case results. Keep raw SSH debug output and all keys out of evidence.

## Failure diagnostics

`RD9a diagnostic` lines contain a JSON record with the operation, fixed stage and status. Failed stages include an allowlisted classification and exception category. Where available, the record includes a bounded exit status, HTTP status or errno, and whether capture was truncated. Acquisition worker ordinals are one-based positions in the sorted lock inventory of metadata and packages. Verified worker progress is summarized through the last completed ordinal. The launcher checks worker receipt order, phase and exit status before reporting it.

The `public-ca-inventory` receipt reports the strictly validated installed `ca-certificates` version, selected count (1–299), and SHA-256 of `b"RD9a public CA inventory v1\0"` followed by sorted exact UTF-8 filename bytes separated and terminated by NUL. The version is an observed package identity, not proof of archive provenance. Each rejected certificate has a distinct one-based `certificate_ordinal`, SHA-256 of its filename bytes, fixed `ca_failures` predicates and bounded metadata or errno where observed. No raw filename or certificate bytes enter diagnostics. The certificate ordinal is separate from the dependency artifact ordinal; at most 299 certificate records of at most 512 characters can be emitted. All selected metadata is checked before certificate reads. Metadata-rejected files are never read; remaining files are checked for independent read or PEM failures. Admitted files are opened without following a final symlink and checked again through the file descriptor. Any failed predicate blocks the CA bundle and final acquisition receipt.

Read the failed stage together with any cleanup failure and the final exit code. Admission on an unavailable native controller returns 2 and reports PENDING. A failed operation returns 1. Stage records cover individual observations. Acceptance requires every applicable verification, an intact final receipt and confirmed cleanup. A protocol process exit and its parsed mandatory-case receipt are checked separately. Share the structured records and reviewed public identities. Keep raw Docker, APT and SSH output, exception messages and credentials out of evidence.

## Hosted acceptance

The separate [SSH workflow](../../.github/workflows/ssh-qualification.yml) uses GitHub-hosted Ubuntu 24.04 x86-64, a pinned checkout action, read-only repository permission and separate public acquisition and qualification steps. It passes the exact tested GitHub SHA to both steps. The original RD1 workflow retains its own network-denied execution. After authorized publication, verify both runs against the tested source identity. The two workflow command bodies are bound to their reviewed SHA-256 values by the offline suite.

Record unavailable, incomplete, failed and passed lanes explicitly. An emulated check, source-only inspection or unpublished workflow provides no hosted or native protocol acceptance. Production firewall, Tailscale, console, encrypted-volume and recovery evidence belongs to subsequent issues.
