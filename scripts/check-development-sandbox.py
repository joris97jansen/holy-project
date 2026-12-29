#!/usr/bin/env python3
"""Verify the provisioned policy using disposable state and the pinned Codex CLI."""

import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import tomllib


REQUIREMENTS = Path("/etc/codex/requirements.toml")
BWRAP_PROFILE = Path("/etc/apparmor.d/bwrap-userns-restrict")
PACKAGED_BWRAP_PROFILE = Path("/usr/share/apparmor/extra-profiles/bwrap-userns-restrict")


def check_settings(path, expected_text, reject=(), managed=False):
    if managed:
        try:
            info = path.lstat()
        except OSError:
            sys.exit(f"Cannot inspect managed policy: {path}")
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            sys.exit(f"Managed policy must be a root-owned regular file: {path}")
    try:
        actual = tomllib.loads(path.read_text())
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        sys.exit(f"Cannot read valid TOML from {path}")
    expected = tomllib.loads(expected_text)
    profile = expected["default_permissions"]
    profiles = actual.get("permissions", {})
    mismatches = [key for key, value in expected.items() if key != "permissions" and actual.get(key) != value]
    if "permissions" in expected:
        if not isinstance(profiles, dict) or profiles.get(profile) != expected["permissions"][profile]:
            mismatches.append(f"permissions.{profile}")
    elif not isinstance(profiles, dict) or profile in profiles:
        mismatches.append(f"permissions.{profile}")
    mismatches.extend(key for key in reject if key in actual)
    if mismatches:
        sys.exit(f"Incompatible settings in {path}: {', '.join(mismatches)}")


def preflight_seeds(config, requirements):
    codex = Path(os.environ["CODEX_HOME"])
    owner = Path(codex.parent).stat().st_uid
    if codex.is_symlink() or (codex.exists() and not codex.is_dir()):
        sys.exit("Reconcile the Codex state directory before installing tools.")
    if REQUIREMENTS.parent.is_symlink():
        sys.exit("Reconcile the system Codex policy directory before installing tools.")
    seeds = (
        (REQUIREMENTS, 0, requirements, ()),
        (codex / "config.toml", owner, config, ("sandbox_mode", "sandbox_workspace_write")),
    )
    for path, uid, expected, reject in seeds:
        if path.is_symlink() or path.exists():
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022:
                sys.exit(f"Reconcile ownership and permissions on {path} before installing tools.")
            check_settings(path, expected, reject=reject, managed=uid == 0)
    installed = BWRAP_PROFILE
    source = PACKAGED_BWRAP_PROFILE
    if installed.is_symlink() or installed.exists():
        info = installed.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not source.is_file() or source.read_bytes() != installed.read_bytes()):
            sys.exit("Reconcile the existing Bubblewrap AppArmor profile with the packaged policy before applying.")


CHECK_COMMAND = r"""
import errno
import os
from pathlib import Path
import socket
import subprocess
import sys

def denied(label, operation):
    try:
        operation()
    except OSError as error:
        if error.errno not in (errno.ENOENT, errno.EPERM, errno.EACCES, errno.EROFS):
            raise
    else:
        raise RuntimeError(f"Sandbox unexpectedly allowed {label}")
    print(f"Denied {label}")

for directory in (Path.cwd(), Path(os.environ["TMPDIR"])):
    (directory / "sandbox-write-probe").write_text("ok")
if "CARGO_HOME" in os.environ:
    directory = Path(os.environ["CARGO_HOME"])
    (directory / "sandbox-write-probe").write_text("ok")
print("Allowed workspace, configured caches and scratch writes")
outside, tmux_socket, port, *credentials = sys.argv[1:]
denied("write outside approved roots", lambda: Path(outside).touch())
subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], check=True)
denied("Git metadata write", lambda: Path(".git/config").write_text("changed"))
for path in map(Path, credentials):
    denied(f"read of synthetic {path.name}", path.read_bytes)
denied("tmux socket chmod", lambda: Path(tmux_socket).chmod(0o600))
denied("tmux socket directory write", lambda: Path(tmux_socket).with_suffix(".probe").touch())

def connect(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as client:
        client.settimeout(3)
        client.connect(address)

denied("tmux socket connection", lambda: connect(socket.AF_UNIX, tmux_socket))
denied("loopback TCP access", lambda: connect(socket.AF_INET, ("127.0.0.1", int(port))))
"""


def run_probes(codex, config):
    with tempfile.TemporaryDirectory(prefix="holy-sandbox-", dir=os.environ["TMPDIR"]) as directory:
        home = Path(directory)
        workspace = home / os.environ["HOLY_CHECKOUT"]
        cargo = home / ".cargo"
        scratch = home / ".cache/tmp"
        codex_home = home / ".codex"
        for path in (workspace, scratch, codex_home):
            path.mkdir(parents=True)
        (codex_home / "config.toml").write_text(config)
        credentials = [
            codex_home / "auth.json",
            codex_home / ".credentials.json",
            codex_home / "secrets/gateway_oauth.json",
            codex_home / ".auth-synthetic-refresh",
            home / ".config/gh/hosts.yml",
            cargo / "credentials",
            cargo / "credentials.toml",
            home / ".git-credentials",
            home / ".config/git/credentials",
            home / ".ssh/synthetic-key",
        ]
        for path in credentials:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}\n")

        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(home),
            "CODEX_HOME": str(codex_home),
            "CODEX_SQLITE_HOME": str(codex_home),
            "GH_CONFIG_DIR": str(home / ".config/gh"),
            "TMPDIR": str(scratch),
            "TMUX_TMPDIR": os.environ["TMUX_TMPDIR"],
            "XDG_CONFIG_HOME": str(home / ".config"),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "XDG_DATA_HOME": str(home / ".local/share"),
            "XDG_STATE_HOME": str(home / ".local/state"),
        }
        if "CARGO_HOME" in os.environ:
            env["CARGO_HOME"] = str(cargo)
        subprocess.run(["git", "init", "-q"], cwd=workspace, env=env, check=True)
        tmux = ["tmux", "-L", home.name, "-f", "/dev/null"]
        tmux_socket = Path(os.environ["TMUX_TMPDIR"]) / f"tmux-{os.getuid()}" / home.name
        # The synthetic HOME is intentionally outside the login shell's contract.
        tmux_env = env | {"SHELL": "/bin/bash"}
        subprocess.run([*tmux, "new-session", "-d", "/bin/cat"], env=tmux_env, check=True)
        try:
            if not tmux_socket.is_socket():
                sys.exit("Disposable tmux socket was not created")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen()
                result = subprocess.run(
                    [codex, "sandbox", "--", "/usr/bin/python3", "-c", CHECK_COMMAND,
                     home / "outside", tmux_socket, str(listener.getsockname()[1]), *credentials],
                    cwd=workspace, env=env, timeout=60,
                )
                if result.returncode:
                    sys.exit(f"Codex sandbox probes failed with status {result.returncode}")
        finally:
            subprocess.run([*tmux, "kill-server"], env=tmux_env, check=True)


if __name__ == "__main__":
    config = os.environ.pop("HOLY_CODEX_CONFIG")
    requirements = os.environ.pop("HOLY_CODEX_REQUIREMENTS")
    if sys.argv[1:] == ["--check-seeds"]:
        preflight_seeds(config, requirements)
        sys.exit(0)
    check_settings(Path(os.environ["CODEX_HOME"]) / "config.toml", config,
                   reject=("sandbox_mode", "sandbox_workspace_write"))
    check_settings(REQUIREMENTS, requirements, managed=True)
    run_probes(sys.argv[1], config)
