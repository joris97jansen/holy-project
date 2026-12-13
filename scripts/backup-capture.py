#!/usr/bin/python3
"""Stage engineering files and check Git worktrees before the slice thaws."""

import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys


CACHE_TAG = b"Signature: 8a477f597d28d172789f06886806bc55"


def cargo_exclusions(home):
    for path, directories, _ in os.walk(home):
        directories[:] = [
            name for name in directories
            if name not in {".git", ".codex", ".cache", ".rustup", ".cargo", ".ssh", ".aws"}
        ]
        if "target" not in directories:
            continue
        target = Path(path) / "target"
        tag = target / "CACHEDIR.TAG"
        if target.is_symlink() or not (target.parent / "Cargo.toml").is_file():
            continue
        try:
            if not stat.S_ISREG(tag.lstat().st_mode):
                continue
            with tag.open("rb") as file:
                if file.readline(len(CACHE_TAG) + 2).rstrip(b"\n") != CACHE_TAG:
                    continue
        except FileNotFoundError:
            continue
        directories.remove("target")
        # Escape the literal part of the rsync pattern, including worktree names.
        relative = re.sub(r"([\\*?\[])", r"\\\1", str(target.relative_to(home)))
        yield f"--exclude=/{relative}/***"


def verify_worktrees(home, staging, engineer):
    account = pwd.getpwnam(engineer)
    identity = {}
    if os.geteuid() != account.pw_uid:
        identity = dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])
    git_env = dict(
        PATH=os.environ["PATH"], HOME=str(home), LC_ALL="C",
        GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
    )

    def git(worktree, *args):
        return subprocess.check_output(
            ["git", "--no-optional-locks", "-c", "core.fsmonitor=false", *args],
            cwd=worktree, env=git_env, **identity,
        )

    for path, directories, files in os.walk(staging):
        if ".git" not in directories and ".git" not in files:
            continue
        staged_tree = Path(path)
        if (staged_tree / ".git").is_symlink():
            raise ValueError(f"Git metadata is a symlink in {staged_tree.relative_to(staging)}")
        if ".git" in directories:
            directories.remove(".git")
        worktree = home / staged_tree.relative_to(staging)
        for option in ("--git-dir", "--git-common-dir"):
            metadata = git(worktree, "rev-parse", "--path-format=absolute", option)
            directory = Path(os.fsdecode(metadata.removesuffix(b"\n"))).resolve(strict=True)
            if not directory.is_relative_to(home) or not (staging / directory.relative_to(home)).is_dir():
                raise ValueError(f"Git worktree metadata is outside the capture for {worktree.relative_to(home)}")

        paths = git(worktree, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        for entry in paths.split(b"\0"):
            if not entry:
                continue
            relative = os.fsdecode(entry)
            if os.path.lexists(staged_tree / relative):
                continue
            try:
                mode = (worktree / relative).lstat().st_mode
            except FileNotFoundError:
                # The index may refer to a file deleted from the working tree.
                continue
            if stat.S_ISREG(mode) or stat.S_ISLNK(mode) or stat.S_ISDIR(mode):
                raise ValueError(f"Git path excluded from capture: {(worktree / relative).relative_to(home)!s}")


def capture_hs5(source, destination, device, owner=0):
    """Copy only authoritative HS5 data while its systemd slice is frozen."""
    if not os.path.lexists(source):
        return
    for path in (source, *source.rglob("*")):
        info = path.lstat()
        if (info.st_uid != owner or info.st_dev != device or info.st_mode & 0o077
                or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))
                or (stat.S_ISREG(info.st_mode) and info.st_nlink != 1)):
            raise ValueError("Invalid protected HS5 capture path")
    if not source.is_dir():
        raise ValueError("Invalid protected HS5 capture directory")
    subprocess.run(
        ["rsync", "-aHAXx", "--no-devices", "--no-specials", "--exclude=/lock",
         "--exclude=/execution-lock", "--exclude=.*", f"{source}/", f"{destination}/"],
        check=True,
    )


def main():
    home_arg, stage_arg, filter_path, engineer, *hs5 = sys.argv[1:]
    home = Path(home_arg).resolve(strict=True)
    stage = Path(stage_arg)
    try:
        subprocess.run(
            ["rsync", "-aHAXx", "--no-devices", "--no-specials",
             f"--filter=merge {filter_path}", *cargo_exclusions(home), f"{home}/", f"{stage}/"],
            check=True,
        )
        verify_worktrees(home, stage, engineer)
        if hs5:
            source, destination = map(Path, hs5)
            capture_hs5(source, destination, home.stat().st_dev)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Capture check failed: {error}")


if __name__ == "__main__":
    main()
