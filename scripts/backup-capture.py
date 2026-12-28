#!/usr/bin/python3
"""Stage engineering files and check Git worktrees before the slice thaws."""

import filecmp
from hashlib import sha1, sha256
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys


CACHE_TAG = b"Signature: 8a477f597d28d172789f06886806bc55"
# These filename exclusions in backup-filter precede the generic PEM rule.
PRIVATE_PREFIXES = (".env.", "id_ed25519", "id_rsa", "id_ecdsa", "id_dsa")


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


def fixture_matches(path, digest):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
        return False
    if path.resolve(strict=True) != path:
        return False
    with path.open("rb") as file:
        data = file.read(1024 * 1024 + 1)
    if len(data) != info.st_size:
        return False
    if len(digest) == 40:
        # HS13 transition: compare the ID of an explicitly reviewed public Git blob.
        return sha1(f"blob {len(data)}\0".encode() + data, usedforsecurity=False).hexdigest() == digest
    return sha256(data).hexdigest() == digest


def staged_checkout(home, staging, relative):
    path = Path(relative)
    if path == Path(".") or path.is_absolute() or ".." in path.parts:
        raise ValueError("Configured checkout must be relative to the protected engineering home")
    source = home / path
    if not os.path.lexists(source):
        return None
    if not source.is_dir() or source.resolve() != source:
        raise ValueError("Configured checkout is not a real directory in protected storage")
    source_git = source / ".git"
    if not os.path.lexists(source_git) and not any(source.iterdir()):
        return None  # Installation can precede checkout creation.
    copied = staging / path
    copied_git = copied / ".git"
    if (source_git.is_symlink() or not (source_git.is_dir() or source_git.is_file())
            or not copied.is_dir() or copied.resolve() != copied
            or copied_git.is_symlink() or copied_git.is_dir() != source_git.is_dir()
            or copied_git.is_file() != source_git.is_file()):
        raise ValueError("Configured checkout or its Git metadata is missing from capture")
    if source_git.is_file() and source_git.read_bytes() != copied_git.read_bytes():
        raise ValueError("Configured checkout Git metadata changed during capture")
    return copied


def verify_git_revision(home, staging, worktree, git_dir, common_dir, git):
    def matching_file(source, *, required=False):
        if not source.is_relative_to(home):
            raise ValueError("Git revision metadata is outside protected storage")
        copied = staging / source.relative_to(home)
        if (source.resolve() != source or copied.resolve() != copied
                or source.exists() != copied.exists()
                or (source.exists() and (not source.is_file() or not copied.is_file()
                                         or not filecmp.cmp(source, copied, shallow=False)))
                or (required and not source.exists())):
            raise ValueError(f"Git revision metadata is missing or inconsistent in capture: {worktree.relative_to(home)}")
        return source.exists()

    # Git inspects source metadata under the engineering identity only. Compare
    # the corresponding bytes below staging without following copied .git or
    # commondir pointers, which can still refer to the live checkout.
    matching_file(git_dir / "HEAD", required=True)
    if git_dir != common_dir:
        matching_file(worktree / ".git", required=True)
        matching_file(git_dir / "commondir", required=True)
    matching_file(common_dir / "config")
    head = git(worktree, "rev-parse", "--verify", "--quiet", "HEAD^{commit}", missing_ok=True)
    symbolic = git(worktree, "symbolic-ref", "--quiet", "--no-recurse", "HEAD", missing_ok=True)
    if head is None and git(worktree, "rev-parse", "--verify", "--quiet", "HEAD", missing_ok=True) is not None:
        raise ValueError(f"Git revision metadata refers to a missing source commit: {worktree.relative_to(home)}")

    ref_format = git(worktree, "rev-parse", "--show-ref-format").strip()
    if ref_format == b"reftable":
        for directory in sorted({git_dir, common_dir}):
            tables = directory / "reftable/tables.list"
            matching_file(tables, required=True)
            for name in tables.read_bytes().splitlines():
                if not re.fullmatch(rb"[A-Za-z0-9._-]+\.ref", name):
                    raise ValueError("Git revision metadata contains an invalid reftable name")
                matching_file(tables.parent / os.fsdecode(name), required=True)
    elif ref_format in (b"files", b"--show-ref-format"):
        # Older Git versions echo the unknown option and use the files backend.
        seen = set()
        while symbolic is not None:
            ref = os.fsdecode(symbolic.removesuffix(b"\n"))
            if not ref.startswith("refs/") or ref in seen or len(seen) == 16:
                raise ValueError("Git revision metadata contains an invalid symbolic reference chain")
            seen.add(ref)
            raw_path = git(worktree, "rev-parse", "--path-format=absolute", "--git-path", ref)
            if not matching_file(Path(os.fsdecode(raw_path.removesuffix(b"\n")))):
                # The actual revision can live only in packed-refs. A staged
                # stale packed ref cannot substitute for a missing loose ref.
                matching_file(common_dir / "packed-refs", required=head is not None)
                return
            symbolic = git(worktree, "symbolic-ref", "--quiet", "--no-recurse", ref, missing_ok=True)
    else:
        raise ValueError("Git revision metadata uses an unsupported reference format")

    if head is None and (ref_format != b"reftable" or symbolic is None):
        raise ValueError(f"Git revision metadata does not resolve source HEAD: {worktree.relative_to(home)}")


def verify_worktrees(home, staging, engineer, policy):
    account = pwd.getpwnam(engineer)
    identity = {}
    if os.geteuid() != account.pw_uid:
        identity = dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])
    git_env = dict(
        PATH=os.environ["PATH"], HOME=str(home), LC_ALL="C",
        GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
        GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1",
    )

    def git(worktree, *args, missing_ok=False):
        try:
            return subprocess.check_output(
                ["git", "--no-optional-locks", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
                cwd=worktree, env=git_env, **identity,
            )
        except subprocess.CalledProcessError as error:
            if missing_ok and error.returncode == 1:
                return None
            raise

    fixture_repo = None
    fixtures = policy.get("fixtures", {})
    configured = staged_checkout(home, staging, policy.get("checkout", ""))
    if fixtures and configured is not None:
        checkout = home / configured.relative_to(staging)
        raw = git(checkout, "rev-parse", "--path-format=absolute", "--git-common-dir")
        fixture_repo = Path(os.fsdecode(raw.removesuffix(b"\n"))).resolve(strict=True)
        if not fixture_repo.is_relative_to(home):
            raise ValueError("The approved checkout has Git metadata outside protected storage")

    verified_configured_checkout = configured is None
    for path, directories, files in os.walk(staging):
        if ".git" not in directories and ".git" not in files:
            continue
        staged_tree = Path(path)
        if (staged_tree / ".git").is_symlink():
            raise ValueError(f"Git metadata is a symlink in {staged_tree.relative_to(staging)}")
        if ".git" in directories:
            directories.remove(".git")
        worktree = home / staged_tree.relative_to(staging)
        metadata_dirs = []
        for option in ("--git-dir", "--git-common-dir"):
            metadata = git(worktree, "rev-parse", "--path-format=absolute", option)
            directory = Path(os.fsdecode(metadata.removesuffix(b"\n"))).resolve(strict=True)
            if not directory.is_relative_to(home) or not (staging / directory.relative_to(home)).is_dir():
                raise ValueError(f"Git worktree metadata is outside the capture for {worktree.relative_to(home)}")
            metadata_dirs.append(directory)
            if staged_tree == configured:
                copied = staging / directory.relative_to(home)
                files = ("HEAD", "index", "commondir", "gitdir") if option == "--git-dir" else ("config", "packed-refs")
                missing = [name for name in files if (directory / name).is_file()
                           and (not (copied / name).is_file() or (copied / name).is_symlink())]
                if (copied.resolve() != copied or missing or
                        option == "--git-common-dir" and not (copied / "objects").is_dir()):
                    raise ValueError("Configured checkout Git metadata is incomplete in the capture")

        git_dir, common_dir = metadata_dirs
        verify_git_revision(home, staging, worktree, git_dir, common_dir, git)

        # After the generic filter has run, admit only exact, tracked public bytes
        # under an already captured directory in the same Git repository.
        if fixture_repo is not None and common_dir == fixture_repo:
            tracked = set(git(worktree, "ls-files", "-z", "--cached").split(b"\0"))
            for name, digest in fixtures.items():
                relative = Path(name)
                original = worktree / relative
                destination = staged_tree / relative
                if (relative.suffix != ".pem" or relative.name.startswith(PRIVATE_PREFIXES)
                        or relative.is_absolute() or ".." in relative.parts
                        or os.fsencode(name) not in tracked or not destination.parent.is_dir()
                        or destination.parent.resolve() != destination.parent
                        or os.path.lexists(destination) or not os.path.lexists(original)):
                    continue
                if fixture_matches(original, digest):
                    subprocess.run(["rsync", "-aAX", "--no-devices", "--no-specials",
                                    "--", str(original), str(destination)], check=True)
                    if not fixture_matches(destination, digest):
                        raise ValueError("Approved public fixture changed during capture")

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
        if staged_tree == configured:
            verified_configured_checkout = True
    if not verified_configured_checkout:
        raise ValueError("Configured checkout was not visited by the capture coverage check")


def main():
    home_arg, stage_arg, filter_path, engineer, policy_path = sys.argv[1:]
    home = Path(home_arg).resolve(strict=True)
    stage = Path(stage_arg).resolve(strict=True)
    try:
        subprocess.run(
            ["rsync", "-aHAXx", "--no-devices", "--no-specials",
             f"--filter=merge {filter_path}", *cargo_exclusions(home), f"{home}/", f"{stage}/"],
            check=True,
        )
        verify_worktrees(home, stage, engineer, json.loads(Path(policy_path).read_text()))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Capture check failed: {error}")


if __name__ == "__main__":
    main()
