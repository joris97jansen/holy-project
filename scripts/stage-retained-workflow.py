"""Verify and atomically stage a retained HS5 definition tree."""

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile


class StagingError(Exception):
    pass


def protected_mode(path):
    entry = path.lstat()
    mode = stat.S_IMODE(entry.st_mode)
    if (entry.st_uid, entry.st_gid) != (os.geteuid(), os.getegid()) or mode & 0o7022:
        raise StagingError("Unsafe ownership or permissions in workflow staging tree")
    return entry, mode


def manifest(directory):
    entries = {}

    def visit(path):
        entry, mode = protected_mode(path)
        name = path.relative_to(directory)
        if stat.S_ISDIR(entry.st_mode):
            entries[name] = (mode, None)
            for child in path.iterdir():
                visit(child)
        elif stat.S_ISREG(entry.st_mode) and path != directory and entry.st_nlink == 1:
            with path.open("rb") as stream:
                entries[name] = (mode, hashlib.file_digest(stream, "sha256").hexdigest())
        else:
            raise StagingError("Workflow definitions must be ordinary directories or singly linked regular files")

    visit(directory)
    return entries


def stage(revisions, dispatcher, retained, requested):
    if any(not re.fullmatch(r"[a-f0-9]{64}", name) for name in (retained, requested)):
        raise StagingError("Specify exact retained and requested workflow source digests")
    parent, _ = protected_mode(revisions.parent)
    entry, mode = protected_mode(revisions)
    if (revisions.resolve() != revisions or not stat.S_ISDIR(parent.st_mode)
            or not stat.S_ISDIR(entry.st_mode) or mode & 0o077):
        raise StagingError("Workflow revisions require a private canonical directory")
    state = json.loads(subprocess.check_output(
        [sys.executable, "-IB", dispatcher, "status"], stderr=subprocess.PIPE))
    registered = state["configurations"]
    if retained not in registered:
        raise StagingError("Retained workflow definitions must belong to a registered revision")
    active = revisions.parent / "active"
    source, destination = revisions / retained, revisions / requested

    entries = manifest(source)
    sys.path.insert(0, str(dispatcher.parent))
    try:
        import workflow_v2
    finally:
        sys.path.pop(0)

    settings = json.loads((revisions.parent / "settings.json").read_bytes())
    try:
        identity = workflow_v2.load(source, settings)
    except (workflow_v2.AttemptError, KeyError, ValueError, OSError):
        raise StagingError("Cannot verify the complete retained workflow manifest") from None
    if identity["source"] != requested:
        raise StagingError("Retained workflow manifest and installed runtime differ from the requested source")

    existing = manifest(destination) if os.path.lexists(destination) else None
    if existing == entries:
        return "Retained workflow definitions already staged"
    if requested in registered or active.resolve() == destination:
        raise StagingError("Cannot replace a registered or active workflow revision")
    if existing is not None and existing.keys() != {Path(".")}:
        raise StagingError("Conflicting contents in the requested workflow revision")

    # Keep incomplete copies outside the requested revision, including after a terminated transfer.
    with tempfile.TemporaryDirectory(prefix=".workflow-stage-", dir=revisions) as scratch:
        staged = Path(scratch) / "definitions"
        shutil.copytree(source, staged, symlinks=True)
        if manifest(staged) != entries:
            raise StagingError("Staged workflow manifest differs from the complete retained tree")
        # Rename replaces an empty directory atomically and refuses a nonempty one.
        staged.rename(destination)
    return "Staged retained workflow definitions"


if __name__ == "__main__":
    revisions_dir, dispatcher_path, retained_source, requested_source = sys.argv[1:]
    try:
        print(stage(Path(revisions_dir), Path(dispatcher_path), retained_source, requested_source))
    except StagingError as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"Cannot stage retained workflow definitions ({type(error).__name__})")
