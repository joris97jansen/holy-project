"""Expose Holy skills through the personal directory shared by Codex and Copilot."""

import os
import re
import shutil
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def skills():
    profile = tomllib.loads((ROOT / "profiles/borrowser.toml").read_text())
    if profile["roles"].keys() != {"engineer", "reviewer"}:
        sys.exit("Expected the engineer and reviewer roles")
    names = [f"holy-{role}" for role in profile["roles"]] + profile["workflow"]["skills"]
    if len(set(names)) != len(names):
        sys.exit("Duplicate skill in the profile")
    for name in names:
        if not re.fullmatch(r"[a-z0-9-]+", name):
            sys.exit(f"Invalid skill name: {name}")
        yield ROOT / "workflow/skills" / name


def main(action):
    if action == "install":
        for tool in ("git", "gh", "t3"):
            if not shutil.which(tool):
                sys.exit(f"Missing {tool} on PATH. See README.md for prerequisites.")
        if not (shutil.which("codex") or shutil.which("copilot")):
            sys.exit("Install codex or copilot and put it on PATH.")

    home = Path(os.environ.get("HOME", ""))
    if not home.is_absolute() or not home.is_dir():
        sys.exit("Set HOME to an existing absolute directory.")
    folder = home / ".agents/skills"
    for parent in (folder.parent, folder):
        if parent.is_symlink() or (parent.exists() and not parent.is_dir()):
            sys.exit(f"Expected a real directory at {parent}")

    # Preflight the entire set. Never replace a destination or follow a foreign link.
    links = []
    for source in skills():
        dest = folder / source.name
        ours = dest.is_symlink() and dest.readlink() == source
        if action == "install":
            skill = source / "SKILL.md"
            if not skill.read_text().startswith(f"---\nname: {source.name}\n"):
                sys.exit(f"Check the skill name in {source.name}/SKILL.md")
            if ours:
                continue
            if os.path.lexists(dest):
                sys.exit(f"Conflict at {dest}. Preserved all destinations.")
        elif not ours:
            continue
        links.append((dest, source))

    if action == "install":
        folder.mkdir(parents=True, exist_ok=True)
        for dest, source in links:
            dest.symlink_to(source)
    else:
        for dest, _ in links:
            dest.unlink()
    print(f"Holy {action}: {len(links)} links changed in ~/.agents/skills")


if __name__ == "__main__":
    if sys.argv[1:] not in (["install"], ["uninstall"]):
        sys.exit("Use make install or make uninstall")
    try:
        main(sys.argv[1])
    except (OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(str(error))
