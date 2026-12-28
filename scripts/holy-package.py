#!/usr/bin/env python3
"""Preview, install, inspect or remove Holy engineering assets in a dedicated profile."""

import argparse
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import tomllib
from unicodedata import normalize

import yaml

spec = spec_from_file_location("holy_config", Path(__file__).with_name("holy-config.py"))
config = module_from_spec(spec)
spec.loader.exec_module(config)
ROOT = config.ROOT
WORKFLOW = ROOT / "workflow"
SKILLS = {
    "borrowser-issue-intake-v2": (),
    "borrowser-test-selector-v2": ("references/aws-conformance.md",),
    "borrowser-architecture-review-v2": (),
    "borrowser-review-packet-v2": (),
}
MANIFEST = "holy-engineering-manifest.json"
DOCUMENTS = {
    "engineering/ENGINEERING.md", "engineering/WORKFLOW_V2.md", "engineering/PROJECT.md",
    "engineering/roles.json", "docs/hs15-qualification.md",
}
AGENTS = {f"engineering/specialists/{name}.toml": name for name in config.SPECIALISTS}


def check(condition, message):
    config.require(condition, "engineering package", message)


def json_bytes(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()


def digest(data):
    return sha256(data).hexdigest()


def outside_git(path):
    check(not os.path.lexists(path / ".git"), f"installation path crosses a Git checkout: {path}")


def safe_path(root, relative, *, directory=False, installation=None):
    """Check all package path components, including case collisions on either OS."""
    config.relative(relative, "package asset")
    path = root
    for part in Path(relative).parts:
        if path.is_dir():
            check(not any(child.name != part and child.name.casefold() == part.casefold()
                          for child in path.iterdir()), f"case conflict at {path / part}")
        path /= part
        check(not path.is_symlink(), f"symlink at {path}")
        is_directory = path != root / relative or directory
        if path.exists():
            check((path.is_dir() if is_directory else path.is_file()),
                  f"unexpected file type at {path}")
        if installation is not None:
            installation(path, is_directory)
    return path


def real_directory(path):
    check(path.anchor == "/" and ".." not in path.parts, "use an unambiguous absolute directory without traversal")
    for entry in reversed((path, *path.parents)):
        check(not entry.is_symlink() and (not entry.exists() or entry.is_dir()),
              f"directory component is unsafe: {entry}")
    return path


def destination(path):
    real_directory(path)
    path = path.resolve()
    home = Path.home().resolve()
    separate = "select a separate dedicated profile directory"

    def normalized_parts(entry):
        return tuple(normalize("NFC", part).casefold() for part in entry.parts)

    def identity(entry):
        if entry.exists():
            info = entry.stat()
            return info.st_dev, info.st_ino
        return None

    personal_names = (".codex", ".agents", ".t3", ".t3code")
    personal = tuple(home / name for name in personal_names)
    # Keep the resolved spelling even when the target has no inode yet.
    try:
        physical = tuple(entry.resolve() for entry in personal)
    except (OSError, RuntimeError):
        raise config.ConfigError("engineering package: cannot resolve personal profile paths") from None
    prefixes = {normalized_parts(entry) for entry in (*personal, *physical)}
    identities = {identity(entry) for entry in physical} - {None}
    home_identity = identity(home)
    check(path != home and path.parent != path and
          (home_identity is None or identity(path) != home_identity), separate)

    def guard(entry, directory=True):
        parts = normalized_parts(entry)
        check(not any(parts[:len(prefix)] == prefix for prefix in prefixes), separate)
        check(identity(entry) not in identities, separate)
        if entry.name.casefold() in personal_names and home_identity is not None:
            check(identity(entry.parent) != home_identity, separate)
        if directory:
            outside_git(entry)

    for entry in (path, *path.parents):
        guard(entry)
    return path, guard


def repair_discovery_prose(lines):
    """Allow the bare prose scalars accepted by the pinned Codex loader."""
    repaired = []
    block_indent = None
    for line in lines:
        indent = len(line) - len(line.lstrip(" "))
        if block_indent is not None and (not line.strip() or indent > block_indent):
            repaired.append(line)
            continue
        block_indent = None
        if match := re.fullmatch(r"([^:]+:\s+)(\S.*)", line):
            prefix, raw = match.groups()
            value, *comments = re.split(r"(\s+#.*$)", raw, maxsplit=1)
            value = value.rstrip()
            if value.startswith((">", "|")):
                block_indent = indent
            elif value and not value.startswith(("'", '"')):
                needs_quotes = bool(re.search(r":\s", value))
                if not needs_quotes and value.startswith(("[", "{", "@", "`")):
                    try:
                        yaml.compose(value, Loader=yaml.SafeLoader)
                    except yaml.YAMLError:
                        needs_quotes = True
                if needs_quotes:
                    line = prefix + json.dumps(value, ensure_ascii=False) + "".join(comments)
        repaired.append(line)
    return "\n".join(repaired)


def skill_fields(node):
    check(isinstance(node, yaml.MappingNode), "skill front matter must be a mapping")
    fields = {}
    for key, value in node.value:
        check(isinstance(key, yaml.ScalarNode) and key.value not in fields,
              "ambiguous skill front matter field")
        fields[key.value] = value
    return fields


def skill_name(data, *, directory_name=None):
    lines = data.decode("utf-8").splitlines()
    delimiters = [index for index, line in enumerate(lines) if line.strip() == "---"]
    check(len(delimiters) >= 2 and delimiters[0] == 0, "skill is missing front matter")
    frontmatter = lines[1:delimiters[1]]
    try:
        try:
            node = yaml.compose("\n".join(frontmatter), Loader=yaml.SafeLoader)
        except yaml.YAMLError:
            if directory_name is None:
                raise
            node = yaml.compose(repair_discovery_prose(frontmatter), Loader=yaml.SafeLoader)
    except yaml.YAMLError:
        raise config.ConfigError("engineering package: invalid skill front matter YAML") from None

    def scalar(fields, key):
        value = fields.get(key)
        if value is None or value.tag == "tag:yaml.org,2002:null":
            return ""
        check(isinstance(value, yaml.ScalarNode), f"invalid skill front matter field: {key}")
        return " ".join(value.value.split())

    fields = skill_fields(node)
    if "metadata" in fields:
        scalar(skill_fields(fields["metadata"]), "short-description")
    name = scalar(fields, "name") or " ".join((directory_name or "").split())
    check(0 < len(name) <= 64, "skill requires a name of at most 64 characters")
    check(scalar(fields, "description"), "skill requires a nonblank description")
    return name


def validate_availability(roles, catalogue):
    check(isinstance(catalogue, dict), "supply a model catalogue keyed by provider instance")
    for name, role in roles.items():
        instance = catalogue.get(role["provider_instance"], {})
        check(isinstance(instance, dict), f"{name}: provider catalogue must contain model entries")
        model = instance.get(role["model"], {})
        check(isinstance(model, dict) and bool(model),
              f"{name}: requested model is absent from the supplied provider catalogue")
        for field, capability in (("effort", "efforts"), ("service_tier", "service_tiers")):
            choices = model.get(capability)
            check(isinstance(choices, list) and role[field] in choices, f"{name}: requested {field} is unavailable")


def render(project, deployment, catalogue=None):
    real_directory(WORKFLOW)
    config.validate_project(project)
    config.validate_deployment(deployment)
    primary, specialists = config.resolved_roles(project, deployment)
    active = primary | {name: role for name, role in specialists.items() if role["enabled"]}
    if catalogue is not None:
        validate_availability(active, catalogue)
    else:
        check(all(role["service_tier"] == "default" for role in active.values()),
              "an explicitly selected nonstandard tier requires a supplied catalogue")
    workflow = project["workflow"]

    def asset(key, default=None):
        path = workflow.get(key, default)
        config.relative(path, f"project.workflow.{key}")
        check(path.startswith("workflow/"), f"{key}: select an asset in workflow/")
        source = safe_path(ROOT, path)
        check(source.is_file(), f"missing release asset: {path}")
        return source.read_bytes()

    instructions = tomllib.loads(asset("role_prompts", "workflow/config.toml").decode())
    check(instructions.keys() == primary.keys() and all(
        isinstance(value, dict) and value.keys() == {"instructions"} and
        isinstance(value["instructions"], str) and value["instructions"].strip()
        for value in instructions.values()
    ), "role prompts must define engineer and reviewer exactly once")
    borrowser = project["ci"]["contract"] == "borrowser"
    skills = sorted(workflow.get("skills", SKILLS if borrowser else ()))
    check(len(skills) == len(set(skills)) and set(skills) <= SKILLS.keys(), "unknown or duplicate skill selection")
    if borrowser:
        missing = sorted(SKILLS.keys() - set(skills))
        check(not missing, f"Borrowser contract requires skill: {', '.join(missing)}")
    assets = {
        "engineering/ENGINEERING.md": asset("engineering", "workflow/ENGINEERING.md"),
        "engineering/WORKFLOW_V2.md": asset("guide", "workflow/WORKFLOW_V2.md"),
        "docs/hs15-qualification.md": safe_path(ROOT, "docs/hs15-qualification.md").read_bytes(),
        "engineering/roles.json": json_bytes({
            "schema_version": 1, "project": project["id"], "workflow": workflow["id"],
            "workflow_version": workflow["version"], "roles": {
                name: role | instructions[name] for name, role in primary.items()
            },
            "specialists": {name: role | {"definition": f"specialists/{name}.toml"}
                            for name, role in specialists.items()},
            "skills": skills, "policy": config.engineering_policy(project), "validation": project["validation"],
            "native_execution": "capability-blocked",
        }),
    }
    rules_source = workflow.get("project_rules", "workflow/BORROWSER.md" if borrowser else None)
    if rules_source is not None:
        rules = asset("project_rules", rules_source)
        try:
            text = rules.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = ""
        check(text.strip() and "\x00" not in text, f"{rules_source}: expected nonblank UTF-8 project rules")
        assets["engineering/PROJECT.md"] = rules
    for target, name in AGENTS.items():
        source = safe_path(WORKFLOW, f"agents/{name.replace('_', '-')}.toml")
        check(source.is_file(), f"missing specialist definition: {name}")
        data = source.read_bytes()
        definition = tomllib.loads(data.decode())
        check(definition.keys() == {"name", "description", "developer_instructions"} and
              definition["name"] == name and all(isinstance(value, str) and value.strip()
                                                  for value in definition.values()),
              f"conflicting or incomplete specialist definition: {name}")
        assets[target] = data
    for name in skills:
        folder = safe_path(WORKFLOW, f"skills/{name}", directory=True)
        for required in ("SKILL.md", *SKILLS[name]):
            check(safe_path(folder, required).is_file(), f"missing skill asset: {name}/{required}")
        for source in sorted(folder.rglob("*")):
            relative = source.relative_to(folder).as_posix()
            config.relative(relative, "skill support asset")
            check(not any(part.startswith(".") for part in relative.split("/")) and
                  not source.is_symlink() and (source.is_dir() or source.is_file()),
                  f"unsafe skill asset: {name}/{relative}")
            if source.is_file():
                check(relative == "SKILL.md" or source.name != "SKILL.md", f"nested skill within {name}")
                assets[f"skills/{name}/{relative}"] = source.read_bytes()
        definition = assets[f"skills/{name}/SKILL.md"]
        check(skill_name(definition) == name, f"conflicting skill name: {name}")
        instructions = definition.decode()
        required = set(re.findall(r"\$(borrowser-[a-z0-9-]+-v2)\b", instructions))
        missing = sorted(required - set(skills))
        check(not missing, f"{name} requires skill: {', '.join(missing)}")
        for reference in re.findall(r"\]\(((?:\./)?references/[^\s)#]+)(?:#[^\s)]+)?\)", instructions):
            check(f"skills/{name}/{reference.removeprefix('./')}" in assets,
                  f"missing skill reference: {name}/{reference}")
    check(len({path.casefold() for path in assets}) == len(assets), "duplicate asset paths")
    return assets


def installed(root, installation):
    path = safe_path(root, MANIFEST, installation=installation)
    if not path.exists():
        return None
    data = json.loads(path.read_bytes())
    check(isinstance(data, dict) and data.keys() == {"schema_version", "project", "files"} and
          type(data["schema_version"]) is int and data["schema_version"] == 1 and
          isinstance(data["project"], str) and isinstance(data["files"], dict), "invalid ownership manifest")
    for relative, expected in data["files"].items():
        parts = relative.split("/")
        check(relative in DOCUMENTS or relative in AGENTS or
              (len(parts) >= 3 and parts[0] == "skills" and parts[1] in SKILLS and
               not any(part.startswith(".") for part in parts[2:])), "unknown manifest asset")
        asset = safe_path(root, relative, installation=installation)
        check(asset.is_file() and digest(asset.read_bytes()) == expected,
              f"managed asset missing or changed: {relative}")
    return data


def check_discovery(assets, root, extra_roots, old, installation):
    names = {Path(path).parent.name for path in assets if path.endswith("/SKILL.md")}
    roots = (safe_path(root, "skills", directory=True, installation=installation), *extra_roots) if names else ()
    for folder in dict.fromkeys(roots):
        check(folder.name == "skills", "select an explicit skill discovery directory named skills")
        real_directory(folder)
        for definition in sorted(folder.rglob("*")):
            check(not definition.is_symlink(), f"symlink in skill discovery: {definition}")
            if definition.name != "SKILL.md":
                continue
            check(definition.is_file(), f"unexpected skill definition type: {definition}")
            if definition.is_relative_to(root) and definition.relative_to(root).as_posix() in old:
                continue
            try:
                name = skill_name(definition.read_bytes(), directory_name=definition.parent.name)
            except (config.ConfigError, UnicodeError):
                # Codex does not load malformed unrelated definitions.
                continue
            check(name not in names, f"conflicting skill in discovery: {definition}")
    specialist_root = safe_path(root, "engineering/specialists", directory=True, installation=installation)
    for definition in sorted(specialist_root.glob("*.toml")):
        relative = definition.relative_to(root).as_posix()
        if relative not in old:
            safe_path(root, relative, installation=installation)
            name = tomllib.loads(definition.read_text()).get("name")
            check(name not in AGENTS.values(), f"conflicting specialist definition: {relative}")


def atomic_write(target, data):
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as handle:
        pending = Path(handle.name)
        try:
            handle.write(data)
            handle.close()
            pending.replace(target)
        finally:
            pending.unlink(missing_ok=True)


def package(action, root, *, project=None, deployment=None, catalogue=None, discovery_roots=()):
    root, installation = destination(root)
    previous = installed(root, installation)
    old = previous["files"] if previous else {}
    if action == "inspect":
        return {"installed": previous, "native_execution": "capability-blocked"}
    if action == "remove":
        for relative in sorted(old):
            (root / relative).unlink()
        if previous:
            (root / MANIFEST).unlink()
        return {"removed": sorted(old), "native_execution": "capability-blocked"}
    check(previous is None or previous["project"] == project["id"], "use one profile per project")
    assets = render(project, deployment, catalogue)
    for relative in assets:
        path = safe_path(root, relative, installation=installation)
        check(relative in old or not path.exists(), f"unmanaged asset would be overwritten: {relative}")
    check_discovery(assets, root, discovery_roots, old, installation)
    next_files = {relative: digest(data) for relative, data in assets.items()}
    manifest = {"schema_version": 1, "project": project["id"], "files": next_files}
    write = sorted(relative for relative, value in next_files.items() if old.get(relative) != value)
    remove = sorted(old.keys() - assets.keys())
    if action == "install":
        for relative in write:
            atomic_write(root / relative, assets[relative])
        for relative in remove:
            (root / relative).unlink()
        if manifest != previous:
            atomic_write(root / MANIFEST, json_bytes(manifest))
    return {"manifest": manifest, "write": write, "remove": remove,
            "availability": "supplied catalogue checked" if catalogue is not None else "unverified",
            "native_execution": "capability-blocked"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("preview", "install", "inspect", "remove"))
    parser.add_argument("--destination", required=True, type=Path)
    parser.add_argument("--project", type=Path)
    parser.add_argument("--deployment", type=Path)
    parser.add_argument("--catalogue", type=Path, help="offline provider model/effort/tier catalogue")
    parser.add_argument("--discovery-root", action="append", default=[], type=Path)
    args = parser.parse_args()
    try:
        kwargs = {}
        if args.action in {"preview", "install"}:
            check(args.project and args.deployment, "supply --project and --deployment")
            catalogue = None
            if args.catalogue is not None:
                catalogue = json.loads(args.catalogue.read_bytes())
                check(catalogue is not None, "catalogue must be a model object, got JSON null")
            kwargs = {
                "project": config.load_toml(args.project, "project"),
                "deployment": config.load_toml(args.deployment, "deployment"),
                "catalogue": catalogue,
                "discovery_roots": args.discovery_root,
            }
        print(json_bytes(package(args.action, args.destination, **kwargs)).decode(), end="")
    except config.ConfigError as error:
        print(error, file=sys.stderr)
        return 64
    except (OSError, ValueError, AttributeError, TypeError) as error:
        print(f"Engineering package could not be verified or written ({type(error).__name__}).", file=sys.stderr)
        return 64
    return 0


if __name__ == "__main__":
    sys.exit(main())
