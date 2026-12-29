#!/usr/bin/env python3
"""Generate a read-only JSON bundle of the engineering assets for a project."""

import argparse
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys
import tomllib

import yaml

spec = spec_from_file_location("holy_config", Path(__file__).with_name("holy-config.py"))
config = module_from_spec(spec)
spec.loader.exec_module(config)
WORKFLOW = config.ROOT / "workflow"


def asset(relative):
    path = WORKFLOW / config.relative(relative, "engineering asset")
    config.require(path.resolve() == path and path.is_file(), "engineering asset",
                   f"expected a regular release file at {relative}")
    return path.read_text(encoding="utf-8")


def render(project):
    config.validate_project(project)
    workflow = project["workflow"]
    prompts = tomllib.loads(asset("config.toml"))
    roles = project["roles"]
    config.require(
        prompts.keys() == roles.keys() and all(
            isinstance(prompt, dict) and prompt.keys() == {"instructions"}
            and isinstance(prompt["instructions"], str) and prompt["instructions"].strip()
            for prompt in prompts.values()
        ), "workflow/config.toml", "supply instructions for the engineer and reviewer",
    )
    assets = {"ENGINEERING.md": asset("ENGINEERING.md")}
    if rules := workflow.get("project_rules"):
        assets["PROJECT.md"] = asset(rules.removeprefix("workflow/"))
    for name in workflow.get("skills", []):
        relative = f"skills/{name}/SKILL.md"
        definition = asset(relative)
        first, _, remainder = definition.partition("\n")
        front_matter, separator, body = remainder.partition("\n---\n")
        config.require(first == "---" and separator and body.strip(), relative,
                       "supply YAML front matter and skill instructions")
        metadata = yaml.safe_load(front_matter)
        config.require(
            isinstance(metadata, dict) and metadata.get("name") == name
            and isinstance(metadata.get("description"), str) and metadata["description"].strip(),
            relative, "supply a matching name and a description",
        )
        assets[relative] = definition
    return {
        "project": project["id"],
        "repository": project["repository"],
        "workflow": {key: workflow[key] for key in ("id", "branch_prefix")},
        "roles": {name: role | prompts[name] for name, role in roles.items()},
        "policy": project["policy"],
        "validation": project["validation"],
        "assets": assets,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, type=Path)
    args = parser.parse_args()
    try:
        project = config.load_toml(args.project, "project")
        print(json.dumps(render(project), indent=2, sort_keys=True))
    except config.ConfigError as error:
        print(f"Engineering package: {error}", file=sys.stderr)
        return 64
    except (OSError, ValueError, RuntimeError, yaml.YAMLError) as error:
        print(f"Engineering package could not be generated ({type(error).__name__}).", file=sys.stderr)
        return 64
    return 0


if __name__ == "__main__":
    sys.exit(main())
