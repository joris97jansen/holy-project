#!/usr/bin/env python3
"""Verify generation of the version-controlled engineering package."""

from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("holy-package.py")
spec = spec_from_file_location("holy_package", SCRIPT)
package = module_from_spec(spec)
spec.loader.exec_module(package)
PROFILE = package.config.ROOT / "profiles/borrowser.toml"


class EngineeringPackage(unittest.TestCase):
    def setUp(self):
        self.project = package.config.load_toml(PROFILE, "project")

    def test_bundles_selected_skills_and_project_instructions(self):
        result = package.render(self.project)
        self.assertEqual(result["repository"], self.project["repository"])
        self.assertEqual(result["policy"], self.project["policy"])
        self.assertEqual(result["validation"], self.project["validation"])
        self.assertEqual(result["workflow"]["id"], "borrowser-auto")
        self.assertEqual(result["roles"].keys(), self.project["roles"].keys())
        for name, expected in self.project["roles"].items():
            with self.subTest(role=name):
                role = result["roles"][name]
                self.assertEqual({key: value for key, value in role.items() if key != "instructions"}, expected)
                self.assertTrue(role["instructions"].strip())
        self.assertEqual(result["assets"]["PROJECT.md"], (package.WORKFLOW / "BORROWSER.md").read_text())
        self.assertEqual(result["assets"]["ENGINEERING.md"], (package.WORKFLOW / "ENGINEERING.md").read_text())
        skills = {f"skills/{name}/SKILL.md" for name in self.project["workflow"]["skills"]}
        self.assertEqual(set(result["assets"]), {"ENGINEERING.md", "PROJECT.md"} | skills)

    def test_roles_and_project_assets_are_configurable(self):
        project = deepcopy(self.project)
        project["id"] = "example"
        project["roles"]["reviewer"].update(provider="example", model="reviewer", effort="medium", service_tier="fast")
        project["policy"]["correction_limits"]["plan"] = 2
        project["workflow"].pop("project_rules")
        project["workflow"]["skills"] = []
        result = package.render(project)
        self.assertEqual(result["project"], "example")
        self.assertEqual(result["policy"]["correction_limits"]["plan"], 2)
        self.assertEqual(result["roles"]["reviewer"]["provider"], "example")
        self.assertEqual(result["roles"]["reviewer"]["model"], "reviewer")
        self.assertEqual(result["roles"]["reviewer"]["effort"], "medium")
        self.assertEqual(result["roles"]["reviewer"]["service_tier"], "fast")
        self.assertEqual(set(result["assets"]), {"ENGINEERING.md"})

    def test_rejects_unmanaged_symlinks_and_invalid_skill_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            original = package.WORKFLOW
            paths = [Path("ENGINEERING.md"), Path("config.toml"), Path("BORROWSER.md")]
            name = self.project["workflow"]["skills"][0]
            paths.append(Path("skills", name, "SKILL.md"))
            self.project["workflow"]["skills"] = [name]
            for relative in paths:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((original / relative).read_bytes())
            with patch.object(package, "WORKFLOW", root):
                path = root / paths[-1]
                path.write_text("---\nname: different-name\ndescription: Some text\n---\nInstructions.\n")
                with self.assertRaisesRegex(package.config.ConfigError, "matching name"):
                    package.render(self.project)
                path.unlink()
                path.symlink_to(original / paths[-1])
                with self.assertRaisesRegex(package.config.ConfigError, "regular release file"):
                    package.render(self.project)

    def test_cli_prints_a_deterministic_bundle_without_writing(self):
        with tempfile.TemporaryDirectory() as directory:
            command = [sys.executable, "-IB", SCRIPT, "--project", PROFILE]
            result = subprocess.check_output(command, cwd=directory)
            self.assertEqual(result, subprocess.check_output(command, cwd=directory))
            self.assertEqual(json.loads(result), package.render(self.project))
            self.assertEqual(list(Path(directory).iterdir()), [])


if __name__ == "__main__":
    unittest.main()
