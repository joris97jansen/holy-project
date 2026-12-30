"""Offline profile and installation checks. No provider or real home required."""

import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path


class Installation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        self.repo = root / "Holy checkout"
        self.home = root / "home"
        self.home.mkdir()
        self.folder = self.home / ".agents/skills"
        self.bin = root / "bin"
        self.bin.mkdir()
        for tool in ("git", "gh", "t3", "codex"):
            (self.bin / tool).symlink_to(sys.executable)
        files = [Path("install.py"), Path("profiles/borrowser.toml")]
        for path in [*files, *Path("workflow/skills").glob("*/SKILL.md")]:
            target = self.repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target)

    def run_install(self, action="install", error=None):
        result = subprocess.run(
            [sys.executable, "install.py", action], cwd=self.repo,
            env={"HOME": str(self.home), "PATH": str(self.bin)},
            capture_output=True, text=True,
        )
        if error:
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(error, result.stderr)
        else:
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_install_update_remove(self):
        workflow = self.home / ".t3/workflows/borrowser-auto.ts"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("existing workflow")
        self.run_install()
        sources = self.repo / "workflow/skills"
        profile = tomllib.loads((self.repo / "profiles/borrowser.toml").read_text())
        names = ["holy-engineer", "holy-reviewer", *profile["workflow"]["skills"]]
        expected = {name: sources / name for name in names}
        self.assertEqual({p.name: p.readlink() for p in self.folder.iterdir()}, expected)
        other = self.folder / "unrelated"
        other.write_text("keep")
        skill = Path("holy-engineer/SKILL.md")
        with (sources / skill).open("a") as file:
            file.write("Updated instructions")
        self.run_install()
        self.assertTrue((self.folder / skill).read_text().endswith("Updated instructions"))
        self.run_install("uninstall")
        self.run_install("uninstall")
        self.assertEqual(list(self.folder.iterdir()), [other])
        self.assertEqual(other.read_text(), "keep")
        self.assertEqual(workflow.read_text(), "existing workflow")

    def test_conflicts(self):
        self.folder.mkdir(parents=True)
        dest = self.folder / "holy-reviewer"
        for target in (self.home, self.home / "missing"):
            dest.symlink_to(target)
            self.run_install(error="Conflict")
            self.run_install("uninstall")
            self.assertEqual(dest.readlink(), target)
            dest.unlink()
        dest.write_text("mine")
        self.run_install(error="Conflict")
        self.assertEqual(dest.read_text(), "mine")
        dest.unlink()
        dest.mkdir()
        self.run_install(error="Conflict")
        self.assertEqual(list(self.folder.iterdir()), [dest])
        self.assertTrue(dest.is_dir())

    def test_linked_parent(self):
        self.folder.parent.symlink_to(self.bin)
        self.run_install(error="real directory")
        self.run_install("uninstall", error="real directory")
        self.assertFalse((self.bin / "skills").exists())

    def test_duplicate_skill(self):
        path = self.repo / "profiles/borrowser.toml"
        path.write_text(path.read_text().replace("skills = [", 'skills = ["holy-engineer",'))
        self.run_install(error="Duplicate skill")
        self.assertFalse(self.folder.exists())

    def test_prerequisites(self):
        (self.bin / "codex").unlink()
        self.run_install(error="codex or copilot")
        (self.bin / "copilot").symlink_to(sys.executable)
        (self.bin / "t3").unlink()
        self.run_install(error="t3")
        self.assertFalse(self.folder.exists())

    def test_profiles(self):
        for path in Path("profiles").glob("*.toml"):
            if path.name.endswith(".local.toml"):
                continue
            profile = tomllib.loads(path.read_text())
            workflow = profile["workflow"]
            self.assertTrue(Path(workflow["project_rules"]).is_file())
            self.assertIs(type(workflow["concurrency"]), int)
            self.assertGreater(workflow["concurrency"], 0)
            self.assertEqual(set(profile["roles"]), {"engineer", "reviewer"})
            for role in profile["roles"].values():
                self.assertEqual(role["runtimeMode"], "approval-required")
                model = role["model"]
                self.assertTrue(model["instanceId"].strip() and model["model"].strip())
                options = model.get("options", [])
                self.assertEqual(len({o["id"] for o in options}), len(options))
                for option in options:
                    self.assertTrue(option["id"].strip())
                    self.assertIsInstance(option["value"], (str, bool))


if __name__ == "__main__":
    unittest.main()
