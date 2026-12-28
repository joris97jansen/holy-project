#!/usr/bin/env python3
"""Exercise the HS15 package in disposable profiles without starting any runtime."""

from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("holy-package.py")
SPEC = spec_from_file_location("holy_package", SCRIPT)
holy = module_from_spec(SPEC)
SPEC.loader.exec_module(holy)
ROOT = holy.ROOT
ConfigError = holy.config.ConfigError


class EngineeringPackage(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.lab = Path(temporary.name).resolve()
        self.home = self.lab / "test home"
        self.home.mkdir()
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.profile = self.lab / "dedicated profile"
        self.project, self.deployment = self.configurations("borrowser", "hetzner")

    def configurations(self, project, deployment):
        return (holy.config.load_toml(ROOT / f"profiles/{project}.toml", "project"),
                holy.config.load_toml(ROOT / f"inventory/{deployment}.example.toml", "deployment"))

    def run_package(self, action, **kwargs):
        return holy.package(action, self.profile, project=self.project, deployment=self.deployment, **kwargs)

    def put(self, path, text):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def installed_bytes(self):
        return {file.relative_to(self.profile): file.read_bytes()
                for file in self.profile.rglob("*") if file.is_file()}

    def hs14_borrowser_shape(self):
        project, _ = self.configurations("borrowser", "hetzner")
        for key in ("project_rules", "skills"):
            del project["workflow"][key]
        for key in ("specialist_limit", "evidence_request_limit"):
            del project["policy"][key]
        del project["specialists"]
        return project

    def test_nested_git_boundaries_preflight_initial_upgrade_and_removal(self):
        parents = ("engineering", "skills", "skills/borrowser-review-packet-v2", "docs")
        for action in ("initial", "upgrade", "remove"):
            for index, parent in enumerate(parents):
                with self.subTest(action=action, parent=parent):
                    self.profile = self.lab / f"{action}-{index}"
                    if action != "initial":
                        self.run_package("install")
                        self.project["roles"]["engineer"]["model"] = "revised-model"
                    marker = self.profile / parent / ".git"
                    if index % 2:
                        marker.mkdir(parents=True)
                        self.put(marker / "HEAD", "synthetic checkout")
                    else:
                        self.put(marker, "synthetic Git marker")
                    before = self.installed_bytes()
                    try:
                        with self.assertRaisesRegex(ConfigError, "Git checkout"):
                            self.run_package("remove" if action == "remove" else "install")
                    finally:
                        self.assertEqual(self.installed_bytes(), before)

    def test_personal_profile_aliases_fail_before_writing(self):
        home = self.lab / "synthetic home"
        for name in (".codex", ".agents"):
            own = self.put(home / name / "config.toml", "personal settings")
            alias = self.lab / f"physical{name}"
            if name == ".codex":
                alias.mkdir()
                own.rename(alias / own.name)
                own.parent.rmdir()
                own.parent.symlink_to(alias, target_is_directory=True)
            for target in (Path(f"/{home / name / 'profile'}"), home / name.upper() / "profile",
                           alias / "profile" if name == ".codex" else home / name / "profile"):
                with self.subTest(target=target), patch.object(Path, "home", return_value=home):
                    with self.assertRaises(ConfigError):
                        holy.package("install", target, project=self.project, deployment=self.deployment)
                    self.assertFalse(target.exists())
            self.assertEqual(own.read_text(), "personal settings")

    def test_personal_alias_to_missing_destination_blocks_preflight(self):
        unrelated = self.put(self.home / "unrelated.txt", "keep")
        for name in (".codex", ".agents"):
            alias = self.home / name
            for action in ("preview", "install", "remove"):
                with self.subTest(alias=name, action=action):
                    self.profile = self.lab / f"{name[1:]}-{action}"
                    alias.symlink_to(self.profile, target_is_directory=True)
                    try:
                        with self.assertRaisesRegex(ConfigError, "separate dedicated profile"):
                            self.run_package(action)
                    finally:
                        self.assertEqual(alias.readlink(), self.profile)
                        alias.unlink()
                    self.assertFalse(self.profile.exists())
        self.assertEqual(unrelated.read_bytes(), b"keep")

    def test_nested_personal_alias_preserves_profile_on_rejection(self):
        for case in ("preview", "install", "missing managed directory", "upgrade", "remove"):
            with self.subTest(case=case):
                self.profile = self.lab / case
                if case in ("upgrade", "remove"):
                    self.run_package("install")
                    self.project["roles"]["engineer"]["model"] = "revised-model"
                target = self.profile / "engineering"
                if case != "missing managed directory":
                    self.put(target / "unmanaged.txt", "nested settings")
                self.put(self.profile / "unrelated.txt", "keep")
                alias = self.home / ".codex"
                alias.symlink_to(target, target_is_directory=True)
                before = self.installed_bytes()
                try:
                    action = case if case in ("preview", "remove") else "install"
                    with self.assertRaisesRegex(ConfigError, "separate dedicated profile"):
                        self.run_package(action)
                finally:
                    self.assertEqual(alias.readlink(), target)
                    alias.unlink()
                    self.assertEqual(self.installed_bytes(), before)

    def test_personal_alias_to_unrelated_directory_is_left_alone(self):
        unrelated = self.put(self.profile / "unrelated" / "config.toml", "keep")
        (self.home / ".agents").symlink_to(unrelated.parent, target_is_directory=True)
        self.assertTrue(self.run_package("preview")["write"])
        self.assertTrue(self.run_package("install")["write"])
        self.assertTrue(self.run_package("remove")["removed"])
        self.assertEqual(unrelated.read_bytes(), b"keep")

    def test_invalid_skill_upgrade_preserves_assets_and_manifest(self):
        self.run_package("install")
        before = self.installed_bytes()
        self.project["workflow"]["skills"].remove("borrowser-review-packet-v2")
        try:
            with self.assertRaisesRegex(ConfigError, "borrowser-review-packet-v2"):
                self.run_package("install")
        finally:
            self.assertEqual(self.installed_bytes(), before)

    def test_incomplete_managed_frontmatter_is_rejected(self):
        folder = ROOT / "workflow/skills/borrowser-issue-intake-v2"
        original_read = Path.read_bytes
        for fields in ("", "description: []\n", "description: '\x20'\n",
                       "description: First\ndescription: Duplicate\n", "metadata: off\ndescription: Good\n"):
            def read(source):
                if source == folder / "SKILL.md":
                    return f"---\nname: borrowser-issue-intake-v2\n{fields}---\n".encode()
                return original_read(source)

            with self.subTest(fields=fields), patch.object(Path, "read_bytes", read):
                with self.assertRaises(ConfigError):
                    self.run_package("install")
                self.assertFalse(self.profile.exists())

    def test_managed_skill_rejects_an_unbundled_reference(self):
        skill = ROOT / "workflow/skills/borrowser-issue-intake-v2/SKILL.md"
        original_read = Path.read_bytes

        def read(source):
            data = original_read(source)
            return data + b"\n[Required](./references/missing.md#gate)\n" if source == skill else data

        with patch.object(Path, "read_bytes", read), self.assertRaisesRegex(ConfigError, "missing skill reference"):
            self.run_package("install")
        self.assertFalse(self.profile.exists())

    def test_role_settings_inherit_and_can_override_with_a_deployment_slot(self):
        data = json.loads(holy.render(self.project, self.deployment)["engineering/roles.json"])
        self.assertEqual([(role["model"], role["effort"], role["service_tier"]) for role in data["roles"].values()],
                         [("gpt-6.2-sol", "high", "default"), ("gpt-6.2-sol", "xhigh", "default")])
        self.assertEqual(set(data["specialists"]), set(holy.config.SPECIALISTS))
        self.assertTrue(all(not role["enabled"] and role["effort"] == "low" and role["max_invocations"] == 1
                            for role in data["specialists"].values()))
        self.project["specialists"]["architecture_scout"].update(
            inherit="reviewer", enabled=True, max_invocations=2, provider_slot="research", model="smaller",
        )
        self.project["specialists"]["architecture_scout"].pop("effort")
        with self.assertRaisesRegex(ConfigError, "provider_slot"):
            holy.render(self.project, self.deployment)
        self.deployment["provider_instances"]["research"] = "mock-research"
        role = json.loads(holy.render(self.project, self.deployment)["engineering/roles.json"]
                          )["specialists"]["architecture_scout"]
        self.assertEqual((role["provider_instance"], role["model"], role["effort"], role["max_invocations"]),
                         ("mock-research", "smaller", "xhigh", 2))
        self.project["policy"]["specialist_limit"] = 0
        with self.assertRaisesRegex(ConfigError, "specialist budget"):
            holy.render(self.project, self.deployment)

    def test_both_profiles_render_and_only_borrowser_selects_browser_rules(self):
        borrowser = holy.render(self.project, self.deployment)
        del self.project["workflow"]["skills"]
        self.assertEqual(holy.render(self.project, self.deployment), borrowser)
        python = holy.render(*self.configurations("example-python", "existing-linux"))
        self.assertEqual(borrowser["engineering/ENGINEERING.md"], python["engineering/ENGINEERING.md"])
        self.assertIn(b"computed styles", borrowser["engineering/PROJECT.md"])
        self.assertNotIn("engineering/PROJECT.md", python)
        self.assertFalse(any(path.startswith("skills/") for path in python))
        python_contract = json.loads(python["engineering/roles.json"])
        self.assertEqual(python_contract["validation"]["reference_commands"][0][0], "python3")
        self.assertNotIn(b"cargo", python["engineering/roles.json"].lower())
        self.assertTrue(all(not role["enabled"] for role in python_contract["specialists"].values()))
        self.assertEqual(python_contract["native_execution"], "capability-blocked")

    def test_hs14_borrowser_shape_installs_project_rules_and_repeats(self):
        self.project = self.hs14_borrowser_shape()
        manifest = self.run_package("install")["manifest"]["files"]
        rules = (self.profile / "engineering/PROJECT.md").read_bytes()
        self.assertEqual(rules, (ROOT / "workflow/BORROWSER.md").read_bytes())
        self.assertIn(b"computed styles", rules)
        self.assertIn(b"warnings-denied Clippy", rules)
        self.assertIn(b"integration and golden fixtures", rules)
        for skill in holy.SKILLS:
            self.assertIn(f"skills/{skill}/SKILL.md", manifest)
        self.assertIn("skills/borrowser-test-selector-v2/references/aws-conformance.md", manifest)
        before = self.installed_bytes()
        repeated = self.run_package("install")
        self.assertEqual((repeated["write"], repeated["remove"]), ([], []))
        self.assertEqual(self.installed_bytes(), before)

    def test_current_to_hs14_borrowser_upgrade_retains_rules(self):
        before = self.run_package("install")["manifest"]["files"]
        self.project = self.hs14_borrowser_shape()
        upgrade = self.run_package("install")
        rules = "engineering/PROJECT.md"
        self.assertNotIn(rules, upgrade["remove"])
        self.assertEqual(upgrade["manifest"]["files"][rules], before[rules])
        self.assertEqual((self.profile / rules).read_bytes(), (ROOT / "workflow/BORROWSER.md").read_bytes())

    def test_explicit_project_rules_override_the_borrowser_default(self):
        self.project["workflow"]["project_rules"] = "workflow/ENGINEERING.md"
        self.run_package("install")
        self.assertEqual((self.profile / "engineering/PROJECT.md").read_bytes(),
                         (ROOT / "workflow/ENGINEERING.md").read_bytes())

    def test_unavailable_borrowser_default_rules_leave_profile_intact(self):
        self.run_package("install")
        before = self.installed_bytes()
        self.project = self.hs14_borrowser_shape()
        original_safe_path = holy.safe_path
        for value in (None, b"   \n", b"\xff"):
            replacement = self.lab / "fixture-rules.md"
            if value is not None:
                replacement.write_bytes(value)

            def rules_path(root, relative, **kwargs):
                if root == ROOT and relative == "workflow/BORROWSER.md":
                    return replacement
                return original_safe_path(root, relative, **kwargs)

            with self.subTest(value=value), patch.object(holy, "safe_path", rules_path):
                try:
                    with self.assertRaisesRegex(ConfigError, "workflow/BORROWSER.md"):
                        self.run_package("install")
                finally:
                    self.assertEqual(self.installed_bytes(), before)

    def test_complete_skill_and_specialist_inventory(self):
        assets = holy.render(self.project, self.deployment)
        for skill in holy.SKILLS:
            source = ROOT / "workflow/skills" / skill
            actual = {f"skills/{skill}/{file.relative_to(source).as_posix()}": file.read_bytes()
                      for file in source.rglob("*") if file.is_file()}
            self.assertEqual({name: data for name, data in assets.items() if name.startswith(f"skills/{skill}/")},
                             actual)
        for path, specialist in holy.AGENTS.items():
            with self.subTest(specialist=specialist):
                self.assertIn(f'name = "{specialist}"'.encode(), assets[path])
                self.assertIn(b"advisory", assets[path])
        self.assertFalse(any(name.startswith("agents/") for name in assets))

    def test_installed_instructions_assign_authority_to_workflow_and_owner(self):
        assets = holy.render(self.project, self.deployment)
        instructions = {path: data.decode() for path, data in assets.items() if path.endswith(".md")}
        intake = instructions["skills/borrowser-issue-intake-v2/SKILL.md"]
        architecture = instructions["skills/borrowser-architecture-review-v2/SKILL.md"]
        packet = instructions["skills/borrowser-review-packet-v2/SKILL.md"]
        selector = instructions["skills/borrowser-test-selector-v2/SKILL.md"]
        aws = instructions["skills/borrowser-test-selector-v2/references/aws-conformance.md"]
        engineering = instructions["engineering/ENGINEERING.md"]
        workflow = instructions["engineering/WORKFLOW_V2.md"]
        qualification = instructions["docs/hs15-qualification.md"]
        roles = json.loads(assets["engineering/roles.json"])
        for text, prohibited in (
            (intake, "non-destructive fetch"), (intake, "local master"),
            (architecture, "For substantial risk, give"), (packet, "before marking ready/merging"),
            (selector, "aws sso login"), (aws, "aws configure export-credentials"), (aws, "AWS_SECRET_ACCESS_KEY"),
        ):
            with self.subTest(prohibited=prohibited):
                self.assertNotIn(prohibited, text)
        for text, required in (
            (engineering, "repository-local AI configuration"), (engineering, "any change to candidate identity"),
            (engineering, "prevent writes outside the exact approved paths"),
            (workflow, "Revoke write access before local qualification or review"),
            (roles["roles"]["engineer"]["instructions"], "native Codex editing only on approved paths"),
            (roles["roles"]["reviewer"]["instructions"], "You cannot edit or publish"),
            (qualification, "Native execution is capability-blocked"),
            (qualification, "confirm actual prevention"),
            (architecture, "without specialists"), (architecture, "technical assessment"),
            (selector, "trusted runner"), (aws, "trusted operator"), (aws, "DELETE_COMPLETE"),
        ):
            with self.subTest(required=required):
                self.assertIn(required, " ".join(text.split()))

    def test_missing_support_file_and_conflicting_specialist_abort_before_writes(self):
        original = holy.safe_path
        for observed in ("missing", "conflict"):
            conflicting = self.put(self.lab / "conflicting.toml", 'name = "spec_conformance"\n')

            def altered(root, relative, **args):
                if observed == "missing" and relative == "references/aws-conformance.md":
                    return self.lab / "absent.md"
                if observed == "conflict" and relative == "agents/architecture-scout.toml":
                    return conflicting
                return original(root, relative, **args)

            with self.subTest(observed=observed), patch.object(holy, "safe_path", altered):
                with self.assertRaises(ConfigError):
                    self.run_package("install")
                self.assertFalse(self.profile.exists())

    def test_synthetic_availability_refuses_missing_model_effort_or_tier(self):
        instance = self.deployment["provider_instances"]["codex"]
        good = {instance: {"gpt-6.2-sol": {"efforts": ["high", "xhigh"], "service_tiers": ["default"]}}}
        self.assertEqual(self.run_package("preview", catalogue=good)["availability"], "supplied catalogue checked")
        for model in ({}, {"efforts": ["high"], "service_tiers": ["default"]},
                      {"efforts": ["high", "xhigh"], "service_tiers": ["fast"]}):
            with self.subTest(model=model), self.assertRaises(ConfigError):
                self.run_package("install", catalogue={instance: {"gpt-6.2-sol": model}})
            self.assertFalse(self.profile.exists())
        self.project["specialists"]["regression_reviewer"]["enabled"] = True
        with self.assertRaisesRegex(ConfigError, "regression_reviewer"):
            self.run_package("install", catalogue=good)
        self.project["specialists"]["regression_reviewer"]["enabled"] = False
        self.project["roles"]["engineer"]["service_tier"] = "flex"
        with self.assertRaisesRegex(ConfigError, "nonstandard tier"):
            self.run_package("preview")
        good[instance]["gpt-6.2-sol"]["service_tiers"].append("flex")
        self.assertEqual(self.run_package("preview", catalogue=good)["availability"], "supplied catalogue checked")

    def test_initial_repeated_install_preview_inspect_upgrade_and_remove(self):
        checkout = self.lab / "target"
        self.put(checkout / ".git", "synthetic Git marker")
        unmanaged = self.put(self.profile / "config.toml", "# owner settings")
        user_skill = self.put(self.profile / "skills/user-note/SKILL.md",
                              "---\nname: user-note\ndescription: Personal notes\n---\n")
        first = self.run_package("preview")
        self.assertEqual(first, self.run_package("preview"))
        self.assertFalse((self.profile / holy.MANIFEST).exists())
        self.assertEqual(first, self.run_package("install"))
        receipt = self.run_package("inspect")
        self.assertEqual(receipt["installed"], first["manifest"])
        qualification = "docs/hs15-qualification.md"
        shipped = (ROOT / qualification).read_bytes()
        self.assertEqual((self.profile / qualification).read_bytes(), shipped)
        self.assertEqual(receipt["installed"]["files"][qualification], holy.digest(shipped))
        timestamps = {file: (self.profile / file).stat().st_mtime_ns for file in first["manifest"]["files"]}
        self.assertEqual(self.run_package("install")["write"], [])
        self.assertEqual({file: (self.profile / file).stat().st_mtime_ns for file in timestamps}, timestamps)
        self.project["roles"]["engineer"]["model"] = "revised-model"
        upgrade = self.run_package("install")
        self.assertEqual(upgrade["write"], ["engineering/roles.json"])
        self.assertEqual(upgrade["remove"], [])
        self.assertIn(qualification, self.run_package("remove")["removed"])
        self.assertEqual(self.run_package("remove")["removed"], [])
        self.assertEqual(unmanaged.read_text(), "# owner settings")
        self.assertIn("name: user-note", user_skill.read_text())
        self.assertEqual(set(checkout.iterdir()), {checkout / ".git"})

    def test_drift_and_conflicts_preserve_unmanaged_bytes(self):
        self.run_package("install")
        owned = self.put(self.profile / "engineering/roles.json", "owner edit")
        other = self.profile / "engineering/ENGINEERING.md"
        for action in ("install", "remove", "inspect"):
            with self.subTest(action=action), self.assertRaisesRegex(ConfigError, "missing or changed"):
                self.run_package(action)
        self.assertEqual(owned.read_text(), "owner edit")
        self.assertTrue(other.is_file())
        unmanaged_profile = self.lab / "unmanaged"
        conflict = self.put(unmanaged_profile / "engineering/roles.json", "unmanaged")
        with self.assertRaisesRegex(ConfigError, "unmanaged asset"):
            holy.package("install", unmanaged_profile, project=self.project, deployment=self.deployment)
        self.assertEqual(conflict.read_text(), "unmanaged")
        self.assertFalse((unmanaged_profile / "skills").exists())

    def test_duplicate_discovery_name_and_unsafe_destinations(self):
        external = self.lab / "environment" / ".agents" / "skills"
        self.put(external / "different-directory/SKILL.md",
                 "---\nname: borrowser-issue-intake-v2\ndescription: Synthetic duplicate\n---\n")
        with self.assertRaisesRegex(ConfigError, "conflicting skill"):
            self.run_package("install", discovery_roots=[external])
        alias = self.put(self.profile / "engineering/specialists/alias.toml", 'name = "spec_conformance"\n')
        with self.assertRaisesRegex(ConfigError, "conflicting specialist"):
            self.run_package("install")
        alias.unlink()
        alias.parent.rmdir()
        alias.parent.parent.rmdir()
        link = self.lab / "linked"
        link.symlink_to(external, target_is_directory=True)
        checkout = self.lab / "target"
        self.put(checkout / ".git", "synthetic marker")
        (self.profile / "engineering").symlink_to(external, target_is_directory=True)
        for root in (link / "profile", checkout / "profile", self.profile, Path("relative")):
            with self.subTest(root=root), self.assertRaises(ConfigError):
                holy.package("install", root, project=self.project, deployment=self.deployment)
        self.assertFalse((self.profile / holy.MANIFEST).exists())
        self.assertFalse((checkout / "profile").exists())
        self.assertEqual(set(external.iterdir()), {external / "different-directory"})

    def test_discovery_accepts_user_yaml_and_honors_pinned_name_fallback(self):
        external = self.lab / "runtime" / "skills"
        self.put(external / "notes/SKILL.md", "---\nname: 'User Notes'\ndescription: >-\n"
                 "  A longer description: with punctuation.\nmetadata: {short-description: Notes}\n---\n")
        deploy = self.put(external / "deploy/SKILL.md",
                          "---\nname: Deploy Tool\ndescription: Build for AWS: ECS\n---\n")
        self.assertEqual(holy.skill_name(deploy.read_bytes(), directory_name="deploy"), "Deploy Tool")
        self.run_package("install", discovery_roots=[external])
        duplicate = self.put(external / "borrowser-review-packet-v2/SKILL.md",
                             "---\ndescription: Directory name becomes the skill name\n---\n")
        before = self.installed_bytes()
        with self.assertRaisesRegex(ConfigError, "conflicting skill"):
            self.run_package("install", discovery_roots=[external])
        self.assertEqual(self.installed_bytes(), before)
        self.assertTrue(duplicate.exists())

    def test_other_project_can_upgrade_skill_selection_without_breaking_dependencies(self):
        self.project, self.deployment = self.configurations("example-python", "existing-linux")
        selector = "borrowser-test-selector-v2"
        packet = "borrowser-review-packet-v2"
        architecture = "borrowser-architecture-review-v2"
        skills = self.project["workflow"]["skills"] = [selector, packet, architecture]
        self.run_package("install")
        skills.remove(architecture)
        self.assertEqual(self.run_package("install")["remove"], [f"skills/{architecture}/SKILL.md"])
        before = self.installed_bytes()
        skills.remove(packet)
        with self.assertRaisesRegex(ConfigError, rf"{selector} requires skill: {packet}"):
            self.run_package("install")
        self.assertEqual(self.installed_bytes(), before)

    def run_cli(self, action, *options):
        cli = """
import runpy
import sys
from pathlib import Path
from unittest.mock import patch

home = Path(sys.argv[1])
sys.argv = sys.argv[2:]
with patch.object(Path, "home", return_value=home):
    runpy.run_path(sys.argv[0], run_name="__main__")
"""
        return subprocess.run(
            [sys.executable, "-IB", "-c", cli, str(self.home), str(SCRIPT), action,
             "--destination", str(self.profile), *options],
            capture_output=True, text=True, timeout=10,
        )

    def test_cli_rejects_null_catalogue_without_mutation(self):
        project = ROOT / "profiles/borrowser.toml"
        upgraded = self.put(self.lab / "upgrade.toml", project.read_text().replace(
            'model = "gpt-6.2-sol"', 'model = "updated-engineer-model"', 1))
        deployment = ROOT / "inventory/hetzner.example.toml"
        catalogue = self.put(self.lab / "catalogue.json", "null\n")
        for existing in (False, True):
            self.profile = self.lab / ("installed" if existing else "new")
            if existing:
                self.run_package("install")
                self.put(self.profile / "config.toml", "# existing user settings\n")
            options = ("--project", str(upgraded if existing else project), "--deployment", str(deployment))
            preview = self.run_cli("preview", *options)
            self.assertEqual(preview.returncode, 0, preview.stderr)
            result = json.loads(preview.stdout)
            self.assertEqual(result["availability"], "unverified")
            self.assertIn("engineering/roles.json", result["write"])
            for action in ("preview", "install"):
                with self.subTest(existing=existing, action=action):
                    before = self.installed_bytes()
                    rejected = self.run_cli(action, *options, "--catalogue", str(catalogue))
                    self.assertEqual((rejected.returncode, self.profile.exists(), self.installed_bytes() == before),
                                     (64, existing, True), rejected.stderr)
                    self.assertIn("catalogue", rejected.stderr)
                    self.assertIn("null", rejected.stderr)

    def test_cli_inspects_synthetic_python_install(self):
        process = self.run_cli("install", "--project", str(ROOT / "profiles/example-python.toml"),
                               "--deployment", str(ROOT / "inventory/existing-linux.example.toml"))
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout)["native_execution"], "capability-blocked")
        self.assertEqual(self.run_package("inspect")["installed"]["project"], "example-python")
        self.assertFalse((self.profile / "skills").exists())
        self.assertFalse((self.profile / "engineering/PROJECT.md").exists())


if __name__ == "__main__":
    unittest.main()
