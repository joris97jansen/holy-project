#!/usr/bin/env python3
"""Exercise the configuration contract with synthetic settings and inert fixtures."""

from copy import deepcopy
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = spec_from_file_location("holy_config", ROOT / "scripts/holy-config.py")
config = module_from_spec(spec)
spec.loader.exec_module(config)
BORROWSER = ROOT / "profiles/borrowser.toml"
PYTHON = ROOT / "profiles/example-python.toml"
HETZNER = ROOT / "inventory/hetzner.example.toml"
LINUX = ROOT / "inventory/existing-linux.example.toml"
REFS = ROOT / "inventory/credentials.example.toml"
FIXTURES = ROOT / "tests/fixtures"


def declarations(project=BORROWSER, deployment=HETZNER, refs=REFS):
    return [config.load_toml(path, kind) for path, kind in
            ((project, "project"), (deployment, "deployment"), (refs, "credentials"))]


def host_vars(data):
    return data["all"]["vars"]


class ProjectConfiguration(unittest.TestCase):
    def setUp(self):
        self.project, self.deployment, self.credentials = declarations()

    def cli(self, name, project=BORROWSER, deployment=HETZNER, *extra):
        return subprocess.run(
            [sys.executable, "-IB", ROOT / "scripts/holy-config.py", name, "--project", project,
             "--deployment", deployment, "--credentials", REFS, *extra],
            check=True, text=True, capture_output=True, env={"PATH": "/usr/bin:/bin"},
        ).stdout

    def test_examples_are_offline_and_deterministic(self):
        for profile, deployment in ((BORROWSER, HETZNER), (PYTHON, LINUX)):
            with self.subTest(profile=profile.name):
                self.assertEqual(self.cli("validate", profile, deployment), "Configuration valid.\n")
                self.assertEqual(self.cli("preview", profile, deployment), self.cli("preview", profile, deployment))
        python = config.load_config(PYTHON, LINUX, REFS)
        values = host_vars(config.inventory(*python[:2]))
        self.assertEqual(python[0]["repository"]["base_branch"], "trunk")
        self.assertEqual(values["holy_project_root"], "/srv/python-data/python-runner/checkouts/Status Reporter")
        self.assertEqual(values["holy_admin_user"], "lab-admin")
        self.assertFalse(values["holy_rustup_enabled"])
        self.assertFalse(values["holy_project_packages"])
        self.assertFalse(values["holy_rust_jobs"])
        self.assertFalse(values["holy_backup_fixtures"])
        self.assertIsNone(values["holy_public_ipv4"])
        self.assertIsNone(values["holy_public_ipv6"])
        self.assertNotIn("engineering", python[0]["workflow"])

    def test_config_only_edits_and_diff(self):
        before = config.resolve(self.project, self.deployment, self.credentials)
        project, deployment, refs = deepcopy(before)
        project["repository"].update(host="git.example.test", name="alternate", id=4321, base_branch="release")
        project["roles"]["engineer"].update(model="synthetic-writer", effort="medium")
        project["roles"]["reviewer"].update(model="synthetic-review", effort="high")
        deployment["paths"]["checkout"] = "projects/Release Candidate"
        deployment["provider_instances"]["codex"] = "synthetic-other-instance"
        deployment["hetzner"]["machine_class"] = "cx43"
        deployment["development"]["requirements_sha256"] = config.requirements_digest(project)
        after = config.resolve(project, deployment, refs)
        changes = config.public_diff(before, after)["changes"]
        self.assertEqual(changes["machine_class"]["after"], "cx43")
        self.assertEqual(changes["base_branch"]["after"], "release")
        self.assertIn("roles", changes)
        self.assertEqual(host_vars(config.inventory(*after[:2]))["holy_project_root"],
                         "/srv/example-engineering/build-runner/projects/Release Candidate")
        for value in ("git.example.test", "alternate", "4321", "Release Candidate", "synthetic-other-instance"):
            self.assertNotIn(value, json.dumps(changes))
        projection = config.project_projection(project, deployment)
        self.assertEqual(projection["roles"]["engineer"]["provider_instance"], "synthetic-other-instance")
        for value in ("71001", "example-holy-backups", "EXAMPLE_HCLOUD_TOKEN"):
            self.assertNotIn(value, json.dumps(projection))

    def test_privileged_requirements_and_publication_need_private_approval(self):
        self.project["development"]["ubuntu_packages"].append("synthetic-package")
        with self.assertRaisesRegex(config.ConfigError, r"deployment.development.requirements_sha256"):
            config.resolve(self.project, self.deployment, self.credentials)
        self.deployment["development"]["requirements_sha256"] = config.requirements_digest(self.project)
        self.project["publication"]["mode"] = "owner-review"
        with self.assertRaisesRegex(config.ConfigError, r"credentials.publication"):
            config.resolve(self.project, self.deployment, self.credentials)
        self.credentials["publication"] = {
            "host": "github.com", "owner": "example-eng", "name": "borrowser",
            "repository_id": 101, "base_branch": "master", "branch_prefix": "feat/",
        }
        config.schema_check("credentials", self.credentials)
        config.resolve(self.project, self.deployment, self.credentials)
        for field, value in (("host", "git.example.test"), ("owner", "alternate-owner"),
                             ("name", "alternate"), ("id", 321), ("base_branch", "trunk"),
                             ("branch_prefix", "other/")):
            with self.subTest(field=field):
                project, deployment = deepcopy((self.project, self.deployment))
                section = "workflow" if field == "branch_prefix" else "repository"
                project[section][field] = value
                deployment["development"]["requirements_sha256"] = config.requirements_digest(project)
                with self.assertRaisesRegex(config.ConfigError, r"credentials.publication"):
                    config.resolve(project, deployment, self.credentials)

    def test_diff_observes_reviewer_slot_change_without_disclosing_it(self):
        self.deployment["provider_instances"]["synthetic_alternate"] = "private-alternate-instance"
        before = config.resolve(self.project, self.deployment, self.credentials)
        project, deployment, credentials = deepcopy(before)
        project["roles"]["reviewer"]["provider_slot"] = "synthetic_alternate"
        changes = config.public_diff(before, config.resolve(project, deployment, credentials))["changes"]
        self.assertIn("project.roles", changes)
        self.assertNotIn("synthetic_alternate", json.dumps(changes))
        self.assertNotIn("private-alternate-instance", json.dumps(changes))

    def test_diff_observes_guide_change_without_disclosing_asset_paths(self):
        before = config.resolve(self.project, self.deployment, self.credentials)
        project, deployment, credentials = deepcopy(before)
        project["workflow"]["guide"] = "workflow/ENGINEERING.md"
        changes = config.public_diff(before, config.resolve(project, deployment, credentials))["changes"]
        self.assertIn("project.workflow", changes)
        self.assertNotIn("workflow/", json.dumps(changes))

    def test_diff_observes_relocated_relative_references(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials.toml"
            shutil.copyfile(REFS, path)
            before = config.load_config(BORROWSER, HETZNER, REFS)
            after = config.load_config(BORROWSER, HETZNER, path)
            changes = config.public_diff(before, after)["changes"]
            self.assertIn("credentials", changes)
            self.assertNotIn(directory, json.dumps(changes))
            self.assertNotIn("ssh config", json.dumps(changes))

    def test_effective_diff_ignores_explicit_defaults_and_equivalent_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "credentials.toml"
            path.write_text(REFS.read_text().replace('= "' + "ssh config", '= "' + str(REFS.parent / "ssh config"))
                            .replace('= "keys/', '= "' + str(REFS.parent / "keys") + "/"))
            before = config.load_config(BORROWSER, HETZNER, REFS)
            project, deployment, credentials = config.load_config(BORROWSER, HETZNER, path)
            deployment["tools"] = deepcopy(config.DEFAULTS["tools"])
            deployment["network"]["ssh_kex"] = config.DEFAULTS["network"]["ssh_kex"]
            self.assertEqual(config.public_diff(before, config.resolve(project, deployment, credentials))["changes"], {})

    def test_integer_fields_reject_integral_toml_floats(self):
        for kind, document, table, field in (
            ("deployment", self.deployment, "hetzner", "volume_id"),
            ("deployment", self.deployment, "network", "ssh_port"),
            ("deployment", self.deployment, "storage", "volume_gb"),
            ("deployment", self.deployment, "backup", "object_lock_days"),
            ("project", self.project, "repository", "id"),
            ("project", self.project, "policy", "max_active_issues"),
            ("project", self.project, "validation", "command_timeout_seconds"),
            ("project", self.project, "ci", "timeout_seconds"),
        ):
            with self.subTest(field=field):
                data = deepcopy(document)
                data[table][field] = float(data[table][field])
                with self.assertRaisesRegex(config.ConfigError, rf"{kind}\.{table}\.{field}: use an integer"):
                    config.schema_check(kind, data)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host, refs = root / "deployment.toml", root / "credentials.toml"
            shutil.copyfile(REFS, refs)
            refs.chmod(0o600)
            env = {"PROJECT": str(BORROWSER), "DEPLOYMENT": str(host), "CREDENTIALS": str(refs)}
            for name, value in (("volume_id", "71003"), ("ssh_port", "22")):
                with self.subTest(apply=name), patch.object(config.subprocess, "run") as invoke:
                    host.write_text(HETZNER.read_text().replace(f"{name} = {value}", f"{name} = {value}.0"))
                    host.chmod(0o600)
                    with self.assertRaisesRegex(config.ConfigError, f"{name}: use an integer"):
                        config.make_apply("configure", env)
                    invoke.assert_not_called()

    def test_username_diagnostic_suggests_safe_correction(self):
        self.deployment["host"]["admin_user"] = "Private name"
        with self.assertRaisesRegex(config.ConfigError, r"deployment.host.admin_user: use a lowercase") as error:
            config.schema_check("deployment", self.deployment)
        self.assertNotIn("Private name", str(error.exception))

    def test_schema_diagnostics_describe_formats_choices_and_collections(self):
        private_value = "SYNTHETIC_PRIVATE_INPUT"
        cases = (
            ("project", ("roles", "reviewer", "effort"), private_value, 'choose one of "none", "minimal", "low", "medium", "high", "xhigh"'),
            ("deployment", ("host", "architecture"), private_value, 'choose one of "x86_64", "aarch64"'),
            ("deployment", ("backup", "schedule"), private_value, 'choose one of "hourly", "daily"'),
            ("deployment", ("storage", "luks_uuid"), private_value, "use a lowercase UUID in 8-4-4-4-12 hexadecimal format"),
            ("deployment", ("storage", "filesystem_uuid"), private_value, "use a lowercase UUID in 8-4-4-4-12 hexadecimal format"),
            ("project", ("policy", "allowed_paths"), [], "provide at least 1 item"),
            ("project", ("policy", "allowed_paths"), [private_value, private_value], "remove duplicate items"),
            ("project", ("policy", "allowed_paths"), [""], "use at least 1 character"),
            ("deployment", ("hetzner", "region"), "", "use at least 1 character"),
        )
        for kind, path, value, correction in cases:
            with self.subTest(path=path, correction=correction):
                source = self.project if kind == "project" else self.deployment
                data = deepcopy(source)
                field = data
                for part in path[:-1]:
                    field = field[part]
                field[path[-1]] = value
                name = ".".join((kind, *path))
                if value == [""]:
                    name += ".0"
                with self.assertRaises(config.ConfigError) as error:
                    config.schema_check(kind, data)
                self.assertEqual(str(error.exception), f"{name}: {correction}")
                self.assertNotIn(private_value, str(error.exception))

    def test_excluded_checkout_directory_has_actionable_diagnostic(self):
        self.deployment["paths"]["checkout"] = "checkouts/secrets/status-reporter"
        with self.assertRaisesRegex(config.ConfigError, r"deployment.paths.checkout: .*backup filter"):
            config.resolve(self.project, self.deployment, self.credentials)

    def test_s3_policy_matches_backup_destination_and_keeps_permissions_separate(self):
        backup = self.deployment["backup"]
        backup.update(prefix="checks/non-default", region="us-west-2", bucket="example-review-bucket")
        values = host_vars(config.inventory(self.project, self.deployment))
        uri = f"s3:https://s3.{backup['region']}.amazonaws.com/{backup['bucket']}/{backup['prefix']}"
        self.assertEqual(values["holy_backup_repository"], uri)
        source = (ROOT / "playbooks/files/backup-s3-policy.json").read_text()
        policy = json.loads(source.replace("BUCKET_NAME", backup["bucket"])
                            .replace("BACKUP_PREFIX", backup["prefix"]).replace("AWS_REGION", backup["region"]))
        bucket_arn = f"arn:aws:s3:::{backup['bucket']}"
        for role in ("writer", "recovery", "maintenance_additions", "approved_version_deletion_only"):
            for statement in policy[role]["Statement"]:
                resources = statement["Resource"]
                for resource in [resources] if isinstance(resources, str) else resources:
                    self.assertTrue(resource == bucket_arn or resource.startswith(f"{bucket_arn}/{backup['prefix']}/"))
                if "Condition" in statement:
                    self.assertEqual(statement["Condition"]["StringLike"]["s3:prefix"], backup["prefix"] + "/*")
        self.assertEqual(policy["bucket_configuration"]["region"], backup["region"])
        self.assertEqual(policy["bucket_configuration"]["LifecycleConfiguration"]["Rules"][0]["Filter"],
                         {"Prefix": backup["prefix"] + "/"})
        self.assertEqual([st["Resource"] for st in policy["writer"]["Statement"] if st["Action"] == "s3:DeleteObject"],
                         [f"{bucket_arn}/{backup['prefix']}/locks/*"])
        self.assertNotIn("s3:DeleteObject", json.dumps(policy["recovery"]))
        self.assertNotIn("s3:DeleteObjectVersion", json.dumps(policy["maintenance_additions"]))
        self.assertEqual(policy["approved_version_deletion_only"]["Statement"][0]["Action"], "s3:DeleteObjectVersion")

    def test_schema_diagnostics_do_not_echo_values(self):
        self.project["unknown_field"] = "SYNTHETIC_SECRET_VALUE"
        with self.assertRaisesRegex(config.ConfigError, "remove unknown field unknown_field") as error:
            config.schema_check("project", self.project)
        self.assertNotIn("SYNTHETIC_SECRET_VALUE", str(error.exception))
        self.project.pop("unknown_field")
        for version in (2, True):
            with self.subTest(version=version):
                self.project["schema_version"] = version
                with self.assertRaisesRegex(config.ConfigError, r"project.schema_version"):
                    config.schema_check("project", self.project)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.toml"
            path.write_text('schema_version = 1\nschema_version = "SYNTHETIC_SECRET_VALUE"\n')
            with self.assertRaisesRegex(config.ConfigError, "duplicate TOML") as error:
                config.load_toml(path, "project")
            self.assertNotIn("SYNTHETIC_SECRET_VALUE", str(error.exception))

    def test_invalid_paths_roles_and_ownership(self):
        for update, field in (
            (lambda p, d: p["policy"]["allowed_paths"].append(".github/workflows/"), "allowed_paths"),
            (lambda p, d: p["roles"]["engineer"].update(provider_slot="absent"), "provider_slot"),
            (lambda p, d: d["paths"].update(checkout="../outside"), "paths.checkout"),
            (lambda p, d: d["host"].update(service_user=d["host"]["admin_user"]), "host.service_user"),
            (lambda p, d: d["storage"].update(mount="/srv//outside"), "storage.mount"),
            (lambda p, d: p["ci"]["allowed_skipped_jobs"].append("CI qualification"), "allowed_skipped_jobs"),
        ):
            with self.subTest(field=field):
                project, deployment = deepcopy((self.project, self.deployment))
                update(project, deployment)
                with self.assertRaisesRegex(config.ConfigError, field):
                    config.resolve(project, deployment, self.credentials)

    def test_mount_names_follow_systemd_path_escaping(self):
        cases = {"/srv/engineering": "srv-engineering.mount",
                 "/srv/team-data": r"srv-team\x2ddata.mount"}
        for path, name in cases.items():
            self.assertEqual(config.mount_unit(path), name)
            if executable := shutil.which("systemd-escape"):
                expected = subprocess.check_output([executable, "--path", "--suffix=mount", path], text=True)
                self.assertEqual(expected.strip(), name)
        template = (ROOT / "playbooks/templates/holy-backup-storage.service.j2").read_text()
        self.assertIn("After={{ holy_mount_unit }}", template)
        self.assertNotIn("RequiresMountsFor", template)

    def test_network_and_credentials_fail_before_ansible(self):
        for grant, value in (("ssh_port", 2222), ("ssh_ipv4_cidr", "192.0.2.0/24"),
                             ("public_ipv4", False), ("public_ipv6", False)):
            deployment = deepcopy(self.deployment)
            deployment["network"][grant] = value
            config.resolve(self.project, deployment, self.credentials)
            with self.assertRaisesRegex(config.ConfigError, rf"deployment.network.{grant}"):
                config.preflight("provision", deployment, self.credentials, set(), {})
        with self.assertRaisesRegex(config.ConfigError, "credentials.hetzner.token_env"):
            config.preflight("provision", self.deployment, self.credentials, set(), {})
        self.deployment["backup"]["enabled"] = True
        self.credentials.pop("backup")
        with self.assertRaisesRegex(config.ConfigError, "credentials.backup.source"):
            config.preflight("backup", self.deployment, self.credentials, set(), {})
        with self.assertRaisesRegex(config.ConfigError, "deployment.kind"):
            project, deployment, refs = declarations(PYTHON, LINUX)
            config.preflight("configure", deployment, refs, set(), {})

    def test_make_rejects_mixed_modes_and_untyped_overrides(self):
        with patch.object(config.subprocess, "run") as invoke:
            for env, field in (({"ARGS": "-e holy_ssh_port=2222"}, "ARGS"),
                               ({"INVENTORY": "legacy.yaml", "PROJECT": "some.toml"}, "INVENTORY")):
                with self.assertRaisesRegex(config.ConfigError, field):
                    config.make_apply("provision", env)
            with tempfile.TemporaryDirectory() as directory:
                refs, deployment = (Path(directory) / name for name in ("credentials.toml", "deployment.toml"))
                for target, source in ((refs, REFS), (deployment, HETZNER)):
                    shutil.copyfile(source, target)
                    target.chmod(0o600)
                with self.assertRaisesRegex(config.ConfigError, "credentials.hetzner.token_env"):
                    config.make_apply("provision", {"PROJECT": str(BORROWSER), "DEPLOYMENT": str(deployment),
                                                    "CREDENTIALS": str(refs)})
            invoke.assert_not_called()

    def test_apply_handoff_is_typed_private_and_preserves_spaces(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, value in {
                "credentials.toml": REFS.read_text(),
                "deployment.toml": HETZNER.read_text(),
                "ssh config": "Host example-holy-admin\n  StrictHostKeyChecking yes\n",
                "keys/example-admin.pub": f"ssh-ed25519 {'A' * 68}\n",
                "keys/example-service.pub": f"ssh-ed25519 {'B' * 68}\n",
            }.items():
                file = root / name
                file.parent.mkdir(exist_ok=True)
                file.write_text(value)
                file.chmod(0o600)
            env = {"PROJECT": str(BORROWSER), "DEPLOYMENT": str(root / "deployment.toml"),
                   "CREDENTIALS": str(root / "credentials.toml"), "CONSOLE_VERIFIED": "1",
                   "ANSIBLE_CONFIG": "synthetic-bypass", "ANSIBLE_SSH_ARGS": "synthetic-bypass",
                   "ANSIBLE_VARS_ENABLED": "host_group_vars"}

            def invoke(args, *, cwd, env, check):
                self.assertEqual(cwd, ROOT)
                self.assertFalse(check)
                self.assertEqual(env["ANSIBLE_CONFIG"], str(ROOT / "ansible.cfg"))
                self.assertNotIn("ANSIBLE_SSH_ARGS", env)
                self.assertNotIn("ANSIBLE_VARS_ENABLED", env)
                self.assertEqual(len(args), 4)
                file = Path(args[2])
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
                data = json.loads(file.read_text())
                child = data["all"]["children"]["holy_server"]["hosts"]["holy-server"]
                self.assertEqual(child["ansible_user"], "host-admin")
                self.assertIn("ssh config'", child["ansible_ssh_common_args"])
                self.assertTrue(host_vars(data)["holy_console_verified"])
                self.assertEqual(args[-1], str(ROOT / "playbooks/configure.yml"))
                return subprocess.CompletedProcess(args, 0)

            with patch.object(config.shutil, "which", return_value="/synthetic/ansible-playbook"), \
                    patch.object(config.subprocess, "run", side_effect=invoke):
                self.assertEqual(config.make_apply("configure", env), 0)
                (root / "keys/example-service.pub").write_text(f"ssh-ed25519 {'A' * 68}\n")
                with self.assertRaisesRegex(config.ConfigError, "distinct from the administrator"):
                    config.make_apply("configure", env)

    def test_existing_operator_owned_codex_seed_is_preserved(self):
        sandbox_spec = spec_from_file_location("sandbox_probe", ROOT / "scripts/check-development-sandbox.py")
        sandbox = module_from_spec(sandbox_spec)
        sandbox_spec.loader.exec_module(sandbox)
        expected = 'default_permissions = "holy-development"\n'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            codex = root / ".codex"
            codex.mkdir()
            user_config = codex / "config.toml"
            with patch.dict(os.environ, {"CODEX_HOME": str(codex)}), \
                    patch.multiple(sandbox, REQUIREMENTS=root / "requirements.toml",
                                   BWRAP_PROFILE=root / "apparmor"):
                sandbox.preflight_seeds(expected, expected)
                self.assertFalse(user_config.exists())
                original = expected + 'theme = "operator"\n'
                user_config.write_text(original)
                sandbox.preflight_seeds(expected, expected)
                self.assertEqual(user_config.read_text(), original)
                incompatible = 'default_permissions = "operator-defined"\n'
                user_config.write_text(incompatible)
                with self.assertRaisesRegex(SystemExit, "Incompatible settings"):
                    sandbox.preflight_seeds(expected, expected)
                self.assertEqual(user_config.read_text(), incompatible)

    def test_borrowser_ci_against_independent_workflow_snapshot(self):
        snapshot = json.loads((FIXTURES / "borrowser-ci.json").read_text())
        ci = self.project["ci"]
        self.assertEqual(ci["qualification_jobs"], snapshot["pr_prerequisites"])
        self.assertEqual(len(ci["qualification_jobs"]), 19)
        self.assertCountEqual([ci["qualification_gate"], *ci["required_checks"], *ci["allowed_skipped_jobs"]],
                              snapshot["pr_other_jobs"])
        for job, steps in ci["required_steps"].items():
            self.assertLessEqual(set(steps), set(snapshot["jobs"][job]["steps"]), job)
        sha, attempt, run = "integration", "2", "123"
        source_names = set()
        for job in snapshot["jobs"].values():
            for expression in job["artifacts"]:
                for key, value in (("github.sha", sha), ("github.run_attempt", attempt), ("github.run_id", run),
                                   ("github.job", job["id"])):
                    expression = expression.replace("\u0024{{ " + key + " }}", value)
                source_names.add(expression)
        self.assertEqual(len(ci["artifacts"]), 8)
        for key, stem in ci["artifacts"].items():
            suffix = f"{run}-{attempt}-{sha}" if key == "css_instrumented" else f"{sha}-{attempt}"
            self.assertIn(f"{stem}-{suffix}", source_names)


class AnsibleConfiguration(unittest.TestCase):
    def setUp(self):
        try:
            import yaml
            from jinja2 import Environment, FileSystemLoader
        except ModuleNotFoundError:
            self.skipTest("Ansible integration fixtures require the normal Ansible dependencies")
        self.yaml = yaml
        self.templates = Environment(loader=FileSystemLoader(ROOT / "playbooks/templates"),
                                     keep_trailing_newline=True, trim_blocks=True)
        self.templates.filters.update(to_json=json.dumps, quote=shlex.quote)

    def test_cloud_init_preserves_yaml_like_account_name(self):
        project, deployment, _ = declarations()
        deployment["host"]["admin_user"] = "null"
        values = host_vars(config.inventory(project, deployment, keys=["synthetic", "other"]))
        values["lookup"] = lambda _, name: self.templates.get_template(name).render(values)
        document = self.yaml.safe_load(self.templates.get_template("cloud-init.yml.j2").render(values))
        self.assertEqual(document["users"][0]["name"], "null")
        self.assertIn("AllowUsers null build-runner", document["write_files"][0]["content"])

    def test_infrastructure_playbooks_check_commissioned_layout_before_write(self):
        task = "../tasks/verify_commissioned_layout.yml"
        for operation, section in (("configure", "pre_tasks"), ("storage", "tasks"),
                                   ("development", "tasks"), ("backup", "tasks")):
            with self.subTest(operation=operation):
                playbook = ROOT / f"playbooks/{operation}.yml"
                tasks = self.yaml.safe_load(playbook.read_text())[0][section]
                imports = [entry.get("ansible.builtin.import_tasks") for entry in tasks]
                self.assertIn(task, imports)
                self.assertFalse(any(set(entry) & {"ansible.builtin.apt", "ansible.builtin.template",
                                                   "ansible.builtin.file", "ansible.posix.mount"}
                                     for entry in tasks[:imports.index(task)]))

    def test_storage_revalidates_home_after_mount_and_before_mutation(self):
        playbook = ROOT / "playbooks/storage.yml"
        tasks = self.yaml.safe_load(playbook.read_text())[0]["tasks"]
        names = [entry["name"] for entry in tasks]
        mount = names.index("Verify the mount before creating any engineering state")
        verify = names.index("Revalidate the engineering home on the verified mount")
        self.assertLess(mount, verify)
        for mutation in ("Create the private engineering group", "Install the storage guard for engineering entry points",
                         "Create the nonprivileged engineering user", "Create the engineering home on the verified filesystem",
                         "Install the engineering SSH key inside the protected home"):
            self.assertLess(verify, names.index(mutation))
        self.assertEqual(tasks[verify]["ansible.builtin.import_tasks"], "../tasks/verify_engineering_home.yml")

    def test_storage_rejects_conflicts_exposed_by_mount(self):
        executable = shutil.which("ansible-playbook")
        if not executable:
            self.skipTest("Ansible playbook CLI is unavailable")
        source = self.yaml.safe_load((ROOT / "tasks/verify_engineering_home.yml").read_text())
        mount = "/srv/engineering"
        home = f"{mount}/holy-engineer"
        good = {"exists": True, "isdir": True, "pw_name": "holy-engineer", "gr_name": "holy-engineer", "mode": "0700"}
        cases = {
            "first install": ({"exists": False}, home, mount, None),
            "matching commissioned home": (good, home, mount, None),
            "conflicting owner": (good | {"pw_name": "other"}, home, mount, "ownership and permissions"),
            "incompatible home": (good | {"isdir": False}, home, mount, "ownership and permissions"),
            "incompatible mode": (good | {"mode": "0755"}, home, mount, "ownership and permissions"),
            "aliased home": (good, "/srv/other", mount, "Reject aliases"),
            "wrong filesystem": (good, home, f"{home}/nested", "on the verified mount"),
        }
        with tempfile.TemporaryDirectory() as directory:
            playbook = Path(directory) / "post-mount.yml"
            for name, (observed, resolved, mounted, error) in cases.items():
                with self.subTest(case=name):
                    tasks = deepcopy(source)
                    for task in tasks:
                        if task.get("register") == "holy_layout_home":
                            del task["register"], task["ansible.builtin.stat"]
                            task["ansible.builtin.set_fact"] = {"holy_layout_home": {"stat": observed}}
                        if "ansible.builtin.command" in task:
                            # Supply synthetic path and mount observations to the production predicates.
                            value = resolved if task["register"] == "holy_mounted_home_path" else mounted
                            task["ansible.builtin.command"] = {
                                "argv": [sys.executable, "-IB", "-c", "import sys; print(sys.argv[1])", value],
                            }
                    playbook.write_text(self.yaml.safe_dump([{
                        "hosts": "localhost", "connection": "local", "gather_facts": False,
                        "vars": {"holy_check_home_mount": True, "holy_engineer_user": "holy-engineer",
                                 "holy_engineer_home": home, "holy_mountpoint": mount,
                                 "ansible_python_interpreter": sys.executable,
                                 "holy_layout_home": {"stat": {"exists": False}}},
                        "tasks": tasks,
                    }]))
                    result = subprocess.run(
                        [executable, "-i", "localhost,", playbook], capture_output=True, text=True,
                        env={"PATH": os.environ["PATH"], "ANSIBLE_HOME": directory,
                             "ANSIBLE_REMOTE_TMP": str(Path(directory) / "remote"),
                             "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg")},
                    )
                    if error:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(error, result.stdout)
                    else:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_commissioned_layout_assertions_against_synthetic_observations(self):
        executable = shutil.which("ansible-playbook")
        if not executable:
            self.skipTest("Ansible playbook CLI is unavailable")
        layout = self.yaml.safe_load((ROOT / "tasks/verify_commissioned_layout.yml").read_text())
        assertions = [entry for entry in layout if "ansible.builtin.assert" in entry]
        home_check = next(entry for entry in layout if entry.get("ansible.builtin.import_tasks") == "verify_engineering_home.yml")
        home_tasks = self.yaml.safe_load((ROOT / "tasks/verify_engineering_home.yml").read_text())
        assertions += [{**entry, "when": [home_check["when"], entry["when"]]} for entry in home_tasks
                       if "ansible.builtin.assert" in entry]
        configure = self.yaml.safe_load((ROOT / "playbooks/configure.yml").read_text())[0]["pre_tasks"]
        commissioned = next(entry for entry in configure if entry["name"] == "Inspect the commissioned SSH accounts and storage")
        assertions += [{**entry, "when": commissioned["when"]} for entry in commissioned["block"]
                       if entry["name"] == "Require commissioned SSH accounts to match the deployment"]
        baseline = FIXTURES / "hs13-config"
        project, deployment, _ = config.load_config(BORROWSER, baseline / "migrated.toml", REFS)
        digest = sha256((baseline / "engineering-shell.sh").read_bytes()).hexdigest()
        account = "holy-engineer:x:1234:1234::/srv/engineering/holy-engineer:/usr/local/bin/holy-engineering-shell"
        observations = {
            "holy_existing_guard": {"stat": {"exists": True, "isreg": True, "uid": 0, "mode": "0755", "checksum": digest}},
            "holy_local_accounts": {"stdout_lines": [account]},
            "holy_layout_home": {"stat": {"exists": True, "isdir": True, "pw_name": "holy-engineer",
                                          "gr_name": "holy-engineer", "mode": "0700"}},
            "holy_commissioned_sshd": {"stdout_lines": ["allowusers holy-admin", "allowusers holy-engineer"]},
        }
        cases = {
            "first install": ({}, {"holy_existing_guard": {"stat": {"exists": False}},
                                   "holy_local_accounts": {"stdout_lines": []}}, None),
            "matching reapply": ({}, {}, None),
            "matching locked volume": ({}, {"holy_layout_home": {"stat": {"exists": False}}}, None),
            "changed service account": ({"host": {"service_user": "alternate"}}, {}, "commissioned engineering home, mount and storage"),
            "changed administrator": ({"host": {"admin_user": "alternate"}}, {}, "commissioned SSH administrator"),
            "changed mount": ({"storage": {"mount": "/srv/alternate"}}, {}, "commissioned engineering home, mount and storage"),
            "changed volume": ({"hetzner": {"volume_id": 4321}}, {}, "commissioned engineering home, mount and storage"),
            "changed filesystem": ({"storage": {"filesystem_uuid": "33333333-3333-4333-8333-333333333333"}}, {},
                                   "commissioned engineering home, mount and storage"),
            "passwd home drift": ({}, {"holy_local_accounts": {"stdout_lines": [account.replace("/srv/engineering", "/srv/alternate")]}},
                                  "commissioned engineering account and home"),
            "home ownership drift": ({}, {"holy_layout_home": {"stat": observations["holy_layout_home"]["stat"] | {"pw_name": "other"}}},
                                     "existing engineering home ownership"),
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "templates").symlink_to(ROOT / "playbooks/templates", target_is_directory=True)
            for name, (patches, simulated, failure) in cases.items():
                with self.subTest(case=name):
                    desired = {key: value | patches[key] if key in patches else value for key, value in deployment.items()}
                    values = host_vars(config.inventory(project, desired)) | observations | simulated
                    playbook = root / "assertions.yml"
                    playbook.write_text(self.yaml.safe_dump([{
                        "hosts": "localhost", "connection": "local", "gather_facts": False,
                        "vars": values, "tasks": assertions,
                    }]))
                    result = subprocess.run(
                        [executable, "-i", "localhost,", playbook], capture_output=True, text=True,
                        env={"PATH": os.environ["PATH"], "ANSIBLE_HOME": directory,
                             "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg")},
                    )
                    if failure:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(failure, result.stdout)
                    else:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_adjacent_vars_cannot_override_inventory(self):
        executable = shutil.which("ansible-playbook")
        if not executable:
            self.skipTest("Ansible playbook CLI is unavailable")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("playbooks", "playbooks/group_vars", "playbooks/host_vars", "inventory"):
                (root / name).mkdir()
            playbook = root / "playbooks/verify.yml"
            playbook.write_text(self.yaml.safe_dump([{
                "hosts": "holy_server", "connection": "local", "gather_facts": False,
                "tasks": [{"ansible.builtin.assert": {"that": [
                    "holy_admin_user == 'host-admin'", "holy_ssh_port == 22",
                ]}}],
            }]))
            (root / "playbooks/group_vars/holy_server.yml").write_text("holy_admin_user: synthetic-override\n")
            (root / "playbooks/host_vars/holy-server.yml").write_text("holy_ssh_port: 2222\n")
            path = root / "inventory/validated.json"
            path.write_text(config.canonical(config.inventory(*declarations()[:2])))
            result = subprocess.run(
                [executable, "-i", path, playbook], capture_output=True, text=True,
                env={"PATH": os.environ["PATH"], "ANSIBLE_HOME": directory,
                     "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg")},
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_hs13_synthetic_inventory_parity(self):
        legacy = FIXTURES / "hs13-config"
        project, deployment, _, ssh, keys = config.legacy_inventory(legacy / "inventory.yml")
        baseline = json.loads((legacy / "expected.json").read_text())
        result = config.inventory(project, deployment, ssh_file=ssh, keys=config.public_keys(keys), legacy=True)
        values = host_vars(result)
        self.assertEqual({name: values[name] for name in baseline}, baseline)
        migrated = config.load_config(BORROWSER, legacy / "migrated.toml", REFS)
        new_values = host_vars(config.inventory(*migrated[:2], ssh_file=ssh, keys=config.public_keys(keys)))
        # Migration changes fixture approvals from known historical blob IDs to private SHA-256 pins.
        self.assertEqual(values.keys(), new_values.keys())
        for field in values.keys() - {"holy_backup_fixtures"}:
            self.assertEqual(values[field], new_values[field], field)
        for projection in (values, new_values):
            for file in ("sshd.conf", "engineering-shell.sh", "holy-backup-storage.service"):
                rendered = self.templates.get_template(file + ".j2").render(projection)
                self.assertEqual(rendered, (legacy / file).read_text(), file)
        custom = host_vars(config.inventory(*declarations()[:2]))
        rendered = self.templates.get_template("holy-backup-storage.service.j2").render(custom)
        self.assertIn(r"After=srv-example\x2dengineering.mount", rendered)
        self.assertIn("ExecStart=/usr/local/sbin/holy-engineering-backup --check-credentials", rendered)

    def test_firewall_and_pre_mutation_task_order(self):
        root = ROOT / "playbooks"
        backup = self.yaml.safe_load((root / "backup.yml").read_text())[0]["tasks"]
        position = next(i for i, task in enumerate(backup) if "before making changes" in task["name"])
        for task in backup[:position]:
            self.assertTrue(any(key in task for key in ("ansible.builtin.assert", "ansible.builtin.command",
                                                       "ansible.builtin.import_tasks", "ansible.builtin.setup")))
        self.assertIn("before installing packages", (root / "development.yml").read_text())
        self.assertEqual((root / "development.yml").read_text().count("force: false"), 3)
        provision = self.yaml.safe_load((root / "provision.yml").read_text())[0]
        self.assertIn("verify_network_policy.yml", provision["pre_tasks"][0]["ansible.builtin.import_tasks"])
        self.assertEqual(provision["vars"]["holy_cloud_rules"][0]["source_ips"], ["{{ holy_ssh_ipv4_cidr }}"])
        self.assertIn("{{ holy_ssh_ipv4_cidr }}", (ROOT / "tasks/host_firewall.yml").read_text())
        self.assertIn("holy_ssh_port", (ROOT / "tasks/verify_ssh_source.yml").read_text())

    def test_explicit_legacy_apply_uses_the_same_wrapper(self):
        baseline = (FIXTURES / "hs13-config/inventory.yml").read_text()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ssh = root / "example ssh config"
            ssh.write_text("Host holy-admin\n  StrictHostKeyChecking yes\n")
            ssh.chmod(0o600)
            legacy = root / "inventory.yml"
            legacy.write_text(baseline.replace("/tmp/example ssh config", str(ssh)))
            legacy.chmod(0o600)

            def invoke(args, **_):
                values = host_vars(json.loads(Path(args[2]).read_text()))
                self.assertEqual(values["holy_hostname"], "holy-server")
                self.assertTrue(values["holy_backup_schedule"])
                self.assertEqual(args[-1], str(ROOT / "playbooks/backup.yml"))
                return subprocess.CompletedProcess(args, 0)

            with patch.object(config.shutil, "which", return_value="/synthetic/ansible-playbook"), \
                    patch.object(config.subprocess, "run", side_effect=invoke):
                self.assertEqual(config.make_apply("backup", {"INVENTORY": str(legacy)}), 0)

    def test_inventory_round_trip_and_template_syntax(self):
        executable = shutil.which("ansible-inventory")
        if not executable:
            self.skipTest("Ansible inventory CLI is unavailable")
        project, deployment, _ = declarations()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = config.inventory(project, deployment, ssh_file=root / "ssh config")
            path = root / "inventory.json"
            path.write_text(config.canonical(data))
            output = subprocess.check_output(
                [executable, "-i", path, "--host", "holy-server"],
                env={"PATH": os.environ["PATH"], "ANSIBLE_HOME": directory,
                     "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg")}, text=True,
            )
        values = json.loads(output)
        self.assertEqual(values["holy_ssh_port"], 22)
        self.assertEqual(values["holy_admin_user"], "host-admin")
        self.assertEqual(values["holy_checkout"], "checkouts/Borrowser Reference")
        self.assertIn("ssh config'", values["ansible_ssh_common_args"])
        values["holy_restic_binary"] = f"/usr/local/bin/restic-{values['holy_restic_version']}"
        values["holy_engineer_env"] = {"CODEX_HOME": values["holy_engineer_home"] + "/.codex"}
        values["holy_rust_proxies"] = values["holy_engineer_home"] + "/.local/share/rust-proxies"
        for template in ("engineering-backup.sh", "engineering-shell.sh", "development-profile.sh"):
            subprocess.run(["bash", "-n"], input=self.templates.get_template(template + ".j2").render(values),
                           check=True, text=True, capture_output=True)

    def test_playbooks_cannot_shadow_resolved_inventory(self):
        names = host_vars(config.inventory(*declarations()[:2])).keys()

        def verify(node):
            if isinstance(node, dict):
                self.assertFalse(names & node.get("vars", {}).keys())
                self.assertNotIn(node.get("register"), names)
                for child in node.values():
                    verify(child)
            elif isinstance(node, list):
                for child in node:
                    verify(child)

        for directory in ("playbooks", "tasks"):
            for path in (ROOT / directory).glob("*.yml"):
                with self.subTest(path=path.name):
                    verify(self.yaml.safe_load(path.read_text()))


if __name__ == "__main__":
    unittest.main()
