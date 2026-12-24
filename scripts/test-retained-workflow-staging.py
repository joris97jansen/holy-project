#!/usr/bin/env python3
"""Exercise retained staging against disposable revision archives and Ansible tasks."""

import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

import workflow_v2


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/stage-retained-workflow.py"
SPEC = importlib.util.spec_from_file_location("staging", SCRIPT)
staging = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(staging)


class RetainedStagingTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.revisions = self.root / "revisions"
        self.revisions.mkdir(mode=0o700)
        self.retained = "1" * 64
        self.archived = self.revisions / self.retained
        shutil.copytree(ROOT / "workflow", self.archived)
        nested = self.archived / "agents/additional/research"
        nested.mkdir(parents=True)
        (nested / "check.toml").write_text(
            'name = "fixture-check"\ndescription = "Fixture"\ndeveloper_instructions = "Read the fixture."\n')
        self.reference = self.archived / "skills/borrowser-issue-intake-v2/references/staging-fixture.txt"
        self.reference.parent.mkdir(parents=True, exist_ok=True)
        self.reference.write_bytes(b"exact fixture bytes\r\n\x00")
        self.reference.chmod(0o640)
        self.status = self.root / "status.json"
        self.register(self.retained)
        self.active = self.root / "active"
        self.active.symlink_to(self.archived)
        self.dispatcher = self.root / "status.py"
        self.dispatcher.write_text(
            'from pathlib import Path\nprint(Path(__file__).with_name("status.json").read_text())\n')
        source = workflow_v2.load(self.archived, self.settings())["source"]
        self.destination = self.revisions / source
        for program in ("workflow_v2.py", "hs5_runtime.py", "holy-hs5.py", "hs5_publication.py"):
            shutil.copyfile(ROOT / "scripts" / program, self.root / program)

    def settings(self):
        settings = {"target": json.loads((ROOT / "inventory/target.example.json").read_bytes())}
        (self.root / "settings.json").write_text(json.dumps(settings))
        return settings

    def register(self, *sources):
        self.status.write_text(json.dumps({"configurations": {source: "2" * 64 for source in sources}}))

    def stage(self):
        return staging.stage(self.revisions, self.dispatcher, self.retained, self.destination.name)

    def test_absent_destination_copies_complete_tree_and_replays_idempotently(self):
        self.assertEqual(self.stage(), "Staged retained workflow definitions")
        self.assertEqual(staging.manifest(self.destination), staging.manifest(self.archived))
        copy = self.destination / self.reference.relative_to(self.archived)
        self.assertEqual(copy.read_bytes(), self.reference.read_bytes())
        self.assertEqual(copy.stat().st_mode, self.reference.stat().st_mode)
        inode = copy.stat().st_ino
        self.register(self.retained, self.destination.name)
        self.active.unlink()
        self.active.symlink_to(self.destination)
        self.assertEqual(self.stage(), "Retained workflow definitions already staged")
        self.assertEqual(copy.stat().st_ino, inode)
        self.assertEqual(self.active.resolve(), self.destination)

    def test_conflicts_and_unexpected_files_are_unchanged(self):
        self.stage()
        extra = self.destination / "unexpected.txt"
        extra.write_text("existing conflict")
        with self.assertRaisesRegex(staging.StagingError, "Conflicting contents"):
            self.stage()
        self.assertEqual(extra.read_text(), "existing conflict")
        extra.unlink()
        changed = self.destination / self.reference.relative_to(self.archived)
        changed.write_bytes(b"conflicting archived file")
        with self.assertRaisesRegex(staging.StagingError, "Conflicting contents"):
            self.stage()
        self.assertEqual(changed.read_bytes(), b"conflicting archived file")
        self.assertEqual(self.active.resolve(), self.archived)

    def test_empty_registered_or_active_destination_cannot_be_replaced(self):
        self.destination.mkdir()
        self.register(self.retained, self.destination.name)
        with self.assertRaisesRegex(staging.StagingError, "registered or active"):
            self.stage()
        self.register(self.retained)
        self.active.unlink()
        self.active.symlink_to(self.destination)
        with self.assertRaisesRegex(staging.StagingError, "registered or active"):
            self.stage()
        self.assertEqual(list(self.destination.iterdir()), [])

    def test_unsafe_links_and_special_files_are_rejected(self):
        for path, create in (
            (self.archived / "link", lambda path: path.symlink_to(self.reference)),
            (self.archived / "fifo", os.mkfifo),
            (self.destination, lambda path: path.symlink_to(self.archived)),
        ):
            with self.subTest(path=path.name):
                create(path)
                try:
                    with self.assertRaises(staging.StagingError):
                        self.stage()
                    self.assertTrue(os.path.lexists(path))
                finally:
                    path.unlink()
        self.assertFalse(self.destination.exists())

    def test_incomplete_retained_tree_cannot_match_the_reviewed_source(self):
        self.reference.unlink()
        with self.assertRaisesRegex(staging.StagingError, "differ from the requested source"):
            self.stage()
        self.assertFalse(self.destination.exists())

    def test_incomplete_transfer_never_replaces_empty_destination(self):
        self.destination.mkdir()
        inode = self.destination.stat().st_ino
        original = shutil.copytree

        def partial_copy(source, destination, *args, **kwargs):
            original(source, destination, *args, **kwargs)
            if Path(destination).name == "definitions":
                (Path(destination) / self.reference.relative_to(self.archived)).unlink()

        with patch.object(staging.shutil, "copytree", partial_copy):
            with self.assertRaisesRegex(staging.StagingError, "Staged workflow manifest differs"):
                self.stage()
        self.assertEqual(self.destination.stat().st_ino, inode)
        self.assertEqual(list(self.destination.iterdir()), [])
        self.assertFalse(list(self.revisions.glob(".workflow-stage-*")))
        (self.revisions / ".workflow-stage-interrupted").mkdir(mode=0o700)
        self.assertEqual(self.stage(), "Staged retained workflow definitions")
        self.assertEqual(staging.manifest(self.destination), staging.manifest(self.archived))

    def test_installer_retains_completed_failed_recovery_binding(self):
        tasks = yaml.safe_load((ROOT / "playbooks/hs5.yml").read_text())[0]["tasks"]
        guard = next(task for task in tasks if task["name"] == "Protect unfinished workflows before replacing dispatcher programs")
        command = guard["ansible.builtin.command"]["argv"][3].replace("/etc/holy-hs5/", str(self.root) + "/")
        target = self.settings()["target"]
        policy = b'fixture\n\n[permissions.holy-checks.filesystem]\n"/hq/runtime" = "write"\n"/hq/runtime/.git" = "write"\n'
        (self.root / "requirements.toml").write_bytes(policy)
        digest = workflow_v2.sha(policy)
        (self.root / "settings.json").write_text(json.dumps(dict(target=target, checks_policy_digest=digest)))
        revision = "a" * 64
        grant = dict(workflow="autonomous", configuration="b" * 64)
        candidate = dict(passed=False, environment={"policy": digest}, qualification=[{"status": 1}])
        review = dict(verdict="BLOCKED", turn="fixture-turn", sha256="d" * 64)
        recovery = dict(state="failed", readiness=candidate["environment"],
                        binding={k: review[k] for k in ("turn", "sha256")},
                        manifest=dict(sha256=workflow_v2.sha(workflow_v2.json_bytes(candidate))))
        record = dict(id="42-1-12345678", status="blocked", approved=grant,
                      reason="Qualification recovery failed. Inspect the retained receipt.",
                      progress=dict(stage="implementation", role="implementation", finished=True, pending=False,
                                    turns=[review], candidate=candidate, qualification_recovery=recovery,
                                    continuation={"revision": revision}))
        state = dict(paused=True, manual=None, hold=None, configurations={self.retained: revision},
                     approvals={"42": grant}, attempts={"42": [record]})

        def verify(approved_record, checkpoint=None):
            checkpoint = checkpoint or workflow_v2.sha(workflow_v2.json_bytes(approved_record))
            argv = ["guard", "", "0", "", "", "", "", "",
                    approved_record["id"] + ":" + checkpoint, self.retained, self.destination.name]
            ledger = state | {"attempts": {"42": [approved_record]}}
            with patch.object(subprocess, "check_output", return_value=json.dumps(ledger).encode()), \
                    patch.object(sys, "argv", argv), patch.object(sys, "stdin", io.StringIO(json.dumps(target))):
                exec(compile(command, "installer-admission", "exec"), {})

        verify(record)
        for altered in (recovery | {"state": "executing"}, recovery | {"manifest": {}},
                        recovery | {"readiness": {"policy": "changed"}}):
            changed = record | {"progress": record["progress"] | {"qualification_recovery": altered}}
            with self.subTest(altered=altered), self.assertRaisesRegex(SystemExit, "retained checkpoint"):
                verify(changed)
        with self.assertRaisesRegex(SystemExit, "retained checkpoint"):
            verify(record, "0" * 64)
        with patch.dict(state["configurations"], {self.destination.name: "e" * 64}):
            with self.assertRaisesRegex(SystemExit, "retained checkpoint"):
                verify(record)

    def test_plan_review_installer_accepts_only_reviewed_partial_program_copy(self):
        tasks = yaml.safe_load((ROOT / "playbooks/hs5.yml").read_text())[0]["tasks"]
        guard = next(task for task in tasks if task["name"] == "Protect workflow state during a program-only continuation")
        command = guard["block"][-1]["ansible.builtin.command"]["argv"][3]
        command = command.replace("/etc/holy-hs5/", str(self.root) + "/").replace(
            "/usr/local/lib/holy-hs5/holy-hs5.py", str(self.root / "holy-hs5.py"))
        settings = self.settings()
        proposed = workflow_v2.load(self.archived, settings)
        former = proposed["programs"] | {"holy-hs5.py": "a"*64}
        prior = workflow_v2.load(self.archived, settings, previous_programs=former)
        original_dir = self.revisions / prior["source"]
        self.archived.rename(original_dir)
        self.active.unlink()
        self.active.symlink_to(original_dir)
        review = workflow_v2.json_bytes(dict(verdict="BLOCKED", B=["inspect pinned runner"], A=[], owner_action=""))
        digest = workflow_v2.sha(review)
        grant = dict(workflow="autonomous", configuration=prior["revision"])
        record = dict(id="42-1-12345678", number=1, status="blocked", approved=grant,
                      progress=dict(stage="plan", role="reviewer", finished=True, pending=False,
                                    turns=[dict(verdict="BLOCKED", sha256=digest, file="workflow-4.json")]))
        state = dict(paused=True, manual=None, hold=None, configurations={prior["source"]: prior["revision"]},
                     approvals={"42": grant}, attempts={"42": [record]})
        request = dict(previous_source=prior["source"], previous_revision=prior["revision"], previous_programs=former,
                       proposed_programs=proposed["programs"], target=settings["target"], attempt=record["id"],
                       record_sha256=workflow_v2.sha(workflow_v2.json_bytes(record)), review=digest)

        def verify(payload=request, review_bytes=review):
            def execute(argv, **kwargs):
                if argv[0].endswith("systemctl"):
                    return "inactive\n\ninactive\n"
                if argv[3] == "status":
                    return workflow_v2.json_bytes(state)
                self.assertEqual(argv[3:], ["evidence", "42", "1", "workflow-4.json"])
                return review_bytes

            with (patch.object(subprocess, "check_output", side_effect=execute),
                  patch.object(sys, "path", list(sys.path)),
                  patch.object(sys, "stdin", io.StringIO(json.dumps(payload)))):
                exec(compile(command, "review-runtime-preflight", "exec"), {})

        verify()
        with self.assertRaisesRegex(SystemExit, "Protected plan review"):
            verify(review_bytes=review+b" ")
        with self.assertRaisesRegex(SystemExit, "checkpoint changed"):
            verify(payload=request | {"record_sha256": "0"*64})
        with patch.dict(state["approvals"], {"43": grant}), self.assertRaisesRegex(SystemExit, "unrelated unfinished"):
            verify()
        installed = self.root / "hs5_runtime.py"
        installed.write_bytes(b"unexpected program")
        with self.assertRaisesRegex(SystemExit, "both reviewed program sets"):
            verify()

    def test_ansible_tasks_keep_local_staging_and_recover_empty_retention(self):
        blocks = yaml.safe_load((ROOT / "playbooks/hs5.yml").read_text())[0]["tasks"]
        stage = next(task for task in blocks if "workflow" in task.get("tags", []))
        local, retain = stage["block"][-2:]
        # Use the real tasks with disposable paths and the current test identity.
        options = local["ansible.builtin.copy"]
        options["src"] = str(ROOT / "workflow") + "/"
        options["dest"] = options["dest"].replace("/etc/holy-hs5/revisions", str(self.revisions))
        options.pop("owner")
        options.pop("group")
        argv = retain["ansible.builtin.command"]["argv"]
        argv[0], argv[3], argv[4] = sys.executable, str(self.revisions), str(self.dispatcher)
        retain["ansible.builtin.command"]["stdin"] = retain["ansible.builtin.command"]["stdin"].replace(
            "playbook_dir", repr(str(ROOT / "playbooks")))
        local_source = workflow_v2.load(ROOT / "workflow", self.settings())["source"]
        self.destination.mkdir()
        self.assertEqual(list(self.destination.iterdir()), [])
        playbook = self.root / "fixture.yml"
        playbook.write_text(yaml.safe_dump([dict(
            hosts="localhost", connection="local", gather_facts=False,
            vars=dict(ansible_python_interpreter=sys.executable), tasks=[
                dict(local, vars={"holy_hs5_source": local_source}),
                dict(retain, vars={"holy_hs5_source": self.destination.name, "holy_hs5_retain_policy": self.retained}),
                dict(retain, vars={"holy_hs5_source": self.destination.name, "holy_hs5_retain_policy": self.retained}),
            ])]))
        result = subprocess.run(
            [str(Path(sys.executable).with_name("ansible-playbook")), "-i", "localhost,", str(playbook)],
            env=os.environ | {
                "ANSIBLE_HOME": str(self.root / "ansible"),
                "ANSIBLE_REMOTE_TMP": str(self.root / "remote"),
                "ANSIBLE_NOCOLOR": "1",
            }, text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ok=3    changed=2", result.stdout)
        self.assertEqual(staging.manifest(self.destination), staging.manifest(self.archived))
        self.assertEqual(workflow_v2.load(self.revisions / local_source, self.settings())["source"], local_source)
        self.assertEqual(self.active.resolve(), self.archived)


if __name__ == "__main__":
    unittest.main()
