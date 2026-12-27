#!/usr/bin/env python3
"""Interrupt the real controller/installer flow, with isolated storage and simulated SSH, systemd and GitHub."""
import importlib.util
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import yaml


SCRIPT = Path(__file__).resolve()
ROOT = SCRIPT.parents[1]
HELPER = ROOT / "scripts/retained-runtime.py"


def rooted_dispatcher(root, dispatcher, args):
    """Use the verified program bytes for all handlers, including predecessor reads and new activation."""
    sys.path.insert(0, str(dispatcher.parent))
    spec = importlib.util.spec_from_file_location("fixture_hs", dispatcher)
    hs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hs)
    hs.AUTHORITY_UID = os.getuid()
    hs.CODEX = root/"bin/codex"
    hs.POLICY = root/"requirements.toml"
    hs.STATE = root / "state"
    hs.REVISIONS = root / "revisions"
    hs.WORKFLOW = root / "active"
    seed = json.loads((root / "seed.json").read_bytes())
    host = hs.Host.__new__(hs.Host)
    host.scope = None
    host.config = seed["settings"]
    host.storage = host.launchers = lambda: None
    host.workers_stopped = lambda: True
    host.other_work = lambda: False
    host.bounded_operation = lambda name, fn: fn()
    host.ledger = hs.Ledger(hs.STATE, root / "anchor", host.storage, os.getuid())
    host.workspace = root / "engineering/hs5-worktrees"
    host.canonical = root / "engineering/hs5-source"
    host.worker = hs.Runner({"PATH": os.environ["PATH"], "LC_ALL": "C"})
    host.git = lambda folder, *cmd: subprocess.check_output(["git", "-C", folder, *cmd], text=True).strip()
    host.evidence_dir = lambda r: root / "state" / ("attempt-" + r["id"])
    issue = seed["issue"]
    host.github = SimpleNamespace(issue=lambda n: issue if n == issue["number"] else None,
                                 get=lambda _path: ({"sha": host.git(host.canonical, "rev-parse", "HEAD")}, ""))
    if args[0] == "verify":
        record, install = json.load(sys.stdin)
        prior = hs.workflow.load(hs.REVISIONS / install["previous_source"], host.config,
                                 previous_programs=install["previous_programs"])
        host.retained_writer(record, install, prior)
    elif args[0] == "activate":
        print(host.activate(json.load(sys.stdin)))
    else:
        hs.show(host, SimpleNamespace(action=args[0], issue=int(args[1]) if len(args)>1 else None,
                                      attempt=int(args[2]) if len(args)>2 else 1,
                                      file=args[3] if len(args)>3 else "review.json"))


def execute_helper(root, program, action, payload):
    helper = {"__name__": "installer_fixture"}
    exec(compile(program, str(HELPER), "exec"), helper)
    def read(program, *args):
        return subprocess.check_output([sys.executable, "-IB", SCRIPT, "--dispatcher", root, program, *args])
    if action == "inspect":
        return helper["runtime"](action, payload, root, root/"programs", read, lambda: True, root/"state", root/"anchor")
    def verify(path, record, install):
        subprocess.run([sys.executable, "-IB", SCRIPT, "--dispatcher", root, path, "verify"],
                       input=json.dumps([record, install]), text=True, check=True)
    original = os.replace
    def interrupt(source, dest):
        original(source, dest)
        if dest.parent == root/"programs":
            if dest.name == os.environ.get("FAIL_COPY"):
                os._exit(12)
    with patch.object(os, "replace", interrupt):
        return helper["replace_programs"](payload, root, root/"programs", read, lambda: True, verify, root/"state", root/"anchor")


def transport(root, tool, args):
    release = root.parent / "release"
    if tool == "ssh":
        command = shlex.split(args[-1])
        if command[-1] == "inspect":
            assert command[-3] == "-c" and command[-2] == (release / "scripts/retained-runtime.py").read_text()
            print(json.dumps(execute_helper(root, command[-2], "inspect", json.load(sys.stdin))))
        else:
            assert command[-1] == "activate"
            rooted_dispatcher(root, root/"programs/holy-hs5.py", ["activate"])
        return
    assert tool == "make" and args[0] == "hs5"
    argv = shlex.split(args[1].removeprefix("ARGS="))
    tasks = yaml.safe_load((ROOT/"playbooks/hs5.yml").read_text())[0]["tasks"]
    if argv[:2] == ["--tags", "review-runtime"]:
        payload = json.loads(argv[-1])["holy_hs5_review_continuation"]
        guard = next(t for t in tasks if t["name"] == "Protect workflow state during a program-only continuation")
        cmd = guard["block"][-1]["ansible.builtin.command"]["argv"]
        assert cmd[-2] == "{{ lookup('ansible.builtin.file', playbook_dir ~ '/../scripts/retained-runtime.py') }}"
        payload["target"] = json.loads((root / "settings.json").read_bytes())["target"]
        contents = {name: (release/"scripts"/name).read_text() for name in payload["proposed_programs"]}
        execute_helper(root, (release/"scripts/retained-runtime.py").read_text(), cmd[-1],
                       {"authorization": payload, "programs": contents})
        return
    assert argv[:2] == ["--tags", "workflow"]
    options = dict(a.split("=", 1) for a in argv if "=" in a)
    stage = runpy.run_path(str(ROOT/"scripts/stage-retained-workflow.py"))["stage"]
    check = subprocess.check_output
    def read(command, **_):
        assert command[-1] == "status"
        return check([sys.executable, "-IB", SCRIPT, "--dispatcher", root, root/"programs/holy-hs5.py", "status"])
    with patch.object(subprocess, "check_output", side_effect=read):
        stage(root/"revisions", root/"programs/holy-hs5.py", options["holy_hs5_retain_policy"], options["holy_hs5_source"])


class RetainedInstallation(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name).resolve()
        self.root, archive = base/"host", base/"archive"
        seed = runpy.run_path(str(ROOT/"scripts/test-hs12-upgrade.py"))["seed_hs9"](self.root, archive)
        self.release = base / "release"
        (self.release/"scripts").mkdir(parents=True)
        for name in (*seed["configuration"]["programs"], HELPER.name):
            shutil.copyfile(ROOT/"scripts"/name, self.release/"scripts"/name)
        shutil.copyfile(ROOT/"holy", self.release/"holy")
        shutil.copytree(ROOT/"workflow", self.release/"workflow")
        revisions = self.root / "revisions"
        revisions.mkdir(mode=0o700)
        prior = revisions / seed["configuration"]["source"]
        shutil.copytree(archive/"workflow", prior)
        (self.root/"active").symlink_to(prior)
        (self.root/"settings.json").write_text(json.dumps(seed["settings"]))
        (self.root/"programs").mkdir()
        for name in seed["configuration"]["programs"]:
            shutil.copyfile(archive/"scripts"/name, self.root/"programs"/name)
        issue = str(seed["issue"]["number"])
        state = json.loads((self.root/"state/ledger.json").read_bytes())
        self.before = state["attempts"][issue][-1]
        self.issue = issue
        self.review = self.before["progress"]["turns"][-2]["sha256"]
        self.args = ["--continue-plan-review", self.before["id"], self.review]
        shims = base / "shims"
        shims.mkdir()
        for tool in ("ssh", "make"):
            path = shims/tool
            path.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, "-IB", str(SCRIPT),
                            "--transport", str(self.root), tool]) + ' "$@"\n')
            path.chmod(0o700)
        self.env = os.environ | dict(PATH=str(shims) + os.pathsep + os.environ["PATH"], INVENTORY=str(self.root/"inventory.yml"))

    def controller(self, *args, fail="", check=True):
        result = subprocess.run([sys.executable, "-IB", self.release/"holy", "config", *args, *self.args],
                                env=self.env | {"FAIL_COPY": fail}, text=True, capture_output=True,
                                input="bind " + self.before["id"] + "\n", timeout=60)
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def test_interruption_after_each_reviewed_program_copy(self):
        preview = json.loads(self.controller("validate").stdout)
        activation = preview["activation"]
        self.assertEqual(activation["writer_continuation"]["request"], self.before["progress"]["turns"][-1]["sha256"])
        apply = ["apply", "--revision", activation["source"]]
        for name in ("holy-hs5.py", "hs5_runtime.py", "workflow_v2.py", "hs5_publication.py"):
            with self.subTest(after_copy=name):
                aborted = self.controller(*apply, fail=name, check=False)
                self.assertNotEqual(aborted.returncode, 0)
                self.assertIn("12", aborted.stderr)
                self.assertEqual(json.loads(self.controller("validate").stdout)["activation"], activation)
        self.controller(*apply)
        ledger = self.root/"state/ledger.json"
        committed = ledger.read_bytes()
        record = json.loads(committed)["attempts"][self.issue][-1]
        self.assertEqual(record["status"], "answered")
        self.assertEqual(record["id"], self.before["id"])
        self.assertEqual(record["progress"]["continuation"]["writer_request"], activation["writer_continuation"]["request"])
        self.controller(*apply)
        self.assertEqual(ledger.read_bytes(), committed)

    def test_unknown_program_aborts_without_execution(self):
        sentinel = self.root/"unexpected"
        (self.root/"programs/holy-hs5.py").write_text(f"open({str(sentinel)!r},'w').close()\n")
        result = self.controller("validate", check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("do not match", result.stderr)
        self.assertFalse(sentinel.exists())

    def test_ansible_transfers_exact_reviewed_bytes_on_stdin(self):
        # Exercise Ansible templating and the real command's argument/stdin boundary.
        original = yaml.safe_load((ROOT/"playbooks/hs5.yml").read_text())[0]["tasks"]
        group = next(t["block"] for t in original if t["name"] == "Protect workflow state during a program-only continuation")
        render, verify = group[-2:]
        release = str(self.release)
        render["ansible.builtin.set_fact"]["holy_hs5_install_programs"] = render[
            "ansible.builtin.set_fact"]["holy_hs5_install_programs"].replace("playbook_dir ~ '/../scripts/'", repr(release + "/scripts/"))
        argv = verify["ansible.builtin.command"]["argv"]
        self.assertEqual(argv[-1], "install")
        # Replace privileged Linux paths with the same rooted transport used by the CLI.
        verify["ansible.builtin.command"]["argv"] = [sys.executable, "-IB", str(SCRIPT), "--ansible", str(self.root)]
        preview = json.loads(self.controller("validate").stdout)
        install = json.loads(shlex.split(preview["install"].removeprefix("ARGS="))[-1])["holy_hs5_review_continuation"]
        target = json.loads((self.root/"settings.json").read_bytes())["target"]
        play = self.root/"transfer.yml"
        play.write_text(yaml.safe_dump([dict(hosts="localhost", connection="local", gather_facts=False,
                             vars=dict(ansible_python_interpreter=sys.executable, holy_target=target,
                                       holy_hs5_review_continuation=install), tasks=[render, verify])]))
        ansible = Path(sys.executable).with_name("ansible-playbook")
        for changed in (1, 0):
            run = subprocess.run([ansible, "-i", "localhost,", play], capture_output=True, text=True, timeout=60,
                                 env=self.env | {"ANSIBLE_HOME": str(self.root/"ansible"), "ANSIBLE_NOCOLOR": "1",
                                                 "ANSIBLE_REMOTE_TMP": str(self.root/"remote")})
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertRegex(run.stdout, rf"changed={changed}\s")
        self.assertEqual(json.loads(self.controller("validate").stdout)["activation"], preview["activation"])

    def test_partial_install_preserves_authorization_and_rejects_mismatches(self):
        activation = json.loads(self.controller("validate").stdout)["activation"]
        apply = ["apply", "--revision", activation["source"]]
        self.assertIn("12", self.controller(*apply, fail="holy-hs5.py", check=False).stderr)
        bundle, = (self.root/"retained-runtime").iterdir()
        state = self.root/"state/ledger.json"
        original_state = state.read_bytes()
        original_programs = {p.name: p.read_bytes() for p in (self.root/"programs").iterdir()}
        review_file = self.root/"state"/("attempt-" + self.before["id"])/self.before["progress"]["turns"][-2]["file"]
        for path, replacement in ((bundle/"hs5_runtime.py", b"unknown bytes"), (review_file, b"{}"),
                                  (self.root/"anchor/generation", b"stale generation")):
            with self.subTest(path=path.name):
                saved = path.read_bytes()
                path.write_bytes(replacement)
                try:
                    self.assertNotEqual(self.controller(*apply, check=False).returncode, 0)
                    self.assertEqual(state.read_bytes(), original_state)
                    self.assertEqual({p.name:p.read_bytes() for p in (self.root/"programs").iterdir()}, original_programs)
                finally:
                    path.write_bytes(saved)
        anchor = self.root/"anchor/generation"
        original_anchor = anchor.read_bytes()
        advanced = json.loads(original_state) | {"generation": "f"*32}
        state.write_text(json.dumps(advanced))
        anchor.write_text(advanced["generation"])
        try:
            self.assertNotEqual(self.controller(*apply, check=False).returncode, 0)
            self.assertEqual(json.loads(state.read_bytes()), advanced)
            self.assertEqual({p.name:p.read_bytes() for p in (self.root/"programs").iterdir()}, original_programs)
        finally:
            state.write_bytes(original_state)
            anchor.write_bytes(original_anchor)
        # A concurrent custodian must never enter the program-copy interval.
        import fcntl
        with (self.root/"state/execution-lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertNotEqual(self.controller(*apply, check=False).returncode, 0)
        self.assertEqual(state.read_bytes(), original_state)
        self.assertEqual({p.name:p.read_bytes() for p in (self.root/"programs").iterdir()}, original_programs)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--ansible"]:
        root = Path(sys.argv[2])
        if execute_helper(root, (root.parent/"release/scripts/retained-runtime.py").read_text(),
                          "install", json.load(sys.stdin)):
            print("Installed reviewed programs")
    elif sys.argv[1:2] == ["--transport"]:
        transport(Path(sys.argv[2]), sys.argv[3], sys.argv[4:])
    elif sys.argv[1:2] == ["--dispatcher"]:
        rooted_dispatcher(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4:])
    else:
        unittest.main()
