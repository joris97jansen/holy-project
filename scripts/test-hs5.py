#!/usr/bin/env python3
"""Disposable HS5 protocol, queue, recovery and source evidence regressions."""
import importlib.util
import fcntl
import io
import json
import os
from pathlib import Path
import pwd
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import uuid

import hs5_runtime as rt


SCRIPT = Path(__file__).with_name("holy-hs5.py")
SPEC = importlib.util.spec_from_file_location("hs5", SCRIPT)
hs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hs)
ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
       "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}


def fake_agent(mode, log):
    thread, turn = str(uuid.uuid4()), "turn1"

    def send(**message):
        print(json.dumps(message), flush=True)

    for line in sys.stdin:
        request = json.loads(line)
        with Path(log).open("a") as transcript:
            transcript.write(line)
        method = request["method"]
        if method == "initialized":
            continue
        if method == "initialize":
            if mode == "malformed":
                print("{junk", flush=True)
                return
            send(id=request["id"], result={})
        elif method == "account/read":
            account = {"type": "chatgpt"} if mode != "auth" else None
            send(id=request["id"], result={"account": account})
        elif method in ("thread/start", "thread/resume"):
            if mode == "thread-lost":
                return
            thread = request["params"].get("threadId", thread)
            send(id=request["id"], result={"thread": {"id": thread},
                 "activePermissionProfile": {"id": "holy-development"}, "approvalPolicy": "on-request",
                 "approvalsReviewer": "user", "cwd": str(Path.cwd())})
        elif method == "turn/start":
            send(id=request["id"], result={"turn": {"id": turn}})
            if mode == "stall":
                time.sleep(20)
                return
            if mode == "limit":
                send(method="account/rateLimits/updated", params={"rateLimits": {
                    "primary": {"usedPercent": 100, "resetsAt": 2100000000}}})
                send(method="error", params={"willRetry": False,
                     "error": {"codexErrorInfo": "usageLimitExceeded"}})
                return
            if mode in ("approval", "unknown", "user-input", "file", "command"):
                methods = {"approval": "item/permissions/requestApproval", "unknown": "future/approval",
                           "user-input": "item/tool/requestUserInput", "file": "item/fileChange/requestApproval",
                           "command": "item/commandExecution/requestApproval"}
                send(id="approval-1", method=methods[mode], params={"threadId": thread, "turnId": turn,
                     "itemId": "fixture-item", "command": "/usr/bin/git synthetic-private-argument"})
            else:
                Path("candidate.txt").write_text("candidate work\n")
                if mode == "ignored":
                    Path(".gitignore").write_text("ignored.txt\n")
                    Path("ignored.txt").write_text("undeclared input\n")
            send(method="item/completed", params={"threadId": thread, "turnId": turn,
                 "item": {"type": "agentMessage", "text": "Agent-reported summary"}})
            send(method="turn/completed", params={"threadId": thread, "turn": {
                "id": "wrong" if mode == "wrong-turn" else turn, "status": "completed"}})
            if mode == "exit-fail":
                sys.exit(12)
        elif method == "turn/interrupt":
            send(id=request["id"], result={})
            return


def fake_qualifier():
    separator = sys.argv.index("--")
    options, command = sys.argv[1:separator], sys.argv[separator+1:]
    if options[:4] != ["sandbox", "--include-managed-config", "-P", "holy-qualification"]:
        sys.exit("Missing qualification permissions")
    if any(key in os.environ for key in ("GH_TOKEN", "OPENAI_API_KEY", "SSH_AUTH_SOCK")):
        sys.exit("Unexpected credentials")
    if command[1:] == ["mutate"]:
        Path("candidate.txt").chmod(0o644)
        Path("candidate.txt").write_text("changed by qualification\n")
    if command[1:] == ["fail"]:
        sys.exit(5)
    if command[1:] == ["ignored"] and not Path("ignored.txt").is_file():
        sys.exit(8)
    if command[1:] == ["clean"]:
        assert not (Path(os.environ["CARGO_TARGET_DIR"]) / "polluted").exists()
        assert "poison" not in (Path(os.environ["CARGO_HOME"]) / "config.toml").read_text()
        assert not (Path(os.environ["TMPDIR"]) / "polluted").exists()
        assert "RUSTC_WRAPPER" not in os.environ
        assert not Path(".git").exists()
    print("synthetic qualification passed")


class FakeHub:
    def __init__(self):
        self.items = {}
        self.deps = {}
        self.pulls = []
        self.timeline = {}
        self.failure = None
        self.requests = []
        self.quota = None
        self.reset = 0
        self.details = {}

    def add(self, number, label=True):
        self.items[number] = {"number": number, "repository_url": f"https://api.github.com/repos/{hs.REPO}",
                              "html_url": f"https://github.com/{hs.REPO}/issues/{number}", "state": "open",
                              "title": f"Issue {number}", "body": "Requirements",
                              "labels": [{"name": hs.LABEL}] if label else []}
        return self.items[number]

    def issue(self, number):
        self.requests.append(f"/issues/{number}")
        if self.failure:
            raise self.failure
        return self.items[number]

    def pages(self, path):
        self.requests.append(path)
        if self.failure:
            raise self.failure
        if path.startswith("/issues?"):
            return (issue for issue in reversed(list(self.items.values()))
                    if issue["state"] == "open" and issue["labels"])
        if path == "/pulls?state=open":
            return iter(self.pulls)
        _, _, number, operation, *_ = path.split("/")
        return iter((self.deps if operation == "dependencies" else self.timeline).get(int(number), []))

    def get(self, path):
        self.requests.append(path)
        if path in self.details:
            return self.details[path], ""
        return next(pr for pr in self.pulls if pr["number"] == int(path.rsplit("/", 1)[1])), ""

    def verify(self):
        pass

    def reserve(self, count):
        if self.quota is not None and self.quota < count:
            raise rt.AttemptError("GitHub read quota cannot cover the required checks", "awaiting", True,
                                  int(time.time()) + 600)


class FixtureHost(hs.Host):
    def __init__(self, base_dir):
        self.home = base_dir / "engineering"
        self.home.mkdir()
        self.workspace = self.home / "hs5-worktrees"
        self.workspace.mkdir()
        self.canonical = self.home / "hs5-source"
        self.canonical.mkdir()
        self.worker = rt.Runner(ENV | {"TMPDIR": str(base_dir)})
        self.account = SimpleNamespace(pw_uid=None, pw_gid=None)
        self.ledger = hs.Ledger(hs.STATE, base_dir / "anchor", self.storage, os.getuid())
        self.ledger.initialize()
        self.github = FakeHub()
        self.config = {"poll_seconds": 300, "implementation_seconds": 10, "qualification_seconds": 15,
                       "policy_digest": rt.sha(hs.POLICY.read_bytes()),
                       "backlog": 2, "retries": 1}
        self.scope = None
        self.mode = "ok"
        self.log = base_dir / "rpc"
        self.fail_health = False
        self.git(self.canonical, "init", "-q", "--template=")
        (self.canonical / "base.txt").write_text("base\n")
        self.git(self.canonical, "add", ".")
        self.git(self.canonical, "commit", "-qm", "base")
        self.base = self.git(self.canonical, "rev-parse", "HEAD")
        self.tree = self.git(self.canonical, "rev-parse", "HEAD^{tree}")
        self.git(self.canonical, "update-ref", hs.REF, self.base)

    def verify_git_config(self):
        # The production check is for Linux Git init and rejects additional config.
        pass

    def storage(self):
        if getattr(self, "fail_health", False):
            raise rt.AttemptError("Storage verification failed", systemic=True)

    def health(self):
        self.storage()

    def other_work(self):
        return False

    def baseline(self):
        return self.base, self.tree

    def evidence_dir(self, record, create=False):
        result = hs.STATE / f"attempt-{record['id']}"
        if create:
            result.mkdir()
        return result

    def app(self, workspace, deadline, tick, intervene):
        return rt.AppServer(self.worker, [sys.executable, __file__, "fake-agent", self.mode,
                             str(self.log)], workspace, deadline, tick, intervene)

    def approve(self, number, command="ok", prerequisites=None, label=True, ignored=()):
        issue = self.github.items.get(number) or self.github.add(number, label)
        entry = hs.approval({"issue": number, "revision": hs.revision(issue), "slug": f"issue-{number}",
                            "commands": [["python3", command]], "remaining": ["Hosted CI"],
                            "prerequisites": prerequisites or {}, "ignored_inputs": list(ignored)})
        with self.ledger.transaction(write=True) as state:
            state["approvals"][str(number)] = entry
        return entry

    def state(self):
        with self.ledger.transaction() as state:
            return state


class HS5Tests(unittest.TestCase):
    def test_project_trust_override_preserves_dotted_paths(self):
        workspace = Path("/srv/engineering/.holy-hs5-qualification/source")
        self.host.canonical = Path("/srv/engineering/holy-engineer/source.repo")
        option, value = self.host.settings_args(workspace)
        self.assertEqual(option, "-c")
        self.assertEqual(tomllib.loads(value), {"projects": {
            str(path): {"trust_level": "untrusted"} for path in (workspace, self.host.canonical)
        }})

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        state = self.root / "state"
        state.mkdir(mode=0o700)
        (self.root / "anchor").mkdir(mode=0o700)
        qualification = self.root / "qualification"
        qualification.mkdir(mode=0o755)
        launchers = self.root / "bin"
        launchers.mkdir()
        qualifier = launchers / "codex"
        qualifier.write_text(f"#!{sys.executable}\nimport runpy,sys\n"
                             "if sys.argv[1:] == ['--version']:\n print('codex-cli 0.175.0'); sys.exit(0)\n"
                             "sys.argv.insert(1, 'fake-qualifier')\n"
                             f"sys.path.insert(0, {str(Path(__file__).parent.resolve())!r})\n"
                             f"runpy.run_path({str(Path(__file__).resolve())!r}, run_name='__main__')\n")
        qualifier.chmod(0o755)
        for name in ("codex-exec-server", "codex-code-mode-host"):
            (launchers / name).write_bytes(b"fixture launcher")
            (launchers / name).chmod(0o755)
        manifest = launchers / "sha256sums"
        manifest.write_text("".join(f"{rt.sha(path.read_bytes())}  {path.name}\n"
                                    for path in sorted(launchers.iterdir())))
        manifest.chmod(0o600)
        policy = self.root / "requirements.toml"
        policy.write_bytes(b"synthetic immutable policy")
        self.enterContext(patch.multiple(hs, STATE=state, MOUNT=self.root, CODEX=qualifier,
                                         POLICY=policy, PYTHON=sys.executable, QUALIFICATION=qualification,
                                         AUTHORITY_UID=os.getuid()))
        read = hs.private_read
        self.enterContext(patch.object(hs, "private_read", side_effect=lambda path, owner, *args:
                                    b"Approved synthetic instructions" if path.name == "engineering-instructions.txt"
                                    else read(path, owner, *args)))
        self.host = FixtureHost(self.root)
        self.host.rust = self.root
        self.host.fail_health = False
        with self.host.ledger.transaction(write=True) as ledger:
            ledger["paused"] = False

    def test_select_independent_in_order_and_keep_completed(self):
        self.host.approve(7)
        self.host.approve(2)
        self.host.approve(1, label=False)
        self.host.github.add(3)
        unit = self.root / hs.UNIT
        unit.mkdir()
        for name, value in {"cgroup.procs": str(os.getpid()), "cgroup.subtree_control": "",
                            "cpu.stat": "usage_usec 50\n", "memory.peak": "1000",
                            "memory.current": "750"}.items():
            (unit / name).write_text(value)
        next_poll = self.host.poll
        polls = 0

        def supervision_tick():
            nonlocal polls
            next_poll()
            polls += 1
            if polls == 3:
                # Exercise the production loop through the two admissions and the full backlog.
                hs.request_stop()

        with patch.object(self.host, "in_slice", return_value=unit), \
                patch.object(self.host, "poll", side_effect=supervision_tick), patch.object(hs, "STOP", False):
            self.host.config["poll_seconds"] = 0
            self.host.run()
        self.host.recover()
        self.host.github.requests.clear()
        self.host.poll()
        self.assertEqual(self.host.github.requests, ["/issues/2", "/issues/7"])
        history = self.host.state()["attempts"]
        self.assertEqual(list(history), ["2", "7"])
        first, second = history["2"][0], history["7"][0]
        for record in (first, second):
            self.assertEqual(record["status"], "review-ready", record)
            self.assertIn("Hosted CI", record["approved"]["remaining"])
            evidence = self.host.evidence_dir(record)
            self.assertTrue((evidence / "candidate.patch").read_bytes())
            proof = json.loads((evidence / "review.json").read_bytes())
            self.assertEqual(proof["independent_qualification"][0]["status"], 0)
            self.assertEqual(proof["source"], record["source"])
        self.assertNotEqual(first["thread"], second["thread"])
        self.assertNotEqual(first["workspace"], second["workspace"])
        self.assertNotEqual(first["branch"], second["branch"])
        self.assertEqual(self.host.log.read_text().count('"method": "turn/start"'), 2)

    def test_operator_disposes_nonidentical_merged_candidates_and_unblocks_queue(self):
        for issue in (2, 3, 4):
            self.host.approve(issue)
        self.host.poll()
        self.host.poll()
        original = self.host.state()["attempts"]
        self.assertEqual({key: history[-1]["status"] for key, history in original.items()},
                         {"2": "review-ready", "3": "review-ready"})

        commits = []
        for issue, pull in ((2, 22), (3, 33)):
            (self.host.canonical / f"corrected-{issue}").write_text("Reviewed corrections")
            self.host.git(self.host.canonical, "add", ".")
            self.host.git(self.host.canonical, "commit", "-qm", "Reviewed correction")
            head = self.host.git(self.host.canonical, "rev-parse", "HEAD")
            tree = self.host.git(self.host.canonical, "rev-parse", "HEAD^{tree}")
            commits.append((head, tree))
            hub = self.host.github
            hub.items[issue].update(state="closed", state_reason="completed")
            hub.timeline[issue] = [{"source": {"issue": {"pull_request": {
                "url": f"https://api.github.com/repos/{hs.REPO}/pulls/{pull}"}}}}]
            hub.details[f"/pulls/{pull}"] = {"number": pull, "merged": True, "merge_commit_sha": head,
                                            "head": {"sha": head},
                                            "base": {"ref": "master", "repo": {"full_name": hs.REPO}}}
            hub.details[f"/commits/{head}"] = {"sha": head, "commit": {"tree": {"sha": tree}}}
            self.assertNotEqual(tree, original[str(issue)][0]["source"]["source_tree"])

        self.host.base, self.host.tree = commits[-1]
        self.host.github.details["/commits/master"] = {"sha": self.host.base}
        self.host.poll()
        self.host.poll()
        self.assertEqual(self.host.state()["attempts"], original)
        self.assertEqual(self.host.log.read_text().count('"method": "turn/start"'), 2)

        merge, tree = commits[0]
        comparison = f"/compare/{merge}...{self.host.base}?per_page=1"
        self.host.github.details[comparison] = {"status": "diverged", "merge_base_commit": {"sha": merge}}
        with patch.object(self.host, "in_slice"):
            supersede = SimpleNamespace(action="dispose", issue=2, reason="Review corrections merged", merged_pr=22)
            with self.assertRaisesRegex(rt.AttemptError, "not an ancestor"):
                hs.control(self.host, supersede)
            self.host.github.details[comparison]["status"] = "ahead"
            hs.control(self.host, supersede)
        # The next dispatcher poll, without a new approval or explicit launch, admits #4.
        self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["4"][0]["status"], "review-ready")
        with patch.object(self.host, "in_slice"):
            hs.control(self.host, SimpleNamespace(action="dispose", issue=3, reason="Original rejected in review",
                                                  merged_pr=None))
        after = self.host.state()["attempts"]
        self.assertEqual(after["2"][0]["status"], "superseded")
        self.assertEqual(after["2"][0]["review_disposition"]["superseding"], {
            "pr": 22, "head_commit": merge, "head_tree": tree, "integration_commit": merge,
            "verified_master": self.host.base,
        })
        self.assertEqual(after["3"][0]["status"], "rejected")
        for key in ("2", "3"):
            saved = original[key][0]
            kept = after[key][0]
            for name in ("source", "branch", "workspace", "thread", "qualification"):
                self.assertEqual(kept[name], saved[name])
            self.assertTrue((self.host.evidence_dir(kept) / "candidate.patch").is_file())
            self.host.github.items[int(key)]["state"] = "open"

        self.host.recover()
        self.host.poll()
        self.assertEqual(len(self.host.state()["attempts"]["2"]), 1)
        self.assertEqual(len(self.host.state()["attempts"]["3"]), 1)
        self.assertEqual(self.host.log.read_text().count('"method": "turn/start"'), 3)
        with patch.object(self.host, "in_slice"):
            hs.control(self.host, SimpleNamespace(action="reconcile"))
        self.assertEqual(self.host.state()["attempts"], after)

    def test_exact_merged_tree_is_accepted_automatically(self):
        self.host.approve(2)
        self.host.poll()
        record = self.host.state()["attempts"]["2"][0]
        tree = record["source"]["source_tree"]
        head = self.host.git(self.host.canonical, "commit-tree", tree, "-p", self.host.base, "-m", "Exact source")
        self.host.base, self.host.tree = head, tree
        hub = self.host.github
        hub.items[2].update(state="closed", state_reason="completed")
        hub.timeline[2] = [{"source": {"issue": {"pull_request": {
            "url": f"https://api.github.com/repos/{hs.REPO}/pulls/22"}}}}]
        hub.details["/pulls/22"] = {"number": 22, "merged": True, "merge_commit_sha": head, "head": {"sha": head},
                                    "base": {"ref": "master", "repo": {"full_name": hs.REPO}}}
        hub.details[f"/commits/{head}"] = {"sha": head, "commit": {"tree": {"sha": tree}}}
        self.host.poll()
        current = self.host.state()["attempts"]["2"][0]
        self.assertEqual(current["status"], "accepted")
        self.assertEqual(current["accepted_pr"], 22)
        self.assertNotIn("review_disposition", current)

    def test_new_dependency_or_pr_during_worktree_preparation_blocks_launch(self):
        original = self.host.git
        for number, conflict in ((2, "dependency"), (3, "pull request")):
            with self.subTest(conflict=conflict):
                self.host.approve(number)

                def prepare(cwd, *args):
                    output = original(cwd, *args)
                    if args[:2] == ("worktree", "add"):
                        if conflict == "dependency":
                            self.host.github.deps[number] = [self.host.github.add(99)]
                        else:
                            self.host.github.pulls = [{"number": 44, "head": {"ref": "feat/3-conflict"},
                                                       "title": "New PR"}]
                    return output
                with patch.object(self.host, "git", side_effect=prepare):
                    self.host.poll()
                record = self.host.state()["attempts"][str(number)][0]
                message = "Native prerequisite" if conflict == "dependency" else "Existing open pull request"
                self.assertIn(message, record["reason"])
                self.assertTrue(Path(record["workspace"]).is_dir())
                self.assertIsNone(record["thread"])
        self.assertFalse(self.host.log.exists())

    def test_production_launcher_verification(self):
        self.host.launchers()
        manifest = hs.CODEX.parent / "sha256sums"
        checked = manifest.read_text()
        helper = hs.CODEX.parent / "codex-exec-server"
        original_helper = helper.read_bytes()
        helper.write_bytes(b"modified")
        with self.assertRaisesRegex(rt.AttemptError, "integrity"):
            self.host.launchers()
        helper.write_bytes(original_helper)
        helper.chmod(0o777)
        with self.assertRaisesRegex(rt.AttemptError, "ownership or mode"):
            self.host.launchers()
        helper.chmod(0o755)
        with patch.object(hs, "AUTHORITY_UID", os.getuid() + 1):
            with self.assertRaisesRegex(rt.AttemptError, "Unsafe authority file"):
                self.host.launchers()
        manifest.write_text("\n".join(checked.splitlines()[:-1]))
        with self.assertRaisesRegex(rt.AttemptError, "Incomplete"):
            self.host.launchers()
        manifest.write_text(checked + "a" * 64 + "  unexpected\n")
        with self.assertRaisesRegex(rt.AttemptError, "Unexpected"):
            self.host.launchers()
        old = hs.CODEX.read_bytes()
        new = old.replace(b"codex-cli 0.175.0", b"codex-cli 0.174.0")
        hs.CODEX.write_bytes(new)
        manifest.write_text(checked.replace(rt.sha(old), rt.sha(new)))
        with self.assertRaisesRegex(rt.AttemptError, "version mismatch"):
            self.host.launchers()
        hs.CODEX.write_bytes(old)
        manifest.write_text(checked)
        hs.POLICY.write_bytes(b"changed")
        with self.assertRaisesRegex(rt.AttemptError, "Managed Codex policy differs"):
            self.host.launchers()

    def test_snapshot_rejects_nonzero_exit_with_plausible_json(self):
        record = {"workspace": self.host.canonical, "base": self.host.base, "approved": {"ignored_inputs": []}}
        fake = (7, rt.json_bytes({"source_tree": self.host.tree, "index_tree": self.host.tree}))
        with patch.object(self.host, "verify_workspace"), patch.object(self.host.worker, "run", return_value=fake):
            with self.assertRaisesRegex(rt.AttemptError, "status 7"):
                self.host.snapshot(record)

    def test_ignored_input_reproduction_isolated_and_explicitly_recoverable(self):
        self.host.mode = "ignored"
        self.host.approve(2, "ignored")
        self.host.poll()
        attempt = self.host.state()["attempts"]["2"][0]
        original = Path(attempt["workspace"])
        self.assertEqual(attempt["qualification"][0]["status"], 8)
        self.assertTrue((original / "ignored.txt").is_file())
        # Replay the reviewed lane on the original worktree.
        old_snapshot = self.host.snapshot(attempt, export=True)
        self.assertNotIn("ignored.txt", [row.split("\t")[-1] for row in old_snapshot["numstat"].split("\0")])
        old_lane = [hs.CODEX, "sandbox", "--include-managed-config", "-P", "holy-qualification",
                    "--", "/usr/bin/python3", "ignored"]
        self.assertEqual(self.host.worker.run(old_lane, original, check=False)[0], 0)
        self.assertEqual(self.host.snapshot(attempt, export=True), old_snapshot)
        (original / "ignored.txt").unlink()
        self.assertEqual(self.host.worker.run(old_lane, original, check=False)[0], 8)
        self.host.approve(3, "ignored", ignored=["ignored.txt"])
        self.host.poll()
        approved = self.host.state()["attempts"]["3"][0]
        self.assertEqual(approved["status"], "review-ready", approved)
        self.assertIn(b"+++ b/ignored.txt", (self.host.evidence_dir(approved) / "candidate.patch").read_bytes())

    def test_qualification_environment_does_not_inherit_implementation_state(self):
        self.host.approve(2, "clean")
        cargo = self.host.home / ".cargo"
        output = self.root / "agent-output"
        cargo.mkdir()
        output.mkdir()
        (cargo / "config.toml").write_text("[build]\nrustc-wrapper = 'poison'\n")
        (output / "polluted").touch()
        self.host.worker.env.update(CARGO_HOME=str(cargo), CARGO_TARGET_DIR=str(output),
                                    TMPDIR=str(output), RUSTC_WRAPPER="poison")
        self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["2"][0]["status"], "review-ready")
        self.assertTrue((output / "polluted").is_file())

    def test_materialization_rejects_external_symlink_and_ancestor_config(self):
        (self.host.canonical / "external").symlink_to("/etc/passwd")
        with patch.dict(os.environ, self.host.worker.env, clear=True):
            captured = rt.source_snapshot(self.host.canonical, self.host.base, [])
        record = {"workspace": self.host.canonical}
        with self.assertRaisesRegex(rt.AttemptError, "Absolute symlink"):
            with self.host.qualification_workspace(record, captured, lambda: 5):
                self.fail("An escaping symlink was accepted")
        (self.root / ".cargo").mkdir()
        (self.root / ".cargo/config").touch()
        with self.assertRaisesRegex(rt.AttemptError, "Ancestor Cargo"):
            with self.host.qualification_workspace(record, captured, lambda: 5):
                self.fail("An ancestor Cargo config was accepted")

    def test_approval_request_context_omits_arguments(self):
        self.host.mode = "command"
        self.host.approve(2)
        self.host.poll()
        record = self.host.state()["attempts"]["2"][0]
        self.assertEqual(record["approval_request"]["command_program"], "git")
        self.assertEqual(record["approval_request"]["itemId"], "fixture-item")
        self.assertNotIn("synthetic-private-argument", json.dumps(record))

    def test_stalled_approval_does_not_block_active_cancellation(self):
        self.host.mode = "stall"
        self.host.approve(2)
        reading, release = threading.Event(), threading.Event()
        new_issue = self.host.github.add(99)
        data = {"issue": 99, "slug": "fixture", "revision": hs.revision(new_issue),
                "commands": [["python3", "ok"]], "remaining": [], "prerequisites": {}}

        def delayed_read(_):
            reading.set()
            release.wait(5)
            return rt.json_bytes(data)

        operator = threading.Thread(target=hs.update_controls,
                                    args=(self.host, SimpleNamespace(action="approve")))
        workload = threading.Thread(target=self.host.poll)
        with patch.object(sys, "stdin", SimpleNamespace(buffer=SimpleNamespace(read=delayed_read))):
            operator.start()
            try:
                self.assertTrue(reading.wait(2))
                workload.start()
                self.wait_for_turn()
                start = time.monotonic()
                hs.update_controls(self.host, SimpleNamespace(action="cancel", issue=2))
                workload.join(4)
                self.assertFalse(workload.is_alive())
                self.assertLess(time.monotonic() - start, 4)
                self.assertTrue(operator.is_alive())
            finally:
                release.set()
                operator.join(6)
                if workload.ident:
                    workload.join(12)
        self.assertEqual(self.host.state()["attempts"]["2"][0]["status"], "cancelled")

    def wait_for_turn(self):
        until = time.monotonic() + 5
        while time.monotonic() < until:
            if self.host.log.exists() and '"method": "turn/start"' in self.host.log.read_text():
                return
            time.sleep(0.02)
        self.fail("Fake agent did not enter implementation turn")

    def test_held_ledger_lock_stops_active_process_before_reconciliation(self):
        self.host.mode = "stall"
        self.host.approve(2)
        outcome = []

        def workload():
            try:
                self.host.poll()
            except rt.AttemptError as error:
                outcome.append(str(error))

        thread = threading.Thread(target=workload)
        thread.start()
        try:
            self.wait_for_turn()
            with (hs.STATE / "lock").open("rb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                thread.join(5)
                self.assertFalse(thread.is_alive())
        finally:
            thread.join(12)
        self.assertEqual(outcome, ["HS5 ledger lock timed out"])
        self.host.recover()
        self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["2"][0]["status"], "interrupted")
        self.assertEqual(self.host.log.read_text().count('"method": "turn/start"'), 1)

    def test_quota_backpressure_and_exhaustion_cannot_publish_evidence(self):
        self.host.poll()
        self.assertEqual(self.host.github.requests, [])
        self.host.approve(2)
        self.host.github.quota = 0
        with self.assertRaisesRegex(rt.AttemptError, "read quota"):
            self.host.poll()
        self.assertEqual(self.host.state()["attempts"], {})
        self.host.github.quota = 60
        original = self.host.authorized

        def exhausted(approved, base, candidate=None):
            if candidate is not None and candidate["status"] == "qualifying":
                raise rt.AttemptError("GitHub read quota reached", "awaiting", True, int(time.time()) + 600)
            return original(approved, base, candidate)
        with patch.object(self.host, "authorized", side_effect=exhausted):
            with self.assertRaisesRegex(rt.AttemptError, "GitHub read quota"):
                self.host.poll()
        record = self.host.state()["attempts"]["2"][0]
        self.assertEqual(record["status"], "awaiting")
        packet = self.host.evidence_dir(record) / "review.json"
        self.assertFalse(packet.exists())
        # A crash can leave file data behind before the ready ledger transaction.
        packet.write_text('{"status":"qualification-complete"}')
        for action in ("evidence", "packet"):
            with self.assertRaisesRegex(rt.AttemptError, "not review-ready"):
                hs.show(self.host, SimpleNamespace(action=action, issue=2, attempt=1, file="review.json"))
        self.host.poll()
        self.assertEqual(len(self.host.state()["attempts"]["2"]), 1)

    def test_manual_reservation_prevents_new_dispatcher_attempt(self):
        self.host.mode = "approval"
        self.host.approve(2)
        self.host.poll()
        self.host.approve(3)
        with patch.object(self.host, "in_slice"):
            with hs.execution_lock():
                with self.assertRaisesRegex(rt.AttemptError, "slot already held"):
                    hs.control(self.host, SimpleNamespace(action="manual-begin", issue=2))
            hs.control(self.host, SimpleNamespace(action="manual-begin", issue=2))
            with self.assertRaisesRegex(rt.AttemptError, "manual continuation"):
                hs.control(self.host, SimpleNamespace(action="resume"))
            self.host.poll()
            self.assertNotIn("3", self.host.state()["attempts"])
            hs.control(self.host, SimpleNamespace(action="manual-end"))
            hs.control(self.host, SimpleNamespace(action="resume"))
        self.host.mode = "ok"
        self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["3"][0]["status"], "review-ready")

    def test_dependencies_require_merged_ancestry_and_issue_link(self):
        approved = self.host.approve(3, prerequisites={"1": 10})
        issue = self.host.github.add(1)
        self.host.github.deps[3] = [issue]
        issue.update(state="closed", state_reason="completed")
        pr = {"number": 10, "merged": False, "base": {"ref": "master"},
              "head": {"ref": "feat/1-dependency"}, "merge_commit_sha": self.host.base, "title": "Prerequisite"}
        self.host.github.pulls = [pr]
        self.host.github.timeline[1] = [{"source": {"issue": {"pull_request": {
            "url": f"https://api.github.com/repos/{hs.REPO}/pulls/10"}}}}]
        with self.assertRaisesRegex(rt.AttemptError, "accepted"):
            self.host.authorized(approved, self.host.base)
        pr["merged"] = True
        pr["merge_commit_sha"] = "0"*40
        with self.assertRaisesRegex(rt.AttemptError, "accepted"):
            self.host.authorized(approved, self.host.base)
        pr["merge_commit_sha"] = self.host.base
        self.assertEqual(self.host.authorized(approved, self.host.base)[1][0]["pr"], 10)

    def test_closed_changed_withdrawn_and_existing_pr(self):
        a = self.host.approve(10)
        issue = self.host.github.items[10]
        for key, value in (("labels", []), ("state", "closed"), ("body", "Expanded scope")):
            before = issue[key]
            issue[key] = value
            with self.assertRaisesRegex(rt.AttemptError, "withdrawn"):
                self.host.authorized(a, self.host.base)
            issue[key] = before
        with self.host.ledger.transaction(write=True) as state:
            state["approvals"].clear()
        with self.assertRaisesRegex(rt.AttemptError, "Operator approval"):
            self.host.authorized(a, self.host.base)
        self.host.approve(10)
        self.host.github.pulls = [{"number": 12, "head": {"ref": "feat/10-existing"}, "title": "Existing"}]
        with self.assertRaisesRegex(rt.AttemptError, "open pull request"):
            self.host.authorized(a, self.host.base)

    def test_approval_is_persisted_before_interrupt_and_retry_uses_exact_thread(self):
        self.host.mode = "approval"
        self.host.approve(2)
        self.host.poll()
        failed = self.host.state()["attempts"]["2"][0]
        self.assertEqual(failed["status"], "awaiting")
        self.assertIn("Permission escalation", failed["reason"])
        self.assertIn("turn/interrupt", self.host.log.read_text())
        self.assertFalse(any(self.host.evidence_dir(failed).glob("qualification-*")))
        with self.host.ledger.transaction(write=True) as state:
            state["attempts"]["2"][0]["retry_requested"] = True
        self.host.mode = "ok"
        self.host.poll()
        success = self.host.state()["attempts"]["2"][-1]
        self.assertEqual(success["thread"], failed["thread"])
        self.assertEqual(success["workspace"], failed["workspace"])
        self.assertLess(success["implementation_left"], failed["implementation_left"])
        self.assertEqual(success["status"], "review-ready")

    def test_revocation_after_agent_completion_blocks_qualification(self):
        self.host.approve(2)
        original = self.host.snapshot

        def revoke(record, export=False, **kwargs):
            if export:
                self.host.github.items[2]["labels"] = []
            return original(record, export, **kwargs)
        with patch.object(self.host, "snapshot", side_effect=revoke):
            self.host.poll()
        record = self.host.state()["attempts"]["2"][0]
        self.assertEqual(record["status"], "awaiting")
        self.assertTrue((Path(record["workspace"]) / "candidate.txt").exists())

    def test_qualification_failure_and_source_drift(self):
        self.host.approve(2, "fail")
        self.host.approve(3, "mutate")
        self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["2"][0]["qualification"][0]["status"], 5)
        with self.assertRaisesRegex(rt.AttemptError, "source changed"):
            self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["3"][0]["status"], "blocked")

    def test_pause_storage_and_api_backpressure(self):
        self.host.approve(2)
        with self.host.ledger.transaction(write=True) as state:
            state["paused"] = True
        self.host.poll()
        self.assertFalse(self.host.state()["attempts"])
        with self.host.ledger.transaction(write=True) as state:
            state["paused"] = False
        self.host.fail_health = True
        with self.assertRaisesRegex(rt.AttemptError, "Storage"):
            self.host.poll()
        self.host.fail_health = False
        self.host.github.failure = rt.AttemptError("GitHub rate limit", retry_at=100, systemic=True)
        with self.assertRaisesRegex(rt.AttemptError, "rate limit"):
            self.host.poll()

    def test_interrupted_creation_and_launch_remain_recorded(self):
        self.host.approve(2)
        with patch.object(self.host, "run_attempt", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["2"][0]["status"], "creating")
        self.host.recover()
        self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["2"][0]["status"], "interrupted")
        self.assertFalse(self.host.log.exists())

    def test_existing_execution_lock_prevents_launch(self):
        self.host.approve(2)
        lock_path = hs.STATE / "execution-lock"
        with lock_path.open("wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with patch.object(self.host, "in_slice", return_value=self.root / hs.UNIT), \
                    patch.object(self.host, "members", return_value=()):
                with self.assertRaisesRegex(rt.AttemptError, "slot already held"):
                    self.host.run()
        self.assertFalse(self.host.log.exists())

    def test_cancel_preserves_worktree(self):
        self.host.approve(2)
        original = self.host.monitored

        def create_check(record):
            check = original(record)
            first = True

            def check_cancel():
                nonlocal first
                if first:
                    first = False
                    with self.host.ledger.transaction(write=True) as state:
                        state["attempts"]["2"][0]["cancel"] = True
                check()
            return check_cancel
        with patch.object(self.host, "monitored", side_effect=create_check):
            self.host.poll()
        record = self.host.state()["attempts"]["2"][0]
        self.assertEqual(record["status"], "cancelled")
        self.assertTrue(Path(record["workspace"]).is_dir())

    def test_older_restore_and_symlink_are_rejected(self):
        ledger = hs.STATE / "ledger.json"
        previous = ledger.read_bytes()
        self.host.approve(2)
        hs.atomic(ledger, previous)
        with self.assertRaisesRegex(rt.AttemptError, "Reconcile"):
            self.host.poll()
        with self.host.ledger.transaction(write=True, repair=True) as state:
            state["paused"] = True
            state["approvals"] = {}
        ledger.unlink()
        ledger.symlink_to(self.root / "untrusted")
        with self.assertRaises(OSError):
            self.host.state()

    def test_actual_git_reconstruction_preserves_binary_modes_symlinks_and_index(self):
        workspace = self.host.canonical
        (workspace / "base.txt").write_text("staged\n")
        self.host.git(workspace, "add", "base.txt")
        (workspace / "base.txt").unlink()
        (workspace / "binary").write_bytes(b"\0\xfforiginal\x88")
        (workspace / "binary").chmod(0o700)
        (workspace / "link").symlink_to("/protected/unreadable")
        (workspace / ".gitignore").write_text("ignored.txt\n")
        (workspace / "ignored.txt").write_text("necessary fixture\n")
        with patch.dict(os.environ, self.host.worker.env | {"HOLY_HS5_EXPORT": "1"}, clear=True):
            result = rt.source_snapshot(workspace, self.host.base, ["ignored.txt"])
        self.assertIn("GIT binary patch", result["candidate_patch"])
        self.assertIn("new file mode 100755", result["candidate_patch"])
        self.assertIn("new file mode 120000", result["candidate_patch"])
        self.assertIn("staged\n", result["staged_patch"])
        self.assertIn("deleted file mode", result["unstaged_patch"])
        self.assertIn("ignored.txt", result["candidate_patch"])

    def test_pagination_discovery(self):
        github = hs.GitHub()
        with patch.object(github, "get", side_effect=[([1], 'rel="next"'), ([2], "")]) as get:
            self.assertEqual(list(github.pages("/issues?state=open")), [1, 2])
            self.assertIn("page=2", get.call_args.args[0])

    def test_quota_headers_gate_requests_until_reset(self):
        github = hs.GitHub()
        with patch.object(hs.time, "time", return_value=100), patch.object(github.client, "open") as opener:
            github.observe_quota({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "500"})
            with self.assertRaises(rt.AttemptError) as result:
                github.get("/issues/2")
            self.assertEqual(result.exception.retry_at, 501)
            opener.assert_not_called()
        with patch.object(hs.time, "time", return_value=501):
            github.reserve(10)


class ProtocolTests(unittest.TestCase):
    def test_structured_subprocess_output_excludes_stderr(self):
        argv = [sys.executable, "-c", "import sys; print('payload'); print('warning', file=sys.stderr)"]
        runner = rt.Runner(ENV)
        self.assertEqual(runner.run(argv, "/", merge_stderr=False), (0, b"payload\n"))
        self.assertIn(b"warning\n", runner.run(argv, "/")[1])

    def functions(self, mode, budget=3):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name).resolve()
        seen = []
        server = rt.AppServer(rt.Runner(ENV), [sys.executable, __file__, "fake-agent", mode,
                              str(root / "rpc")], root, time.monotonic() + budget,
                              lambda: None, seen.append)
        self.addCleanup(server.close)
        return server, seen

    def test_malformed_unknown_user_input_and_file_requests(self):
        server, _ = self.functions("malformed")
        with self.assertRaisesRegex(rt.AttemptError, "Malformed"):
            server.open(None, lambda _: None)
        for mode, reason in (("unknown", "Unsupported"), ("user-input", "User input"),
                             ("file", "File change"), ("command", "Command approval")):
            with self.subTest(mode=mode):
                server, seen = self.functions(mode)
                server.open(None, lambda _: None)
                with self.assertRaisesRegex(rt.AttemptError, reason):
                    server.implement("fixture")
                self.assertEqual(len(seen), 1)

    def test_stalled_workload_and_exact_response_identity(self):
        server, _ = self.functions("stall", budget=15)
        server.open(None, lambda _: None)
        server.deadline = time.monotonic() + 0.5
        with self.assertRaisesRegex(rt.AttemptError, "deadline"):
            server.implement("fixture")
        for mode, reason in (("thread-lost", "closed unexpectedly"), ("wrong-turn", "Unexpected Codex")):
            server, _ = self.functions(mode)
            with self.assertRaisesRegex(rt.AttemptError, reason):
                server.open(None, lambda _: None)
                server.implement("fixture")

    def test_authentication_and_usage_limits(self):
        server, _ = self.functions("auth")
        with self.assertRaisesRegex(rt.AttemptError, "sign-in"):
            server.open(None, lambda _: None)
        server, _ = self.functions("limit")
        server.open(None, lambda _: None)
        with self.assertRaises(rt.AttemptError) as result:
            server.implement("fixture")
        self.assertEqual(result.exception.retry_at, 2100000000)

    def test_success_event_with_bad_process_status_fails(self):
        server, _ = self.functions("exit-fail")
        server.open(None, lambda _: None)
        server.implement("fixture")
        with self.assertRaisesRegex(rt.AttemptError, "exited unsuccessfully"):
            server.finish()

    def test_descriptor_and_environment_isolation(self):
        with tempfile.TemporaryFile() as inherited:
            os.set_inheritable(inherited.fileno(), True)
            host_env = {"GH_TOKEN": "fixture", "OPENAI_API_KEY": "fixture", "SSH_AUTH_SOCK": "/tmp/fixture"}
            code = ("import os,sys; assert not {'GH_TOKEN','OPENAI_API_KEY','SSH_AUTH_SOCK'} & os.environ.keys(); "
                    "assert not os.path.exists('/dev/fd/'+sys.argv[1])")
            with patch.dict(os.environ, host_env):
                status, _ = rt.Runner(ENV).run([sys.executable, "-c", code, str(inherited.fileno())], "/")
            self.assertEqual(status, 0)

    def test_process_group_cancellation_escalates(self):
        code = ("import signal,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                "print('ready',flush=True); time.sleep(30)")
        child = rt.Runner(ENV).start([sys.executable, "-c", code], "/", stdout=subprocess.PIPE)
        with child.stdout:
            self.assertEqual(child.stdout.readline(), b"ready\n")
            rt.terminate(child, grace=0.15)
        self.assertEqual(child.wait(), -signal.SIGKILL)

    @unittest.skipUnless(sys.platform == "linux", "pidfd and /proc require Linux")
    def test_detached_descendant_cancellation(self):
        code = ("import os,signal,time; os.setsid(); signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                "print(os.getpid(),flush=True); time.sleep(20)")
        parent_code = ("import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',sys.argv[1]]); "
                       "time.sleep(20)")
        process = rt.Runner(ENV).start([sys.executable, "-c", parent_code, code], "/",
                                       stdout=subprocess.PIPE)
        with process.stdout:
            pid = int(process.stdout.readline())

            def members():
                try:
                    alive = Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1][0] != "Z"
                except FileNotFoundError:
                    alive = False
                return (pid,) if alive else ()

            rt.terminate(process, members, grace=0.15)
            self.assertFalse(members())


def capability_boundary(unit_path):
    """Run as the coordinator inside a disposable Linux capability boundary."""
    numbers = {"CAP_CHOWN": 0, "CAP_DAC_OVERRIDE": 1, "CAP_KILL": 5, "CAP_SETGID": 6, "CAP_SETUID": 7}
    line = next(line for line in Path(unit_path).read_text().splitlines()
                if line.startswith("CapabilityBoundingSet="))
    expected = sum(1 << numbers[name] for name in line.split("=", 1)[1].split())
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    for key in ("CapEff", "CapBnd"):
        assert int(status[key].strip(), 16) == expected, status[key]
        print(f"{key}: {status[key].strip()}")
    assert status["NoNewPrivs"].strip() == "1"
    engineer = pwd.getpwnam("holy-engineer")
    assert os.geteuid() == 0 and engineer.pw_uid != os.geteuid() and engineer.pw_gid != os.getegid()
    os.umask(0o077)
    worker = rt.Runner(ENV, engineer.pw_uid, engineer.pw_gid)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary).resolve()
        root.chmod(0o755)
        original, scratch = root / "original", root / "qualification"
        original.mkdir()
        os.chown(original, engineer.pw_uid, engineer.pw_gid)
        scratch.mkdir()
        scratch.chmod(0o755)
        worker.run([sys.executable, "-c", "from pathlib import Path; Path('source').write_text('captured')"],
                   original)
        rt.git(worker, original, "init", "-q")
        rt.git(worker, original, "add", "source")
        rt.git(worker, original, "commit", "-qm", "Capability fixture")
        tree = rt.git_text(worker, original, "rev-parse", "HEAD^{tree}")
        host = object.__new__(hs.Host)
        host.account, host.scope, host.worker = engineer, None, worker
        host.home, host.storage = root / "engineer", lambda: None
        probe = """
import os
from pathlib import Path
import sys
uid, gid, result = map(int, sys.argv[1:])
assert (os.geteuid(), os.getegid()) == (uid, gid)
status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
assert all(int(status[key].strip(), 16) == 0 for key in ("CapEff", "CapPrm", "CapAmb"))
for path in (Path("source"), Path("new-source")):
    try:
        path.write_text("changed")
    except PermissionError:
        pass
    else:
        raise AssertionError(f"protected source is writable: {path}")
scratch = Path(os.environ["CARGO_TARGET_DIR"])
scratch.mkdir()
(scratch / "result").write_text("qualification output")
scratch.chmod(0)
print(f"uid={uid} gid={gid} CapEff={status['CapEff'].strip()} protected source unwritable")
sys.exit(result)
"""
        with patch.multiple(hs, MOUNT=root, QUALIFICATION=scratch):
            for result in (0, 13):
                try:
                    with host.qualification_workspace({"workspace": original}, {"source_tree": tree},
                                                      lambda: 10) as (source, runner, verify, _):
                        code, output = runner.run([sys.executable, "-c", probe, str(engineer.pw_uid),
                                                   str(engineer.pw_gid), str(result)], source, check=False)
                        assert code == result, output
                        print(output.decode().strip())
                        if code:
                            raise rt.AttemptError(f"qualification returned {code}", "failed")
                        verify()
                except rt.AttemptError as error:
                    assert result == 13 and str(error) == "qualification returned 13", error
                assert not any(scratch.iterdir())
                assert (original / "source").read_text() == "captured"
                print(f"PASS initialization and cleanup for qualification exit {result}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "fake-agent":
        fake_agent(*sys.argv[2:])
    elif len(sys.argv) > 1 and sys.argv[1] == "fake-qualifier":
        del sys.argv[1]
        fake_qualifier()
    elif len(sys.argv) > 1 and sys.argv[1] == "capability-boundary":
        capability_boundary(sys.argv[2])
    else:
        unittest.main()
