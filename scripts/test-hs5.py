#!/usr/bin/env python3
"""Disposable HS5 protocol, queue, recovery and source evidence regressions."""
import importlib.util
from contextlib import contextmanager
from copy import copy, deepcopy
import runpy
import shutil
from base64 import b64decode
import fcntl
import io
import json
import multiprocessing
import os
from pathlib import Path
import pwd
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs
import uuid
import zipfile

import hs5_runtime as rt


SCRIPT = Path(__file__).with_name("holy-hs5.py")
TEST_TARGET = dict(json.loads((SCRIPT.parent.parent / "inventory/target.example.json").read_bytes()),
                   base_branch="master", required_check="Rust (ubuntu-latest)", qualification="borrowser",
                   daybreak_blue=dict(issue=73, model="gpt-6-sol"))
TEST_REPO = TEST_TARGET["repository"]
SPEC = importlib.util.spec_from_file_location("hs5", SCRIPT)
hs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hs)
ENV = {"PATH": "/usr/bin:/bin", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "Fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
       "GIT_COMMITTER_NAME": "Fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid"}


def set_role_option(text, role, field, value):
    head, section = text.split(f"[{role}]\n", 1)
    options, instructions = section.split("instructions = ", 1)
    lines = options.splitlines(keepends=True)
    index, = (i for i, line in enumerate(lines) if line.startswith(f"{field} = "))
    lines[index] = f"{field} = {json.dumps(value)}\n"
    return head + f"[{role}]\n" + "".join(lines) + "instructions = " + instructions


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
    if options[:6] != ["sandbox", "--include-managed-config", "-P", "holy-checks", "--enable", "network_proxy"]:
        sys.exit("Missing qualification permissions")
    if any(key in os.environ for key in ("GH_TOKEN", "OPENAI_API_KEY", "SSH_AUTH_SOCK")):
        sys.exit("Unexpected credentials")
    if command == ["/usr/bin/readlink", "/proc/self/exe"]:
        print("/usr/bin/readlink")
        return
    if command[1:] == ["mutate"]:
        Path("candidate.txt").chmod(0o644)
        Path("candidate.txt").write_text("changed by qualification\n")
    if command[1:] == ["fail"]:
        sys.exit(5)
    if command[1:3] == ["test", "--lib"]:
        old, new = {"css": (23, 5), "layout": (35, 31), "browser": (42, 10)}[command[4]]
        count = old + (new if Path("candidate.txt").exists() else 0)
        print(f"running {count} tests")
        for i in range(count):
            print(f"test {command[4]}::case_{i} ... ok")
        print(f"test result: ok. {count} passed; 0 failed; 0 ignored; 0 measured; 1 filtered out")
        return
    if command[1:] == ["clippy", "--offline"] and Path("candidate.txt").read_text() == "implementation\n":
        print("fixture: /proc/self/exe unavailable")
        sys.exit(101)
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
        self.items[number] = {"number": number, "repository_url": f"https://api.github.com/repos/{TEST_REPO}",
                              "html_url": f"https://github.com/{TEST_REPO}/issues/{number}", "state": "open",
                              "title": f"Issue {number}", "body": "Requirements",
                              "labels": [{"name": hs.LABEL}] if label else []}
        return self.items[number]

    def issue(self, number, *, allow_pull=False):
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
            return (pr for pr in self.pulls if pr.get("state") != "closed")
        if path.startswith("/pulls?head="):
            branch = parse_qs(path.split("?")[1])["head"][0].split(":")[1]
            return (pr for pr in self.pulls if pr["head"]["ref"] == branch)
        if path == "/rules/branches/master":
            return iter([dict(type="required_status_checks", parameters=dict(
                required_status_checks=[dict(context="Rust (ubuntu-latest)", integration_id=15368)]))])
        if path.startswith("/pulls/") or path.endswith("/comments"):
            return iter(())
        _, _, number, operation, *_ = path.split("/")
        return iter((self.deps if operation == "dependencies" else self.timeline).get(int(number), []))

    def get(self, path):
        self.requests.append(path)
        if path in self.details:
            return self.details[path], ""
        if path == f"/commits/{TEST_TARGET['base_branch']}" and hasattr(self, "default_tip"):
            return self.default_tip(), ""
        if path.startswith("/issues?milestone="):
            number = int(parse_qs(path.split("?")[1])["milestone"][0])
            return [item for item in self.items.values() if (item.get("milestone") or {}).get("number") == number], ""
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
        self.github.default_tip = lambda: {"sha": self.base, "commit": {"tree": {"sha": self.tree}}}
        self.config = {"target": dict(TEST_TARGET), "poll_seconds": 300, "implementation_seconds": 10, "qualification_seconds": 15,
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

    def resource_identity(self):
        return dict(boot="fixture", pid=os.getpid() * 2 + self.slot, start="fixture", scope=f"fixture-{self.slot}")

    def process_start(self, pid):
        return "fixture" if pid in (os.getpid() * 2, os.getpid() * 2 + 1) else None

    def resource_sample(self):
        return dict(available=8 * 1024 * rt.MIB, total=8 * 1024 * rt.MIB, groups={},
                    sampled=time.monotonic(), pressure=0)

    def other_work(self):
        return False

    def baseline(self):
        return self.base, self.tree

    def probe_qualification(self, record, families, remaining, tick, *, capabilities=None, review_capabilities=()):
        tick()
        required = sorted(set(hs.readiness_capabilities(families, None, False)) | set(review_capabilities))
        now = time.time()
        rows = {name: dict(status="verified", observed_at=now,
                           checks=[dict(check=label, status="observed") for label in sorted(
                               hs.capability_check_names(name, families, None))]) for name in capabilities or required}
        checks = [c for row in rows.values() for c in row["checks"]]
        return dict(result="observed", families=families, checks=checks, observed_at=now,
                    cargo_lock_sha256=None, runtime_tmp=False, required=required if capabilities is None else [],
                    observations=rows)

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
    number, pr_number, candidate_path = 42, 75, "candidate.txt"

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
        self.enterContext(patch.dict(os.environ, INVENTORY=str(self.root / "inventory.yml")))
        (self.root / "target.json").write_text(json.dumps(TEST_TARGET))
        state = self.root / "state"
        state.mkdir(mode=0o700)
        (self.root / "anchor").mkdir(mode=0o700)
        qualification = self.root / "qualification"
        qualification.mkdir(mode=0o755)
        (qualification / "work").mkdir(mode=0o755)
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
                                         WORKFLOW=SCRIPT.parent.parent / "workflow",
                                         POLICY=policy, PYTHON=sys.executable, QUALIFICATION=qualification,
                                         AUTHORITY_UID=os.getuid()))
        self.host = FixtureHost(self.root)
        self.host.rust = self.root
        self.host.fail_health = False
        with self.host.ledger.transaction(write=True) as ledger:
            ledger["paused"] = False

    def planning(self, *answers):
        """Drive the real admission, export, checkpoint and evidence paths with fixed replies."""
        issue = self.host.github.add(self.number)
        issue["milestone"] = {"title": "URL", "html_url": "https://example.invalid/milestone/5"}
        approved = hs.approval(dict(issue=self.number, revision=hs.revision(issue), slug="url", prerequisites={},
                                    configuration=self.host.workflow_config()["revision"],
                                    workflow="intake-plan", automatic_reload_disabled=True))
        with self.host.ledger.transaction(write=True) as state:
            state["approvals"][str(self.number)] = approved
        self.script_replies(*answers)
        return approved

    def script_replies(self, *answers):
        self.calls = []
        replies = iter(answers)
        completed = {}

        def app(workspace, deadline, tick, intervene, *, role, development):
            if development:
                self.assertEqual(role, "implementation")
                self.assertTrue((workspace / ".git").is_file())
            else:
                self.assertFalse((workspace / ".git").exists())
                if (workspace / "candidate").is_dir():
                    self.assertTrue((workspace / "candidate" / self.candidate_path).is_file())
                    self.assertTrue(list((workspace / "evidence").glob("candidate-*.patch")))
                    self.assertTrue(list((workspace / "evidence").glob("qualification-*.log")))
                else:
                    self.assertEqual((workspace / "base.txt").read_text(), "base\n")
            saved = self.current() if completed and not hasattr(self, "native") else {}
            entry = (saved.get("inference") or [{}])[-1]
            replay = (saved.get("progress", {}).get("pending") and entry.get("outcome") == "completed"
                      and entry.get("turn") in completed)
            reply = self.fail if replay else next(replies)
            if isinstance(reply, BaseException):
                raise reply
            server = Mock(turn=str(uuid.uuid4()), outcome=None, tick=tick, deadline=deadline)
            server.error.side_effect = lambda error: rt.AppServer.error(server, error)
            server.reset = 0
            def open_thread(previous, save, **options):
                server.thread = previous or str(uuid.uuid4())
                save(server.thread)
                if options.get("pending"):
                    return completed[entry["turn"]] if replay else self.native
            server.open.side_effect = open_thread
            def complete(prompt, *, skills, schema):
                server.on_started(server.turn)
                answer = reply(workspace) if callable(reply) else reply
                if "amend_plan" in schema["properties"]:
                    answer = {"amend_plan": False} | answer
                if "baseline" in schema["properties"]:
                    answer = {"baseline": []} | answer
                if "evidence_requests" in schema["properties"]:
                    answer = {"evidence_requests": []} | answer
                if "required_prerequisites" in schema["properties"]:
                    answer = {"required_prerequisites": []} | answer
                if "retired_capabilities" in schema["properties"]:
                    answer = {"retired_capabilities": []} | answer
                if "reviewed_tree" in schema["properties"]:
                    progress = self.current()["progress"]
                    candidate = progress["candidate"]
                    self.assertIn(candidate["source_tree"], prompt)
                    answer = {"reviewed_tree": candidate["source_tree"]} | answer
                    if "hosted_sha256" in schema["properties"]:
                        self.assertIn(progress["hosted_sha256"], prompt)
                        answer = {"hosted_sha256": progress["hosted_sha256"]} | answer
                response = json.dumps(answer)
                completed[server.turn] = dict(id=server.turn, status="completed", prompt=prompt,
                                              items=[dict(type="agentMessage", phase="final_answer", text=response)])
                return response

            server.implement.side_effect = complete
            self.calls.append(server)
            return server
        self.enterContext(patch.object(self.host, "app", side_effect=app))

    @staticmethod
    def review(verdict="APPROVE", **fields):
        return dict(verdict=verdict, assessment="reviewed base.txt", A=[], B=[], C=[],
                    next_prompt="next stage", owner_action="") | fields

    def fail_native(self, code):
        def fail(_):
            server = self.calls[-1]
            server.outcome = "failed"
            error = dict(codexErrorInfo=code, message="retained native error")
            self.native = dict(id=server.turn, status="failed", error=error,
                               prompt=server.implement.call_args.args[0])
            raise server.error(error)
        return fail

    def after_backoff(self):
        wake = self.current()["retry_at"]
        self.assertGreater(wake, time.time())
        count = len(self.calls)
        self.host.poll()
        self.assertEqual(len(self.calls), count)
        with patch.object(time, "time", return_value=wake + 1):
            self.host.poll()

    def test_temporary_github_read_resumes_after_completed_intake_turn(self):
        self.planning(dict(artifact="intake", owner_action=""), self.review(),
                      dict(artifact="plan", owner_action=""), self.review())
        reader = hs.GitHub(TEST_TARGET)
        reader.client.open = Mock(side_effect=TimeoutError("fixture read outage"))
        authorize = self.host.authorized_issue
        other = copy(self)
        other.number, other.host = self.number + 1, copy(self.host)
        other.planning(dict(artifact="other intake", owner_action=""), self.review(),
                       dict(artifact="other plan", owner_action=""), self.review())
        first_app, other_app = self.host.app, other.host.app

        def verify(grant):
            if grant["issue"] == self.number and len(self.calls) == 1 and not reader.client.open.called:
                reader.get("/issues/42")
            return authorize(grant)

        with (patch.object(self.host, "authorized_issue", side_effect=verify),
              patch.object(self.host, "app", side_effect=lambda *a, **kw: (
                  first_app if self.current()["status"] == "running" else other_app)(*a, **kw))):
            self.host.poll()
        parked = self.current()
        self.assertEqual(other.current()["status"], "plan-approved")
        self.assertEqual(parked["status"], "answered", parked["reason"])
        self.assertFalse(parked["progress"]["pending"])
        self.assertEqual(len(parked["progress"]["turns"]), 1)
        self.after_backoff()
        finished = self.current()
        self.assertEqual(finished["status"], "plan-approved", finished.get("reason"))
        self.assertEqual((finished["id"], finished["thread"]), (parked["id"], parked["thread"]))
        self.assertEqual(len(finished["inference"]), 4)
        self.assertEqual(finished["progress"]["corrections"], parked["progress"]["corrections"])

    def interrupt_verdict_gate(self, ordinal):
        reader = hs.GitHub(TEST_TARGET)
        reader.client.open = Mock(side_effect=TimeoutError("fixture final authority outage"))
        authorize = self.host.authorized_issue

        def verify(grant):
            if len(self.calls) == ordinal and not reader.client.open.called:
                reader.get(f"/issues/{self.number}")
            return authorize(grant)

        with patch.object(self.host, "authorized_issue", side_effect=verify):
            self.host.poll()
        reader.client.open.assert_called_once()
        record = self.current()
        self.assertIn(record["status"], ("answered", hs.publication.CI), record.get("reason"))
        self.assertTrue(record["progress"]["pending"])
        self.assertFalse(record["progress"].get("finished"))
        self.assertEqual(len(record["progress"]["turns"]), ordinal - 1)
        self.assertEqual(record["inference"][-1]["outcome"], "completed")
        self.assertEqual(record["checkpoint_recovery"]["turn"], record["inference"][-1]["turn"])
        return record

    def test_completed_plan_gate_survives_restart_without_a_second_submission(self):
        self.delegated(self.proposal(), self.review())
        before = self.interrupt_verdict_gate(4)
        self.host.recover()
        with patch.object(self.host, "start_planned"):
            self.after_backoff()
        after = self.current()
        self.assertEqual((after["status"], after["id"]), ("plan-approved", before["id"]))
        self.assertEqual((len(after["inference"]), len(after["progress"]["turns"])), (4, 4))
        self.assertEqual(after["progress"]["turns"][-1]["sha256"], before["inference"][-1]["response"])
        self.assertEqual(after["progress"]["corrections"], before["progress"]["corrections"])
        self.assertEqual(after["qualification_left"], before["qualification_left"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)
        self.assertEqual(self.calls[-1].open.call_args.args[0], before["reviewer_thread"])

    def test_completed_plan_gate_revoked_while_waiting_does_not_apply_verdict(self):
        self.delegated(self.proposal(), self.review())
        before = self.interrupt_verdict_gate(4)
        hs.update_controls(self.host, SimpleNamespace(action="withdraw", issue=self.number))
        self.after_backoff()
        self.assertEqual(self.current(), before)
        self.assertNotIn("approved_plan", self.current()["progress"])
        self.assertEqual(len(self.calls), 4)

    def test_completed_plan_gate_exhaustion_preserves_response_and_correction_budget(self):
        self.delegated(self.proposal(), self.review())
        before = self.interrupt_verdict_gate(4)
        authorize = self.host.authorized_issue

        def verify(grant):
            if len(self.calls) > 4:
                raise rt.AttemptError("Second authority outage", "awaiting", True, time.time()+60,
                                      classification="temporary_read")
            return authorize(grant)

        with patch.object(self.host, "authorized_issue", side_effect=verify):
            self.after_backoff()
        stopped = self.current()
        self.assertEqual((stopped["status"], stopped["blocker_class"]), ("blocked", "recovery_exhausted"))
        self.assertEqual(stopped["checkpoint_recovery_counts"], before["checkpoint_recovery_counts"])
        self.assertTrue(stopped["progress"]["pending"])
        self.assertNotIn("approved_plan", stopped["progress"])
        self.assertEqual(stopped["progress"]["corrections"], before["progress"]["corrections"])
        self.assertEqual(stopped["qualification_left"], before["qualification_left"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)
        hs.update_controls(self.host, SimpleNamespace(action="retry", issue=self.number))
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        self.assertEqual((self.current()["id"], self.current()["status"]), (stopped["id"], "plan-approved"))
        self.assertEqual(self.current()["checkpoint_recovery_counts"], stopped["checkpoint_recovery_counts"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)

    def test_completed_plan_gate_rechecks_grant_inside_approval_commit(self):
        self.delegated(self.proposal(), self.review())
        before = self.interrupt_verdict_gate(4)
        authorize, transaction = self.host.authorized, self.host.ledger.transaction
        withdraw = False

        def verify(*args, **kwargs):
            nonlocal withdraw
            result = authorize(*args, **kwargs)
            if self.current()["inference"][-1].get("reconciled"):
                withdraw = True
            return result

        @contextmanager
        def interleave(write=False, **kwargs):
            nonlocal withdraw
            if write and withdraw:
                withdraw = False
                with transaction(write=True) as state:
                    del state["approvals"][str(self.number)]
            with transaction(write=write, **kwargs) as state:
                yield state

        with (patch.object(self.host, "authorized", side_effect=verify),
              patch.object(self.host.ledger, "transaction", side_effect=interleave)):
            self.after_backoff()
        stopped = self.current()
        self.assertNotIn(str(self.number), self.host.state()["approvals"])
        self.assertEqual((stopped["status"], stopped["id"]), ("awaiting", before["id"]))
        self.assertTrue(stopped["progress"]["pending"])
        self.assertNotIn("approved_plan", stopped["progress"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)

    def test_completed_plan_gate_rejects_modified_response_before_acceptance(self):
        self.delegated(self.proposal(), self.review())
        before = self.interrupt_verdict_gate(4)
        (self.host.evidence_dir(before) / "workflow-4.json").write_text(json.dumps(self.review("REVISE")))
        self.after_backoff()
        stopped = self.current()
        self.assertEqual((stopped["status"], stopped["blocker_class"]), ("blocked", "integrity"))
        self.assertNotIn("approved_plan", stopped["progress"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)

    def test_completed_plan_gate_keeps_incompatible_runner_receipt_for_inspection(self):
        self.delegated(self.proposal(), self.review())
        before = self.interrupt_verdict_gate(4)
        self.assertTrue(before["inference"][-1]["evidence_input"]["receipts"])
        with patch.object(self.host, "capability_environment", return_value="b"*64):
            self.after_backoff()
            row = self.inspect_issue()["attempts"][-1]
        stopped = self.current()
        self.assertEqual((stopped["status"], stopped["blocker_class"]), ("blocked", "incompatible_evidence"))
        self.assertEqual(stopped["inference"], before["inference"])
        self.assertNotIn("approved_plan", stopped["progress"])
        self.assertIn("holy health", row["next_action"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)

    def test_completed_plan_gate_rejects_conflicting_native_final(self):
        self.delegated(self.proposal(), self.review(), self.fail)
        before = self.interrupt_verdict_gate(4)
        entry = before["inference"][-1]
        self.native = dict(id=entry["turn"], status="completed", items=[
            dict(type="agentMessage", phase="final_answer", text=json.dumps(self.review("REVISE")))])
        self.after_backoff()
        stopped = self.current()
        self.assertEqual((stopped["status"], stopped["blocker_class"]), ("blocked", "integrity"))
        self.assertEqual(rt.sha((self.host.evidence_dir(stopped) / "workflow-4.json").read_bytes()), entry["response"])
        self.assertNotIn("approved_plan", stopped["progress"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)

    def test_completed_legacy_response_digest_precedes_file_write(self):
        self.delegated(self.proposal(), self.review())
        before = self.interrupt_verdict_gate(4)
        path = self.host.evidence_dir(before) / "workflow-4.json"
        original = path.read_bytes()
        with self.host.ledger.transaction(write=True) as state:
            record = state["attempts"][str(self.number)][-1]
            record["inference"][-1].pop("response_saved")
        path.unlink()  # Legacy digest-first interruption before the response file was written.
        with patch.object(self.host, "start_planned"):
            self.after_backoff()
        self.assertEqual(self.current()["status"], "plan-approved", self.current().get("reason"))
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)

    def test_completed_plan_gate_keeps_source_after_input_expires(self):
        self.delegated(self.proposal(), self.review(), self.review())
        before = self.interrupt_verdict_gate(4)
        with patch.object(time, "time", return_value=before["retry_at"] + 1801):
            self.host.poll()
            queued = self.current()
            self.assertEqual(queued["status"], "answered", queued.get("reason"))
            self.assertIn("pending_evidence", queued["progress"])
            self.assertNotIn("approved_plan", queued["progress"])
            self.assertEqual(queued["inference"][-1]["response"], before["inference"][-1]["response"])
            self.assertEqual(queued["inference"][-1]["turn"], before["inference"][-1]["turn"])
            self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)
            with patch.object(self.host, "start_planned"):
                self.host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            self.assertEqual(fresh["progress"]["turns"][:-1], queued["progress"]["turns"])
            self.assertEqual(len(fresh["inference"]), 5)
            hs.workflow.verify_decisions(fresh, self.host.record_answers(fresh))

    def test_native_response_artifact_precedes_ledger_completion(self):
        self.delegated(self.proposal(), self.review(), self.fail)
        update = self.host.ledger.update

        def stop(record, **changes):
            entry = (changes.get("inference") or [{}])[-1]
            if entry.get("response_saved") and entry["number"] == 4:
                path = self.host.evidence_dir(record) / "workflow-4.json"
                self.assertEqual(rt.sha(path.read_bytes()), entry["response"])
                self.native = dict(id=entry["turn"], status="completed",
                                   items=[dict(type="agentMessage", phase="final_answer", text=path.read_text())])
                raise KeyboardInterrupt
            return update(record, **changes)

        with patch.object(self.host.ledger, "update", side_effect=stop), self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.assertEqual(self.current()["inference"][-1]["outcome"], "submitted")
        self.host.recover()
        with patch.object(self.host, "start_planned"):
            self.after_backoff()
        self.assertEqual(self.current()["status"], "plan-approved", self.current().get("reason"))
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 4)

    def test_completed_draft_gate_rechecks_authority_before_writing_packet(self):
        grant = self.continuation(self.write_candidate, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        self.authorize(grant)
        before = self.interrupt_verdict_gate(8)
        packet = self.host.evidence_dir(before) / "review.json"
        self.assertFalse(packet.exists())
        self.after_backoff()
        after = self.current()
        self.assertEqual((after["status"], after["id"]), (hs.workflow.DRAFT, before["id"]))
        self.assertEqual(after["qualification"], before["qualification"])
        self.assertEqual(after["qualification_left"], before["qualification_left"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 8)
        self.assertTrue(packet.exists())

    def test_completed_premerge_gate_keeps_draft_until_reconciliation(self):
        self.publication(self.review("MERGE-READY"))
        self.host.poll()
        self.hosted()
        before = self.interrupt_verdict_gate(9)
        self.assertEqual(before["status"], hs.publication.CI)
        self.assertTrue(self.pr["draft"])
        self.assertNotIn("/graphql", self.writes)
        self.after_backoff()
        after = self.current()
        self.assertEqual((after["status"], after["id"]), (hs.workflow.READY, before["id"]))
        self.assertEqual(after["progress"]["hosted_sha256"], before["progress"]["hosted_sha256"])
        self.assertEqual(after["progress"]["corrections"], before["progress"]["corrections"])
        self.assertEqual(sum(call.implement.call_count for call in self.calls), 9)
        self.assertEqual([self.writes.count(path) for path in ("/pulls", "/git/commits", "/graphql")], [1, 1, 1])

    def test_native_transient_reviewer_retries_once(self):
        self.planning(dict(artifact="intake", owner_action=""), self.fail_native("serverOverloaded"),
                      self.review(), dict(artifact="plan", owner_action=""), self.review())
        self.host.poll()
        before = self.current()
        failure = before["inference"][-1]
        self.assertEqual((failure["turn"], failure["classification"], failure["outcome"]),
                         (self.native["id"], "transient", "failed"))
        self.after_backoff()
        after = self.current()
        self.assertEqual(after["status"], "plan-approved", after.get("reason"))
        self.assertEqual(after["id"], before["id"])
        self.assertEqual(after["reviewer_thread"], before["reviewer_thread"])
        self.assertEqual(after["inference"][2]["previous"], failure["turn"])
        self.assertEqual(after["inference"][2]["retry"], 1)
        self.assertEqual(before["progress"]["corrections"], after["progress"]["corrections"])
        self.assertLess(after["implementation_left"], before["implementation_left"])
        self.assertEqual(len(after["progress"]["turns"]), 4)

    def test_completed_checkpoint_restart_without_progress_exhausts_recovery(self):
        self.planning(dict(artifact="intake", owner_action=""), KeyboardInterrupt(), KeyboardInterrupt(), KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.host.recover()
        parked = self.current()
        self.assertEqual(parked["status"], "answered", parked["reason"])
        with patch.object(time, "time", return_value=parked["retry_at"] + 1):
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
            self.host.recover()
        stopped = self.current()
        self.assertEqual(stopped["id"], parked["id"])
        self.assertEqual(stopped["status"], "blocked")
        self.assertEqual(stopped["blocker_class"], "recovery_exhausted")
        self.assertEqual(stopped["inference"], parked["inference"])
        self.assertEqual(stopped["progress"]["corrections"], parked["progress"]["corrections"])
        diagnostic = self.inspect_issue()["attempts"][-1]
        self.assertEqual(diagnostic["recovery"], "eligible")
        self.assertEqual(diagnostic["checkpoint_recovery"]["attempts"], 1)
        self.assertIn("holy retry", diagnostic["next_action"])
        hs.update_controls(self.host, SimpleNamespace(action="retry", issue=self.number))
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.host.recover()
        after = self.current()
        self.assertEqual(after["id"], stopped["id"])
        self.assertEqual(after["checkpoint_recovery_counts"], stopped["checkpoint_recovery_counts"])
        self.assertEqual(after["inference"], stopped["inference"])
        with self.assertRaisesRegex(rt.AttemptError, "explicit retry allowance"):
            hs.update_controls(self.host, SimpleNamespace(action="retry", issue=self.number))
        self.assertNotIn("holy retry", self.inspect_issue()["attempts"][-1]["next_action"])

    def test_github_unavailable_mutation_is_not_a_retryable_read(self):
        api = hs.GitHub(TEST_TARGET, token="fixture")
        api.client.open = Mock(side_effect=TimeoutError("fixture lost reply"))
        with self.assertRaises(rt.AttemptError) as error:
            api.request("POST", "/pulls", {})
        self.assertNotEqual(error.exception.classification, "temporary_read")

    def test_issue_notice_is_private_bounded_and_at_most_once_after_lost_reply(self):
        private = "private runner details"
        self.delegated(self.proposal(), self.review("BLOCKED", B=[private]))
        self.host.poll()
        record = self.current()
        self.host.github.token = "fixture"
        comments = [{"body": "unrelated"}] * 101
        lost = rt.AttemptError("Uncertain comment submission", "awaiting", True, time.time() + 60)
        with (patch.object(self.host.github, "pages", return_value=comments),
              patch.object(self.host.github, "request", create=True, side_effect=lost) as post):
            self.host.issue_notice(record)
            post.assert_not_called()
            comments.clear()
            self.host.issue_notice(record)
            self.host.issue_notice(self.current())
            post.assert_called_once()
            self.assertNotIn(private, post.call_args.args[2]["body"])
        self.assertTrue(hs.GitHub.consequential_mutation("POST", "/issues/42/comments"))

    def test_recovery_read_outage_during_readmission_spends_no_waiting_time(self):
        self.planning(dict(artifact="intake", owner_action=""), KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.host.recover()
        parked = self.current()
        denied = rt.AttemptError("Read unavailable", "awaiting", True, parked["retry_at"] + 600,
                                 classification="temporary_read")
        with (patch.object(time, "time", return_value=parked["retry_at"] + 1),
              patch.object(self.host, "authorized", side_effect=denied)):
            self.host.poll()
        stopped = self.current()
        self.assertEqual(stopped["blocker_class"], "recovery_exhausted")
        self.assertEqual(stopped["implementation_left"], parked["implementation_left"])
        self.assertEqual(stopped["qualification_left"], parked["qualification_left"])
        self.assertEqual(stopped["inference"], parked["inference"])

    def test_reserved_prerequisite_read_and_delivery_share_one_recovery(self):
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[{"kind": "prerequisite", "issue": 41}])
        self.delegated(self.proposal(), request, self.review())
        self.evidence_dependency()
        outage = rt.AttemptError("Fixture GitHub GET unavailable", "awaiting", True, time.time() + 60,
                                 classification="temporary_read")
        with patch.object(self.host, "discover_prerequisite", side_effect=outage):
            self.host.poll()
        waiting = self.current()
        self.assertEqual(waiting["status"], "answered", waiting.get("reason"))
        index = waiting["progress"]["pending_evidence"]
        self.assertEqual(waiting["progress"]["evidence_jobs"][index]["attempts"], 0)
        authorize = self.host.authorized_issue

        def verify(grant):
            current = self.current()
            if (current["status"] == "running" and current["progress"].get("evidence_delivery")
                    and current["progress"]["evidence_jobs"][index]["state"] == "ready"):
                raise outage
            return authorize(grant)

        with patch.object(self.host, "authorized_issue", side_effect=verify):
            self.after_backoff()
        stopped = self.current()
        self.assertEqual((stopped["status"], stopped["blocker_class"]), ("blocked", "recovery_exhausted"))
        self.assertEqual(stopped["checkpoint_recovery"]["subject"], waiting["checkpoint_recovery"]["subject"])
        self.assertEqual(stopped["checkpoint_recovery"]["attempts"], 1)
        self.assertGreaterEqual(waiting["implementation_left"], stopped["implementation_left"])
        self.assertEqual(stopped["inference"], waiting["inference"])
        self.assertEqual(stopped["progress"]["corrections"], waiting["progress"]["corrections"])
        self.assertEqual(stopped["progress"]["evidence_jobs"][index]["attempts"], 1)
        self.host.recover()
        self.host.poll()
        self.assertEqual(self.current(), stopped)
        row = self.inspect_issue()["attempts"][-1]
        self.assertIn("holy retry", row["next_action"])
        hs.update_controls(self.host, SimpleNamespace(action="retry", issue=self.number))
        with (patch.object(self.host, "discover_prerequisite", side_effect=AssertionError("Repeated collection")),
              patch.object(self.host, "start_planned")):
            self.host.poll()
        resumed = self.current()
        self.assertEqual((resumed["status"], resumed["id"]), ("plan-approved", stopped["id"]))
        self.assertEqual(resumed["checkpoint_recovery_counts"], stopped["checkpoint_recovery_counts"])

    def test_amendment_evidence_recovery_preserves_candidate_and_resource_budgets(self):
        requirement = self.review("REQUEST_EVIDENCE", evidence_requests=[
            {"kind": "qualification", "capabilities": ["ipv4_loopback"]}])
        amendment = self.proposal(paths=[self.candidate_path, "also.txt"])
        self.delegated(self.proposal(), requirement, self.review(), self.write_candidate,
                       self.review("REVISE", A=["Extend the scope"], amend_plan=True), amendment, self.review(),
                       amendments=True)
        authorize = self.host.authorized_issue

        def verify(grant):
            history = self.host.state()["attempts"].get(str(self.number), [])
            p = history[-1]["progress"] if history else {}
            if "amendment" in p and "pending_evidence" in p:
                raise rt.AttemptError("Transient amendment evidence read", "awaiting", True, time.time()+60,
                                      classification="temporary_read")
            return authorize(grant)

        with patch.object(self.host, "authorized_issue", side_effect=verify):
            self.host.poll()
        parked = self.current()
        p = parked["progress"]
        index = p["pending_evidence"]
        self.assertEqual(parked["status"], "answered", parked.get("reason"))
        self.assertEqual(p["evidence_jobs"][index]["attempts"], 0)
        self.assertNotEqual(p["candidate"]["source_tree"], parked["base_tree"])
        self.assertTrue(self.host.completed_read_checkpoint(parked))
        damaged = deepcopy(parked)
        damaged["inference"][-1]["manifest"] = "0"*64
        self.assertFalse(self.host.completed_read_checkpoint(damaged))
        for field in ("publication", "writer_output"):
            self.assertFalse(self.host.completed_read_checkpoint(parked | {field: {}}))
        with hs.qualification_lock(lambda: None):
            self.after_backoff()
        denied = self.current()
        self.assertEqual(denied["status"], "answered", denied.get("reason"))
        self.assertEqual(denied["progress"]["evidence_jobs"][index]["attempts"], 0)
        self.assertEqual(denied["checkpoint_recovery_counts"], parked["checkpoint_recovery_counts"])
        wake = hs.resource_wait_view(self.host.state(), str(self.number))["next_at"]
        with patch.object(time, "time", return_value=wake + 1), patch.object(self.host, "start_planned"):
            self.host.poll()
        after = self.current()
        self.assertEqual((after["status"], after["id"]), ("plan-approved", parked["id"]))
        self.assertEqual(after["progress"]["candidate"], p["candidate"])
        self.assertEqual(after["progress"]["corrections"], p["corrections"])
        self.assertEqual(after["qualification_left"], parked["qualification_left"])
        self.assertEqual(after["progress"]["evidence_jobs"][index]["attempts"], 1)
        self.assertEqual(len(after["inference"]), len(parked["inference"]) + 1)

    def test_amendment_on_new_tree_can_use_remaining_supplemental_round(self):
        selectors = [{"kind": "qualification", "capabilities": ["command_resolution"]}]
        request = self.review("REQUEST_EVIDENCE", evidence_requests=selectors)
        amendment = self.proposal(paths=[self.candidate_path, "also.txt"])
        self.delegated(self.proposal(), request, self.review(), self.write_candidate,
                       self.review("REVISE", A=["Extend the scope"], amend_plan=True), amendment, request,
                       self.review(), amendments=True)
        self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        p = record["progress"]
        requests = [j for j in p["evidence_jobs"] if j["origin"] == "request"]
        self.assertNotEqual(record["base_tree"], p["candidate"]["source_tree"])
        self.assertEqual([j["binding"]["tree"] for j in requests], [record["base_tree"], p["candidate"]["source_tree"]])
        self.assertEqual(requests[0]["progress_key"], requests[1]["progress_key"])
        self.assertEqual(p["corrections"]["plan"], 1)
        with self.assertRaisesRegex(rt.AttemptError, "Supplemental evidence rounds exhausted"):
            self.host.evidence_job(record, selectors, ["python3"], "request")

    def test_evidence_quota_wait_and_stale_admission_cannot_consume_or_rearm_outage(self):
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[{"kind": "prerequisite", "issue": 41}])
        self.delegated(self.proposal(), request)
        self.evidence_dependency()
        reset = time.time() + 600
        quota = rt.AttemptError("Quota reset pending", "awaiting", True, reset, classification="github_quota")
        with patch.object(self.host, "discover_prerequisite", side_effect=quota), self.assertRaises(rt.AttemptError):
            self.host.poll()
        waiting = self.current()
        self.assertEqual(waiting["retry_at"], reset)
        self.assertEqual(waiting["checkpoint_recovery"]["attempts"], 0)
        failure = rt.AttemptError("Unable to read issue", "awaiting", True, reset + 600, classification="temporary_read")
        with (patch.object(self.host, "authorized", side_effect=failure),
              patch.object(time, "time", return_value=reset + 1)):
            self.host.poll()
        deferred = self.current()
        self.assertEqual(deferred["checkpoint_recovery"]["attempts"], 1)
        self.assertEqual(deferred["implementation_left"], waiting["implementation_left"])
        self.assertTrue(self.host.record_error(waiting, failure))
        self.assertEqual(self.current(), deferred)
        with (patch.object(self.host, "authorized", side_effect=failure),
              patch.object(time, "time", return_value=deferred["retry_at"] + 1)):
            self.host.poll()
        self.assertEqual(self.current()["status"], "blocked")
        self.assertEqual(self.current()["implementation_left"], waiting["implementation_left"])

    def test_delivery_input_assembled_before_outage_recovers_from_saved_receipt(self):
        self.delegated(self.proposal(), self.review())
        app = self.host.app

        def preflight(*args, **kw):
            if len(self.calls) == 3:
                raise rt.AttemptError("Temporary read before submission", "awaiting", True, time.time() + 60,
                                      classification="temporary_read")
            return app(*args, **kw)

        with patch.object(self.host, "app", side_effect=preflight):
            self.host.poll()
        parked = self.current()
        self.assertEqual(parked["status"], "answered", parked.get("reason"))
        self.assertNotIn("evidence_input", parked["progress"])
        self.assertFalse(parked["progress"]["pending"])
        self.assertEqual(self.inspect_issue()["attempts"][-1]["recovery_operation"], "deliver_evidence")
        historical = deepcopy(parked)
        p = historical["progress"]
        p["evidence_delivery"] = True
        self.assertEqual(hs.checkpoint_subject(historical), hs.checkpoint_subject(parked))
        p["evidence_jobs"].append(deepcopy(p["evidence_jobs"][-1]))
        self.assertFalse(self.host.completed_read_checkpoint(historical))
        with (patch.object(self.host, "probe_qualification", side_effect=AssertionError("Repeated probe")),
              patch.object(self.host, "start_planned")):
            self.after_backoff()
        self.assertEqual(self.current()["status"], "plan-approved", self.current().get("reason"))
        self.assertEqual(len(self.calls), 4)

    def test_equivalent_turn_in_same_scope_keeps_completed_checkpoint_limit(self):
        artifact = dict(artifact="intake", owner_action="")
        self.planning(artifact, KeyboardInterrupt(), self.review("REVISE", A=["Correct the intake"]),
                      artifact, KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.host.recover()
        parked = self.current()
        with patch.object(time, "time", return_value=parked["retry_at"] + 1):
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
            self.host.recover()
        stopped = self.current()
        self.assertNotEqual(parked["progress"]["turns"][-1]["turn"], stopped["progress"]["turns"][-1]["turn"])
        self.assertEqual(stopped["checkpoint_recovery"]["subject"], parked["checkpoint_recovery"]["subject"])
        self.assertEqual(stopped["blocker_class"], "recovery_exhausted")
        self.assertEqual(stopped["progress"]["corrections"]["intake"], 1)

    def test_independent_workers_reserve_only_the_original_completed_checkpoint(self):
        self.planning(dict(artifact="intake", owner_action=""), KeyboardInterrupt(), self.review(),
                      dict(artifact="plan", owner_action=""), self.review())
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        observed = self.current()
        ctx = multiprocessing.get_context("fork")
        rendezvous = ctx.Barrier(2)

        def recover(slot):
            worker = copy(self.host)
            worker.slot = slot
            rendezvous.wait(10)
            worker.recover()

        workers = [ctx.Process(target=recover, args=(slot,)) for slot in (0, 1)]
        for worker in workers:
            worker.start()
        try:
            for worker in workers:
                worker.join(10)
                self.assertEqual(worker.exitcode, 0)
        finally:
            for worker in workers:
                if worker.is_alive():
                    worker.kill()
                    worker.join()
        reserved = self.current()
        self.assertEqual(reserved["status"], "answered")
        self.assertEqual(reserved["id"], observed["id"])
        self.assertEqual(reserved["checkpoint_recovery"]["attempts"], 1)
        self.assertEqual(reserved["inference"], observed["inference"])
        # A stale observer from even the owning worker cannot replace its own handoff.
        self.host.record_error(observed, rt.AttemptError("Stopped", "interrupted"), recovering=True)
        self.assertEqual(self.current(), reserved)
        self.after_backoff()
        self.assertEqual(self.current()["status"], "plan-approved")
        self.assertEqual(len(self.calls), 4)

    def test_native_allowance_wait_before_first_submission(self):
        def wait(previous, save, **options):
            raise rt.AppServer.error(SimpleNamespace(reset=2100000000, role=options["role"]),
                                     dict(codexErrorInfo="usageLimitExceeded"))
        self.planning(self.fail, dict(artifact="intake", owner_action=""), self.review(),
                      dict(artifact="plan", owner_action=""), self.review())
        factory = self.host.app.side_effect
        def preflight(*args, **kwargs):
            server = factory(*args, **kwargs)
            server.open.side_effect = wait
            return server
        self.host.app.side_effect = preflight
        self.host.poll()
        self.host.app.side_effect = factory
        first = self.current()
        self.assertEqual(first["retry_at"], 2100000000)
        self.assertFalse(first["progress"]["pending"])
        self.assertFalse(first["inference"])
        self.calls[0].implement.assert_not_called()
        self.after_backoff()
        after = self.current()
        self.assertEqual(after["status"], "plan-approved", after.get("reason"))
        self.assertEqual(first["id"], after["id"])
        self.assertEqual(after["inference"][0]["retry"], 0)

    def test_native_allowance_wait_and_retry_exhaustion(self):
        self.planning(dict(artifact="intake", owner_action=""), self.fail_native("usageLimitExceeded"),
                      self.fail_native("serverOverloaded"), self.fail)
        self.host.poll()
        self.assertGreaterEqual(self.current()["retry_at"], int(time.time()) + 290)
        self.assertFalse(self.host.state()["hold"])
        self.after_backoff()
        self.after_backoff()
        self.assertEqual(self.current()["status"], "blocked")
        self.assertEqual(len(self.current()["inference"]), 3)
        self.calls[-1].implement.assert_not_called()
        self.assertFalse(any(self.current()["progress"]["corrections"].values()))

    def test_native_completed_reviewer_checkpoint(self):
        def stop(_):
            self.calls[-1].finish.side_effect = KeyboardInterrupt
            return self.review()
        self.planning(dict(artifact="intake", owner_action=""), stop, self.fail,
                      dict(artifact="plan", owner_action=""), self.review())
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        saved = self.current()
        path = self.host.evidence_dir(saved) / "workflow-2.json"
        stamp = path.stat().st_mtime_ns
        self.native = dict(id=self.calls[-1].turn, status="completed", items=[
            dict(type="agentMessage", phase="commentary", text="working"),
            dict(type="agentMessage", phase="final_answer", text=path.read_text())])
        self.host.recover()
        self.after_backoff()
        final = self.current()
        self.calls[2].implement.assert_not_called()
        self.assertEqual(final["status"], "plan-approved", final.get("reason"))
        self.assertEqual(final["progress"]["turns"][1]["turn"], self.native["id"])
        self.assertEqual(len(final["inference"]), 4)
        self.assertEqual(path.stat().st_mtime_ns, stamp)

    def test_native_malformed_recovered_answer_stays_pending(self):
        def crash(_):
            raise KeyboardInterrupt
        self.planning(crash, self.fail)
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.native = dict(id=self.calls[-1].turn, status="completed",
                           items=[dict(type="agentMessage", phase="final_answer", text="{")])
        self.host.recover()
        self.after_backoff()
        record = self.current()
        self.assertEqual(record["status"], "blocked")
        self.assertEqual(record["inference"][-1]["classification"], "malformed")
        self.assertTrue(record["progress"]["pending"])
        self.assertFalse(record["progress"]["turns"])
        self.calls[-1].implement.assert_not_called()

    def test_native_uncertain_writer_never_replayed(self):
        def interrupted(path):
            self.write_candidate(path)
            raise KeyboardInterrupt
        self.delegated(self.proposal(), self.review(), interrupted, self.fail)
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.native = dict(id=self.calls[-1].turn, status="failed",
                           error=dict(codexErrorInfo="internalServerError"))
        self.host.recover()
        self.after_backoff()
        record = self.current()
        self.assertEqual(record["status"], "blocked", record.get("reason"))
        self.assertTrue(record["inference"][-1]["writable"])
        self.assertEqual((Path(record["workspace"]) / self.candidate_path).read_text(), "implementation\n")
        self.assertFalse(record["qualification"])
        self.calls[-1].implement.assert_not_called()
        with self.assertRaisesRegex(rt.AttemptError, "Cannot replay"):
            hs.update_controls(self.host, SimpleNamespace(action="retry", issue=42))

    def test_native_writer_closes_unit_before_snapshot(self):
        self.host.config["implementation_seconds"] = 90
        snapshot = self.host.snapshot
        def guarded(*args, **kwargs):
            # The production Git runner rejects any other process in its unit.
            if self.calls and self.calls[-1].implement.called:
                self.calls[-1].close.assert_called_once()
            return snapshot(*args, **kwargs)
        with patch.object(self.host, "snapshot", side_effect=guarded):
            self.publication(delegated=True)
        self.assertEqual(self.draft["inference"][4]["source_after"]["source_tree"],
                         self.draft["progress"]["candidate"]["source_tree"])

    def test_native_writer_completed_before_interruption_requalifies(self):
        def stop(path):
            self.calls[-1].finish.side_effect = KeyboardInterrupt
            return self.write_candidate(path)
        self.host.config["implementation_seconds"] = 90
        self.delegated(self.proposal(), self.review(), stop, self.fail, self.review(),
                       self.architecture(), self.review(hs.workflow.FINAL))
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        before = self.current()
        result = (self.host.evidence_dir(before) / "workflow-5.json").read_text()
        self.native = dict(id=self.calls[-1].turn, status="completed",
                           items=[dict(type="agentMessage", phase="final_answer", text=result)])
        self.host.recover()
        self.after_backoff()
        after = self.current()
        self.calls[5].implement.assert_not_called()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertEqual(after["thread"], before["thread"])
        self.assertEqual(after["qualification"][0]["source_tree"], before["inference"][-1]["source_after"]["source_tree"])
        self.assertEqual(after["progress"]["turns"][5]["verdict"], "APPROVE")

    def test_native_writer_changed_source_blocks_reconciliation(self):
        def stop(path):
            self.calls[-1].finish.side_effect = KeyboardInterrupt
            return self.write_candidate(path)
        self.delegated(self.proposal(), self.review(), stop, self.fail)
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        before = self.current()
        result = (self.host.evidence_dir(before) / "workflow-5.json").read_text()
        self.native = dict(id=self.calls[-1].turn, status="completed",
                           items=[dict(type="agentMessage", phase="final_answer", text=result)])
        (Path(before["workspace"]) / self.candidate_path).write_text("different")
        self.host.recover()
        self.after_backoff()
        self.assertIn("index changed", self.current()["reason"])
        self.assertFalse(self.current()["qualification"])
        self.calls[-1].implement.assert_not_called()

    def test_native_writer_rejects_changed_final_answer(self):
        def stop(path):
            self.calls[-1].finish.side_effect = KeyboardInterrupt
            return self.write_candidate(path)
        self.delegated(self.proposal(), self.review(), stop, self.fail)
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.native = dict(id=self.calls[-1].turn, status="completed",
                           items=[dict(type="agentMessage", phase="final_answer", text="different")])
        self.host.recover()
        self.after_backoff()
        self.assertIn("Saved response differs", self.current()["reason"])
        self.assertFalse(self.current()["qualification"])
        self.calls[-1].implement.assert_not_called()

    def test_native_interrupted_writer_and_denied_reviewer_activate_together(self):
        host = self.host
        host.config.update(implementation_seconds=300, qualification_seconds=120)
        peer = copy(self)
        peer.number, peer.host = 43, copy(host)
        peer.host.slot = 1
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        result = json.dumps(dict(artifact="corrected", owner_action=""))
        def interrupted(path):
            (path / self.candidate_path).write_text("corrected\n")
            raise KeyboardInterrupt
        fixes = self.architecture() | dict(verdict="NEEDS FIXES", A=["wrong boundary"])
        with patch.object(host, "workflow_config", return_value=old), patch.object(
                peer.host, "workflow_config", return_value=old):
            self.delegated(self.proposal(), self.review(), self.write_candidate, self.review(), fixes,
                           interrupted, self.fail, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
            peer.delegated(peer.proposal(), peer.review(), peer.write_candidate, peer.fail_native("cyberPolicy"))
            with self.assertRaises(KeyboardInterrupt):
                host.poll()
            peer.host.poll()
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
            stopped = state["attempts"]["42"][-1]
            stopped.update(status="interrupted", reason="Command left engineering processes running")
            stopped["inference"][-1].update(outcome="completed", classification="unconfirmed",
                                            response=rt.sha(result.encode()))
            for record in (stopped, state["attempts"]["43"][-1]):
                record["progress"]["continuation"] = dict(previous="b"*64, revision=old["revision"])
        before, other = self.current(), peer.current()
        tree = host.snapshot(before)["source_tree"]
        turn = [before["id"], self.calls[-1].turn, tree]
        denied = [other["id"], peer.native["id"], other["progress"]["candidate"]["source_tree"]]
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        request = dict(source=current["source"], rollback=False, previous_programs=programs)
        for entries in ([turn], [[*turn[:2], before["progress"]["candidate"]["source_tree"]], denied],
                        [turn, [denied[0], str(uuid.uuid4()), denied[2]]]):
            with self.assertRaises(rt.AttemptError):
                host.activate(dict(request, turns=entries))
            self.assertEqual((self.current(), peer.current()), (before, other))
        host.activate(dict(request, turns=[turn, denied]))
        for first, active in ((before, self.current()), (other, peer.current())):
            for key in ("inference", "id", "thread", "reviewer_thread", "approved", "authorization_revision",
                        "implementation_left", "qualification_left", "qualification"):
                self.assertEqual(first[key], active[key])
            self.assertEqual(active["progress"]["continuation_history"][-1], first["progress"]["continuation"])
        self.native = dict(id=turn[1], status="completed",
                           items=[dict(type="agentMessage", phase="final_answer", text=result)])
        hs.update_controls(host, SimpleNamespace(action="resume"))
        peer.host.poll()
        self.assertEqual(peer.current()["status"], "blocked")
        self.assertEqual(peer.current()["inference"], other["inference"])
        host.poll()
        after = self.current()
        self.calls[8].implement.assert_not_called()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertEqual(after["progress"]["turns"][7]["turn"], turn[1])
        self.assertEqual(after["progress"]["turns"][8]["verdict"], "APPROVE")
        self.assertEqual(after["progress"]["corrections"], before["progress"]["corrections"])
        self.assertEqual(after["progress"]["candidate"]["source_tree"], tree)
        self.assertEqual(after["qualification"][0]["source_tree"], tree)
        hs.workflow.verify_draft(after, host.answers(after["progress"]))

    def test_native_architecture_clarification_keeps_draft_and_original_packet(self):
        host = self.host
        host.config.update(implementation_seconds=300, qualification_seconds=120)
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        def repair(path):
            (path / self.candidate_path).write_text("corrected\n")
            return dict(artifact="correction", owner_action="")
        unclear = dict(self.architecture(), B=["Later CI is pending"])
        with patch.object(host, "workflow_config", return_value=old):
            self.publication(self.review("NOT READY", A=["golden"]), repair, self.review(), unclear,
                             self.fail, self.architecture(), self.review(hs.workflow.FINAL),
                             delegated=True, capacity=host.config["backlog"])
            host.poll()
            self.hosted("failure")
            with patch.object(host, "retry_limit", return_value=0):  # Prior dispatcher stopped here.
                host.poll()
        before = self.current()
        self.assertIn("contradictory architecture", before["reason"])
        checkpoint = before["inference"][-1]
        tree = before["progress"]["candidate"]["source_tree"]
        response = host.evidence_dir(before) / f"workflow-{checkpoint['number']}.json"
        original = response.read_text()
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        (self.root / "active").symlink_to(hs.WORKFLOW)
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        request = dict(source=current["source"], rollback=False, previous_programs=programs,
                       turns=[[before["id"], checkpoint["turn"], tree]])
        response.write_text(original+" ")
        with self.assertRaises(rt.AttemptError):
            host.activate(request)
        response.write_text(original)
        host.activate(request)
        self.native = dict(id=checkpoint["turn"], status="completed",
                           items=[dict(type="agentMessage", phase="final_answer", text=original)])
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.calls[-3].implement.assert_not_called()
        for call, thread in zip(self.calls[-2:], ("thread", "reviewer_thread")):
            self.assertEqual(call.open.call_args.args[0], before[thread])
            self.assertFalse(call.open.call_args.kwargs["development"])
            self.assertIn("Later CI is pending", call.implement.call_args.args[0])
        self.assertEqual(response.read_text(), original)
        for key in ("qualification", "publication", "approved", "qualification_left"):
            self.assertEqual(after[key], before[key])
        p = after["progress"]
        self.assertEqual(p["corrections"], before["progress"]["corrections"])
        self.assertTrue(p["turns"][-3]["needs_clarification"])
        answers = host.answers(p)
        hs.workflow.verify_draft(after, answers)
        with self.assertRaisesRegex(rt.AttemptError, "contradictory"):
            hs.workflow.advance(dict(p, turns=p["turns"][:-2], role="implementation"),
                                dict(answers[-3], A=["source defect"]), 5, can_clarify=True)
        answers[-2]["B"] = ["still ambiguous"]
        with self.assertRaises(rt.AttemptError):
            hs.workflow.verify_draft(after, answers)
        with self.assertRaisesRegex(rt.AttemptError, "contradictory"):
            hs.workflow.advance(dict(p, turns=p["turns"][:-1], role="implementation"),
                                answers[-2], 5, can_clarify=True)

    def test_native_premerge_retry_preserves_hosted_evidence(self):
        self.host.config["implementation_seconds"] = 90
        self.publication(self.fail_native("serverOverloaded"), self.review("MERGE-READY"), delegated=True)
        self.host.poll()
        self.hosted()
        self.host.poll()
        before = self.current()
        self.after_backoff()
        after = self.current()
        self.assertEqual(after["status"], "merge-ready", after.get("reason"))
        self.assertEqual(after["progress"]["hosted_sha256"], before["progress"]["hosted_sha256"])
        self.assertEqual(after["progress"]["corrections"], before["progress"]["corrections"])
        self.assertEqual(self.writes.count("/pulls"), 1)

    def test_native_legacy_review_policy_requires_external_resolution(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        with patch.object(host, "workflow_config", return_value=old), patch.object(hs.workflow, "EVIDENCE_PROTOCOL", 0):
            self.delegated(self.proposal(), self.review(), self.write_candidate, self.fail_native("cyberPolicy"),
                           self.fail, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
            host.poll()
        before = self.current()
        self.assertEqual(before["status"], "blocked")
        tree, turn = before["progress"]["candidate"]["source_tree"], self.native["id"]
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
            legacy = state["attempts"]["42"][-1]
            del legacy["inference"]
            legacy["reason"] = "Codex returned a failed turn or protocol response"
        request = dict(source=current["source"], rollback=False, previous_programs=programs)
        with self.assertRaises(rt.AttemptError):
            host.activate(dict(request, turns=[[before["id"], turn, "a"*40]]))
        host.activate(dict(request, turns=[[before["id"], turn, tree]]))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        denied = self.current()
        self.calls[-1].implement.assert_not_called()
        self.assertEqual(denied["status"], "blocked", denied.get("reason"))
        self.assertIn("cyberPolicy", denied["reason"])
        self.assertEqual(denied["inference"][-1]["error"], self.native["error"])
        self.assertEqual(denied["progress"]["turns"], before["progress"]["turns"])
        self.assertEqual(denied["approved"], before["approved"])
        self.assertEqual(denied["qualification"], before["qualification"])
        host.poll()
        args = SimpleNamespace(action="retry", issue=42, resolved_turn=turn)
        with self.assertRaises(rt.AttemptError):
            hs.update_controls(host, SimpleNamespace(action="retry", issue=42, resolved_turn=str(uuid.uuid4())))
        hs.update_controls(host, args)
        with self.assertRaises(rt.AttemptError):
            hs.update_controls(host, args)
        host.poll()
        final = self.current()
        self.assertEqual(final["status"], "publishing", final.get("reason"))
        self.assertEqual(final["reviewer_thread"], before["reviewer_thread"])
        self.assertEqual(final["inference"][1]["previous"], turn)
        self.assertEqual(self.calls[-3].implement.call_args.args[0], self.native["prompt"])
        self.assertEqual(final["progress"]["candidate"], before["progress"]["candidate"])

    def test_workflow_intake_and_plan_revisions(self):
        self.planning({"artifact": "first intake", "owner_action": ""},
                      self.review("REVISE", A=["wrong owner"], next_prompt="trace source"),
                      {"artifact": "final intake", "owner_action": ""},
                      self.review(next_prompt="plan URL coverage", C=["future work"]),
                      {"artifact": "first plan", "owner_action": ""},
                      self.review("REVISE", B=["missing negative test"]),
                      {"artifact": "final plan", "owner_action": ""}, self.review())
        self.host.poll()
        self.host.poll()
        record, = self.host.state()["attempts"]["42"]
        self.assertEqual(record["status"], "plan-approved", record)
        self.assertFalse(Path(record["workspace"]).exists())
        self.assertFalse(record["qualification"])
        self.assertNotEqual(record["thread"], record["reviewer_thread"])
        progress = record["progress"]
        self.assertEqual(progress["corrections"], {"intake": 1, "plan": 1})
        self.assertEqual(len(self.calls), 8)
        config = self.host.workflow_config()
        for i, server in enumerate(self.calls):
            args, options = server.open.call_args
            key = "reviewer_thread" if i % 2 else "thread"
            self.assertEqual(args[0], record[key] if i >= 2 else None)
            self.assertEqual(options["last_turn"], self.calls[i-2].turn if i >= 2 else None)
            self.assertEqual(server.skills.called, not i % 2)
            role = "reviewer" if i % 2 else "implementation"
            self.assertEqual(options["role"]["effort"], config[role]["effort"])
            self.assertEqual(options["role"]["model"], config[role]["model"])
            self.assertEqual(options["role"]["cyber_access_program"], "standard")
            self.assertEqual(options["role"]["service_tier"], "default")
            self.assertEqual(server.implement.call_count, 1)
            server.close.assert_called_once()
        texts = [server.implement.call_args.args[0] for server in self.calls]
        for text in texts:
            self.assertIn(self.host.tree, text)
            self.assertIn("https://example.invalid/milestone/5", text)
            self.assertNotIn(record["thread"], text)
            self.assertNotIn("<PASTE", text)
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        with patch.dict(cli["inspect_state"].__globals__, operator=Mock(return_value=self.host.state())), \
                patch("sys.stdout", new_callable=io.StringIO) as out:
            cli["inspect_state"]("inspect", 42)
            reported, = json.loads(out.getvalue())["attempts"]
        self.assertEqual(len(reported["model_history"]), 8)
        for i, entry in enumerate(reported["model_history"]):
            name = "reviewer" if i % 2 else "implementation"
            self.assertEqual(entry["configuration"], record["approved"]["configuration"])
            self.assertEqual(entry["thread_open"], "resume" if i >= 2 else "start")
            self.assertEqual(entry["settings"], hs.workflow.role_settings(config, name))
        for i, expected in enumerate(["Perform intake ONLY", "first intake", "wrong owner",
                                      "final intake", "plan URL coverage", "first plan",
                                      "missing negative test", "final plan"]):
            self.assertIn(expected, texts[i])
        self.assertIn("trace source", texts[2])
        for text in texts[4:]:
            self.assertIn("final intake", text)
        for stage in ("intake", "plan"):
            index = progress[f"approved_{stage}"]
            self.assertEqual(progress["turns"][index+1]["verdict"], "APPROVE")
            artifact = self.host.evidence_dir(record) / progress["turns"][index]["file"]
            self.assertEqual(json.loads(artifact.read_bytes())["artifact"], f"final {stage}")

    def test_workflow_blocked_plan(self):
        self.planning({"artifact": "intake", "owner_action": ""}, self.review(),
                      {"artifact": "plan", "owner_action": ""}, self.review("BLOCKED", B=["missing spec"]))
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertEqual(record["status"], "blocked")
        self.assertNotIn("approved_plan", record["progress"])
        self.assertIn("missing spec", (self.host.evidence_dir(record) / "workflow-4.json").read_text())
        with self.assertRaisesRegex(rt.AttemptError, "Cannot replay"):
            hs.update_controls(self.host, SimpleNamespace(action="retry", issue=42))

    def test_workflow_full_backlog_preserves_candidates(self):
        self.host.approve(1)
        self.host.approve(2)
        self.host.approve(3)
        self.host.poll()
        self.host.poll()
        before = self.host.state()["attempts"]
        self.assertEqual([history[-1]["status"] for history in before.values()], ["review-ready"] * 2)
        self.planning({"artifact": "intake", "owner_action": ""}, self.review(),
                      {"artifact": "plan", "owner_action": ""}, self.review())
        self.host.poll()
        after = self.host.state()["attempts"]
        self.assertEqual(after.pop("42")[-1]["status"], "plan-approved")
        self.assertEqual(before, after)
        self.assertFalse((self.host.workspace / "issue-42").exists())

    def test_workflow_authorization_withdrawal_before_planning(self):
        self.planning({"artifact": "intake", "owner_action": ""}, self.review())
        authorized = self.host.authorized

        def withdraw(approval, base, candidate=None, **options):
            if len(self.calls) == 2:
                hs.update_controls(self.host, SimpleNamespace(action="withdraw", issue=42))
            return authorized(approval, base, candidate, **options)

        with patch.object(self.host, "authorized", side_effect=withdraw):
            self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertEqual(record["status"], "awaiting")
        self.assertIn("withdrawn", record["reason"])
        self.assertEqual(len(self.calls), 2)

    def test_workflow_exhaustion_and_no_implicit_authority(self):
        artifact = {"artifact": "intake", "owner_action": ""}
        revise = self.review("REVISE", A=["defect"])
        approval = self.planning(*([artifact, revise] * 6))
        for change in ({"commands": [["make", "ci"]]}, {"automatic_reload_disabled": False},
                       {"workflow": "implement"}):
            with self.assertRaises(rt.AttemptError):
                hs.approval(approval | change)
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertIn("budget exhausted", record["reason"])
        self.assertNotIn("approved_intake", record["progress"])
        self.assertEqual(record["progress"]["corrections"]["intake"], 5)
        self.assertEqual(len(self.calls), 12)

    def test_workflow_owner_decision_and_configuration_drift(self):
        self.planning({"artifact": "scope change", "owner_action": "approve wider scope"})
        with patch.dict(self.host.config, {"implementation_seconds": 99}):
            self.host.poll()
        self.assertIn("configuration changed", self.host.state()["queue"]["42"])
        self.assertFalse(self.calls)
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertEqual(record["status"], "awaiting")
        self.assertIn("owner decision", record["reason"])
        self.assertEqual(len(self.calls), 1)

    def test_workflow_restart_before_plan_review(self):
        self.planning({"artifact": "intake", "owner_action": ""}, self.review(),
                      {"artifact": "review this plan", "owner_action": ""}, KeyboardInterrupt(), self.review())
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.host.recover()
        first = self.host.state()["attempts"]["42"][0]
        self.assertEqual(first["status"], "answered")
        self.assertNotIn("approved_plan", first["progress"])
        self.after_backoff()
        last = self.host.state()["attempts"]["42"][-1]
        self.assertEqual(last["status"], "plan-approved", last)
        self.assertEqual(last["thread"], first["thread"])
        self.assertEqual(last["id"], first["id"])
        self.assertEqual(self.calls[-1].open.call_args.args[0], first["reviewer_thread"])
        self.assertIn("review this plan", self.calls[-1].implement.call_args.args[0])
        self.assertEqual(len(self.calls), 4)

    def test_workflow_uncertain_turn_and_inconsistent_approval(self):
        self.planning({"artifact": "intake", "owner_action": ""}, self.review(A=["unresolved"]))
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertIn("contradictory", record["reason"])
        self.assertTrue(record["progress"]["pending"])
        self.assertNotIn("approved_intake", record["progress"])
        with self.assertRaisesRegex(rt.AttemptError, "Cannot replay"):
            hs.update_controls(self.host, SimpleNamespace(action="retry", issue=42))

    def write_candidate(self, path):
        (path / self.candidate_path).write_text("implementation\n")
        return {"artifact": "implementation report", "owner_action": ""}

    @staticmethod
    def architecture():
        return dict(artifact="architecture and packet", verdict="READY FOR EXTERNAL REVIEW",
                    owner_action="", A=[], B=[], C=[])

    def continuation(self, *answers, command="ok"):
        original = self.planning({"artifact": "intake", "owner_action": ""}, self.review(),
                                 {"artifact": "accepted plan", "owner_action": ""},
                                 self.review(next_prompt="implement accepted plan"), *answers)
        self.host.poll()
        self.plan = self.host.state()["attempts"]["42"][-1]
        self.assertEqual(self.plan["status"], "plan-approved")
        data = dict(original, workflow="implement-review", base=self.plan["base"],
                    plan_attempt=self.plan["id"], plan_sha256=self.plan["progress"]["turns"][2]["sha256"],
                    commands=[["python3", command]], remaining=["Hosted CI"])
        return data

    def authorize(self, data):
        with patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(rt.json_bytes(data)))):
            hs.update_controls(self.host, SimpleNamespace(action="approve"))

    def test_workflow_reviewer_identity_cannot_overlap(self):
        self.planning(dict(artifact="intake", owner_action=""), self.review())
        with patch.object(uuid, "uuid4", return_value=uuid.uuid4()), self.assertRaisesRegex(
                rt.AttemptError, "identities overlap"):
            self.host.poll()
        self.assertFalse(self.calls[1].implement.called)

    def test_workflow_specialists_only_on_read_only_turns(self):
        for role, writable in (("reviewer", False), ("implementation", True), ("implementation", False)):
            with patch.object(hs, "AppServer") as start:
                for slot in (0, 1):
                    with patch.object(self.host, "slot", slot):
                        hs.Host.app(self.host, self.root, 0, None, None, role=role, development=writable)
            primary, peer = start.call_args_list
            argv = primary.args[1]
            self.assertEqual(peer.args[1], argv)
            self.assertIn("agents.enabled=false" if writable else "agents.enabled=true", argv)
            v2 = next(arg for arg in argv if str(arg).startswith("features.multi_agent_v2="))
            self.assertEqual(tomllib.loads(v2)["features"]["multi_agent_v2"],
                             dict(enabled=not writable, expose_spawn_agent_model_overrides=False,
                                  expose_spawn_agent_service_tier=False))
            for flag in rt.CODEX_STANDARD_SPEED_ARGS:
                self.assertIn(flag, argv)
            self.assertIn("default_permissions=holy-development" if writable else
                          "default_permissions=holy-qualification", argv)
            self.assertIn('web_search="live"', argv)
            search = next(a for a in argv if str(a).startswith("tools.web_search.allowed_domains="))
            domains = tomllib.loads(search)["tools"]["web_search"]["allowed_domains"]
            self.assertEqual(domains, list(rt.REFERENCE_DOMAINS))
            self.assertTrue({"drafts.csswg.org", "whatwg.org", "rfc-editor.org", "tc39.es",
                             "doc.rust-lang.org", "docs.rs"}.issubset(domains))
            self.assertFalse(any("*" in domain for domain in domains))

    def test_package_qualification_defaults_reach_both_planners(self):
        self.delegated(self.proposal(), self.review())
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        for call in self.calls[2:4]:
            prompt = call.implement.call_args.args[0]
            self.assertIn("operative excerpt", prompt)
            self.assertIn("untrusted reference", prompt)
            self.assertIn("downstream", prompt)
            lines = prompt.split("For CSS use these literal argv defaults:\n")[1].splitlines()
            commands = [json.loads(line) for line in lines[:3]]
            hs.check_plan_scope(self.proposal(commands=commands)["scope"], self.number)
            self.assertEqual(commands, [
                "cargo fmt --all -- --check".split(),
                "cargo clippy -p css --all-targets --locked --offline -- -D warnings".split(),
                "cargo test -p css --locked --offline".split()])

    def test_workflow_continuation(self):
        data = self.continuation(self.write_candidate, self.review(next_prompt="inspect candidate"),
                                 self.architecture(), self.review(hs.workflow.FINAL))
        self.host.config["implementation_seconds"] += 1
        data["configuration"] = self.host.workflow_config()["revision"]
        self.authorize(data)
        self.host.poll()
        self.host.poll()
        old, current = self.host.state()["attempts"]["42"]
        self.assertEqual(old, self.plan)
        self.assertEqual(current["status"], "draft-ready", current.get("reason"))
        self.assertNotEqual(old["authorization_revision"], current["authorization_revision"])
        progress = current["progress"]
        self.assertEqual(progress["turns"][:4], old["progress"]["turns"])
        self.assertEqual((progress["approved_implementation"], progress["approved_architecture"]), (4, 6))
        for index, call in enumerate(self.calls[4:], 4):
            args, kw = call.open.call_args
            self.assertEqual(args[0], old["thread" if index % 2 == 0 else "reviewer_thread"])
            self.assertEqual(kw["last_turn"], self.calls[index-2].turn)
            self.assertEqual(kw["development"], index == 4)
            self.assertEqual(progress["turns"][index]["source_tree"], progress["candidate"]["source_tree"])
        texts = [c.implement.call_args.args[0] for c in self.calls[4:]]
        for turn, expected in zip(texts, ("implement accepted plan", "implementation report",
                                          "inspect candidate", "architecture and packet"), strict=True):
            self.assertIn(expected, turn)
            self.assertIn("accepted plan", turn)
            self.assertNotIn(old["thread"], turn)
            self.assertNotIn("<PASTE", turn)
        self.assertIn("borrowser-architecture-review-v2", self.calls[6].skills.call_args.args[1])
        self.assertIn("borrowser-review-packet-v2", self.calls[6].skills.call_args.args[1])
        self.assertEqual(current["qualification"][0]["source_tree"], progress["candidate"]["source_tree"])
        self.assertIn("candidate.txt", (self.host.evidence_dir(current) / "candidate-5.patch").read_text())
        self.assertEqual(self.host.git(current["workspace"], "status", "--porcelain"), "?? candidate.txt")
        self.assertEqual(self.host.git(current["workspace"], "rev-parse", "HEAD"), old["base"])

    def test_workflow_continuation_requires_exact_plan_and_capacity(self):
        data = self.continuation()
        for change in (dict(plan_attempt="42-1-00000000"), dict(plan_sha256="b"*64),
                       dict(base="c"*40), dict(automatic_reload_disabled=False),
                       dict(configuration="d"*64), dict(commands=[])):
            with self.assertRaises(rt.AttemptError):
                self.authorize(data | change)
        self.assertEqual(self.host.state()["approvals"]["42"], self.plan["approved"])
        self.authorize(data)
        with self.host.ledger.transaction(write=True) as state:
            for i in ("1", "2"):
                self.host.github.add(int(i))
                state["attempts"][i] = [dict(issue=int(i), status="review-ready")]
        self.host.poll()
        self.assertEqual(self.host.state()["attempts"]["42"], [self.plan])
        with self.host.ledger.transaction(write=True) as state:
            state["attempts"]["1"][0]["status"] = "accepted"
        (self.host.evidence_dir(self.plan) / "workflow-4.json").write_text("{}")
        self.host.poll()
        self.assertIn("evidence changed", self.host.state()["queue"]["42"])
        self.assertFalse(Path(self.plan["workspace"]).exists())

    def test_workflow_continuation_corrections(self):
        # Three source captures and qualifications span fourteen durable turn checkpoints.
        self.host.config["implementation_seconds"] = 90
        def fix(path):
            (path / "candidate.txt").write_text("corrected\n")
            return dict(artifact="corrected report", owner_action="")

        data = self.continuation(self.write_candidate, self.review("REVISE", A=["wrong API"]),
                                 fix, self.review(), self.architecture(),
                                 self.review("REVISE", B=["missing boundary"]), self.write_candidate,
                                 self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        self.authorize(data)
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertEqual(record["status"], "draft-ready", record.get("reason"))
        p = record["progress"]
        self.assertEqual((p["approved_implementation"], p["approved_architecture"]), (10, 12))
        self.assertEqual([p["corrections"][s] for s in ("implementation", "architecture")], [1, 1])
        for i, finding in ((6, "wrong API"), (10, "missing boundary")):
            self.assertIn(finding, self.calls[i].implement.call_args.args[0])
            self.assertNotEqual(p["turns"][i]["source_tree"], p["turns"][i-1]["source_tree"])
        self.assertEqual(len(list(self.host.evidence_dir(record).glob("qualification-*.log"))), 3)

    def test_workflow_continuation_failed_mandatory_qualification(self):
        self.authorize(self.continuation(self.write_candidate, self.review(), command="fail"))
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertIn("Mandatory qualification failed", record["reason"])
        self.assertNotIn("approved_implementation", record["progress"])
        self.assertIn('"status": 5', self.calls[-1].implement.call_args.args[0])

    def test_workflow_continuation_wrong_tree(self):
        self.authorize(self.continuation(self.write_candidate, self.review(reviewed_tree="a"*40)))
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertIn("does not identify", record["reason"])
        self.assertNotIn("approved_implementation", record["progress"])

    def test_workflow_architecture_correction_budget(self):
        self.host.config.update(implementation_seconds=36000, qualification_seconds=21600)
        fixes = self.architecture() | dict(verdict="NEEDS FIXES", A=["wrong boundary"])
        repairs = [self.write_candidate, self.review(), fixes] * 5
        self.authorize(self.continuation(*repairs, self.write_candidate, self.review(),
                                         self.architecture(), self.review("REVISE", B=["gap"])))
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertIn("architecture correction budget exhausted", record["reason"])
        self.assertIn("wrong boundary", self.calls[7].implement.call_args.args[0])
        self.assertNotIn("approved_architecture", record["progress"])

    def test_workflow_continuation_restart(self):
        data = self.continuation(self.write_candidate, KeyboardInterrupt(), self.review(),
                                 self.architecture(), self.review(hs.workflow.FINAL))
        self.authorize(data)
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.host.recover()
        self.after_backoff()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertEqual(record["status"], "draft-ready", record.get("reason"))
        self.assertEqual(len(self.calls), 8)
        self.assertEqual(record["progress"]["candidate"]["attempt"], self.host.state()["attempts"]["42"][1]["id"])

    def test_workflow_continuation_changed_source_stops_approval(self):
        def drift(path):
            (Path(self.plan["workspace"]) / "candidate.txt").write_text("unreviewed")
            return self.review(hs.workflow.FINAL)
        self.authorize(self.continuation(self.write_candidate, self.review(), self.architecture(), drift))
        self.host.poll()
        record = self.host.state()["attempts"]["42"][-1]
        self.assertIn("differs from the authorized candidate", record["reason"])
        self.assertNotIn("approved_architecture", record["progress"])
        self.assertFalse((self.host.evidence_dir(record) / "review.json").exists())

    def full_grant(self, number, path="candidate.txt"):
        host, hub = self.host, self.host.github
        issue = hub.items.get(number) or hub.add(number)
        hub.details["/commits/master"] = {"sha": host.base}
        return dict(issue=number, revision=hs.revision(issue), slug="url", prerequisites={},
                    workflow=hs.workflow.AUTONOMOUS, configuration=host.workflow_config()["revision"],
                    automatic_reload_disabled=True, base=host.base, paths=[path], hosted_corrections=1, reopen_for_ci=True,
                    commands=[["python3", "ok"]], remaining=["Hosted CI"])

    def issue_grant(self):
        grant = self.full_grant(self.number)
        for key in ("paths", "prerequisites", "commands", "remaining"):
            del grant[key]
        title = self.host.github.items[self.number]["title"]
        return dict(grant, slug=hs.workflow.branch_slug(title), scope_from_plan=True)

    def proposal(self, **fields):
        scope = dict(paths=[self.candidate_path], prerequisites=[], baseline=[],
                     commands=[["python3", "-I", "-c", "print('check')"]])
        return dict(artifact="proposed plan", scope=scope | fields, owner_action="")

    def delegated(self, *answers, amendments=False):
        self.planning(dict(artifact="intake", owner_action=""), self.review(), *answers)
        grant = self.issue_grant()
        if amendments:
            grant["plan_amendments"] = True
        self.authorize(grant)
        return grant

    def publication(self, *answers, budget=1, automatic=False, capacity=1, reopen=True, delegated=False,
                    amendments=False, prerequisites=None, commands=None, plan_reads=()):
        steps = (self.write_candidate, self.review(), self.architecture(), self.review(hs.workflow.FINAL), *answers)
        host = self.host
        host.config["backlog"] = capacity
        if delegated:
            automatic = True
            self.delegated(self.proposal(), *plan_reads, self.review(), *steps, amendments=amendments)
        elif automatic:
            self.planning(dict(artifact="intake", owner_action=""), self.review(),
                          dict(artifact="plan", owner_action=""), self.review(), *steps)
            with host.ledger.transaction(write=True) as state:
                state["approvals"].pop(str(self.number))
            grant = dict(self.full_grant(self.number, self.candidate_path),
                         hosted_corrections=budget, reopen_for_ci=reopen)
            if prerequisites:
                grant["prerequisites"] = prerequisites
            if commands:
                grant["commands"] = commands
            self.authorize(grant)
        else:
            self.authorize(self.continuation(*steps))
        host.poll()
        self.draft = self.current()
        self.assertEqual(self.draft["status"], "publishing" if automatic else "draft-ready", self.draft.get("reason"))
        candidate = self.draft["progress"]["candidate"]
        grant = dict(issue=self.number, workflow="publish-review", draft_attempt=self.draft["id"],
                     source_tree=candidate["source_tree"], candidate_sha256=rt.sha(rt.json_bytes(candidate)),
                     configuration=host.workflow_config()["revision"], automatic_reload_disabled=True,
                     hosted_corrections=budget)
        with self.assertRaises(rt.AttemptError):
            self.authorize(dict(grant, candidate_sha256="b"*64))
        if not automatic:
            self.authorize(grant)
        self.simulate_github_publication(self.draft["branch"])

    def simulate_github_publication(self, branch):
        host, hub = self.host, self.host.github
        host.publisher = lambda: hub
        self.ref = None
        self.crash = None
        self.writes = []
        self.transitions = []
        self.pr = None
        hub.details["/commits/master"] = {"sha": host.base}
        pull = f"/pulls/{self.pr_number}"

        def request(method, path, body=None, **options):
            if method == "GET":
                if options.get("log"):
                    return hub.details.get(path, "test regression at candidate.txt:1"), ""
                self.assertEqual(path, f"/git/ref/heads/{branch}")
                return ({"object": {"sha": self.ref}} if self.ref else None), ""
            self.writes.append(path)
            if path == "/git/blobs":
                return {"sha": rt.git_text(host.worker, host.canonical, "hash-object", "--stdin",
                                        input_data=b64decode(body["content"]))}, ""
            if path == "/git/trees":
                lines = host.git(host.canonical, "ls-tree", body["base_tree"]).splitlines()
                files = {line.split("\t")[1]: line for line in lines}
                for entry in body["tree"]:
                    files[entry["path"]] = f'{entry["mode"]} blob {entry["sha"]}\t{entry["path"]}'
                tree = rt.git_text(host.worker, host.canonical, "mktree",
                                   input_data=("\n".join(files.values())+"\n").encode())
                return {"sha": tree}, ""
            if path == "/git/commits":
                parents = [arg for oid in body["parents"] for arg in ("-p", oid)]
                head = host.git(host.canonical, "commit-tree", body["tree"], *parents, "-m", body["message"])
                hub.details["/git/commits/"+head] = dict(sha=head, tree=dict(sha=body["tree"]),
                                                          parents=[dict(sha=oid) for oid in body["parents"]])
                return {"sha": head}, ""
            if path in ("/git/refs", f"/git/refs/heads/{branch}"):
                if self.ref:
                    self.assertFalse(body["force"])
                    self.assertEqual(host.git(host.canonical, "rev-parse", body["sha"]+"^"), self.ref)
                    self.pr["head"]["sha"] = body["sha"]
                else:
                    self.assertEqual(body["ref"], f"refs/heads/{branch}")
                self.ref = body["sha"]
                hub.details[f"/git/ref/heads/{branch}"] = {"object": {"sha": self.ref}}
            elif path == "/pulls":
                self.assertTrue(body["draft"])
                repo = dict(full_name=TEST_REPO)
                self.pr = dict(body, number=self.pr_number, node_id=f"PR{self.pr_number}", state="open", merged=False, mergeable=True,
                               head=dict(sha=self.ref, ref=body["head"], repo=repo),
                               base=dict(sha=host.base, ref=body["base"], repo=repo),
                               html_url=f"https://github.com/{TEST_REPO}/pull/{self.pr_number}")
                hub.details[pull] = self.pr
                hub.pulls.append(self.pr)
            elif path == "/graphql":
                action = "convertPullRequestToDraft" if "convertPullRequestToDraft" in body["query"] else "markPullRequestReadyForReview"
                self.assertIn(action, body["query"])
                self.pr["draft"] = action == "convertPullRequestToDraft"
                if self.crash == path:
                    self.crash = None
                    raise rt.AttemptError("Lost ready reply", "awaiting", True, time.time()+60)
                return {"data": {action: {"pullRequest": dict(id=self.pr["node_id"], isDraft=self.pr["draft"],
                                                              headRefOid=self.pr["head"]["sha"])}}}, ""
            else:
                self.assertEqual(path, pull)
                self.pr.update(body)
                if "state" in body:
                    self.assertTrue(self.pr["draft"])
                    self.transitions.append(body["state"])
                    if self.crash == body["state"]:
                        self.crash = None
                        raise KeyboardInterrupt
            if self.crash == path:
                self.crash = None
                raise KeyboardInterrupt
            return self.pr, ""
        hub.request = request

    def current(self):
        return self.host.state()["attempts"][str(self.number)][-1]

    def test_fresh_approval_starts_new_intake_after_discontinuation(self):
        host = self.host
        grant = self.delegated(self.proposal(), self.review(), dict(artifact="new intake", owner_action=""),
                               self.review(), self.proposal(), self.review(), amendments=True)
        with patch.object(host, "start_planned"):
            host.poll()
        self.assertEqual(self.current()["status"], "plan-approved")
        with host.ledger.transaction(write=True) as state:
            state["attempts"]["42"][-1].update(status="rejected", review_disposition=dict(reason="discontinued"))
        prior = self.current()
        with self.assertRaisesRegex(rt.AttemptError, "already exists"):
            self.authorize(dict(grant, fresh_after=prior["id"]))
        hs.update_controls(host, SimpleNamespace(action="withdraw", issue=42))
        host.poll()
        self.assertEqual(self.current(), prior)
        with self.assertRaisesRegex(rt.AttemptError, "discontinued"):
            self.authorize(grant)
        host.base = host.git(host.canonical, "commit-tree", host.tree, "-p", host.base, "-m", "advance")
        host.github.details["/commits/master"] = {"sha": host.base}
        with self.assertRaisesRegex(rt.AttemptError, "master"):
            self.authorize(dict(grant, fresh_after=prior["id"]))
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            hs.show(host, SimpleNamespace(action="revision", issue=42))
            operator = Mock(return_value=json.loads(out.getvalue()))
            with patch.dict(cli["approve"].__globals__, operator=operator), \
                    patch("builtins.input", return_value="approve 42") as confirm:
                cli["approve"](42)
                confirm.assert_called_once()
                fresh = operator.call_args.kwargs["data"]
                self.assertEqual(fresh["fresh_after"], prior["id"])
                self.authorize(fresh)
                operator.return_value = host.state()
                cli["inspect_state"]("queue", None)
                self.assertIn("awaiting eligibility check", out.getvalue())
        with self.assertRaisesRegex(rt.AttemptError, "already exists"):
            self.authorize(fresh)
        peer = copy(host)
        peer.slot = 1
        with patch.object(peer, "start_planned"):
            peer.poll()
        old, new = host.state()["attempts"]["42"]
        self.assertEqual(old, prior)
        self.assertEqual((new["number"], new["slot"], new["base"], new["status"]),
                         (2, 1, host.base, "plan-approved"), new.get("reason"))
        self.assertNotEqual(new["authorization_revision"], prior["authorization_revision"])
        self.assertTrue(all(turn["attempt"] == new["id"] for turn in new["progress"]["turns"]))
        self.assertEqual(len(self.calls), 8)
        for key in ("thread", "reviewer_thread"):
            self.assertNotIn(new[key], (None, prior["thread"], prior["reviewer_thread"]))

    def test_fresh_approval_cannot_displace_work_or_bypass_policy(self):
        grant = self.delegated(self.proposal(), self.review(), self.write_candidate, self.fail_native("cyberPolicy"))
        self.host.poll()
        prior = self.current()
        grant["fresh_after"] = prior["id"]
        hs.update_controls(self.host, SimpleNamespace(action="withdraw", issue=42))
        with self.host.ledger.transaction(write=True) as state:
            state["attempts"]["42"][-1].update(status="rejected", review_disposition=dict(reason="discontinued"))
        before = self.host.state()
        with self.assertRaisesRegex(rt.AttemptError, "policy denial"):
            hs.show(self.host, SimpleNamespace(action="revision", issue=42))
        with self.assertRaisesRegex(rt.AttemptError, "policy denial"):
            self.authorize(grant)
        self.host.poll()
        self.assertEqual(self.host.state(), before)
        self.assertEqual(len(self.calls), 6)
        for status in ("blocked", "accepted", "superseded", "rejected"):
            with self.subTest(status=status), self.assertRaises(rt.AttemptError):
                hs.fresh_after([dict(status=status)], None)

    def test_fresh_approval_turn_specific_clarification_never_replays_denial(self):
        self.number = 73
        host = self.host
        self.planning(dict(artifact="old intake", owner_action=""), self.fail_native("cyberPolicy"),
                      dict(artifact="new intake", owner_action=""), self.fail_native("cyberPolicy"))
        grant = self.issue_grant()
        self.authorize(grant)
        host.poll()
        hs.update_controls(host, SimpleNamespace(action="withdraw", issue=self.number))
        with host.ledger.transaction(write=True) as state:
            old = state["attempts"]["73"][-1]
            old.update(status="rejected", review_disposition=dict(reason="discontinued"))
            denied = old["inference"][-1]
            note = dict(scope="fresh-only", issue=self.number, revision=grant["revision"],
                        attempt=old["id"], turn=denied["turn"], denial_sha256=hs.sha(hs.json_bytes(denied)))
            state["fresh_clarifications"] = {old["id"]: note}
        for change in (dict(turn=str(uuid.uuid4())), dict(revision="a"*64), dict(denial_sha256="b"*64)):
            with self.assertRaisesRegex(rt.AttemptError, "policy denial"):
                hs.fresh_after([old], None, {old["id"]: note | change}, grant["revision"])
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            hs.show(host, SimpleNamespace(action="revision", issue=self.number))
            info = json.loads(out.getvalue())
        with self.assertRaises(rt.AttemptError):
            self.authorize(dict(grant, fresh_after=old["id"], clarification_sha256="0"*64))
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        operator = Mock(return_value=info)
        config = host.workflow_config()
        with patch.dict(cli["approve"].__globals__, operator=operator), \
                patch("builtins.input", return_value="approve 73"), patch("sys.stdout", new_callable=io.StringIO) as out:
            cli["approve"](self.number)
            effort = config["reviewer"]["effort"]
            self.assertIn(f"gpt-6-sol / {effort} / standard / daybreakBlue", out.getvalue())
        fresh = operator.call_args.kwargs["data"]
        self.assertEqual(fresh["clarification_sha256"], hs.sha(hs.json_bytes(note)))
        self.authorize(fresh)
        host.poll()
        host.poll()
        original, new = host.state()["attempts"]["73"]
        self.assertEqual(original, old)
        self.assertEqual((new["status"], new["inference"][-1]["classification"]), ("blocked", "policy"))
        self.assertEqual(len(self.calls), 4)
        for call, name in zip(self.calls[2:], ("implementation", "reviewer")):
            self.assertIsNone(call.open.call_args.args[0])
            self.assertIsNone(call.open.call_args.kwargs["pending"])
            role = call.open.call_args.kwargs["role"]
            self.assertEqual((role["model"], role["effort"], role["cyber_access_program"]),
                             ("gpt-6-sol", config[name]["effort"], "daybreakBlue"))
            self.assertNotIn("old intake", call.implement.call_args.args[0])

    def test_autonomous_one_grant(self):
        self.host.config["implementation_seconds"] = 90
        self.publication(self.review("MERGE-READY"), self.review("MERGE-READY"), automatic=True, reopen=False)
        self.host.poll()
        self.hosted()
        self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "merge-ready", record.get("reason"))
        self.assertEqual(len(self.host.state()["attempts"]["42"]), 1)
        self.assertEqual(len(record["progress"]["turns"]), 9)
        for turn in record["progress"]["turns"]:
            key = "thread" if turn["role"] == "implementation" else "reviewer_thread"
            self.assertEqual(turn["thread"], record[key])
        self.assertFalse(self.pr["draft"])
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.calls[-1].skills.assert_called_once_with(Path("/etc/codex/skills"), hs.workflow.PACKET)
        old = record["publication"]["ready_sha256"]
        self.host.github.details["/commits/master"] = {"sha": "a"*40}
        self.host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertEqual(self.current()["status"], "blocked")
        self.assertEqual(self.transitions, [])  # No standing authority to close and reopen.
        hs.update_controls(self.host, SimpleNamespace(action="retry", issue=42))
        self.hosted(advance_master=True)
        self.host.poll()
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
        self.assertNotEqual(self.current()["publication"]["ready_sha256"], old)
        self.assertEqual(self.calls[-1].open.call_args.args[0], record["reviewer_thread"])
        self.assertEqual(self.writes.count("/git/commits"), 1)

    def test_autonomous_scope_and_approval_limits(self):
        self.planning(dict(artifact="intake", owner_action=""), self.review(),
                      dict(artifact="plan", owner_action=""), self.review(), self.write_candidate)
        grant = self.full_grant(42, "other.txt")
        for invalid in (dict(base="f"*40), dict(paths=["../lib"]), dict(hosted_corrections=6),
                        dict(automatic_reload_disabled=False)):
            with self.assertRaises(rt.AttemptError):
                self.authorize(grant | invalid)
        self.authorize(grant)
        with patch.object(self.host, "qualify") as qualify:
            self.host.poll()
            qualify.assert_not_called()
        self.assertIn("owner-approved paths", self.current()["reason"])
        self.assertNotIn("publication", self.current())

    def test_autonomous_independent_slots(self):
        host, peer = self.host, copy(self.host)
        peer.slot = 1
        for n, path in [(42, "a"), (43, "a"), (44, "c"), (45, "d")]:
            self.authorize(self.full_grant(n, path))
        host.run_attempt = peer.run_attempt = Mock()
        host.poll()
        peer.recover()
        peer.poll()
        host.poll()
        peer.poll()
        attempts = host.state()["attempts"]
        self.assertEqual(set(attempts), {"42", "43"})
        self.assertEqual([attempts[k][0]["slot"] for k in ("42", "43")], [0, 1])
        self.assertEqual(self.current()["status"], "creating")
        self.assertEqual(host.run_attempt.call_count, 2)
        self.assertEqual(self.host.config["backlog"], sum(hs.occupies(h[-1]) for h in attempts.values()))
        grant = self.full_grant(44)
        self.assertIn("Worker", hs.admission_wait(attempts, grant, 1, 2))
        grant["prerequisites"] = {"42": 75}
        self.assertIn("Prerequisite", hs.admission_wait({"42": attempts["42"]}, grant, 1, 2))
        with hs.qualification_lock(lambda: None), patch.object(time, "sleep", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError), hs.qualification_lock(lambda: None):
                self.fail("Concurrent heavy qualification")
        with hs.execution_lock(shared=True), hs.execution_lock(shared=True), self.assertRaises(rt.AttemptError):
            with hs.execution_lock():
                self.fail("Activation during execution")

    def test_autonomous_notices_respect_withdrawal(self):
        self.authorize(self.full_grant(42))
        hub = self.host.github
        hub.token = True
        hub.request = Mock()
        def block(record, *args):
            self.host.ledger.update(record, status="blocked", reason="private evidence")
        self.host.run_attempt = block
        self.host.poll()
        self.assertEqual(hub.request.call_count, 2)
        self.assertIn("holy inspect 42", hub.request.call_args.args[2]["body"])
        self.assertNotIn("private evidence", str(hub.request.call_args))
        hs.update_controls(self.host, SimpleNamespace(action="withdraw", issue=42))
        self.host.issue_notice(self.current())
        self.assertEqual(hub.request.call_count, 2)

    def test_config_pins_and_rollback(self):
        root = self.root / "revisions"
        root.mkdir()
        first = self.host.workflow_config()["source"]
        for name in (first, "proposed"):
            shutil.copytree(hs.WORKFLOW, root / name)
        proposed = root / "proposed"
        path = proposed / "config.toml"
        old = path.read_text()
        path.write_text(old.replace("qualifications = 1", "qualifications = 2"))
        with self.assertRaises(rt.AttemptError):
            self.host.workflow_config(proposed)
        config = self.host.workflow_config()
        implementation = config["implementation"]
        effort = "low" if implementation["effort"] == "medium" else "medium"
        alternative = set_role_option(old, "implementation", "model", "configured-future-model")
        path.write_text(set_role_option(alternative, "implementation", "effort", effort))
        second = self.host.workflow_config(proposed)["source"]
        proposed.rename(root / second)
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        def switch(digest, rollback=False):
            return self.host.activate(dict(source=digest, rollback=rollback))
        with self.assertRaisesRegex(rt.AttemptError, "Pause"):
            switch(first)
        with self.host.ledger.transaction(write=True) as state:
            state["paused"] = True
        initial = switch(first)
        with self.assertRaisesRegex(rt.AttemptError, "previously activated"):
            switch(second, True)
        self.authorize(self.full_grant(42))
        with self.assertRaisesRegex(rt.AttemptError, "pinned"):
            switch(second)
        self.assertEqual(self.host.workflow_config()["implementation"]["model"], implementation["model"])
        self.assertEqual(self.host.state()["approvals"]["42"]["configuration"], initial)
        hs.update_controls(self.host, SimpleNamespace(action="withdraw", issue=42))
        self.assertNotEqual(initial, switch(second))
        self.assertEqual(self.host.workflow_config()["implementation"]["effort"], effort)
        self.assertEqual(self.host.workflow_config()["implementation"]["model"], "configured-future-model")
        self.assertEqual(self.host.workflow_config()["reviewer"], config["reviewer"])
        self.assertEqual(switch(first, True), initial)
        self.assertEqual(self.host.workflow_config()["implementation"], implementation)
        self.assertFalse(self.host.state()["approvals"])

    def test_role_validation_and_local_launch_use_reviewed_settings(self):
        definitions = self.root / "definitions"
        shutil.copytree(hs.WORKFLOW, definitions)
        path = definitions / "config.toml"
        original = path.read_text()
        for field, invalid in (("model", "Display Name"), ("effort", "higher"),
                               ("service_tier", "fast"), ("service_tier", "ultrafast")):
            path.write_text(set_role_option(original, "implementation", field, invalid))
            with self.assertRaisesRegex(rt.AttemptError, rf"implementation\.{field}"):
                self.host.workflow_config(definitions)
        path.write_text(set_role_option(original, "reviewer", "effort", "low"))
        agent = definitions / "agents/architecture-scout.toml"
        instructions = agent.read_text()
        for field in ("model", "model_reasoning_effort", "service_tier"):
            agent.write_text(instructions + f'\n{field} = "override"\n')
            with self.assertRaisesRegex(rt.AttemptError, "specialists inherit"):
                self.host.workflow_config(definitions)
        agent.write_text(instructions)
        config = self.host.workflow_config(definitions)
        codex_home = self.root / "local-codex"
        for name in ("skills", "agents"):
            codex_home.mkdir(exist_ok=True)
            (codex_home / name).symlink_to(definitions / name)
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        with patch.dict(os.environ, CODEX_HOME=str(codex_home)), patch.dict(
                cli["local_codex"].__globals__, DEFINITIONS=definitions, local_config=Mock(return_value=config),
                check_local_models=Mock()) as env, patch.object(os, "execvp") as execute:
            cli["local_codex"]("reviewer")
            role = hs.workflow.role_settings(config, "reviewer")
            env["check_local_models"].assert_called_once_with({"reviewer": role},
                args=rt.codex_specialist_args(True), definitions=config["files"])
            _, argv = execute.call_args.args
            self.assertEqual(argv[argv.index("--model") + 1], role["model"])
            self.assertIn("model_reasoning_effort=low", argv)
            self.assertIn("model_reasoning_effort=low", argv)
            for flag in rt.codex_specialist_args(True):
                self.assertIn(flag, argv)
            self.assertIn('forced_login_method="chatgpt"', argv)
            for flag in rt.CODEX_STANDARD_SPEED_ARGS:
                self.assertIn(flag, argv)
            env["check_local_models"].side_effect = rt.AttemptError("unavailable")
            execute.reset_mock()
            with self.assertRaisesRegex(rt.AttemptError, "unavailable"):
                cli["local_codex"]("reviewer")
            execute.assert_not_called()

    def test_additional_and_nested_specialists_require_inheritance(self):
        definitions = self.root / "definitions"
        shutil.copytree(hs.WORKFLOW, definitions)
        for location in ("extra.toml", "nested/extra.toml"):
            path = definitions / "agents" / location
            path.parent.mkdir(exist_ok=True)
            agent = 'name = "extra"\ndescription = "Fixture"\ndeveloper_instructions = "Read only"\n'
            path.write_text(agent)
            self.host.workflow_config(definitions)
            for option in ("model", "model_reasoning_effort", "service_tier", "sandbox_mode"):
                path.write_text(agent + f'{option} = "override"\n')
                with self.assertRaisesRegex(rt.AttemptError, re.escape("agents/" + location)):
                    self.host.workflow_config(definitions)
            path.unlink()

    def test_local_reviewer_discovery_uses_only_reviewed_agents(self):
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        home = self.root / "local-codex"
        agents = home / "agents"
        agents.mkdir(parents=True)
        name = "agents/architecture-scout.toml"
        (home / name).symlink_to(hs.WORKFLOW / name)
        layer = dict(name=dict(type="user", file=str(home / "config.toml")), config={})
        server = Mock(workspace=self.root)
        server.call.return_value = {"layers": [layer]}
        cli["verify_local_agents"](server, {name})
        layer["config"]["agents"] = {"default_subagent_model": "different"}
        with self.assertRaisesRegex(rt.AttemptError, "agent defaults"):
            cli["verify_local_agents"](server, {name})
        layer["config"].clear()
        (agents / "nested").mkdir()
        (agents / "nested/extra.toml").write_text('model = "different"')
        with self.assertRaisesRegex(rt.AttemptError, "nested/extra.toml"):
            cli["verify_local_agents"](server, {name})

    def test_operator_approval_and_sanitized_logs(self):
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        grant = self.full_grant(42)
        scope = self.root / "scope.json"
        scope.write_text(json.dumps({k: grant[k] for k in ("slug", "commands", "paths", "prerequisites", "remaining")}))
        info = grant | {"source": cli["local_config"]()["source"], "title": "Issue 42",
                        "implementation_seconds": 10, "qualification_seconds": 15}
        with patch("builtins.input", return_value="approve 42"), patch("sys.stdout", new_callable=io.StringIO) as out:
            with patch.dict(cli["approve"].__globals__, operator=Mock(return_value=info)) as env:
                cli["approve"](42, scope)
                env["operator"].assert_called_with("approve", data=grant)
                env["operator"].return_value = dict(approvals={"42": grant}, queue={}, attempts={
                    "42": [dict(status="blocked", reason="private transcript", progress={"turns": []})]})
                cli["inspect_state"]("logs", 42)
                self.assertNotIn("private transcript", out.getvalue())
                self.assertIn("blocked", out.getvalue())

    def test_operator_single_confirmation(self):
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        self.host.config.update(implementation_seconds=36000, qualification_seconds=21600)
        issue = self.host.github.add(42)
        issue["title"] = "AM1 — Define fonts, shaping & text!"
        grant = dict(self.issue_grant(), hosted_corrections=5, plan_amendments=True)
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            hs.show(self.host, SimpleNamespace(action="revision", issue=42))
            info = json.loads(output.getvalue())
        operator = Mock(return_value=info)
        with patch.dict(cli["approve"].__globals__, operator=operator), \
                patch("builtins.input", return_value="approve 42") as confirm, \
                patch("sys.stdout", new_callable=io.StringIO) as out:
            cli["approve"](42)
            confirm.assert_called_once()
            operator.assert_called_with("approve", data=grant)
            for value in ("feat/42-am1-define-fonts-shaping-text", issue["body"], grant["configuration"],
                          "intake=5, plan=5, implementation=10, architecture=5, hosted=5",
                          "implementation and review=36000", "local qualification=21600"):
                self.assertIn(value, out.getvalue())
            confirm.return_value = ""
            operator.reset_mock()
            with self.assertRaisesRegex(rt.AttemptError, "No approval"):
                cli["approve"](42)
            operator.assert_called_once_with("revision", 42)
        for change in (dict(paths=["extra"]), dict(slug="unexpected"), dict(automatic_reload_disabled=False)):
            with self.assertRaises(rt.AttemptError):
                self.authorize(grant | change)

    def test_clippy_probe_uses_private_proc_and_managed_qualification_profile(self):
        unit = (SCRIPT.parent.parent / "playbooks/templates/holy-hs5.service.j2").read_text()
        self.assertIn("ProtectKernelTunables=yes", unit)
        self.assertIn("BindPaths=/proc:/var/lib/holy-hs5/proc:norbind", unit)
        self.assertIn("BindReadOnlyPaths=/etc/holy-hs5/requirements.toml:/etc/codex/requirements.toml", unit)
        self.assertNotIn("CAP_SYS_ADMIN", unit)
        with patch.object(self.host.worker, "run", return_value=(0, b"/usr/bin/readlink\n")) as run:
            self.host.check_clippy_environment()
            commands = [call.args[0] for call in run.call_args_list]
            self.assertEqual(commands[0][-2:], ["/usr/bin/readlink", "/proc/self/exe"])
            self.assertEqual(commands[1][-2:], [hs.RUST / "clippy-driver", "--version"])
            for command in commands:
                self.assertEqual(command[:7], [hs.CODEX, "sandbox", "--include-managed-config", "-P",
                                               "holy-checks", "--enable", "network_proxy"])
            run.return_value = (0, b"")
            with self.assertRaisesRegex(rt.AttemptError, "/proc/self/exe"):
                self.host.check_clippy_environment()

    def test_worker_requires_bound_policy_and_keeps_host_policy_separate(self):
        host = self.host
        worker = self.root / "worker"
        worker.mkdir()
        self.enterContext(patch.object(hs, "SETTINGS", worker / "settings.json"))
        policy = worker / "requirements.toml"
        policy.write_bytes(b"worker policy")
        host.config["checks_policy_digest"] = rt.sha(policy.read_bytes())
        host.launchers()
        host.scope = worker
        with self.assertRaisesRegex(rt.AttemptError, "Managed Codex policy"):
            host.launchers()
        hs.POLICY.write_bytes(policy.read_bytes())
        host.launchers()
        policy.write_bytes(b"unexpected change")
        with self.assertRaisesRegex(rt.AttemptError, "Worker Codex policy"):
            host.launchers()

    def test_runtime_temporary_directory_probe(self):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="hq") as directory:
            root = Path(directory).resolve()
            scratch = root / "temp"
            scratch.mkdir(mode=0o700)

            def probe(target):
                return subprocess.run([sys.executable, "-I", "-c", hs.RUNTIME_TMP_PROBE, str(target)],
                                      capture_output=True).returncode

            self.assertEqual(probe(scratch), 0)
            chromium_socket = hs.RUNTIME_TMP / ("x" * 60) / "DevToolsActivePort"
            self.assertLessEqual(len(os.fsencode(chromium_socket)), 107)
            long = scratch / ("é" * 20)
            long.mkdir(mode=0o700)
            self.assertNotEqual(probe(long), 0)
            alias = root / "alias"
            alias.symlink_to(scratch)
            self.assertNotEqual(probe(alias), 0)
            dotgit = root / ".git"
            dotgit.write_text("gitdir: /elsewhere\n")
            self.assertNotEqual(probe(scratch), 0)
            dotgit.unlink()
            dotgit.mkdir()
            self.assertNotEqual(probe(scratch), 0)
            dotgit.rmdir()
            scratch.chmod(0o755)
            self.assertNotEqual(probe(scratch), 0)

    def test_read_only_requalification_preserves_evidence_and_reviews(self):
        commands = [["cargo", "fmt", "--check"], ["cargo", "test", "--lib", "-p", "browser"],
                    ["cargo", "clippy", "--offline"]] + self.proposal()["scope"]["commands"]
        blocked = self.review("BLOCKED", B=["incomplete qualification"], owner_action="Restore environment")
        self.delegated(self.proposal(commands=commands), self.review(), self.write_candidate, blocked,
                       dict(artifact="Updated report", owner_action=""), self.review(),
                       self.architecture(), self.review(hs.workflow.FINAL))
        host = self.host
        host.poll()
        before = self.current()
        self.assertEqual(before["status"], "awaiting", before.get("reason"))
        p = before["progress"]
        folder = host.evidence_dir(before)
        saved = {path: path.read_bytes() for path in folder.iterdir()}
        tree = p["candidate"]["source_tree"]
        decision = dict(binding=host.owner_question(host.state(), 42)["binding"],
                        requalify=tree, response="Rerun unchanged checks")
        for change in (dict(requalify="0"*40), dict(extend_qualification=1), dict(extend_corrections=1)):
            with self.assertRaises(rt.AttemptError):
                host.answer(42, decision | change)
        source = Path(before["workspace"]) / self.candidate_path
        original = source.read_bytes()
        source.write_bytes(b"drift")
        with self.assertRaisesRegex(rt.AttemptError, "Source or index"):
            host.answer(42, decision)
        source.write_bytes(original)
        host.answer(42, decision)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        # The same command now succeeds in the corrected environment.
        run = rt.Runner.run
        def restored(runner, argv, cwd, **kwargs):
            if argv[-2:] == ["clippy", "--offline"]:
                return 0, b"restored"
            return run(runner, argv, cwd, **kwargs)
        with patch.object(rt.Runner, "run", restored):
            host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        for key in ("id", "base", "approved", "thread", "reviewer_thread", "authorization_revision"):
            self.assertEqual(before[key], after[key])
        latest = after["progress"]
        for key in ("scope", "corrections"):
            self.assertEqual(p[key], latest[key])
        self.assertEqual(latest["turns"][:6], p["turns"])
        self.assertEqual(saved, {path: path.read_bytes() for path in saved})
        candidate = latest["candidate"]
        for key in ("source_tree", "index_tree", "patch", "patch_sha256"):
            self.assertEqual(candidate[key], p["candidate"][key])
        self.assertEqual([q["argv"] for q in candidate["qualification"]], commands)
        self.assertEqual(candidate["qualification"][1]["suites"], [dict(passed=52, failed=0, ignored=0, filtered=1)])
        self.assertTrue(all(not call.open.call_args.kwargs["development"] for call in self.calls[6:]))
        self.assertTrue(all(not entry["writable"] for entry in after["inference"][6:]))
        self.assertIn("Read-only implementation report", self.calls[6].implement.call_args.args[0])
        self.assertEqual(self.calls[7].open.call_args.args[0], before["reviewer_thread"])
        prompt = self.calls[7].implement.call_args.args[0]
        self.assertEqual(json.JSONDecoder().raw_decode(prompt.split("Actual candidate evidence:\n")[1])[0], candidate)
        hs.workflow.verify_draft(after, host.answers(latest))

    def test_requalification_retains_failure_runs_remaining_checks_and_blocks_approval(self):
        commands = [["cargo", "clippy", "--offline"]] + self.proposal()["scope"]["commands"]
        self.delegated(self.proposal(commands=commands), self.review(), self.write_candidate,
                       self.review("BLOCKED", B=["failed"], owner_action="Environment"),
                       dict(artifact="Still failed", owner_action=""), self.review())
        host = self.host
        host.poll()
        info = host.owner_question(host.state(), 42)
        host.answer(42, dict(binding=info["binding"], response="Rerun", requalify=info["reviewed_tree"]))
        host.poll()
        after = self.current()
        self.assertEqual([q["status"] for q in after["qualification"]], [101, 0])
        self.assertEqual(after["status"], "blocked")
        self.assertIn("Mandatory qualification failed", after["reason"])

    @staticmethod
    def worker_state(unit, active="inactive", load="loaded"):
        return f"Id={unit}\nLoadState={load}\nActiveState={active}\n".encode()

    def test_recovery_worker_states_require_both_expected_loaded_stopped_units(self):
        primary = self.worker_state(hs.UNIT)
        peer = self.worker_state(hs.PEER)
        platform = self.host.platform = Mock()
        for separator in (b"", b"\n"):
            platform.run.return_value = (0, primary + separator + peer)
            self.assertTrue(self.host.workers_stopped())
        platform.run.return_value = (0, peer + b"\n" + self.worker_state(hs.UNIT, "failed"))
        self.assertTrue(self.host.workers_stopped())
        for bad in (b"", primary, primary + primary, primary + peer + b"malformed\n",
                    primary + self.worker_state("unexpected.service"),
                    primary + self.worker_state(hs.PEER, load="not-found"),
                    *(primary + self.worker_state(hs.PEER, state)
                      for state in ("active", "activating", "deactivating", "reloading", "unknown", " inactive", ""))):
            with self.subTest(output=bad):
                platform.run.return_value = (0, bad)
                self.assertFalse(self.host.workers_stopped())

    def qualification_recovery_checkpoint(self, *answers, architecture_limit=None):
        host = self.host
        host.platform = Mock()
        host.platform.run.return_value = (0, self.worker_state(hs.UNIT) + b"\n" + self.worker_state(hs.PEER))
        worker = self.root / "worker-policy"
        worker.mkdir()
        self.enterContext(patch.object(hs, "SETTINGS", worker / "settings.json"))
        worker_policy = worker / "requirements.toml"
        worker_policy.write_bytes(hs.POLICY.read_bytes())
        host.config.update(checks_policy_digest=rt.sha(hs.POLICY.read_bytes()),
                           implementation_seconds=120, qualification_seconds=120)
        definitions = self.root / "definitions"
        shutil.copytree(hs.WORKFLOW, definitions)
        config = definitions / "config.toml"
        settings = re.sub(r'^model = ".*"$', 'model = "gpt-6.3-astra"', config.read_text(), flags=re.M)
        if architecture_limit is not None:
            settings = re.sub(r"(?m)^architecture = \d+$", f"architecture = {architecture_limit}", settings)
        config.write_text(settings)
        old_programs = dict(host.workflow_config()["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(definitions, host.config, previous_programs=old_programs)
        commands = [["cargo", "fmt", "--check"], ["cargo", "clippy", "--offline"]] + self.proposal()["scope"]["commands"]
        report = dict(artifact="Read-only qualification report", owner_action="")
        with patch.object(host, "workflow_config", return_value=old):
            self.delegated(self.proposal(commands=commands), self.review(), self.write_candidate,
                           self.review("BLOCKED", B=["first infrastructure failure"], owner_action="Repair"),
                           report, self.review("BLOCKED", B=["remaining infrastructure failure"]), *answers)
            host.poll()
            info = host.owner_question(host.state(), 42)
            host.answer(42, dict(binding=info["binding"], response="One unchanged rerun",
                                 requalify=info["reviewed_tree"]))
            with host.ledger.transaction(write=True) as state:
                state["attempts"]["42"][-1]["progress"]["continuation"] = dict(
                    previous="0"*64, revision=old["revision"], at=0)
            host.poll()
        before = self.current()
        progress = before["progress"]
        self.assertEqual(before["status"], "blocked", before.get("reason"))
        self.assertEqual([q["status"] for q in progress["candidate"]["qualification"]], [0, 101, 0])
        self.assertEqual(len(progress["owner_answers"]), 1)
        review = progress["turns"][-1]["sha256"]
        grant = hs.workflow.qualification_recovery(before, review, 1)
        for bad_review, bad_index in ((review, 2), ("0"*64, 1)):
            with self.assertRaises(rt.AttemptError):
                hs.workflow.qualification_recovery(before, bad_review, bad_index)
        worker_policy.write_bytes(hs.POLICY.read_bytes() + hs.RUNTIME_TMP_RULE)
        host.config["checks_policy_digest"] = rt.sha(worker_policy.read_bytes())
        new = host.workflow_config(definitions)
        root = self.root / "revisions"
        shutil.copytree(definitions, root / new["source"])
        shutil.copytree(definitions, root / old["source"])
        active = self.root / "active"
        active.symlink_to(root / old["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=active, REVISIONS=root))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
        return before, dict(source=new["source"], rollback=False, previous_programs=old_programs,
                            qualification_recovery=grant)

    def request_qualification_recovery(self, attempt, action):
        hs.update_controls(self.host, SimpleNamespace(action="retry", issue=self.number,
                                                     qualification_recovery=(attempt, action)))

    def run_recovery_preflight(self, attempt):
        host = self.host
        with host.ledger.transaction(write=True) as state:
            state["paused"] = False
        self.request_qualification_recovery(attempt, "preflight")
        host.poll()
        ready = self.current()
        self.assertEqual(ready["status"], "blocked", ready["reason"])
        self.assertEqual(ready["progress"]["qualification_recovery"]["state"], "ready", ready["reason"])
        return ready

    def test_infrastructure_recovery_preserves_full_run_and_independent_review(self):
        before, request = self.qualification_recovery_checkpoint(
            dict(artifact="Reviewed rerun evidence", owner_action=""), self.review(),
            self.architecture(), self.review(hs.workflow.FINAL))
        host = self.host
        old = before["progress"]
        folder = host.evidence_dir(before)
        saved = {file: file.read_bytes() for file in folder.iterdir()}
        for key, value in (("base", "a"*40), ("index", "b"*40), ("manifest", "c"*64),
                           ("patch", "d"*64), ("authorization", "e"*64), ("failed_index", 0),
                           ("implementation_left", 1), ("corrections", {})):
            with self.subTest(key=key), self.assertRaises(rt.AttemptError):
                host.activate(dict(request, qualification_recovery=request["qualification_recovery"] | {key: value}))
        with patch.dict(host.config, poll_seconds=600), self.assertRaisesRegex(rt.AttemptError, "registered"):
            host.activate(request)
        worker_policy = hs.SETTINGS.with_name("requirements.toml")
        policy_data = worker_policy.read_bytes()
        worker_policy.write_bytes(b"# unrelated policy change\n" + policy_data)
        with patch.dict(host.config, checks_policy_digest=rt.sha(worker_policy.read_bytes())):
            with self.assertRaisesRegex(rt.AttemptError, "retain the worker policy"):
                host.activate(request)
        worker_policy.write_bytes(policy_data)
        inactive = host.platform.run.return_value
        host.platform.run.return_value = (0, self.worker_state(hs.UNIT, "active") + b"\n" + self.worker_state(hs.PEER))
        with self.assertRaisesRegex(rt.AttemptError, "Stop both workers"):
            host.activate(request)
        host.platform.run.return_value = inactive
        with host.ledger.transaction(write=True) as state:
            state["approvals"]["43"] = before["approved"]
        with self.assertRaisesRegex(rt.AttemptError, "Configuration pinned"):
            host.activate(request)
        with host.ledger.transaction(write=True) as state:
            state["approvals"].pop("43")
        source = Path(before["workspace"]) / self.candidate_path
        data = source.read_bytes()
        source.write_bytes(b"drift")
        with self.assertRaisesRegex(rt.AttemptError, "Source or index"):
            host.activate(request)
        source.write_bytes(data)
        rev = host.activate(request)
        authorized = self.current()
        self.assertEqual(authorized["status"], "blocked")
        for key in ("qualification_left", "implementation_left", "authorization_revision", "thread", "reviewer_thread"):
            self.assertEqual(before[key], authorized[key], key)
        self.assertEqual(authorized["progress"]["continuation_history"][-1], old["continuation"])
        self.assertEqual(authorized["progress"]["corrections"], old["corrections"])
        with self.assertRaises(rt.AttemptError):
            host.activate(request)
        with self.assertRaises(rt.AttemptError):
            self.request_qualification_recovery(before["id"], "execute")
        ready = self.run_recovery_preflight(before["id"])
        self.assertEqual(ready["qualification"], before["qualification"])
        self.assertEqual(ready["inference"], before["inference"])
        self.assertEqual(saved, {file: file.read_bytes() for file in folder.iterdir()})
        with patch.object(host, "qualify_changes") as qualify:
            host.poll()
            qualify.assert_not_called()
        self.request_qualification_recovery(before["id"], "execute")
        with self.assertRaises(rt.AttemptError):
            self.request_qualification_recovery(before["id"], "execute")
        run = rt.Runner.run

        def restored(runner, argv, cwd, **kwargs):
            if argv[-2:] == ["clippy", "--offline"]:
                return 0, b"restored"
            return run(runner, argv, cwd, **kwargs)

        with patch.object(rt.Runner, "run", restored):
            host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertEqual(after["progress"]["qualification_recovery"]["state"], "passed")
        self.assertEqual(after["progress"]["corrections"], old["corrections"])
        self.assertLess(after["implementation_left"], before["implementation_left"])
        self.assertLess(after["qualification_left"], before["qualification_left"])
        self.assertEqual(saved, {file: file.read_bytes() for file in saved})
        new = after["progress"]["candidate"]
        self.assertNotEqual(new["environment"]["policy"], old["candidate"]["environment"]["policy"])
        self.assertEqual([q["status"] for q in new["qualification"]], [0, 0, 0])
        self.assertEqual(new["source_tree"], old["candidate"]["source_tree"])
        for i, role in enumerate(("implementation", "reviewer"), len(before["inference"])):
            entry = after["inference"][i]
            self.assertEqual((entry["configuration"], entry["role"], entry["writable"]), (rev, role, False))
            self.assertEqual(entry["role_settings"]["model"], "gpt-6.3-astra")
            self.assertIn("Verify actual execution", self.calls[i].implement.call_args.args[0])

    def test_failed_infrastructure_recovery_remains_blocked(self):
        before, request = self.qualification_recovery_checkpoint()
        host = self.host
        host.activate(request)
        self.run_recovery_preflight(before["id"])
        self.request_qualification_recovery(before["id"], "execute")
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "blocked")
        self.assertEqual(after["inference"], before["inference"])
        self.assertEqual(after["progress"]["qualification_recovery"]["state"], "failed")
        self.assertEqual([q["status"] for q in after["progress"]["candidate"]["qualification"]], [0, 101, 0])
        with patch.object(host, "qualify_changes") as qualify:
            host.poll()
            qualify.assert_not_called()
        for action in ("preflight", "execute"):
            with self.assertRaises(rt.AttemptError):
                self.request_qualification_recovery(before["id"], action)

    def test_completed_failed_recovery_can_continue_only_with_fresh_infrastructure_review(self):
        before, request = self.qualification_recovery_checkpoint(
            dict(artifact="Read-only second recovery report", owner_action=""), self.review(),
            self.architecture(), self.review("REVISE", A=["Missing architecture analysis"]), architecture_limit=0)
        host = self.host
        host.activate(request)
        self.run_recovery_preflight(before["id"])
        self.request_qualification_recovery(before["id"], "execute")
        host.poll()
        failed = self.current()
        p = failed["progress"]
        consumed = p["qualification_recovery"]
        self.assertEqual((failed["status"], consumed["state"]), ("blocked", "failed"))
        self.assertEqual(failed["inference"], before["inference"])
        self.assertEqual([q["status"] for q in p["candidate"]["qualification"]], [0, 101, 0])
        review, manifest = consumed["review"]["sha256"], consumed["manifest"]
        folder = host.evidence_dir(failed)
        saved = {file: file.read_bytes() for file in folder.iterdir()}
        invalid = [None, ("b"*64, "c"*64), (manifest["sha256"], review)]
        for after in invalid:
            with self.subTest(after=after), self.assertRaises(rt.AttemptError):
                hs.workflow.qualification_recovery(failed, review, 1, after=after)
        grant = hs.workflow.qualification_recovery(failed, review, 1, (manifest["sha256"], "c"*64))
        self.assertEqual(grant["prior_recovery"], rt.sha(rt.json_bytes(consumed)))
        self.assertEqual(grant["manifest"], manifest["sha256"])
        self.assertEqual(grant["ordinal"], 2)

        old = host.workflow_config()
        programs = old["programs"] | {"hs5_runtime.py": "d"*64}
        load = hs.workflow.load

        def installed(directory, settings, *, previous_programs=None):
            return load(directory, settings, previous_programs=previous_programs or programs)

        self.enterContext(patch.object(hs.workflow, "load", installed))
        new = host.workflow_config()
        shutil.copytree(hs.WORKFLOW.resolve(), hs.REVISIONS / new["source"])
        with host.ledger.transaction(write=True) as state:
            state["paused"] = True
        next_request = dict(source=new["source"], rollback=False, previous_programs=old["programs"],
                            qualification_recovery=grant)
        for key in ("record_sha256", "failed_manifest", "prior_recovery"):
            with self.subTest(key=key), self.assertRaises(rt.AttemptError):
                host.activate(next_request | {"qualification_recovery": grant | {key: "e"*64}})
        evidence = folder / manifest["file"]
        evidence.write_bytes(b"changed")
        with self.assertRaises(rt.AttemptError):
            host.activate(next_request)
        evidence.write_bytes(saved[evidence])
        with patch.dict(host.config, poll_seconds=600), self.assertRaisesRegex(rt.AttemptError, "registered"):
            host.activate(next_request)
        revision = host.activate(next_request)
        reserved = self.current()
        self.assertEqual(reserved["progress"]["qualification_recovery_history"], [consumed])
        self.assertEqual(reserved["progress"]["qualification_recovery"]["previous"], manifest)
        for k in ("implementation_left", "qualification_left", "authorization_revision", "thread", "reviewer_thread"):
            self.assertEqual(reserved[k], failed[k])
        with self.assertRaises(rt.AttemptError):
            host.activate(next_request)
        with self.assertRaises(rt.AttemptError):
            self.request_qualification_recovery(before["id"], "execute")
        self.run_recovery_preflight(before["id"])
        self.request_qualification_recovery(before["id"], "execute")
        run = rt.Runner.run

        def restored(runner, argv, cwd, **kwargs):
            if argv[-2:] == ["clippy", "--offline"]:
                return 0, b"restored"
            return run(runner, argv, cwd, **kwargs)

        with patch.object(rt.Runner, "run", restored):
            host.poll()
        final = self.current()
        recovered = final["progress"]["qualification_recovery"]
        self.assertEqual(final["status"], "blocked", final.get("reason"))
        self.assertEqual(final["reason"], hs.workflow.exhausted("architecture"))
        self.assertEqual(recovered["state"], "passed")
        self.assertEqual(recovered["manifest"]["file"], "candidate-recovery-2.json")
        self.assertEqual([q["log"] for q in final["qualification"]],
                         [f"qualification-recovery-2-{i}.log" for i in range(1, 4)])
        self.assertEqual(final["progress"]["qualification_recovery_history"], [consumed])
        self.assertEqual(final["progress"]["corrections"], p["corrections"])
        self.assertEqual(saved, {file: file.read_bytes() for file in saved})
        for k in ("source_tree", "index_tree", "patch_sha256"):
            self.assertEqual(final["progress"]["candidate"][k], p["candidate"][k])
        first = len(failed["inference"])
        for turn, role in zip(final["inference"][first:first+2], ("implementation", "reviewer"), strict=True):
            self.assertEqual((turn["configuration"], turn["role"], turn["writable"]), (revision, role, False))
            self.assertEqual(turn["role_settings"]["model"], "gpt-6.3-astra")

        state = host.state()
        progress = final["progress"]
        writer = progress["approved_implementation"]
        successful = recovered["manifest"]
        self.assertEqual(progress["turns"][writer]["candidate_manifest"], successful)
        self.assertEqual(progress["turns"][writer+1]["verdict"], "APPROVE")
        self.assertNotEqual(manifest["sha256"], successful["sha256"])
        question = host.owner_question(state, 42)
        self.assertEqual(question["binding"]["candidate_sha256"], successful["sha256"])
        self.assertEqual(question["binding"]["source_tree"], progress["candidate"]["source_tree"])

        approved_manifest = folder / successful["file"]
        approved_bytes = approved_manifest.read_bytes()
        approved_manifest.unlink()
        with self.assertRaises(FileNotFoundError) as missing:
            host.owner_question(state, 42)
        self.assertEqual(missing.exception.filename, str(approved_manifest))
        hs.atomic(approved_manifest, saved[evidence])
        with self.assertRaisesRegex(rt.AttemptError, "qualification report changed"):
            host.owner_question(state, 42)
        approved_manifest.write_bytes(approved_bytes)
        wrong = deepcopy(state)
        wrong["attempts"]["42"][-1]["progress"]["turns"][writer]["candidate_manifest"] = manifest
        with self.assertRaisesRegex(rt.AttemptError, "manifest differs"):
            host.owner_question(wrong, 42)
        evidence.write_bytes(b"altered archived failure")
        with self.assertRaisesRegex(rt.AttemptError, "qualification report changed"):
            host.owner_question(state, 42)
        evidence.write_bytes(saved[evidence])

        host.answer(42, dict(binding=question["binding"], response="Complete the architecture analysis",
                             extend_corrections=1))
        self.assertEqual(self.current()["progress"]["owner_answers"][-1]["binding"], question["binding"])
        self.assertEqual(saved, {file: file.read_bytes() for file in saved})

    def test_failed_recovery_confirmation_attests_to_exact_infrastructure_review(self):
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        configuration = cli["configuration"]
        attempt = "42-1-12345678"
        failed, review, source = "a"*64, "b"*64, "c"*64
        args = SimpleNamespace(operation="apply", revision=source, continue_qualification=(attempt, "d"*64, "0"),
                               after_failed_recovery=(failed, review))
        request = dict(source=source, qualification_recovery=dict(attempt=attempt, failed_manifest=failed,
                       infrastructure_review=review, record_sha256="e"*64))
        with patch.dict(configuration.__globals__, prepare_qualification_recovery=Mock(return_value=("f"*64, request, True)),
                        display=Mock(), operator=Mock()) as env, patch.object(subprocess, "run") as run, \
                patch.object(sys, "stdout", io.StringIO()) as output, patch("builtins.input") as confirm:
            confirm.return_value = f"requalify all {attempt} after {failed}"
            with self.assertRaisesRegex(rt.AttemptError, "No qualification recovery submitted"):
                configuration(args)
            run.assert_not_called()
            env["operator"].assert_not_called()
            self.assertIn("genuine independent infrastructure review", output.getvalue())
            for digest in (failed, review, source):
                self.assertIn(digest, output.getvalue())
            confirm.return_value = f"attest and requalify all {attempt} after {failed}"
            configuration(args)
            self.assertEqual(run.call_count, 2)
            env["operator"].assert_called_once_with("activate", data=request)

    def test_interrupted_infrastructure_recovery_cannot_reexecute_after_restart(self):
        before, request = self.qualification_recovery_checkpoint()
        host = self.host
        host.activate(request)
        self.run_recovery_preflight(before["id"])
        self.request_qualification_recovery(before["id"], "execute")
        run = rt.Runner.run

        def interrupt(runner, argv, cwd, **kwargs):
            if argv[-2:] == ["fmt", "--check"]:
                raise KeyboardInterrupt
            return run(runner, argv, cwd, **kwargs)

        with patch.object(rt.Runner, "run", interrupt):
            with self.assertRaises(KeyboardInterrupt):
                host.poll()
        interrupted = self.current()
        self.assertEqual(interrupted["status"], "qualifying")
        self.assertEqual(interrupted["progress"]["qualification_recovery"]["state"], "executing")
        host.recover()
        after = self.current()
        self.assertEqual(after["status"], "blocked")
        self.assertEqual(after["inference"], before["inference"])
        self.assertEqual(after["progress"]["qualification_recovery"]["state"], "failed")
        self.assertLessEqual(after["qualification_left"], before["qualification_left"])
        with patch.object(host, "qualify_changes") as qualify:
            host.poll()
            qualify.assert_not_called()

    def test_recovery_preflight_failure_and_interruption_preserve_unused_authorization(self):
        before, request = self.qualification_recovery_checkpoint()
        host = self.host
        host.activate(request)
        with host.ledger.transaction(write=True) as state:
            state["paused"] = False
        run = rt.Runner.run
        for interrupted in (False, True):
            def unavailable(runner, argv, cwd, **kwargs):
                if hs.RUNTIME_TMP_PROBE in argv:
                    if interrupted:
                        raise KeyboardInterrupt
                    return 1, b"runtime unavailable"
                return run(runner, argv, cwd, **kwargs)

            self.request_qualification_recovery(before["id"], "preflight")
            with patch.object(rt.Runner, "run", unavailable):
                if interrupted:
                    with self.assertRaises(KeyboardInterrupt):
                        host.poll()
                    host.recover()
                else:
                    host.poll()
            after = self.current()
            self.assertEqual(after["status"], "blocked")
            self.assertEqual(after["progress"]["qualification_recovery"]["state"], "authorized")
            self.assertEqual(after["qualification"], before["qualification"])
            self.assertEqual(after["inference"], before["inference"])
            self.assertLess(after["qualification_left"], before["qualification_left"])
            self.assertEqual(after["progress"]["corrections"], before["progress"]["corrections"])
            with patch.object(host, "qualify_changes") as qualify:
                host.poll()
                qualify.assert_not_called()
            with self.assertRaises(rt.AttemptError):
                hs.update_controls(host, SimpleNamespace(action="retry", issue=self.number))
        self.run_recovery_preflight(before["id"])

    def test_recovery_rechecks_configuration_and_evidence_after_preflight(self):
        before, request = self.qualification_recovery_checkpoint()
        host = self.host
        host.activate(request)
        self.run_recovery_preflight(before["id"])
        with patch.dict(host.config, poll_seconds=600), self.assertRaises(rt.AttemptError):
            self.request_qualification_recovery(before["id"], "execute")
        self.request_qualification_recovery(before["id"], "execute")
        run = rt.Runner.run
        evidence = host.evidence_dir(before) / before["progress"]["turns"][-1]["file"]

        def change_evidence(runner, argv, cwd, **kwargs):
            self.assertNotEqual(argv[-2:], ["fmt", "--check"], "qualification crossed the execution boundary")
            result = run(runner, argv, cwd, **kwargs)
            if hs.RECOVERY_PROBE in argv:
                evidence.write_bytes(b"changed")
            return result

        with patch.object(rt.Runner, "run", change_evidence):
            host.poll()
        after = self.current()
        self.assertEqual(after["status"], "blocked")
        self.assertEqual(after["progress"]["qualification_recovery"]["state"], "authorized")
        self.assertEqual(after["qualification"], before["qualification"])
        self.assertEqual(after["inference"], before["inference"])

    def test_owner_question_continues_same_failed_candidate_after_activation(self):
        host = self.host
        programs = dict(host.workflow_config()["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        self.enterContext(patch.object(hs, "SETTINGS", self.root / "settings.json"))
        host.config["checks_policy_digest"] = rt.sha(hs.POLICY.read_bytes())
        current = host.workflow_config()
        commands = [["cargo", "test"]]*5 + [["cargo", "clippy", "--offline"]]*2 + self.proposal()["scope"]["commands"]
        blocked = self.review("BLOCKED", owner_action="Restore isolated Clippy",
                              A=["repair lifecycle"], B=["test real boundaries"], C=["hosted later"])
        def fix(path):
            self.assertEqual((path / self.candidate_path).read_text(), "implementation\n")
            (path / self.candidate_path).write_text("corrected\n")
            return dict(artifact="corrected", owner_action="")
        with patch.object(host, "workflow_config", return_value=old):
            self.delegated(self.proposal(commands=commands), self.review(), self.write_candidate, blocked,
                           fix, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
            host.poll()
        before = self.current()
        self.assertEqual(before["status"], "awaiting", before.get("reason"))
        self.assertEqual(len(before["qualification"]), 6)
        self.assertEqual(before["qualification"][-1]["status"], 101)
        folder = host.evidence_dir(before)
        retained = {f: f.read_bytes() for f in folder.iterdir()}
        info = host.owner_question(host.state(), 42)
        for field in ("owner_action", "A", "B", "C", "next_prompt"):
            self.assertEqual(info[field], blocked[field])
        binding = info["binding"]
        self.assertEqual(binding["sha256"], rt.sha(retained[folder / "workflow-6.json"]))
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
        request = dict(source=current["source"], rollback=False, previous_programs=programs)
        with self.assertRaisesRegex(rt.AttemptError, "checkpoint"):
            host.activate(dict(request, question=[before["id"], "f"*64]))
        request["question"] = [before["id"], binding["sha256"]]
        with patch.dict(host.config, qualification_seconds=123), self.assertRaisesRegex(rt.AttemptError, "settings"):
            host.activate(request)
        host.activate(request)
        self.assertEqual(self.current()["progress"]["corrections"]["implementation"], 0)
        decision = dict(binding=binding, response="Environment resolved. Preserve all requirements.")
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        decision["binding"] = host.owner_question(host.state(), 42)["binding"]
        log = folder / "qualification-5-6.log"
        log.write_bytes(b"edited")
        with self.assertRaisesRegex(rt.AttemptError, "evidence changed"):
            host.answer(42, decision)
        log.write_bytes(retained[log])
        host.answer(42, dict(decision, extend_qualification=10))
        queued = self.current()
        self.assertEqual(queued["progress"]["continuation"]["previous"], old["revision"])
        self.assertEqual(hs.workflow.binding(queued), current["revision"])
        self.assertEqual(queued["implementation_left"], before["implementation_left"])
        self.assertEqual(queued["qualification_left"], before["qualification_left"] + 10)
        self.assertEqual(queued["progress"]["qualification_extension"],
                         dict(original=15, consumed=15-before["qualification_left"], additional=10,
                              limit=25, remaining=before["qualification_left"]+10, question=binding["sha256"]))
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        host.poll()
        self.assertEqual(len(self.calls), 6)
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertEqual(len(host.state()["attempts"]["42"]), 1)
        for key in ("id", "approved", "authorization_revision", "thread", "reviewer_thread", "base", "workspace"):
            self.assertEqual(after[key], before[key])
        p = after["progress"]
        self.assertEqual(p["turns"][:6], before["progress"]["turns"])
        self.assertEqual(p["scope"], before["progress"]["scope"])
        self.assertEqual(p["corrections"]["implementation"], 1)
        self.assertEqual([q["argv"] for q in p["candidate"]["qualification"]], commands)
        self.assertNotEqual(p["candidate"]["source_tree"], before["progress"]["candidate"]["source_tree"])
        for i in (6, 7):
            self.assertEqual(self.calls[i].open.call_args.kwargs["last_turn"], p["turns"][i-2]["turn"])
            self.assertIn(decision["response"], self.calls[i].implement.call_args.args[0])
        self.assertIn("repair lifecycle", self.calls[6].implement.call_args.args[0])
        self.assertEqual(hs.workflow.verify_draft(after, host.answers(p)), rt.sha(rt.json_bytes(p["candidate"])))
        self.assertEqual(retained, {f: f.read_bytes() for f in retained})

    def previous_implementation_limit(self):
        # These recovery cases reproduce an attempt pinned to a single correction.
        prior = shutil.copytree(hs.WORKFLOW, self.root / "prior")
        path = prior / "config.toml"
        path.write_text(path.read_text().replace("implementation = 10\n", "implementation = 1\n"))
        self.enterContext(patch.object(hs, "WORKFLOW", prior))

    def exhausted_review(self, *following):
        def correct(path):
            candidate = path / self.candidate_path
            candidate.write_text(candidate.read_text() + "correction\n")
            return dict(artifact="corrected", owner_action="")

        commands = [["cargo", "test"]]*5 + [["cargo", "clippy", "--offline"]]*2 + self.proposal()["scope"]["commands"]
        self.delegated(self.proposal(commands=commands), self.review(), self.write_candidate,
                       self.review("BLOCKED", owner_action="Restore Clippy"), correct,
                       self.review("REVISE", A=["late terminal"], next_prompt="freeze preview evidence"),
                       correct, *following)
        host = self.host
        host.poll()
        binding = host.owner_question(host.state(), 42)["binding"]
        host.answer(42, dict(binding=binding, response="Clippy restored", extend_qualification=10))
        host.poll()
        self.assertEqual(self.current()["reason"], hs.workflow.exhausted("implementation"))
        return self.assert_inspect_owner_question()

    def test_exhausted_review_continues_after_prior_activation(self):
        self.previous_implementation_limit()
        host = self.host
        host.config.update(implementation_seconds=5400, qualification_seconds=1800)
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        prior = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        with patch.object(host, "workflow_config", return_value=prior):
            info = self.exhausted_review(self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        before = self.current()
        p = before["progress"]
        folder = host.evidence_dir(before)
        retained = {f: f.read_bytes() for f in folder.iterdir()}
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        previous = dict(previous="b"*64, revision=prior["revision"], question=p["turns"][5]["sha256"], at=1)
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={prior["source"]: prior["revision"]})
            state["attempts"]["42"][-1]["progress"]["continuation"] = previous
        request = dict(source=current["source"], rollback=False, previous_programs=programs,
                       question=[before["id"], info["binding"]["sha256"]])
        with patch.dict(host.config, qualification_seconds=123), self.assertRaisesRegex(rt.AttemptError, "settings"):
            host.activate(request)
        host.activate(request)
        with self.assertRaises(rt.AttemptError):
            host.activate(request)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, dict(binding=info["binding"], response="stale", extend_corrections=1))
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        def operator(action, issue, data=None):
            if action == "question":
                return host.owner_question(host.state(), issue)
            self.assertEqual(action, "answer")
            host.answer(issue, data)
        args = ["holy", "answer", "42", "--extend-corrections", "1",
                "--extend-implementation", "1800", "--extend-qualification", "1200"]
        confirm = ["extend 42 corrections 1", "extend 42 implementation 1800", "extend 42 qualification 1200",
                   "Keep the approved scope", "answer 42"]
        with patch.dict(cli["main"].__globals__, operator=operator), patch.object(sys, "argv", args), \
                patch("sys.stdout", new_callable=io.StringIO) as out:
            for n in (0, 1, 2, 4):
                with patch("builtins.input", side_effect=confirm[:n]+["no"]), self.assertRaises(rt.AttemptError):
                    cli["main"]()
                self.assertEqual(self.current()["status"], "blocked")
            with patch("builtins.input", side_effect=confirm):
                cli["main"]()
            for value in ("late terminal", "freeze preview evidence", "consumed", "new_remaining", "7200", "3010"):
                self.assertIn(value, out.getvalue())
        queued = self.current()
        progress = queued["progress"]
        self.assertEqual(progress["continuation_history"], [previous])
        self.assertEqual(progress["continuation"]["previous"], prior["revision"])
        self.assertEqual(hs.workflow.binding(queued), current["revision"])
        self.assertEqual(progress["qualification_extension"], p["qualification_extension"])
        self.assertEqual(progress["owner_answers"][:-1], p["owner_answers"])
        allocation = progress["budget_extension"]["allocation"]
        for key, limit, extra in (("implementation", 5400, 1800), ("qualification", 1810, 1200)):
            left = before[key+"_left"]
            self.assertEqual(allocation[key]["consumed"], limit-left)
            self.assertEqual(allocation[key]["new_limit"], limit+extra)
            self.assertEqual(queued[key+"_left"], left+extra)
        self.assertEqual(progress["corrections"]["implementation"], 2)
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        for key in ("id", "thread", "reviewer_thread", "workspace", "base", "approved", "authorization_revision"):
            self.assertEqual(after[key], before[key])
        for i in (8, 9):
            self.assertEqual(self.calls[i].open.call_args.kwargs["last_turn"], p["turns"][i-2]["turn"])
        prompt = self.calls[8].implement.call_args.args[0]
        self.assertIn("freeze preview evidence", prompt)
        self.assertIn(confirm[3], prompt)
        final = after["progress"]
        self.assertEqual(final["scope"], p["scope"])
        self.assertEqual([q["argv"] for q in final["candidate"]["qualification"]], p["scope"]["commands"])
        self.assertNotEqual(final["candidate"]["source_tree"], p["candidate"]["source_tree"])
        hs.workflow.verify_draft(after, host.answers(final))
        self.assertEqual(retained, {f: f.read_bytes() for f in retained})

    def test_exhausted_architecture_with_prior_extension_and_denied_peer(self):
        self.previous_implementation_limit()
        host = self.host
        host.config.update(implementation_seconds=5400, qualification_seconds=1800)
        peer = copy(self)
        peer.number, peer.host = 43, copy(host)
        peer.host.slot = 1
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        fixes = dict(self.architecture(), verdict="NEEDS FIXES", A=["rounded exact fit"])
        def repair(path):
            source = path / self.candidate_path
            source.write_text(source.read_text() + "preserve fitted height\n")
            return dict(artifact="corrected containment", owner_action="")
        with patch.object(host, "workflow_config", return_value=old), patch.object(
                peer.host, "workflow_config", return_value=old):
            first = self.exhausted_review(self.review(), *([fixes, repair, self.review()]*5),
                                          fixes, repair, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
            host.answer(42, dict(binding=first["binding"], response="fix", extend_corrections=1))
            host.poll()
            self.assertEqual(self.current().get("reason"), hs.workflow.exhausted("architecture"))
            peer.delegated(peer.proposal(), peer.review(), peer.write_candidate, peer.fail_native("cyberPolicy"))
            peer.host.poll()
            question = host.owner_question(host.state(), 42)
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
            state["attempts"]["42"][-1]["progress"]["continuation"] = dict(
                previous="b"*64, revision=old["revision"], question=first["binding"]["sha256"])
        before, other = self.current(), peer.current()
        p = before["progress"]
        denied = [other["id"], peer.native["id"], other["progress"]["candidate"]["source_tree"]]
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        request = dict(source=current["source"], rollback=False, previous_programs=programs,
                       question=[before["id"], question["binding"]["sha256"]], turns=[denied])
        with self.assertRaises(rt.AttemptError):
            host.activate(dict(request, turns=[]))
        host.activate(request)
        info = host.owner_question(host.state(), 42)
        self.assertEqual(info["artifact"], fixes["artifact"])
        self.assertEqual(info["binding"]["budgets"]["corrections"]["consumed"], 5)
        decision = dict(binding=info["binding"], response="preserve constraints", extend_corrections=1)
        for bad in (dict(binding=question["binding"]), dict(extend_corrections=2), dict(extend_qualification=1)):
            with self.assertRaises(rt.AttemptError):
                host.answer(42, decision | bad)
        with patch.object(host, "snapshot", return_value={}), self.assertRaisesRegex(rt.AttemptError, "Source"):
            host.answer(42, decision)
        host.answer(42, decision)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        queued = self.current()
        for key in ("id", "thread", "reviewer_thread", "approved", "implementation_left", "qualification_left"):
            self.assertEqual(queued[key], before[key])
        q = queued["progress"]
        for key in ("budget_extension", "qualification_extension", "candidate", "turns", "scope"):
            self.assertEqual(q[key], p[key])
        self.assertEqual(q["continuation_history"][-1], p["continuation"])
        self.assertEqual(q["architecture_extension"]["question"], p["turns"][-1]["sha256"])
        self.assertEqual(q["corrections"], dict(p["corrections"], architecture=6))
        self.assertNotIn("approved_implementation", q)
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        prompt = self.calls[-4].implement.call_args.args[0]
        self.assertIn("rounded exact fit", prompt)
        self.assertIn(decision["response"], prompt)
        self.assertNotEqual(after["progress"]["candidate"]["source_tree"], p["candidate"]["source_tree"])
        hs.workflow.verify_draft(after, host.answers(after["progress"]))
        self.assertEqual(peer.current()["status"], "blocked")
        self.assertEqual(peer.current()["inference"], other["inference"])

    def test_exhausted_independent_architecture_review_extends_once(self):
        host = self.host
        host.config.update(implementation_seconds=300, qualification_seconds=120)
        revise = self.review("REVISE", B=["exact fit evidence"], next_prompt="test both sides")
        self.delegated(self.proposal(), self.review(),
                       *([self.write_candidate, self.review(), self.architecture(), revise]*7))
        host.poll()
        info = self.assert_inspect_owner_question()
        self.assertEqual(info["binding"]["role"], "reviewer")
        self.assertEqual(info["next_prompt"], "test both sides")
        request = dict(binding=info["binding"], response="retain coverage", extend_corrections=1)
        host.answer(42, request)
        host.poll()
        self.assertIn("test both sides", self.calls[-4].implement.call_args.args[0])
        self.assertEqual(self.current()["reason"], hs.workflow.exhausted("architecture"))
        with self.assertRaises(rt.AttemptError):
            host.owner_question(host.state(), 42)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, request)

    def test_exhausted_draft_architecture_keeps_existing_pr_and_grant(self):
        host = self.host
        host.config.update(implementation_seconds=300, qualification_seconds=120)
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        prior = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        def repair(path):
            (path / self.candidate_path).write_text(f"fix {len(self.calls)}\n")
            return dict(artifact="correction", owner_action="")
        with patch.object(host, "workflow_config", return_value=prior):
            self.publication(self.review("NOT READY", A=["golden"]), repair, self.review(), self.architecture(),
                             self.review("REVISE", A=["numeric fallback"]), repair, self.review(),
                             self.architecture(), self.review(hs.workflow.FINAL), delegated=True,
                             capacity=host.config["backlog"])
            host.poll()
            self.hosted("failure")
            with host.ledger.transaction(write=True) as state:
                state["attempts"]["42"][-1]["progress"]["corrections"]["architecture"] = prior["corrections"]["architecture"]
            host.poll()
        before = self.current()
        p = before["progress"]
        self.assertEqual(before["reason"], hs.workflow.exhausted("architecture"))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={prior["source"]: prior["revision"]})
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        host.activate(dict(source=current["source"], rollback=False, previous_programs=programs,
                           question=[before["id"], p["turns"][-1]["sha256"]]))
        for change in (dict(head="a"*40), dict(target="b"*40), dict(ready_sha256="c"*64)):
            state = host.state()
            state["attempts"]["42"][-1]["publication"].update(change)
            with self.assertRaises(rt.AttemptError):
                host.owner_question(state, 42)
        binding = host.owner_question(host.state(), 42)["binding"]
        self.assertEqual(binding["draft"]["head"], self.ref)
        decision = dict(binding=binding, response="resolve both", extend_corrections=1)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, dict(decision, extend_qualification=1))
        host.answer(42, decision)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        queued = self.current()
        for key in ("approved", "publication", "thread", "reviewer_thread", "implementation_left", "qualification_left"):
            self.assertEqual(before[key], queued[key])
        self.assertEqual(queued["progress"]["corrections"], dict(p["corrections"], architecture=6))
        self.assertNotIn("approved_implementation", queued["progress"])
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertIn("numeric fallback", self.calls[-4].implement.call_args.args[0])
        hs.workflow.verify_draft(after, host.answers(after["progress"]))
        host.poll()
        self.assertEqual(self.current()["status"], "hosted-ci")
        self.assertEqual(self.current()["publication"]["pr"], before["publication"]["pr"])
        self.assertEqual(self.writes.count("/pulls"), 1)

    def test_draft_architecture_additional_allocation_is_cumulative(self):
        host = self.host
        host.config.update(implementation_seconds=300, qualification_seconds=120)
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        prior = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        def repair(path):
            (path / self.candidate_path).write_text(f"fix {len(self.calls)}\n")
            return dict(artifact="correction", owner_action="")
        cycle = [repair, self.review(), self.architecture(), self.review("REVISE", A=["ratio fallback"])]
        with patch.object(host, "workflow_config", return_value=prior):
            self.publication(self.review("NOT READY", A=["golden"]), *(cycle * 7), delegated=True,
                             capacity=host.config["backlog"])
            host.poll()
            self.hosted("failure")
            with host.ledger.transaction(write=True) as state:
                state["attempts"]["42"][-1]["progress"]["corrections"]["architecture"] = 5
            host.poll()
            first = host.owner_question(host.state(), 42)["binding"]
            with self.assertRaises(rt.AttemptError):
                host.answer(42, dict(binding=first, response="fix", extend_corrections=5))
            host.answer(42, dict(binding=first, response="fix", extend_corrections=1))
            host.poll()
        before = self.current()
        p = before["progress"]
        self.assertEqual(p["corrections"]["architecture"], 6)
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={prior["source"]: prior["revision"]})
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        host.activate(dict(source=current["source"], rollback=False, previous_programs=programs,
                           question=[before["id"], p["turns"][-1]["sha256"]]))
        binding = host.owner_question(host.state(), 42)["binding"]
        self.assertEqual(binding["budgets"]["corrections"],
                         dict(original=5, limit=6, consumed=6, remaining=0, max_additional=5))
        decision = dict(binding=binding, response="resolve together", extend_corrections=5)
        for change in (dict(binding=first), dict(extend_implementation=1), dict(extend_qualification=1),
                       dict(extend_corrections=6), dict(extend_corrections=True), dict(extend_corrections=0)):
            with self.assertRaises(rt.AttemptError):
                host.answer(42, dict(decision, **change))
        host.answer(42, decision)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        queued = self.current()
        q = queued["progress"]
        for key in ("approved", "publication", "thread", "reviewer_thread", "implementation_left", "qualification_left"):
            self.assertEqual(queued[key], before[key])
        for key in ("candidate", "scope", "turns"):
            self.assertEqual(q[key], p[key])
        self.assertEqual(q["architecture_extension_history"], [p["architecture_extension"]])
        self.assertEqual(q["owner_answers"][:-1], p["owner_answers"])
        self.assertEqual(q["corrections"], dict(p["corrections"], architecture=7))
        self.assertEqual(q["architecture_extension"]["allocation"]["corrections"]["new_limit"], 11)
        hs.update_controls(host, SimpleNamespace(action="resume"))
        start = len(self.calls)
        host.poll()
        after = self.current()
        self.assertEqual(after["reason"], hs.workflow.exhausted("architecture"))
        self.assertEqual(after["progress"]["corrections"], dict(p["corrections"], architecture=11))
        self.assertEqual(len(self.calls)-start, 5*4)
        for left, call in zip(range(4, -1, -1), self.calls[start+3::4], strict=True):
            self.assertIn(f'"corrections_remaining": {left}', call.implement.call_args.args[0])
        with self.assertRaises(rt.AttemptError):
            host.owner_question(host.state(), 42)

    def architecture_amendment(self, *following):
        self.previous_implementation_limit()
        host = self.host
        host.config.update(implementation_seconds=5400, qualification_seconds=1800)
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        prior = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        def propose(path):
            self.assertTrue((path / "candidate" / self.candidate_path).exists())
            return self.proposal(paths=[self.candidate_path, "shell.rs"], commands=before["progress"]["scope"]["commands"])
        def fix(path):
            (path / "shell.rs").write_text("wake")
            return dict(artifact="wake test", owner_action="")
        blocked = self.review("BLOCKED", A=["initial tab stalls"], owner_action="Authorize shell.rs")
        with patch.object(host, "workflow_config", return_value=prior):
            old = self.exhausted_review(self.review(), self.architecture(), blocked, propose, self.review(),
                                        fix, *following)
            host.answer(42, dict(binding=old["binding"], response="fix", extend_corrections=1,
                                 extend_implementation=1800, extend_qualification=1200))
            host.poll()
            previous = dict(previous="b"*64, revision=prior["revision"], question=old["binding"]["sha256"], at=1)
            with host.ledger.transaction(write=True) as s:
                s.update(paused=True, configurations={prior["source"]: prior["revision"]})
                p = s["attempts"]["42"][-1]["progress"]
                p.update(continuation=previous, continuation_history=[{"question": "c"*64}])
                p["corrections"]["plan"] = prior["corrections"]["plan"]
            before = self.current()
            original = host.owner_question(host.state(), 42)["binding"]
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        request = dict(source=current["source"], rollback=False, previous_programs=programs,
                       question=[before["id"], original["sha256"]])
        host.activate(request)
        info = host.owner_question(host.state(), 42)["binding"]
        self.assertEqual(info["amendment"]["budgets"]["qualification"]["limit"], 3010)
        self.assertEqual(info["amendment"]["budgets"]["implementation"]["limit"], 7200)
        manifest = host.evidence_dir(before) / f'candidate-{before["progress"]["approved_implementation"]+1}.json'
        original_bytes = manifest.read_bytes()
        manifest.write_bytes(b"{}")
        with self.assertRaisesRegex(rt.AttemptError, "approved implementation"):
            host.owner_question(host.state(), 42)
        manifest.write_bytes(original_bytes)
        decision = dict(binding=info, response="fix wake", amend_path="shell.rs")
        for change in (dict(binding=original), dict(amend_path="other.rs"), dict(extend_corrections=1),
                       dict(extend_qualification=1801), dict(extend_implementation=5401)):
            with self.assertRaises(rt.AttemptError):
                host.answer(42, decision | change)
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        def operator(action, issue, data=None):
            if action == "question":
                return host.owner_question(host.state(), issue)
            host.answer(issue, data)
        args = ["holy", "answer", "42", "--amend-path", "shell.rs", "--extend-implementation", "1800",
                "--extend-qualification", "600"]
        confirm = ["amend 42 shell.rs", "extend 42 implementation 1800", "extend 42 qualification 600",
                   "fix wake", "answer 42"]
        with patch.dict(cli["main"].__globals__, operator=operator), patch.object(sys, "argv", args), patch("sys.stdout"):
            with patch("builtins.input", return_value="no"), self.assertRaises(rt.AttemptError):
                cli["main"]()
            with patch("builtins.input", side_effect=confirm):
                cli["main"]()
        queued = self.current()
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        self.assertEqual(queued["progress"]["scope"], before["progress"]["scope"])
        self.assertEqual(queued["implementation_left"], before["implementation_left"]+1800)
        self.assertEqual(queued["qualification_left"], before["qualification_left"]+600)
        with patch.dict(cli["inspect_state"].__globals__, operator=lambda _: host.state(), display=Mock()) as env:
            cli["inspect_state"]("inspect", 42)
            row = env["display"].call_args.args[0]["attempts"][-1]
            self.assertEqual(row["amendment_allocation"]["qualification"]["new_limit"], 3610)
            self.assertEqual(row["amendment"]["path"], "shell.rs")
            self.assertNotIn("fix wake", json.dumps(row))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        return before, previous

    def test_architecture_amendment_on_previously_extended_attempt(self):
        host = self.host
        before, previous = self.architecture_amendment(self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        for k in ("approved", "thread", "reviewer_thread", "id", "base", "authorization_revision"):
            self.assertEqual(before[k], after[k])
        p = after["progress"]
        for k in ("qualification_extension", "budget_extension"):
            self.assertEqual(p[k], before["progress"][k])
        self.assertEqual(p["continuation_history"], before["progress"]["continuation_history"]+[previous])
        self.assertEqual(p["turns"][:-6], before["progress"]["turns"])
        self.assertEqual(p["corrections"], dict(before["progress"]["corrections"], architecture=1))
        self.assertEqual([x["stage"] for x in p["turns"][-6:]], ["plan"]*2+["implementation"]*2+["architecture"]*2)
        self.assertEqual(p["scope"], dict(before["progress"]["scope"], paths=[self.candidate_path, "shell.rs"]))
        self.assertEqual(len(after["qualification"]), 8)
        hs.workflow.verify_draft(after, host.answers(p))

    def test_policy_migration_resumes_review_after_extensions_and_amendment(self):
        host = self.host
        def fix(path):
            self.assertEqual((path / "shell.rs").read_text(), "wake")
            (path / "shell.rs").write_text("wake\n")
            return dict(artifact="formatted", owner_action="")
        self.architecture_amendment(self.review("REVISE", A=["formatting"], next_prompt="format this assertion"),
                                    fix, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        before = self.current()
        self.assertEqual(before["reason"], hs.workflow.exhausted("implementation"))
        p = before["progress"]
        checkpoint = p["turns"][-1]
        folder = host.evidence_dir(before)
        retained = {f: f.read_bytes() for f in folder.iterdir()}
        with host.ledger.transaction(write=True) as state:
            state["paused"] = True
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        local = cli["local_config"]()
        request = {}
        def operator(action, issue=None, data=None):
            if action == "status":
                return host.state()
            if action == "activate":
                request.update(data)
                return "requested"
            with patch("sys.stdout", new_callable=io.StringIO) as out:
                hs.show(host, SimpleNamespace(action=action, issue=issue))
                return json.loads(out.getvalue())
        args = ["holy", "config", "apply", "--revision", local["source"], "--migrate-policy",
                before["id"], checkpoint["sha256"], "36000", "21600"]
        with patch.dict(cli["main"].__globals__, operator=operator), patch.object(sys, "argv", args), \
                patch("sys.stdout"), patch.object(subprocess, "run") as run:
            with patch("builtins.input", return_value="no"), self.assertRaises(rt.AttemptError):
                cli["main"]()
            run.assert_not_called()
            with patch("builtins.input", return_value="migrate " + before["id"]) as confirm:
                cli["main"]()
            confirm.assert_called_once()
            self.assertIn("holy_hs5_migration=36000:21600", run.call_args_list[0].args[0][-1])
        migration = request["migration"]
        self.assertEqual(migration["previous_limits"]["implementation"], 2)
        self.assertEqual(migration["times"]["implementation"]["limit"], 9000)
        self.assertEqual(migration["times"]["qualification"]["limit"], 3610)
        self.assertEqual(migration["consumed"], p["corrections"])
        shutil.copytree(cli["DEFINITIONS"], hs.REVISIONS / local["source"])
        host.config.update(implementation_seconds=36000, qualification_seconds=21600)
        for bad in (dict(question=[before["id"], "f"*64]), dict(migration=dict(migration, tree="f"*40)),
                    dict(migration=dict(migration, hosted_corrections=6)), dict(rollback=True)):
            with self.assertRaises(rt.AttemptError):
                host.activate(request | bad)
        with patch.dict(host.config, qualification_seconds=21601), self.assertRaises(rt.AttemptError):
            host.activate(request)
        path = Path(before["workspace"]) / "shell.rs"
        path.write_text("changed since review")
        with self.assertRaisesRegex(rt.AttemptError, "Source or index"):
            host.activate(request)
        path.write_text("wake")
        log = folder / p["candidate"]["qualification"][0]["log"]
        log.write_bytes(b"changed")
        with self.assertRaises(rt.AttemptError):
            host.activate(request)
        log.write_bytes(retained[log])
        self.assertEqual(self.current(), before)
        revision = host.activate(request)
        with self.assertRaises(rt.AttemptError):
            host.activate(request)
        queued = self.current()
        self.assertEqual(queued["status"], "answered")
        self.assertEqual(hs.workflow.binding(queued), revision)
        self.assertEqual(hs.workflow.execution_policy(queued)["hosted_corrections"], 5)
        self.assertEqual(queued["progress"]["continuation_history"], p["continuation_history"]+[p["continuation"]])
        for name, old, new in (("implementation", 9000, 36000), ("qualification", 3610, 21600)):
            self.assertAlmostEqual(queued[name+"_left"], new - (old - before[name+"_left"]))
        self.assertEqual(queued["progress"]["candidate"], p["candidate"])
        host.poll()
        self.assertEqual(len(self.calls), len(p["turns"]))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertIn("format this assertion", self.calls[-4].implement.call_args.args[0])
        self.assertIn("amend_plan", self.calls[-4].implement.call_args.kwargs["schema"]["properties"])
        self.assertEqual(self.calls[-3].open.call_args.kwargs["last_turn"], checkpoint["turn"])
        for key in ("id", "approved", "authorization_revision", "thread", "reviewer_thread", "base", "branch"):
            self.assertEqual(after[key], before[key])
        for key in ("owner_answers", "budget_extension", "qualification_extension", "scope", "amendments"):
            self.assertEqual(after["progress"][key], p[key])
        self.assertEqual(after["progress"]["turns"][:-4], p["turns"])
        self.assertEqual(after["inference"][:-4], before["inference"])
        config = host.workflow_config()
        for entry in after["inference"][-4:]:
            self.assertEqual(entry["configuration"], revision)
            self.assertEqual(entry["role_settings"], hs.workflow.role_settings(config, entry["role"], self.number))
        self.assertEqual(after["progress"]["corrections"], dict(p["corrections"], implementation=3))
        self.assertEqual([q["argv"] for q in after["qualification"]], p["scope"]["commands"])
        self.assertEqual(retained, {f: f.read_bytes() for f in retained})
        hs.workflow.verify_draft(after, host.answers(after["progress"]))

    def test_exhausted_review_is_one_shot_and_evidence_bound(self):
        self.previous_implementation_limit()
        host = self.host
        binding = self.exhausted_review(self.review("REVISE", A=["still incorrect"]))["binding"]
        decision = dict(binding=binding, response="Correct in scope", extend_corrections=1)
        before = self.current()
        for change in (dict(extend_corrections=True), dict(extend_corrections=2), dict(extend_implementation=11),
                       dict(extend_qualification=16), dict(extend_implementation=0),
                       *(dict(binding=dict(binding, **{k: "stale"})) for k in binding)):
            with self.assertRaises(rt.AttemptError):
                host.answer(42, decision | change)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, dict(binding=binding, response="clarification only"))
        for name in (binding["file"], "candidate-7.json", "qualification-7-8.log"):
            path = host.evidence_dir(before) / name
            original = path.read_bytes()
            path.write_bytes(original + b" ")
            with self.assertRaises(rt.AttemptError):
                host.answer(42, decision)
            path.write_bytes(original)
        with patch.dict(host.config, implementation_seconds=11), self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        self.assertEqual(self.current(), before)
        host.answer(42, decision)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        host.poll()
        self.assertEqual(self.current()["status"], "blocked")
        self.assertEqual(self.current()["progress"]["turns"][-1]["verdict"], "REVISE")
        with self.assertRaises(rt.AttemptError):
            host.owner_question(host.state(), 42)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        host.poll()
        self.assertEqual(len(self.calls), 10)

    def test_exhausted_review_requires_retained_authorization(self):
        self.previous_implementation_limit()
        binding = self.exhausted_review()["binding"]
        hs.update_controls(self.host, SimpleNamespace(action="withdraw", issue=42))
        with self.assertRaises(rt.AttemptError):
            self.host.answer(42, dict(binding=binding, response="Correct", extend_corrections=1))
        self.assertNotIn("budget_extension", self.current()["progress"])

    def test_owner_answer_rejects_stale_untrusted_or_over_budget_decisions(self):
        host = self.host
        self.delegated(self.proposal(), self.review(), self.write_candidate,
                       self.review("BLOCKED", owner_action="Need decision", A=["wrong lifecycle"]))
        host.poll()
        record = self.current()
        binding = host.owner_question(host.state(), 42)["binding"]
        decision = dict(binding=binding, response="Retain scope")
        for change in (dict(response=" "), dict(paths=["extra"]), dict(extend_qualification=True),
                       dict(extend_qualification=-1), dict(extend_qualification=16),
                       *(dict(binding=dict(binding, **{k: "stale"})) for k in binding)):
            with self.assertRaises(rt.AttemptError):
                host.answer(42, decision | change)
        self.assertEqual(record, self.current())
        path = host.evidence_dir(record) / binding["file"]
        original = path.read_bytes()
        path.write_bytes(original + b" ")
        with self.assertRaisesRegex(rt.AttemptError, "evidence changed"):
            host.answer(42, decision)
        path.write_bytes(original)
        with host.ledger.transaction(write=True) as state:
            state["attempts"]["42"][-1]["progress"]["corrections"]["implementation"] = 10
        with self.assertRaisesRegex(rt.AttemptError, "exhausted"):
            host.answer(42, dict(decision, extend_qualification=5))
        self.assertEqual(self.current()["qualification_left"], record["qualification_left"])
        hs.update_controls(host, SimpleNamespace(action="withdraw", issue=42))
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)

    def test_owner_answer_source_drift_stops_before_writer(self):
        self.delegated(self.proposal(), self.review(), self.write_candidate,
                       self.review("BLOCKED", owner_action="Need decision", A=["wrong lifecycle"]))
        self.host.poll()
        info = self.host.owner_question(self.host.state(), 42)
        self.host.answer(42, dict(binding=info["binding"], response="Use existing scope"))
        (Path(self.current()["workspace"]) / self.candidate_path).write_text("unreviewed drift\n")
        self.host.poll()
        self.assertIn("Workspace differs", self.current()["reason"])
        self.assertEqual(len(self.calls), 6)

    def test_operator_answer_requires_confirmation_and_preserves_time(self):
        host = self.host
        self.delegated(self.proposal(), self.review("BLOCKED", owner_action="Clarify intent", B=["ambiguity"]))
        host.poll()
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        def operator(action, issue, data=None):
            if action == "question":
                return host.owner_question(host.state(), issue)
            self.assertEqual(action, "answer")
            host.answer(issue, data)
        args = SimpleNamespace(action="question", issue=42, extend_qualification=None)
        before = self.current()
        with patch.dict(cli["decision"].__globals__, operator=operator), patch("sys.stdout", new_callable=io.StringIO) as out:
            cli["decision"](args)
            self.assertIn("Clarify intent", out.getvalue())
            self.assertIn("ambiguity", out.getvalue())
            args.action = "answer"
            with patch("builtins.input", side_effect=["clarify", "no"]), self.assertRaises(rt.AttemptError):
                cli["decision"](args)
            args.extend_qualification = 5
            with patch("builtins.input", side_effect=["clarify", "answer 42"]), self.assertRaises(rt.AttemptError):
                cli["decision"](args)
            args.extend_qualification = None
            self.assertEqual(self.current(), before)
            with patch("builtins.input", side_effect=["clarify", "answer 42"]):
                cli["decision"](args)
        after = self.current()
        self.assertEqual(after["qualification_left"], before["qualification_left"])
        self.assertEqual(after["progress"]["owner_answers"][0]["response"], "clarify")
        self.assertNotIn("qualification_extension", after["progress"])

    def test_delegated_plan_requires_independent_scope_approval(self):
        first = self.proposal(paths=["unrelated.txt"])
        final = self.proposal()
        grant = self.delegated(first, self.review("REVISE", A=["wrong file"]), final, self.review(),
                               self.write_candidate, self.review(), self.architecture(),
                               self.review(hs.workflow.FINAL))
        self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "publishing", record.get("reason"))
        self.assertEqual(record["approved"], hs.approval(grant))
        self.assertEqual(record["progress"]["scope"], final["scope"])
        self.assertEqual(record["qualification"][0]["argv"], final["scope"]["commands"][0])
        self.assertEqual(record["publication"]["paths"], [self.candidate_path])
        self.assertIn("unrelated.txt", self.calls[3].implement.call_args.args[0])
        self.calls[3].skills.assert_called_once_with(hs.SKILL_ROOT, (hs.workflow.SKILLS[1],))
        self.assertIn("wrong file", self.calls[4].implement.call_args.args[0])
        self.assertIn(json.dumps(final["scope"]), self.calls[5].implement.call_args.args[0])
        self.assertIn(self.candidate_path, self.calls[6].implement.call_args.args[0])
        self.assertTrue(all(not call.open.call_args.kwargs["development"] for call in self.calls[:6]))
        record["progress"]["scope"]["paths"].append("extra")
        with self.assertRaisesRegex(rt.AttemptError, "differs from"):
            hs.workflow.verify_draft(record, self.host.answers(record["progress"]))

    def evidence_dependency(self, state="closed", *, number=41, reference="Foundation1", commit=None):
        milestone = {"number": 7, "title": "Foundation", "html_url": f"https://github.com/{TEST_REPO}/milestone/7"}
        issue = self.host.github.items[self.number]
        issue["milestone"] = milestone
        dependency = self.host.github.add(number, label=False)
        dependency.update(title=f"{reference} — Foundation contract", state=state, milestone=milestone)
        if state == "closed":
            dependency["state_reason"] = "completed"
            self.host.github.timeline[number] = [dict(event="cross-referenced", source={"issue": {"pull_request": {
                "url": f"https://api.github.com/repos/{TEST_REPO}/pulls/{number+100}"}}})]
            head = commit or self.host.base
            self.host.github.pulls.append(dict(number=number+100, merged=True, state="closed", head={"sha": head},
                                               merge_commit_sha=head, body=f"Closes #{number}",
                                               base={"ref": "master", "repo": {"full_name": TEST_REPO}}))
        return issue

    def inspect_issue(self):
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            hs.show(self.host, SimpleNamespace(action="inspect", issue=self.number))
        return json.loads(out.getvalue())

    def assert_inspect_owner_question(self):
        question = self.host.owner_question(self.host.state(), self.number)
        row = self.inspect_issue()["attempts"][-1]
        self.assertTrue(row["owner_decision_required"])
        self.assertEqual(row["owner_decision_status"], "available")
        self.assertEqual(row["next_action"], f"Run holy question {self.number}")
        return question

    def test_retained_dependency_failure_cannot_be_hidden_by_proactive_qualification(self):
        host = self.host
        self.delegated(self.proposal(prerequisites=[41]), self.review("BLOCKED", B=["Resolve the prerequisite"]),
                       self.review(), self.write_candidate, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        self.evidence_dependency()
        self.evidence_dependency(number=40)
        with patch.object(hs.workflow, "EVIDENCE_PROTOCOL", 0):
            host.poll()
        before = self.current()
        request = dict(attempt=before["id"], review=before["progress"]["turns"][-1]["sha256"])
        host.recover_plan_review(self.number, request | {
            "selectors": [{"kind": "prerequisite", "reference": "Foundation1"}]})
        host.poll()
        self.assertEqual(self.current()["status"], "blocked", self.current().get("reason"))
        self.assertEqual(len(self.calls), 4)
        self.assertIn("--review-evidence-recheck", self.inspect_issue()["attempts"][-1]["next_action"])
        host.github.items[40]["title"] = "Unrelated contract"
        host.recover_plan_review(self.number, request, recheck=True)
        host.poll()
        self.assertEqual(self.current()["status"], "publishing", self.current().get("reason"))

    def test_combined_retained_recheck_uses_the_required_job_in_either_order(self):
        host = self.host
        self.delegated(self.proposal(prerequisites=[41]), self.review("BLOCKED", B=["Resolve prerequisite and readiness"]),
                       self.review())
        self.evidence_dependency()
        self.evidence_dependency(number=40)
        host.poll()  # A proactive qualification receipt already exists on this checkpoint.
        original = self.current()
        request = dict(attempt=original["id"], review=original["progress"]["turns"][-1]["sha256"])
        host.recover_plan_review(self.number, request | {"selectors": [
            {"kind": "prerequisite", "reference": "Foundation1"}, {"kind": "qualification"}]})
        host.poll()
        self.assertEqual(self.current()["status"], "blocked", self.current().get("reason"))
        self.assertEqual(len(self.calls), 4)
        self.assertEqual([job["origin"] for job in self.current()["progress"]["evidence_jobs"]], ["proactive", "legacy"])
        with self.assertRaisesRegex(rt.AttemptError, "remains unresolved"):
            # Admission must still reject the unsupported plan before preparing a writer.
            with (patch.object(hs.workflow, "approval_pair", return_value=(2, 3)),
                  patch.object(hs.workflow, "verify_decisions")):
                checkpoint = self.current()
                checkpoint["status"] = "plan-approved"
                checkpoint["progress"]["scope"] = self.proposal(prerequisites=[41])["scope"]
                host.start_planned(checkpoint, host.evidence_dir(checkpoint))
        with host.ledger.transaction(write=True) as state:
            jobs = state["attempts"][str(self.number)][-1]["progress"]["evidence_jobs"]
            jobs.reverse()
        self.assertIn("--review-evidence-recheck", self.inspect_issue()["attempts"][-1]["next_action"])
        host.github.items[40]["title"] = "Unrelated contract"
        host.recover_plan_review(self.number, request, recheck=True)
        with patch.object(host, "start_planned"):
            host.poll()
        self.assertEqual(self.current()["status"], "plan-approved", self.current().get("reason"))
        self.assertEqual(len(self.calls), 5)

    def test_retained_open_prerequisite_parks_the_independently_approved_plan(self):
        host = self.host
        self.delegated(self.proposal(prerequisites=[41]), self.review("BLOCKED", B=["Verify the prerequisite"]), self.review())
        self.evidence_dependency("open")
        with patch.object(hs.workflow, "EVIDENCE_PROTOCOL", 0):
            host.poll()
        original = self.current()
        host.recover_plan_review(self.number, dict(attempt=original["id"], review=original["progress"]["turns"][-1]["sha256"],
                                                  selectors=[{"kind": "prerequisite", "reference": "Foundation1"}]))
        host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        self.assertIn("Waiting for prerequisite issues [41]", record["reason"])
        self.assertFalse(Path(record["workspace"]).exists())
        self.assertEqual(self.inspect_issue()["attempts"][-1]["recovery"], "waiting-prerequisite")

    def prerequisite_replan(self, *, retained, omit):
        host = self.host
        selector = {"kind": "prerequisite", "reference": "Foundation1"}
        revised = self.proposal(prerequisites=[41])
        correction = self.review("REVISE", B=["Declare the required foundation."])
        if retained:
            initial = [self.review("BLOCKED", B=["Verify the required foundation."]), correction]
        else:
            initial = [self.review("REQUEST_EVIDENCE", evidence_requests=[selector]),
                       dict(correction, required_prerequisites=[41])]
        self.delegated(self.proposal(), *initial, revised, self.review(),
                       self.proposal() if omit else revised, self.review(),
                       self.write_candidate, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        self.evidence_dependency("open")
        if retained:
            with patch.object(hs.workflow, "EVIDENCE_PROTOCOL", 0):
                host.poll()
            old = self.current()
            host.recover_plan_review(self.number, dict(attempt=old["id"], review=old["progress"]["turns"][-1]["sha256"],
                                                      selectors=[selector]))
        host.poll()
        parked = self.current()
        self.assertIn("Waiting for prerequisite issues [41]", parked["reason"])
        self.assertFalse(Path(parked["workspace"]).exists())
        host.base = host.git(host.canonical, "commit-tree", host.tree, "-p", host.base, "-m", "Merge foundation")
        self.evidence_dependency(commit=host.base)
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["dependency_poll_at"] = 0
        host.poll()
        replanned = self.current()
        writer_prompt, reviewer_prompt = [call.implement.call_args.args[0] for call in self.calls[-2:]]
        host.github.items[41]["state"] = "open"
        host.poll()
        record = self.current()
        self.assertEqual(record["id"], parked["id"])
        self.assertEqual(record["base"], host.base)
        self.assertEqual(record["progress"]["corrections"]["plan"], parked["progress"]["corrections"]["plan"] + 1)
        if omit:
            self.assertEqual(record["status"], "blocked", record.get("reason"))
            self.assertIn("Missing required prerequisites in plan: [41]", record["reason"])
            self.assertNotIn("approved_plan", record["progress"])
            self.assertIn('"required_prerequisites": [41]', writer_prompt)
            self.assertIn('"integration_commit":', reviewer_prompt)
            self.assertFalse(Path(record["workspace"]).exists())
        else:
            self.assertEqual(replanned["status"], "plan-approved", replanned.get("reason"))
            self.assertIn("Waiting for prerequisite issues [41]", record["reason"])
            self.assertFalse(Path(record["workspace"]).exists())
            host.github.items[41]["state"] = "closed"
            with host.ledger.transaction(write=True) as state:
                state["attempts"][str(self.number)][-1]["dependency_poll_at"] = 0
            host.poll()
            self.assertEqual(self.current()["status"], "publishing", self.current().get("reason"))
            self.assertEqual(self.current()["progress"]["scope"]["prerequisites"], [41])

    def test_established_written_prerequisite_cannot_be_omitted_during_replan(self):
        self.prerequisite_replan(retained=False, omit=True)

    def test_retained_written_prerequisite_cannot_be_omitted_during_replan(self):
        self.prerequisite_replan(retained=True, omit=True)

    def test_replanned_written_prerequisite_is_revalidated_at_admission(self):
        self.prerequisite_replan(retained=False, omit=False)

    def test_replanned_retained_prerequisite_is_revalidated_at_admission(self):
        self.prerequisite_replan(retained=True, omit=False)

    def proactive_qualification_stop(self, *following):
        self.delegated(self.proposal(), self.review(), *following)
        unavailable = dict(result="unavailable", families=["python3"], observed_at=time.time(),
                           checks=[{"check": "tool", "status": "failed"}])
        with patch.object(self.host, "probe_qualification", return_value=unavailable):
            self.host.poll()
        blocked = self.current()
        self.assertEqual(blocked["reason"], "Planned qualification capability is unavailable")
        self.assertEqual(blocked["progress"]["turns"][-1]["verdict"], "APPROVE")
        self.assertNotIn("approved_plan", blocked["progress"])
        return blocked

    def test_dispatcher_blocked_proactive_qualification_rechecks_before_fresh_review(self):
        host = self.host
        blocked = self.proactive_qualification_stop(self.review(), self.write_candidate, self.review(), self.architecture(),
                                                    self.review(hs.workflow.FINAL))
        progress = blocked["progress"]
        review = progress["turns"][-1]
        receipt = progress["evidence_jobs"][0]["receipt"]
        directory = host.evidence_dir(blocked)
        saved = {ref["file"]: (directory / ref["file"]).read_bytes() for ref in (receipt, review)}
        row = self.inspect_issue()["attempts"][-1]
        self.assertEqual(row["recovery"], "evidence-recheck")
        self.assertIn(review["sha256"], row["next_action"])
        request = dict(attempt=blocked["id"], review=review["sha256"])
        with self.assertRaises(rt.AttemptError):
            host.recover_plan_review(self.number, request | {"review": "0"*64}, recheck=True)
        path = directory / receipt["file"]
        path.write_bytes(saved[receipt["file"]] + b" ")
        with self.assertRaisesRegex(rt.AttemptError, "Protected qualification report changed"):
            host.recover_plan_review(self.number, request, recheck=True)
        path.write_bytes(saved[receipt["file"]])
        host.recover_plan_review(self.number, request, recheck=True)
        with patch.object(host, "app", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            host.poll()
        self.assertEqual(len(self.calls), 4)
        host.recover()
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["retry_at"] = 0
        with patch.object(host, "probe_qualification", side_effect=AssertionError("Repeated probe")):
            host.poll()
        record = self.current()
        self.assertEqual(record["status"], "publishing", record.get("reason"))
        self.assertEqual(record["reviewer_thread"], blocked["reviewer_thread"])
        self.assertEqual(record["progress"]["corrections"]["plan"], progress["corrections"]["plan"])
        self.assertEqual(record["progress"]["turns"][3], review)
        self.assertEqual(record["progress"]["approved_plan_review"], 4)
        self.assertEqual(saved, {name: (directory / name).read_bytes() for name in saved})
        hs.workflow.verify_draft(record, host.record_answers(record))

    def test_dispatcher_blocked_proactive_qualification_recheck_fails_closed_once(self):
        host = self.host
        blocked = self.proactive_qualification_stop()
        request = dict(attempt=blocked["id"], review=blocked["progress"]["turns"][-1]["sha256"])
        with self.assertRaises(rt.AttemptError):
            host.recover_plan_review(self.number, request | {"selectors": [{"kind": "qualification"}]})
        self.assertIsNone(host.evidence_recheck(dict(blocked, reason="Unrelated dispatcher failure"), request["review"]))
        host.recover_plan_review(self.number, request, recheck=True)
        unavailable = dict(result="unavailable", families=["python3"], observed_at=time.time(), checks=[])
        with patch.object(host, "probe_qualification", return_value=unavailable):
            host.poll()
        self.assertEqual(self.current()["status"], "blocked")
        self.assertFalse(Path(blocked["workspace"]).exists())
        self.assertEqual(len(self.calls), 4)
        row = self.inspect_issue()["attempts"][-1]
        self.assertEqual(row["recovery"], "operator_required")
        self.assertIn("holy health", row["next_action"])
        self.assertNotIn("--review-evidence-recheck", row["next_action"])
        with self.assertRaises(rt.AttemptError):
            host.recover_plan_review(self.number, request, recheck=True)

    def test_failed_restored_candidate_has_one_bound_recheck_and_fresh_independent_review(self):
        entered = []
        def sentinel(workspace):
            entered.append(workspace)
            raise KeyboardInterrupt
        self.restored_command_fixture(self.review(), sentinel)
        blocked = self.current()
        self.assertEqual(blocked["reason"], hs.PLAN_QUALIFICATION_UNAVAILABLE)
        p = blocked["progress"]
        review, job = p["turns"][-1], p["evidence_jobs"][-1]
        request = dict(attempt=blocked["id"], review=review["sha256"])
        self.assertEqual(self.inspect_issue()["attempts"][-1]["recovery"], "evidence-recheck")
        path = Path(blocked["workspace"]) / self.candidate_path
        original = path.read_bytes()
        path.write_bytes(original + b"drift")
        with self.assertRaisesRegex(rt.AttemptError, "Source or index changed"):
            self.host.recover_plan_review(self.number, request, recheck=True)
        path.write_bytes(original)
        self.assertEqual(self.current(), blocked)
        with patch.object(self.host, "capability_environment", return_value="b"*64):
            self.host.recover_plan_review(self.number, request, recheck=True)
            with self.assertRaises(rt.AttemptError):
                self.host.recover_plan_review(self.number, request, recheck=True)
            with patch.object(self.host, "start_planned"):
                self.host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            after = fresh["progress"]
            self.assertEqual(after["candidate"], p["candidate"])
            self.assertEqual(after["corrections"], p["corrections"])
            self.assertEqual(after["turns"][-2], review)
            self.assertEqual(after["turns"][-1]["thread"], blocked["reviewer_thread"])
            self.assertEqual(after["turns"][-1]["evidence_input"]["coverage"]["ipv4_loopback"]["status"], "verified")
            self.assertEqual(after["evidence_jobs"][-1]["previous_receipts"], [job["receipt"]])
            self.assertEqual(len(fresh["inference"]), len(blocked["inference"]) + 1)
            self.assertEqual(fresh["qualification_left"], blocked["qualification_left"])
            hs.workflow.verify_decisions(fresh, self.host.record_answers(fresh))
            self.assertFalse(entered)
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
            self.assertEqual(entered, [Path(blocked["workspace"])])

    def waiting_plan(self, *following, named=True):
        self.host.config.update(implementation_seconds=180, qualification_seconds=120)
        plan = self.proposal(commands=[["python3", "-I", "network_test.py"]])
        responses = [plan]
        if named:
            request = dict(kind="qualification", capabilities=["ipv4_loopback"])
            responses += [self.review("REVISE", A=["Correct scope"], B=["Verify the runner"]),
                          plan | {"evidence_requests": [request]}, plan | {"artifact": "Corrected plan"}]
        self.delegated(*responses, self.review(), *following)
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        accepted = self.current()
        self.assertEqual(accepted["status"], "plan-approved", accepted.get("reason"))
        return accepted

    def assert_automatic_refresh_reserved(self, accepted):
        current = self.current()
        p = current["progress"]
        review = accepted["progress"]["turns"][-1]
        self.assertEqual(current["status"], "answered", current.get("reason"))
        job = p["evidence_jobs"][p["pending_evidence"]]
        self.assertEqual((job["state"], job["reassessment"]["turn"]), ("queued", review["turn"]))
        self.assertIn(job["previous_receipts"][0]["sha256"], review["evidence_input"]["receipts"])
        self.assertEqual(len(job["previous_receipts"]), 1)
        self.assertEqual(len(p["evidence_jobs"]), len(accepted["progress"]["evidence_jobs"]))
        self.assertEqual(p["turns"], accepted["progress"]["turns"])
        self.assertEqual(current["inference"], accepted["inference"])
        self.assertEqual(current["approved"], accepted["approved"])
        self.assertEqual((current["thread"], current["reviewer_thread"]), (accepted["thread"], accepted["reviewer_thread"]))
        self.assertLessEqual(current["implementation_left"], accepted["implementation_left"])
        row = self.inspect_issue()["attempts"][-1]
        self.assertEqual(row["recovery"], "automatic", row.get("next_action"))
        self.assertEqual(row["recovery_operation"], "collect_evidence")
        self.assertFalse(row["owner_decision_required"])
        return current

    def test_restored_measurement_expiry_at_admission_uses_the_same_recheck(self):
        self.restored_command_fixture(self.review(), available=True)
        accepted = self.current()
        p = accepted["progress"]
        review = p["turns"][-1]
        with patch.object(time, "time", return_value=review["evidence_input"]["at"] + 1801):
            self.host.poll()
            queued = self.assert_automatic_refresh_reserved(accepted)
            self.assertEqual(queued["progress"]["candidate"], p["candidate"])
            self.host.recover()
            with patch.object(self.host, "start_planned"):
                self.host.poll()
        fresh = self.current()
        self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
        self.assertEqual(fresh["progress"]["turns"][-1]["subject"], review["subject"])
        self.assertEqual(fresh["progress"]["turns"][-1]["thread"], accepted["reviewer_thread"])
        self.assertEqual(fresh["progress"]["corrections"], p["corrections"])

    def test_continuous_requirement_expires_and_is_refreshed_once_on_the_original_worker(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        accepted = self.waiting_plan(self.review(), writable)
        p = accepted["progress"]
        decision = p["turns"][-1]
        now = decision["evidence_input"]["at"] + 1801
        with patch.object(time, "time", return_value=now):
            row = self.inspect_issue()["attempts"][-1]
            self.assertEqual(row["requested_capabilities"]["ipv4_loopback"], "expired")
            self.assertEqual(row["recovery"], "automatic")
            with patch.object(self.host, "slot", 1):
                self.host.poll()
            self.assertEqual(self.current(), accepted)
            self.host.poll()
            queued = self.assert_automatic_refresh_reserved(accepted)
            with self.assertRaises(rt.AttemptError):
                self.host.start_planned(deepcopy(accepted), self.host.evidence_dir(accepted))
            self.assertEqual(self.current(), queued)
            self.host.recover()
            with patch.object(self.host, "start_planned"):
                self.host.poll()
            fresh = self.current()
            review = fresh["progress"]["turns"][-1]
            self.assertEqual(review["evidence_input"]["coverage"]["ipv4_loopback"]["observed_at"], now)
            self.assertNotEqual(review["turn"], decision["turn"])
            self.assertEqual(review["subject"], decision["subject"])
            self.assertEqual(fresh["progress"]["turns"][:-1], p["turns"])
            self.assertEqual(fresh["progress"]["corrections"], p["corrections"])
            hs.workflow.verify_decisions(fresh, self.host.record_answers(fresh))
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
            writable.assert_called_once_with(Path(accepted["workspace"]))

    def test_second_expiry_of_reassessed_readiness_requires_intervention(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        accepted = self.waiting_plan(self.review(), writable, named=False)
        now = accepted["progress"]["turns"][-1]["evidence_input"]["at"] + 1801
        with patch.object(time, "time", return_value=now):
            self.host.poll()
            self.assert_automatic_refresh_reserved(accepted)
            with patch.object(self.host, "start_planned"):
                self.host.poll()
        refreshed = self.current()
        self.assertEqual(refreshed["status"], "plan-approved", refreshed.get("reason"))
        with patch.object(time, "time", return_value=now + 1801):
            self.host.poll()
            self.host.recover()
            self.host.poll()
            stopped = self.current()
            self.assertEqual((stopped["status"], stopped["blocker_class"]), ("blocked", "recovery_exhausted"))
            self.assertEqual(stopped["inference"], refreshed["inference"])
            self.assertEqual(stopped["progress"]["evidence_jobs"], refreshed["progress"]["evidence_jobs"])
            row = self.inspect_issue()["attempts"][-1]
            self.assertEqual(row["recovery"], "operator_required")
            self.assertNotIn("--review-evidence-recheck", row["next_action"])
            writable.assert_not_called()

    def test_expired_review_request_preserves_original_and_refreshed_supplemental_inputs(self):
        names = ["ipv4_loopback", "local_socketpair"]
        requests = [self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=[name])])
                    for name in names]
        writable = Mock(side_effect=KeyboardInterrupt)
        self.host.config.update(implementation_seconds=180, qualification_seconds=120)
        self.delegated(self.proposal(), *requests, self.review(), self.review(), writable)
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        accepted = self.current()
        self.assertEqual(accepted["status"], "plan-approved", accepted.get("reason"))
        p = accepted["progress"]
        decision = p["turns"][-1]
        self.assertEqual(len(decision["supplemental_evidence"]), len(requests))
        now = decision["evidence_input"]["at"] + 1801
        with patch.object(time, "time", return_value=now):
            self.host.poll()
            self.assert_automatic_refresh_reserved(accepted)
            self.host.recover()
            with patch.object(self.host, "start_planned"):
                self.host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            after = fresh["progress"]
            self.assertEqual(after["turns"][:-1], p["turns"])
            self.assertEqual(after["turns"][-1]["subject"], decision["subject"])
            for name in names:
                self.assertEqual(after["turns"][-1]["evidence_input"]["coverage"][name]["observed_at"], now)
            answers = self.host.record_answers(fresh)
            hs.workflow.verify_decisions(fresh, answers)
            replay = deepcopy(fresh)
            replay["progress"]["approved_plan_review"] = p["approved_plan_review"]
            hs.workflow.verify_decisions(replay, answers)
            invalid = deepcopy(fresh)
            invalid["progress"]["turns"][-1]["evidence_input"]["receipts"].reverse()
            with self.assertRaises(rt.AttemptError):
                hs.workflow.verify_decisions(invalid, answers)
            self.assertEqual(len(fresh["inference"]), len(accepted["inference"]) + 1)
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
            writable.assert_called_once_with(Path(accepted["workspace"]))

    def test_consumed_explicit_receipt_prevents_an_unusable_refresh(self):
        name, host = "ipv4_loopback", self.host
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=[name])])
        self.delegated(self.proposal(), request, self.review(), self.fail)
        probe = host.probe_qualification
        def unavailable(*args, **kwargs):
            if name in (kwargs.get("capabilities") or ()):
                return dict(result="unavailable", families=["python3"], observed_at=time.time(), checks=[])
            return probe(*args, **kwargs)
        with patch.object(host, "probe_qualification", side_effect=unavailable):
            host.poll()
        stopped = self.current()
        self.assertEqual(stopped["status"], "blocked")
        host.recover_plan_review(self.number, dict(attempt=stopped["id"], review=stopped["progress"]["turns"][-1]["sha256"]),
                                 recheck=True)
        with patch.object(host, "start_planned"):
            host.poll()
        accepted = self.current()
        self.assertEqual(accepted["status"], "plan-approved", accepted.get("reason"))
        with patch.object(time, "time", return_value=accepted["progress"]["turns"][-1]["evidence_input"]["at"] + 1801):
            with patch.object(host, "probe_qualification", side_effect=self.fail):
                host.poll()
                host.recover()
                host.poll()
            exhausted = self.current()
            self.assertEqual(exhausted["blocker_class"], "recovery_exhausted")
            self.assertEqual(exhausted["progress"]["evidence_jobs"], accepted["progress"]["evidence_jobs"])
            self.assertEqual(exhausted["inference"], accepted["inference"])

    def test_expiry_refresh_that_measures_failure_stops_before_review_or_write(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        accepted = self.waiting_plan(writable)
        with patch.object(time, "time", return_value=accepted["progress"]["turns"][-1]["evidence_input"]["at"] + 1801):
            self.host.poll()
            self.assert_automatic_refresh_reserved(accepted)
            unavailable = dict(result="unavailable", families=["python3"], observed_at=time.time(), checks=[])
            with patch.object(self.host, "probe_qualification", return_value=unavailable) as probe:
                self.host.poll()
                self.host.recover()
                self.host.poll()
                probe.assert_called_once()
            stopped = self.current()
            self.assertEqual(stopped["status"], "blocked")
            self.assertEqual(stopped["inference"], accepted["inference"])
            row = self.inspect_issue()["attempts"][-1]
            self.assertEqual(row["recovery"], "operator_required")
            self.assertIn("ipv4_loopback", row["unresolved_capabilities"])
            writable.assert_not_called()

    def test_expiry_reservation_cannot_outlive_its_grant(self):
        accepted = self.waiting_plan(self.fail)
        with patch.object(time, "time", return_value=accepted["progress"]["turns"][-1]["evidence_input"]["at"] + 1801):
            self.host.poll()
            queued = self.assert_automatic_refresh_reserved(accepted)
            with self.host.ledger.transaction(write=True) as state:
                del state["approvals"][str(self.number)]
            with patch.object(self.host, "probe_qualification", side_effect=self.fail):
                self.host.recover()
                self.host.poll()
                self.host.poll()
            retained = self.current()
            self.assertEqual(retained["inference"], queued["inference"])
            self.assertEqual(retained["progress"]["evidence_jobs"], queued["progress"]["evidence_jobs"])
            row = self.inspect_issue()["attempts"][-1]
            self.assertEqual(row["blocker_class"], "authorization")
            self.assertNotEqual(row["recovery"], "automatic")

    def test_expired_hosted_amendment_gets_fresh_review_without_republishing(self):
        self.host.config.update(implementation_seconds=300, qualification_seconds=300)
        name = "ipv4_loopback"
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=[name])])
        original = self.proposal()["scope"]
        amended = self.proposal(paths=original["paths"] + ["fixture.snap"], commands=original["commands"] + [["make", "check"]])
        writable = Mock(side_effect=KeyboardInterrupt)
        self.publication(self.review("NOT READY", A=["Add snapshot"], amend_plan=True), amended,
                         self.review(), self.review(), writable, delegated=True, amendments=True, plan_reads=[request])
        self.host.poll()
        self.hosted("failure")
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        accepted = self.current()
        self.assertEqual(accepted["status"], "plan-approved", accepted.get("reason"))
        writes = list(self.writes)
        p = accepted["progress"]
        now = p["turns"][-1]["evidence_input"]["at"] + 1801
        with patch.object(time, "time", return_value=now):
            self.host.poll()
            queued = self.assert_automatic_refresh_reserved(accepted)
            self.assertEqual(queued["publication"], accepted["publication"])
            self.host.recover()
            with patch.object(self.host, "start_planned"):
                self.host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            self.assertEqual(fresh["progress"]["candidate"], p["candidate"])
            self.assertEqual(fresh["progress"]["corrections"], p["corrections"])
            self.assertEqual(fresh["progress"]["turns"][-1]["evidence_input"]["coverage"][name]["observed_at"], now)
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
        self.assertEqual(self.writes, writes)
        writable.assert_called_once_with(Path(accepted["workspace"]))

    def test_restored_runner_change_after_receipt_selection_requires_fresh_review(self):
        self.restored_command_fixture(self.review(), available=True)
        accepted = self.current()
        decision = accepted["progress"]["turns"][-1]
        original_context, reports = self.host.evidence_context, self.host.evidence_reports
        changed = False

        def select(record, folder):
            nonlocal changed
            result = reports(record, folder)
            changed = True
            return result

        def context(record):
            value = original_context(record)
            return value | {"runner": "b"*64} if changed else value

        with patch.object(self.host, "evidence_context", side_effect=context), patch.object(self.host, "evidence_reports", side_effect=select):
            self.host.poll()
            stopped = self.current()
            self.assertEqual(stopped["reason"], hs.PLAN_QUALIFICATION_UNAVAILABLE)
            self.assertEqual(stopped["inference"], accepted["inference"])
            self.host.recover_plan_review(self.number, dict(attempt=accepted["id"], review=decision["sha256"]), recheck=True)
            with patch.object(self.host, "start_planned"):
                self.host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            proof = fresh["progress"]["turns"][-1]["evidence_input"]
            self.assertEqual(proof["runner"], "b"*64)
            self.assertEqual(proof["environment"], decision["evidence_input"]["environment"])
            self.assertEqual(proof["coverage"]["ipv4_loopback"]["status"], "verified")
            self.assertEqual(len(fresh["inference"]), len(accepted["inference"]) + 1)
            hs.workflow.verify_decisions(fresh, self.host.record_answers(fresh))

    def assert_deferred_restored_writer_rechecks(self, writable, *, amendment):
        host, accepted = self.host, self.current()
        p = accepted["progress"]
        review = p["turns"][-1]
        workload = host.workload

        def pressure(op, category, **options):
            if op == "implementation writer" and not options.get("check_only"):
                raise rt.ResourceWait(op, category, "pressure", "Deferred actual writer")
            return workload(op, category, **options)

        with patch.object(host, "workload", side_effect=pressure):
            host.poll()
        parked = self.current()
        self.assertEqual((parked["status"], parked["progress"]["stage"]), ("answered", "implementation"), parked.get("reason"))
        self.assertTrue(parked["parked_writer"])
        self.assertEqual(parked["inference"], accepted["inference"])
        workspace = Path(parked["workspace"])
        inode = workspace.stat().st_ino
        host.recover()
        with patch.object(time, "time", return_value=review["evidence_input"]["at"] + 1802):
            host.poll()
            queued = self.assert_automatic_refresh_reserved(parked)
            self.assertEqual(queued["progress"].get("amendment"), p.get("amendment"))
            self.assertEqual(queued["progress"].get("candidate"), p.get("candidate"))
            writable.assert_not_called()
            if not amendment:
                # The expired check was reserved before the ordinary workspace changed.
                # Revalidate ownership and content before any read-only recovery work.
                unreviewed = workspace / "unexpected.txt"
                unreviewed.write_text("changed")
                with self.assertRaisesRegex(rt.AttemptError, "workspace source or index"):
                    host.run_workflow(queued, host.authorized_issue(queued["approved"]), queued["dependencies"],
                                      host.evidence_dir(queued), True)
                self.assertEqual(self.current()["inference"], queued["inference"])
                unreviewed.unlink()
            with patch.object(host, "start_planned"):
                host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            self.assertEqual(fresh["progress"]["turns"][-1]["subject"], review["subject"])
            self.assertEqual(fresh["progress"]["corrections"], parked["progress"]["corrections"])
            self.assertEqual(fresh["qualification_left"], accepted["qualification_left"])
            self.assertEqual(fresh["approved"], accepted["approved"])
            writable.assert_not_called()
            with self.assertRaises(KeyboardInterrupt):
                host.poll()
            writable.assert_called_once_with(workspace)
            self.assertEqual(workspace.stat().st_ino, inode)

    def test_amended_first_writer_rechecks_after_resource_deferral_and_restart(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        self.restored_command_fixture(self.review(), writable, available=True)
        self.assert_deferred_restored_writer_rechecks(writable, amendment=True)

    def test_replanned_first_writer_reuses_only_verified_unstarted_workspace_after_recheck(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        self.prerequisite_replan_fixture(self.review(), writable)
        self.assert_deferred_restored_writer_rechecks(writable, amendment=False)

    def test_restored_runner_drift_during_native_open_cannot_submit_writer(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        self.restored_command_fixture(writable, available=True)
        accepted = self.current()
        host, changed = self.host, False
        app, context = host.app, host.evidence_context

        def launch(*args, **kwargs):
            server = app(*args, **kwargs)
            if kwargs["development"]:
                open_thread = server.open.side_effect
                def change_runner(*args, **kwargs):
                    nonlocal changed
                    result = open_thread(*args, **kwargs)
                    changed = True
                    return result
                server.open.side_effect = change_runner
            return server

        def runner(record):
            original = context(record)
            return original | {"runner": "b"*64} if changed else original

        with patch.object(host, "app", side_effect=launch), patch.object(host, "evidence_context", side_effect=runner):
            host.poll()
            stopped = self.current()
            self.assertTrue(changed)
            self.assertEqual(stopped["reason"], hs.PLAN_QUALIFICATION_UNAVAILABLE)
            self.assertFalse(stopped["progress"]["pending"])
            self.assertEqual(stopped["inference"], accepted["inference"])
            self.assertEqual(stopped["progress"]["corrections"], accepted["progress"]["corrections"])
            self.assertIsNotNone(host.evidence_recheck(stopped, accepted["progress"]["turns"][-1]["sha256"]))
            writable.assert_not_called()

    def test_submitted_restored_writer_reconciles_after_measurement_expiry(self):
        def finish_interrupted(workspace):
            self.calls[-1].finish.side_effect = KeyboardInterrupt
            return self.write_candidate(workspace)
        self.restored_command_fixture(finish_interrupted, self.fail, self.review("BLOCKED", A=["Further work required"]),
                                      available=True)
        accepted = self.current()
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        pending = self.current()
        native = pending["inference"][-1]
        self.assertTrue(pending["progress"]["pending"])
        self.assertTrue(native["writable"])
        self.assertEqual(native["outcome"], "completed")
        filename = f"workflow-{native['number']}.json"
        result = (self.host.evidence_dir(pending) / filename).read_text()
        self.native = dict(id=native["turn"], status="completed", items=[dict(type="agentMessage", phase="final_answer", text=result)])
        self.host.recover()
        with patch.object(time, "time", return_value=accepted["progress"]["turns"][-1]["evidence_input"]["at"] + 1802):
            self.host.poll()
        after = self.current()
        self.assertEqual(after["status"], "blocked", after.get("reason"))
        self.assertEqual(after["progress"]["turns"][-2]["turn"], native["turn"])
        self.assertEqual(after["progress"]["turns"][-1]["verdict"], "BLOCKED")
        self.calls[-2].implement.assert_not_called()

    def test_repaired_proactive_qualification_still_requires_independent_approval(self):
        host = self.host
        blocked = self.proactive_qualification_stop(self.review("BLOCKED", A=["The plan omits a required test."]))
        host.recover_plan_review(self.number, dict(attempt=blocked["id"], review=blocked["progress"]["turns"][-1]["sha256"]),
                                 recheck=True)
        host.poll()
        record = self.current()
        self.assertEqual(len(self.calls), 5)
        self.assertEqual(record["status"], "blocked")
        self.assertEqual(record["progress"]["turns"][-1]["verdict"], "BLOCKED")
        self.assertNotIn("approved_plan", record["progress"])
        self.assertFalse(Path(record["workspace"]).exists())

    def test_retained_qualification_recovery_supersedes_failed_proactive_observation(self):
        host = self.host
        self.delegated(self.proposal(), self.review("BLOCKED", B=["Verify the qualification runner"]), self.review(), self.review())
        unavailable = dict(result="unavailable", families=["python3"], observed_at=time.time(), checks=[])
        with patch.object(host, "probe_qualification", return_value=unavailable):
            host.poll()
        before = self.current()
        host.recover_plan_review(self.number, dict(attempt=before["id"], review=before["progress"]["turns"][-1]["sha256"],
                                                  selectors=[{"kind": "qualification"}]))
        with patch.object(host, "start_planned"):
            host.poll()
        self.assertEqual(self.current()["status"], "plan-approved", self.current().get("reason"))
        evidence = self.inspect_issue()["attempts"][-1]["evidence"]
        self.assertEqual([row["results"][0]["applicability"] for row in evidence], ["superseded", "current"])
        accepted = self.current()
        decision = accepted["progress"]["turns"][-1]
        with patch.object(time, "time", return_value=decision["evidence_input"]["at"] + 1801):
            host.poll()
            self.assert_automatic_refresh_reserved(accepted)
            with patch.object(host, "start_planned"):
                host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            self.assertEqual(fresh["progress"]["turns"][:-1], accepted["progress"]["turns"])
            hs.workflow.verify_decisions(fresh, host.record_answers(fresh))

    def test_request_after_failed_proactive_probe_has_a_bounded_recheck(self):
        host = self.host
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[{"kind": "qualification"}])
        self.delegated(self.proposal(), request, self.review())
        unavailable = dict(result="unavailable", families=["python3"], observed_at=time.time(), checks=[])
        with patch.object(host, "probe_qualification", return_value=unavailable):
            host.poll()
        blocked = self.current()
        self.assertEqual(len(self.calls), 4)
        self.assertIn("--review-evidence-recheck", self.inspect_issue()["attempts"][-1]["next_action"] or "")
        host.recover_plan_review(self.number, dict(attempt=blocked["id"], review=blocked["progress"]["turns"][-1]["sha256"]),
                                 recheck=True)
        with patch.object(host, "start_planned"):
            host.poll()
        self.assertEqual(self.current()["status"], "plan-approved", self.current().get("reason"))

    def test_qualification_supersession_requires_a_compatible_fresh_observation(self):
        now = 4000
        binding = dict(subject="current plan", runner="current runner", families=["cargo test"], after_ordinal=4, turn="review")

        def receipt(digest, context, result, observed_at):
            job = dict(origin="request", binding=context, receipt={"sha256": digest})
            evidence = dict(selector={"kind": "qualification"}, evidence=dict(result=result, observed_at=observed_at))
            return job, dict(results=[evidence])

        failed = receipt("first", binding, "unavailable", now - 20)
        for context, observed_at in (
            (binding | {"subject": "another plan"}, now - 10),
            (binding | {"runner": "another runner"}, now - 10),
            (binding | {"families": ["cargo fmt"]}, now - 10),
            (binding, now - 1900),
        ):
            success = receipt("second", context, "observed", observed_at)
            self.assertEqual(self.host.failed_evidence_jobs([success, failed], {"review"}, at=now), [failed])
        success = receipt("second", binding, "observed", now - 10)
        self.assertEqual(self.host.failed_evidence_jobs([success, failed], {"review"}, at=now), [])

    def test_reopened_prerequisite_supersedes_an_integrated_receipt(self):
        host = self.host
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[{"kind": "prerequisite", "reference": "Foundation1"}])
        self.delegated(self.proposal(prerequisites=[41]), request, self.review())
        self.evidence_dependency()
        discover = host.discover_prerequisite

        def reopen(*args):
            result = discover(*args)
            host.github.items[41]["state"] = "open"
            return result

        with patch.object(host, "discover_prerequisite", side_effect=reopen):
            host.poll()
        record = self.current()
        self.assertIn("Waiting for prerequisite", record.get("reason", ""))
        prompt = self.calls[-1].implement.call_args.args[0]
        self.assertIn('"state": "open"', prompt)
        self.assertNotIn('"result": "integrated"', prompt)
        evidence = self.inspect_issue()["attempts"][-1]["evidence"]
        written = next(row["results"][0] for row in evidence if row["origin"] == "request")
        self.assertEqual(written["applicability"], "superseded")

    def test_inspect_withholds_credentials_private_keys_and_infrastructure(self):
        snippets = ["AWS_SECRET_ACCESS_KEY=syntheticAwsValue", "GITHUB_TOKEN=syntheticGitHubValue",
                    "worker-07.ops.example.net", "-----BEGIN OPENSSH PRIVATE KEY-----\nsyntheticKeyBody\n-----END OPENSSH PRIVATE KEY-----"]
        review = self.review("BLOCKED", B=["Verify the offline runner.", *snippets], assessment="\n".join(snippets))
        reference = {"kind": "prerequisite", "reference": snippets[2]}
        self.delegated(self.proposal(), self.review("REQUEST_EVIDENCE", evidence_requests=[reference]), review)
        unavailable = dict(result="unavailable", families=["python3"], observed_at=time.time(),
                           checks=[{"check": "qualification environment setup", "status": "failed",
                                    "reason": "\n".join(snippets)}])
        with patch.object(self.host, "probe_qualification", return_value=unavailable):
            self.host.poll()
        with self.host.ledger.transaction(write=True) as state:
            state["queue"][str(self.number)] = "Runner failed at " + snippets[2]
        report = self.inspect_issue()
        data = json.dumps(report)
        for value in ("syntheticAwsValue", "syntheticGitHubValue", "worker-07.ops.example.net", "syntheticKeyBody"):
            self.assertNotIn(value, data)
        self.assertIn("Verify the offline runner.", data)
        self.assertIn("workflow-5.json", data)
        self.assertIn('"written_reference": true', data)
        self.assertIn("dispatcher-evidence-1-1.json", data)

    def test_inspect_matches_question_at_exhausted_plan(self):
        revise = self.review("REVISE", B=["Document the fallback."])
        self.delegated(*([self.proposal(), revise] * 6))
        self.host.poll()
        question = self.assert_inspect_owner_question()
        self.assertEqual(question["binding"]["budgets"]["corrections"]["remaining"], 0)
        record = self.current()
        artifact = self.host.evidence_dir(record) / question["binding"]["file"]
        artifact.write_bytes(artifact.read_bytes() + b" ")
        with self.assertRaisesRegex(rt.AttemptError, "evidence changed"):
            self.host.owner_question(self.host.state(), self.number)
        row = self.inspect_issue()["attempts"][-1]
        self.assertEqual(row["owner_decision_status"], "unavailable")
        self.assertIn("holy logs", row["next_action"])
        self.assertNotIn("holy question", row["next_action"])

    def test_retained_plan_review_recovers_incident_without_replaying_intake(self):
        host = self.host
        host.config.update(implementation_seconds=90, qualification_seconds=75)
        # Model the completed old runtime response, followed by new independent turns on the same thread.
        initial = dict(artifact="intake", owner_action="")
        plan = self.proposal(commands=[["cargo", "test", "--offline"]]) | {"artifact": "Foundation1 is a prerequisite."}
        blocked = self.review("BLOCKED", B=["Resolve the written prerequisite", "Verify qualification readiness"])
        revise = self.review("REVISE", B=["Declare the verified prerequisite"], required_prerequisites=[41])
        replies = [initial, self.review("REVISE", A=["Clarify intake"]),
                   initial, self.review("REVISE", A=["Confirm intake coverage"]), initial, self.review(),
                   plan, self.review("REVISE", A=["Correct scope"]), plan, blocked, revise,
                   self.proposal(prerequisites=[41], commands=plan["scope"]["commands"]), self.review(),
                   self.write_candidate, self.review(), self.architecture(), self.review(hs.workflow.FINAL)]
        self.planning(*replies)
        self.evidence_dependency()
        definitions = hs.WORKFLOW
        current = host.workflow_config()
        programs = current["programs"] | {"holy-hs5.py": "a"*64}
        prior = hs.workflow.load(definitions, host.config, previous_programs=programs)
        with patch.object(hs.workflow, "EVIDENCE_PROTOCOL", 0), patch.object(host, "workflow_config", return_value=prior):
            self.authorize(self.issue_grant())
            host.poll()
        before = self.current()
        p = before["progress"]
        self.assertEqual((before["status"], p["turns"][-1]["file"], p["corrections"]),
                         ("blocked", "workflow-10.json", {"intake": 2, "plan": 1}))
        folder = host.evidence_dir(before)
        saved = {path: path.read_bytes() for path in folder.glob("workflow-*.json")}
        review = p["turns"][-1]["sha256"]
        revisions = self.root / "revisions"
        shutil.copytree(definitions, revisions / prior["source"])
        shutil.copytree(definitions, revisions / current["source"])
        active = self.root / "active"
        active.symlink_to(revisions / prior["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=active, REVISIONS=revisions))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={prior["source"]: prior["revision"]})
        activation = dict(source=current["source"], rollback=False, previous_programs=programs, plan_review=dict(
            attempt=before["id"], review=review, record_sha256=rt.sha(rt.json_bytes(before))))
        with patch.object(host, "workers_stopped", return_value=True):
            with self.assertRaisesRegex(rt.AttemptError, "changed after validation"):
                host.activate(activation | {"plan_review": activation["plan_review"] | {"record_sha256": "0"*64}})
            self.assertEqual(host.activate(activation), current["revision"])
        bound = self.current()
        self.assertEqual(bound["status"], "blocked")
        self.assertEqual(hs.workflow.binding(bound), current["revision"])
        self.assertEqual(bound["implementation_left"], before["implementation_left"])
        hs.update_controls(host, SimpleNamespace(action="resume"))
        recovery = dict(attempt=before["id"], review=review, selectors=[
            {"kind": "prerequisite", "reference": "Foundation1"}, {"kind": "qualification"}])
        with self.assertRaisesRegex(rt.AttemptError, "native checkpoint"):
            host.recover_plan_review(self.number, recovery | {"review": "0"*64})
        path = folder / "workflow-10.json"
        path.write_bytes(saved[path] + b" ")
        with self.assertRaisesRegex(rt.AttemptError, "evidence changed"):
            host.recover_plan_review(self.number, recovery)
        path.write_bytes(saved[path])
        issue = host.github.items[self.number]
        with (patch.dict(issue, {"body": "Requirements changed since the retained review"}),
              self.assertRaisesRegex(rt.AttemptError, "requirements changed")):
            host.recover_plan_review(self.number, recovery)
        with host.ledger.transaction(write=True) as state:
            grant = state["approvals"].pop(str(self.number))
        with self.assertRaisesRegex(rt.AttemptError, "authorization withdrawn"):
            host.recover_plan_review(self.number, recovery)
        with host.ledger.transaction(write=True) as state:
            state["approvals"][str(self.number)] = grant
        with patch.object(host, "start_planned"):
            host.recover_plan_review(self.number, recovery)
            host.poll()
        after = self.current()
        self.assertEqual(after["status"], "plan-approved", after.get("reason"))
        for key in ("id", "base", "base_tree", "approved", "authorization_revision", "thread", "reviewer_thread",
                    "qualification_left"):
            self.assertEqual(before[key], after[key])
        for key in ("turns", "inference"):
            old, new = (before[key], after[key]) if key == "inference" else (p[key], after["progress"][key])
            self.assertEqual(new[:len(old)], old)
        self.assertLess(after["implementation_left"], before["implementation_left"])
        self.assertEqual(after["progress"]["corrections"], {"intake": 2, "plan": 2})
        self.assertEqual(after["progress"]["approved_intake"], p["approved_intake"])
        self.assertEqual(after["progress"]["scope"]["prerequisites"], [41])
        self.assertEqual(saved, {path: path.read_bytes() for path in saved})
        for call, key in zip(self.calls[10:], ("reviewer_thread", "thread", "reviewer_thread")):
            self.assertEqual(call.open.call_args.args[0], before[key])
        self.assertIn('"integration_commit":', self.calls[10].implement.call_args.args[0])
        host.poll()
        published = self.current()
        self.assertEqual(published["status"], "publishing", published.get("reason"))
        self.assertEqual(published["id"], before["id"])
        self.assertTrue(published["progress"]["candidate"]["passed"])
        hs.workflow.verify_draft(published, host.record_answers(published))
        self.assertEqual(saved, {path: path.read_bytes() for path in saved})

    def test_retained_probe_failure_requires_explicit_bounded_recheck(self):
        host = self.host
        self.delegated(self.proposal(), self.review("BLOCKED", B=["Verify readiness"]), self.review())
        host.poll()  # An older applicable success cannot hide the newer required probe failure.
        record = self.current()
        review = record["progress"]["turns"][-1]["sha256"]
        request = dict(attempt=record["id"], review=review)
        selectors = [{"kind": "qualification"}]
        host.recover_plan_review(self.number, request | {"selectors": selectors})
        unavailable = dict(result="unavailable", families=["python3"], observed_at=time.time(),
                           checks=[{"check": "tool", "status": "failed"}])
        with patch.object(host, "probe_qualification", return_value=unavailable):
            host.poll()
        blocked = self.current()
        self.assertEqual(blocked["status"], "blocked")
        self.assertEqual(len(self.calls), 4)
        self.assertEqual(blocked["progress"]["corrections"]["plan"], 0)
        previous = blocked["progress"]["evidence_jobs"][-1]["receipt"]
        with self.assertRaises(rt.AttemptError):
            host.recover_plan_review(self.number, request | {"selectors": selectors})
        with patch.object(host, "start_planned"):
            host.recover_plan_review(self.number, request, recheck=True)
            host.poll()
        after = self.current()
        self.assertEqual(after["status"], "plan-approved", after.get("reason"))
        self.assertEqual(after["progress"]["evidence_jobs"][-1]["previous_receipts"], [previous])
        self.assertEqual(after["progress"]["corrections"]["plan"], 0)
        with self.assertRaises(rt.AttemptError):
            host.recover_plan_review(self.number, request, recheck=True)

    def test_structured_evidence_approval_rejects_reordered_and_stale_inputs(self):
        host = self.host
        selector = {"kind": "prerequisite", "reference": "Foundation1"}
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[selector])
        self.delegated(self.proposal(prerequisites=[41]), request, self.review())
        self.evidence_dependency()
        with patch.object(host, "start_planned"):
            host.poll()
        record = self.current()
        p = record["progress"]
        answers = host.answers(p, inference=record["inference"])
        hs.workflow.verify_decisions(record, answers)
        self.assertEqual(p["corrections"]["plan"], 0)
        _, review = hs.workflow.approval_pair(p, "plan")
        for mutate in (
            lambda broken: broken["turns"][review].pop("evidence_input"),
            lambda broken: broken["turns"][review]["evidence_input"].update(receipts=[]),
            lambda broken: broken["turns"][review]["evidence_input"]["receipts"].reverse(),
            lambda broken: broken["turns"][review]["evidence_input"].update(at=0),
            lambda broken: broken["turns"][review-1].update(verdict="BLOCKED"),
            lambda broken: broken["turns"][review].update(subject="a"*64),
        ):
            broken = deepcopy(p)
            mutate(broken)
            with self.assertRaises(rt.AttemptError):
                checked = host.answers(broken, inference=record["inference"])
                hs.workflow.verify_decisions(record | {"progress": broken}, checked)

    def test_evidence_runner_contention_defers_without_workspace_or_inference(self):
        host = self.host
        self.delegated(self.proposal(commands=[["cargo", "fmt", "--", "--check"]]), self.review())
        peer = copy(self)
        peer.host, peer.number = copy(host), self.number + 1
        peer.planning(dict(artifact="unrelated intake", owner_action=""), peer.review(),
                      dict(artifact="unrelated plan", owner_action=""), peer.review())
        # Use separate app reply streams while competing for the same worker's next eligible issue.
        primary_app, peer_app = host.app, peer.host.app
        with hs.qualification_lock(lambda: None), patch.object(
            host, "app", side_effect=lambda *a, **k: (primary_app if self.current()["status"] == "running"
                                                     else peer_app)(*a, **k)
        ), patch.object(host, "probe_qualification", wraps=host.probe_qualification) as probe:
            host.poll()
            self.assertEqual(self.current()["status"], "answered")
            self.assertIn("runner busy", self.current()["reason"])
            self.assertEqual(len(self.calls), 3)
            self.assertEqual(peer.current()["status"], "plan-approved")
            self.assertFalse((hs.QUALIFICATION / "work" / "source").exists())
            probe.assert_not_called()
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["retry_at"] = 0
        due = hs.resource_wait_view(host.state(), str(self.number))["next_at"]
        with patch.object(host, "start_planned"), patch.object(time, "time", return_value=due):
            host.poll()
        self.assertEqual(self.current()["status"], "plan-approved", self.current().get("reason"))
        self.assertEqual(len(self.calls), 4)

    def test_written_prerequisite_discovery_requires_a_positive_integration(self):
        hub = self.host.github
        hub.add(self.number)
        base = self.host.base
        other = self.host.git(self.host.canonical, "commit-tree", self.host.tree, "-m", "Unrelated integration")
        issue = self.evidence_dependency(commit=other)
        selector = dict(kind="prerequisite", reference="Foundation1")

        def verify():
            return self.host.discover_prerequisite(issue, base, selector, lambda: None)

        self.assertEqual(verify()["result"], "outside-base")
        hub.pulls[0].update(merge_commit_sha=base, head={"sha": base}, body="Example\n```text\nCloses #41\n```")
        self.assertEqual(verify()["result"], "no-linked-merge")
        hub.pulls[0]["body"] = "Example\n\n    Closes #41"
        self.assertEqual(verify()["result"], "no-linked-merge")
        hub.pulls[0]["body"] = "Closes #41"
        self.assertEqual(verify()["pr"], 141)
        hub.items[41]["state"] = "open"
        self.assertEqual(verify()["result"], "open")
        self.evidence_dependency("open", number=40)
        self.assertEqual(verify()["result"], "ambiguous-reference")
        hub.items[40]["pull_request"] = {}
        self.assertEqual(verify()["issue"], 41)
        invalid = self.host.discover_prerequisite(issue, base, {"kind": "prerequisite", "issue": 40}, lambda: None)
        self.assertEqual(invalid["result"], "not-an-issue")

    def test_mixed_plan_review_writer_reconciles_missing_loopback(self):
        plan = self.proposal()
        current = {"kind": "qualification"}
        loopback = dict(current, capabilities=["ipv4_loopback"])
        review = self.review("REVISE", A=["Correct media query matching", "Preserve element styles"],
                             B=["Verify isolated IPv4 loopback communication"])
        self.delegated(plan, review, plan | {"evidence_requests": [current]},
                       plan | {"evidence_requests": [loopback]}, plan | {"artifact": "independently revised scope"}, self.review())
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        self.assertEqual(record["progress"]["corrections"]["plan"], 1)
        self.assertEqual(len(self.calls), 8)
        for index in (4, 5, 6):
            self.assertIn("Correct media query matching", self.calls[index].implement.call_args.args[0])
            self.assertEqual(self.calls[index].open.call_args.args[0], record["thread"])
        self.assertIn("ipv4_loopback", self.calls[6].implement.call_args.args[0])
        self.assertEqual(self.calls[7].open.call_args.args[0], record["reviewer_thread"])
        self.assertEqual(record["inference"][7]["evidence_input"]["coverage"]["ipv4_loopback"]["status"], "verified")
        self.host.record_answers(record)

    def test_capability_obligation_survives_two_independent_corrections(self):
        plan = self.proposal()
        name = "ipv4_loopback"
        request = plan | {"evidence_requests": [dict(kind="qualification", capabilities=[name])]}
        self.delegated(plan, self.review("REVISE", A=["Correct matching"], B=["Verify loopback"]), request,
                       plan | {"artifact": "Second plan"}, self.review("REVISE", A=["Preserve styles"]),
                       plan | {"artifact": "Third plan"}, self.review())
        probe = self.host.probe_qualification
        seen = []
        def observe(*args, **kwargs):
            result = probe(*args, **kwargs)
            if row := result["observations"].get(name):
                if seen:
                    row.update(status="failed", checks=[dict(check=name, status="failed")])
                    result.update(result="unavailable", checks=[c for r in result["observations"].values() for c in r["checks"]])
                seen.append(row["status"])
            return result
        with patch.object(self.host, "probe_qualification", side_effect=observe), patch.object(self.host, "start_planned") as launch:
            self.host.poll()
        record = self.current()
        p = record["progress"]
        self.assertEqual(seen, ["verified", "failed", "failed"])
        self.assertEqual(record["status"], "blocked")
        self.assertNotIn("approved_plan", p)
        self.assertEqual(p["corrections"]["plan"], 2)
        launch.assert_not_called()
        self.assertEqual(p["turns"][-1]["evidence_input"]["coverage"][name]["status"], "failed")
        answers = self.host.record_answers(record)
        p["approved_plan"] = len(p["turns"])-2
        p["scope"] = answers[p["approved_plan"]]["scope"]
        with self.assertRaisesRegex(rt.AttemptError, "complete capability evidence"):
            hs.workflow.verify_decisions(record, answers)
        with self.assertRaisesRegex(rt.AttemptError, "complete capability evidence"):
            self.host.record_answers(record)

    def test_expired_retained_observation_does_not_override_new_review_at_admission(self):
        plan = self.proposal()
        name = "ipv4_loopback"
        self.delegated(plan, self.review("BLOCKED", B=["Verify the runner"]),
                       self.review("REVISE", A=["Correct qualification coverage"]), plan | {"artifact": "Corrected coverage"},
                       self.review(), self.write_candidate, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        self.host.poll()
        before = self.current()
        self.host.recover_plan_review(self.number, dict(attempt=before["id"], review=before["progress"]["turns"][-1]["sha256"],
                                                       selectors=[dict(kind="qualification", capabilities=[name])]))
        app = self.host.app
        def stop_after_review(*args, **kwargs):
            if len(self.calls) == 5:
                raise KeyboardInterrupt
            return app(*args, **kwargs)
        with patch.object(self.host, "app", side_effect=stop_after_review), self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.host.recover()
        with patch.object(time, "time", return_value=time.time()+1801):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "publishing", record.get("reason"))
        p = record["progress"]
        final = p["turns"][hs.workflow.approval_pair(p, "plan")[1]]["evidence_input"]
        self.assertEqual(final["coverage"][name]["status"], "verified")
        self.assertEqual(final["required_capabilities"], [name])
        self.assertEqual(p["corrections"]["plan"], 1)
        hs.workflow.verify_draft(record, self.host.record_answers(record))

    def test_writer_requests_capability_before_first_plan_review(self):
        name = "ipv4_loopback"
        original = self.proposal(commands=[["python3", "-I", "network_test.py"]])
        successor = self.proposal(commands=[["make", "check"]])
        self.delegated(original | {"evidence_requests": [dict(kind="qualification", capabilities=[name])]},
                       original, self.review("REVISE", B=["Change the test commands"]), successor, self.review())
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        p = record["progress"]
        for index, families in ((3, ["python3"]), (4, ["python3"]), (6, ["make"])):
            step = p["turns"][index]
            evidence = step["evidence_input"]
            self.assertEqual(evidence["required_capabilities"], [name])
            self.assertEqual(evidence["families"], families)
            self.assertEqual(evidence["coverage"][name]["status"], "verified")
            self.assertEqual(evidence["capability_subject"], None if index == 3 else p["turns"][index-1]["sha256"])
        self.host.record_answers(record)
        job = next(j for j in p["evidence_jobs"] if j["origin"] == "request")
        job["binding"]["after_ordinal"] += 1
        with self.assertRaisesRegex(rt.AttemptError, "does not match the saved request"):
            self.host.record_answers(record)
        p["evidence_jobs"].remove(job)
        with self.assertRaises(rt.AttemptError):
            self.host.record_answers(record)

    def test_writer_delivery_uses_request_command_family_and_preserves_review_scope(self):
        old = self.proposal(commands=[["python3", "-I", "network_test.py"]])
        proposed = self.proposal(commands=[["make", "check"]])
        name = "ipv4_loopback"
        request = proposed | {"evidence_requests": [dict(kind="qualification", capabilities=[name])]}
        self.delegated(old, self.review("REVISE", A=["Repair missing coverage"]), request,
                       old | {"artifact": "Revised without changing the checks"}, self.review(retired_capabilities=[name]))
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "blocked")
        self.assertIn("retirement", record["reason"])
        p = record["progress"]
        proof = p["turns"][-2]["evidence_input"]
        self.assertEqual(proof["families"], ["make"])
        self.assertEqual(proof["coverage"][name]["status"], "verified")
        self.assertEqual(proof["capability_subject"], p["turns"][2]["sha256"])
        self.host.record_answers(record)
        proof["families"] = ["python3"]
        with self.assertRaisesRegex(rt.AttemptError, "submitted qualification scope|submitted observations|measurements"):
            self.host.answers(p)

    def test_rejected_plan_cannot_record_a_historical_capability_retirement(self):
        name = "ipv4_loopback"
        source = self.proposal(commands=[["python3", "-I", "network_test.py"]])
        revised = self.proposal(commands=[["make", "check"]])
        self.delegated(source, self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=[name])]),
                       self.review("REVISE", A=["Replace unsuitable tests"]), revised,
                       self.review(retired_capabilities=[name], required_prerequisites=[37]))
        self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "blocked")
        self.assertIn("unverified prerequisite", record["reason"])
        p = record["progress"]
        self.assertNotIn("approved_plan", p)
        answers = self.host.record_answers(record)
        self.assertEqual(hs.planning_capabilities(p, len(p["turns"]), answers), [name])
        p["turns"][-1]["retired_capabilities"] = [name]
        with self.assertRaisesRegex(rt.AttemptError, "Missing admitted independent plan decision"):
            self.host.record_answers(record)

    def test_amendment_keeps_surviving_obligations_and_accepted_retirement(self):
        names = ["ipv4_loopback", "local_socketpair"]
        plan = self.proposal(commands=[["python3", "-I", "-c", "print('socket')"]])
        replacement = self.proposal()
        amendment = self.proposal(paths=[self.candidate_path, "also.txt"])
        self.delegated(plan, self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=names)]),
                       self.review("REVISE", A=["Replace missing test"]), replacement,
                       self.review(retired_capabilities=[names[1]]), self.write_candidate,
                       self.review("REVISE", A=["Extend the scope"], amend_plan=True), amendment, self.review(), amendments=True)
        self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        p = record["progress"]
        self.assertIn("amendment", p)
        proof = p["turns"][-1]["evidence_input"]
        self.assertEqual(proof["tree"], p["candidate"]["source_tree"])
        self.assertEqual(proof["required_capabilities"], [names[0]])
        self.assertEqual(proof["coverage"][names[0]]["status"], "verified")
        self.assertNotIn(names[1], proof["coverage"])
        hs.workflow.verify_decisions(record, self.host.record_answers(record))

    def restored_command_fixture(self, *following, surviving=False, restore=True, available=False, revise=False):
        self.host.config.update(implementation_seconds=180, qualification_seconds=120)
        name = "ipv4_loopback"
        original = ["python3", "-I", "network_test.py"]
        replacement = self.proposal()
        names = [name, "local_socketpair"] if surviving else [name]
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=names)])
        amend = self.review("REVISE", A=["Append the new test"], amend_plan=True)
        commands = replacement["scope"]["commands"] + [original if restore else ["python3", "-I", "static_test.py"]]
        amended = self.proposal(commands=commands)
        revisions = ([self.review("REVISE", A=["Clarify the amended plan"]), amended | {"artifact": "Clarified"}]
                     if revise else [])
        self.delegated(self.proposal(commands=[original]), request, self.review("REVISE", A=["Remove network test"]),
                       replacement, self.review(retired_capabilities=[name]), self.write_candidate, amend, amended,
                       *revisions, self.review(), *following, amendments=True)
        probe = self.host.probe_qualification
        measurements = []

        def measure(*args, **kwargs):
            report = probe(*args, **kwargs)
            if row := report["observations"].get(name):
                if measurements and not (available and "amendment" in args[0]["progress"]):
                    row.update(status="failed", checks=[dict(check=name, status="failed")])
                    report.update(result="unavailable", checks=[c for obs in report["observations"].values() for c in obs["checks"]])
                measurements.append(row["status"])
            return report

        with patch.object(self.host, "probe_qualification", side_effect=measure):
            self.host.poll()
        self.assertEqual(measurements[:2], ["verified", "failed"])
        self.assertTrue(any(name in t.get("retired_capabilities", ()) for t in self.current()["progress"]["turns"]))
        return measurements

    def assert_restored_amendment_blocked(self, surviving):
        writable = Mock(side_effect=KeyboardInterrupt)
        measured = self.restored_command_fixture(writable, surviving=surviving)
        record = self.current()
        p = record["progress"]
        review = p["turns"][-1]
        proof = review["evidence_input"]
        self.assertEqual(proof["tree"], p["candidate"]["source_tree"])
        self.assertEqual(proof["required_capabilities"], ["ipv4_loopback", "local_socketpair"] if surviving else ["ipv4_loopback"])
        self.assertEqual(record["status"], "blocked", record.get("reason"))
        self.assertEqual(measured, ["verified", "failed", "failed"])
        self.assertEqual(self.inspect_issue()["attempts"][-1]["unresolved_capabilities"], ["ipv4_loopback"])
        self.assertNotIn("approved_plan", p)
        self.host.poll()
        writable.assert_not_called()
        answers = self.host.record_answers(record)
        # Even a pointer to this reviewer response cannot admit the failed scope.
        p.update(approved_plan=len(answers)-2, approved_plan_review=len(answers)-1, scope=answers[-2]["scope"])
        with self.assertRaisesRegex(rt.AttemptError, "complete capability evidence"):
            hs.workflow.verify_decisions(record, answers)
        review.pop("evidence_input")
        review.pop("subject")
        with self.assertRaisesRegex(rt.AttemptError, "lack a submitted measurement"):
            hs.workflow.verify_decisions(record, answers)

    def test_restoring_last_retired_capability_blocks_amended_writer(self):
        self.assert_restored_amendment_blocked(surviving=False)

    def test_restoring_one_retired_capability_preserves_other_requirements(self):
        self.assert_restored_amendment_blocked(surviving=True)

    def test_unrelated_append_keeps_last_capability_retired(self):
        measured = self.restored_command_fixture(restore=False)
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        self.assertEqual(measured, ["verified", "failed"])
        self.assertNotIn("ipv4_loopback", self.inspect_issue()["attempts"][-1].get("requested_capabilities", {}))
        hs.workflow.verify_decisions(record, self.host.record_answers(record))

    def prerequisite_replan_fixture(self, *following, delay=0):
        name, host = "ipv4_loopback", self.host
        host.config.update(implementation_seconds=180, qualification_seconds=120)
        original = self.proposal(commands=[["python3", "-I", "network_test.py"]], prerequisites=[41])
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=[name])])
        self.delegated(original, request, self.review("REVISE", A=["Replace check"]), self.proposal(prerequisites=[41]),
                       self.review(retired_capabilities=[name]), original, self.review(), *following)
        self.evidence_dependency("open")
        host.poll()
        parked = self.current()
        self.assertIn("Waiting for prerequisite issues [41]", parked["reason"])
        self.assertNotIn(name, self.inspect_issue()["attempts"][-1].get("requested_capabilities", {}))
        host.base = host.git(host.canonical, "commit-tree", host.tree, "-p", host.base, "-m", "Merge foundation")
        self.evidence_dependency(commit=host.base)
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["dependency_poll_at"] = 0
        with patch.object(time, "time", return_value=time.time() + delay):
            host.poll()
        return parked

    def test_prerequisite_replan_remeasures_restored_command_on_new_base(self):
        name, host = "ipv4_loopback", self.host
        parked = self.prerequisite_replan_fixture(delay=1801)
        record = self.current()
        self.assertEqual((record["id"], record["status"]), (parked["id"], "plan-approved"), record.get("reason"))
        proof = record["progress"]["turns"][-1]["evidence_input"]
        self.assertEqual(proof["base"], host.base)
        self.assertEqual(proof["required_capabilities"], [name])
        self.assertEqual(proof["coverage"][name]["status"], "verified")
        self.assertFalse(any(job.get("reassessment") for job in record["progress"]["evidence_jobs"]))
        self.assertFalse(Path(record["workspace"]).exists())
        hs.workflow.verify_decisions(record, host.record_answers(record))

    def test_verified_restored_command_survives_revision_restart_and_next_amendment(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        second_commands = self.proposal()["scope"]["commands"] + [["python3", "-I", "network_test.py"], ["make", "check"]]
        measured = self.restored_command_fixture(self.write_candidate,
                    self.review("REVISE", A=["Append the new test"], amend_plan=True),
                    self.proposal(commands=second_commands), self.review(), writable, available=True, revise=True)
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        self.assertEqual(measured[2:], ["verified", "verified"])
        self.assertEqual(self.inspect_issue()["attempts"][-1]["requested_capabilities"], {"ipv4_loopback": "verified"})
        hs.workflow.verify_decisions(record, self.host.record_answers(record))
        self.host.recover()
        self.host.poll()
        second = self.current()
        self.assertEqual((second["id"], second["status"]), (record["id"], "plan-approved"), second.get("reason"))
        self.assertEqual(second["progress"]["turns"][-1]["evidence_input"]["required_capabilities"], ["ipv4_loopback"])
        hs.workflow.verify_decisions(second, self.host.record_answers(second))
        lost = deepcopy(second)
        old_review = lost["progress"]["turns"][len(record["progress"]["turns"])-1]
        old_review.pop("evidence_input")
        native = next(entry for entry in lost["inference"] if entry["turn"] == old_review["turn"])
        native.pop("evidence_input")
        with self.assertRaisesRegex(rt.AttemptError, "Admitted plan lacks submitted capability measurements"):
            self.host.record_answers(lost)
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        writable.assert_called_once()

    def test_only_independently_reviewed_replacement_commands_retire_a_requirement(self):
        name = "ipv4_loopback"
        source = self.proposal(commands=[["python3", "-I", "network_test.py"], ["make", "test"]])
        revised = self.proposal(commands=[["python3", "-I", "static_test.py"]])
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=[name])])
        self.delegated(source, request, self.review("REVISE", B=["Replace unsuitable qualification scope"]),
                       revised, self.review(retired_capabilities=[name]), self.review())
        probe = self.host.probe_qualification
        def removed_test(*args, **kwargs):
            result = probe(*args, **kwargs)
            if kwargs.get("review_capabilities") == [name]:
                result["observations"][name].update(status="failed", checks=[dict(check=name, status="failed")])
                result.update(result="unavailable", checks=[c for r in result["observations"].values() for c in r["checks"]])
            return result
        with patch.object(self.host, "probe_qualification", side_effect=removed_test), patch.object(self.host, "start_planned"):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        p = record["progress"]
        answers = self.host.record_answers(record)
        end = len(p["turns"])-1
        self.assertEqual(hs.planning_capabilities(p, end, answers), [name])
        self.assertEqual(hs.planning_capabilities(p, end+1, answers), [])
        self.assertEqual(p["turns"][-1]["retired_capabilities"], [name])
        self.assertEqual(p["turns"][-1]["evidence_input"]["coverage"][name]["status"], "failed")
        old = source["scope"]["commands"]
        for unchanged in (old, list(reversed(old)), old+old, [old[0], ["make", "lint"]]):
            self.assertEqual(hs.retirable_capabilities(p, end, unchanged, answers), [])
        self.assertEqual(hs.retirable_capabilities(p, end, revised["scope"]["commands"], answers), [name])
        with patch.object(time, "time", return_value=p["turns"][-1]["evidence_input"]["at"] + 1801):
            self.host.poll()
            with patch.object(self.host, "probe_qualification", side_effect=removed_test), patch.object(self.host, "start_planned"):
                self.host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            self.assertNotIn(name, self.inspect_issue()["attempts"][-1].get("requested_capabilities", {}))
            hs.workflow.verify_decisions(fresh, self.host.record_answers(fresh))
        p["turns"][-3]["retired_capabilities"] = [name]
        with self.assertRaisesRegex(rt.AttemptError, "differs from its independent decision"):
            self.host.record_answers(record)

    def test_unscoped_intake_requirement_waits_for_a_reviewed_scope(self):
        name = "ipv4_loopback"
        intake = dict(artifact="intake", owner_action="")
        request = dict(kind="qualification", capabilities=[name])
        original = self.proposal(commands=[["python3", "-I", "test_network.py"]])
        revised = self.proposal(commands=[["python3", "-I", "test_static.py"]])
        self.planning(intake | {"evidence_requests": [request]}, intake, self.review(), original,
                      self.review("REVISE", A=["Use a static offline test"]), revised, self.review(retired_capabilities=[name]))
        self.authorize(self.issue_grant())
        with patch.object(self.host, "start_planned"):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        p = record["progress"]
        answers = self.host.record_answers(record)
        self.assertEqual(hs.retirable_capabilities(p, 4, revised["scope"]["commands"], answers), [])
        self.assertEqual(p["turns"][-1]["retired_capabilities"], [name])
        self.assertEqual(hs.planning_capabilities(p, len(p["turns"]), answers), [])

    def test_explicit_capability_selector_is_canonical_and_bounded(self):
        names = ["writable_outputs", "ipv4_loopback"]
        selector = {"kind": "qualification", "capabilities": names}
        self.assertEqual(hs.workflow.evidence_selectors([selector]),
                         [{"kind": "qualification", "capabilities": sorted(names)}])
        for invalid in ([], ["ipv4_loopback", "ipv4_loopback"], [True], ["http://outside"], "ipv4_loopback"):
            with self.assertRaises(rt.AttemptError):
                hs.workflow.evidence_selectors([dict(selector, capabilities=invalid)])

    def test_partial_capability_request_reuses_original_measurement(self):
        names = ["writable_outputs", "ipv4_loopback"]
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[{"kind": "qualification", "capabilities": names}])
        self.delegated(self.proposal(), request, self.review())
        with (patch.object(self.host, "probe_qualification", wraps=self.host.probe_qualification) as probe,
              patch.object(self.host, "start_planned")):
            self.host.poll()
        self.assertEqual(probe.call_count, 2)
        self.assertEqual(probe.call_args.kwargs["capabilities"], ["ipv4_loopback"])
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        first, second = self.host.evidence_reports(record, self.host.evidence_dir(record))
        old = first[1]["results"][0]["evidence"]["observations"]["writable_outputs"]
        fresh = second[1]["results"][0]["evidence"]["observations"]
        self.assertEqual(fresh["writable_outputs"], dict(old, source=[first[0]["receipt"]["sha256"], 0]))
        self.assertNotIn("source", fresh["ipv4_loopback"])
        proof = record["progress"]["turns"][-1]["evidence_input"]
        self.assertEqual(proof["coverage"]["writable_outputs"], fresh["writable_outputs"])
        self.assertEqual(proof["coverage"]["ipv4_loopback"]["status"], "verified")
        # A rehashed row, a new observation time, or a different probe binding cannot manufacture provenance.
        index = {first[0]["receipt"]["sha256"]: first}
        for mutate in (lambda r: r["writable_outputs"].update(observed_at=old["observed_at"]+0.001),
                       lambda r: r["writable_outputs"].update(source=["0"*64, 0]),
                       lambda r: r.pop("ipv4_loopback"),
                       lambda r: r["ipv4_loopback"].update(checks=[dict(check="wrong", status="observed")])):
            report = deepcopy(second[1])
            mutate(report["results"][0]["evidence"]["observations"])
            with self.assertRaises(rt.AttemptError):
                hs.verify_capability_report(second[0], report, index)
        forged = deepcopy(first)
        forged[0]["binding"]["environment"] = "0"*64
        with self.assertRaises(rt.AttemptError):
            hs.verify_capability_report(second[0], second[1], {next(iter(index)): forged})
        for field in ("sequence", "collected_at", "collected_after"):
            future = deepcopy(first)
            future[1][field] = second[1][field]+1
            with self.assertRaises(hs.CheckpointIntegrityError):
                hs.verify_capability_report(second[0], second[1], {next(iter(index)): future})
        # A reference to this same collection cannot be made valid by list reordering.
        circular = deepcopy(second)
        circular[1]["results"][0]["evidence"]["observations"]["writable_outputs"]["source"] = [second[0]["receipt"]["sha256"], 0]
        with self.assertRaises(hs.CheckpointIntegrityError):
            hs.verify_capability_report(*circular, {second[0]["receipt"]["sha256"]: circular})
        reordered = deepcopy(record)
        reordered["progress"]["evidence_jobs"].reverse()
        self.assertEqual(self.host.record_answers(reordered), self.host.record_answers(record))
        for entry in (reordered["progress"]["turns"][-1], reordered["inference"][-1]):
            entry["evidence_input"] = deepcopy(entry["evidence_input"])
            entry["evidence_input"]["receipts"].reverse()
        with self.assertRaisesRegex(hs.CheckpointIntegrityError, "order"):
            self.host.record_answers(reordered)
        with patch.object(self.host, "capability_environment", return_value="1"*64):
            self.assertEqual(self.host.evidence_reports(record, self.host.evidence_dir(record)), [])
        seed = hs.QUALIFICATION / "vendor-lock.sha256"
        seed.write_text("a"*64)
        seed.chmod(0o600)
        self.assertEqual(self.host.evidence_reports(record, self.host.evidence_dir(record)), [])
        first_seed = self.host.capability_environment()
        seed.write_text("b"*64)
        self.assertNotEqual(first_seed, self.host.capability_environment())
        seed.chmod(0o666)
        with self.assertRaises(rt.AttemptError):
            self.host.capability_environment()
        # Freshness now and correctness of a completed native input are distinct.
        with patch.object(time, "time", return_value=proof["at"]+1900):
            self.host.record_answers(record)
            coverage = hs.capability_coverage([first, second], proof["capability_subject"], proof["families"], time.time())
            self.assertEqual(coverage["ipv4_loopback"]["status"], "expired")
        changed = deepcopy(record)
        last = changed["progress"]["turns"][-1]
        for copy_of_input in (last["evidence_input"], changed["inference"][-1]["evidence_input"]):
            copy_of_input.update(coverage={})
        with self.assertRaisesRegex(rt.AttemptError, "coverage"):
            self.host.record_answers(changed)
        # Inspect uses the same verifier even when the file digest and reservation agree.
        seed.unlink()
        job = record["progress"]["evidence_jobs"][-1]
        forged_report = deepcopy(second[1])
        forged_report["results"][0]["evidence"]["observations"]["writable_outputs"]["source"] = ["0"*64, 0]
        raw = rt.json_bytes(forged_report)
        (self.host.evidence_dir(record) / job["receipt"]["file"]).write_bytes(raw)
        job["receipt"]["sha256"] = rt.sha(raw)
        record.update(status="blocked", blocker_class="engineering_findings")
        diagnostic = hs.inspect_attempt(self.host, record, True, self.host.workflow_config())
        self.assertEqual(diagnostic["blocker_class"], "integrity")
        self.assertEqual(diagnostic["recovery"], "operator_required")
        self.assertFalse(diagnostic["owner_decision_required"])
        self.assertNotIn("verified", diagnostic["requested_capabilities"].values())
        self.assertNotIn("retry", diagnostic["next_action"])

    def test_conflicting_measurements_require_direct_reconciliation(self):
        def result(ref, t, status, **links):
            row = dict(status=status, observed_at=t, checks=[dict(check="ipv4_loopback",
                       status="observed" if status == "verified" else "failed")], **links)
            return (dict(binding=dict(subject="subject", families=[]), receipt={"sha256": ref}),
                    dict(results=[dict(evidence=dict(observations={"ipv4_loopback": row}))]))
        records = [result("a", 100, "verified"), result("b", 101, "failed")]
        def state(now=200):
            return hs.capability_coverage(records, "subject", [], now)["ipv4_loopback"]["status"]
        self.assertEqual(state(), "contradictory")
        records.append(result("c", 102, "verified", source=["a", 0]))
        self.assertEqual(state(), "contradictory")
        records.append(result("d", 103, "verified", supersedes=[["a", 0], ["b", 0]]))
        self.assertEqual(state(), "verified")
        self.assertEqual(state(2000), "expired")

    def test_selected_ipv4_probe_exercises_one_complete_checks_session(self):
        from contextlib import nullcontext
        from unittest.mock import MagicMock
        host, source = self.host, self.root / "source"
        runner, verify = Mock(), Mock()
        runner.env = {}
        listener, client, peer = (MagicMock() for _ in range(3))
        for endpoint in (listener, client, peer):
            endpoint.__enter__.return_value = endpoint
            endpoint.fileno.return_value = -1
        listener.getsockname.return_value = ("127.0.0.1", 10999)
        client.getsockname.return_value = ("127.0.0.1", 11000)
        listener.accept.return_value = (peer, client.getsockname.return_value)
        client.recv.side_effect, peer.recv.side_effect = [b"a", b""], [b"q", b""]
        sockets = Mock()
        sockets.socket.side_effect = [listener, client]

        def execute(argv, cwd, **options):
            self.assertEqual(cwd, source)
            self.assertEqual(argv[:-1], ["checks-sandbox", hs.PYTHON, "-I", "-c"])
            self.assertEqual(options["timeout"], 10)
            with patch.dict(sys.modules, socket=sockets):
                exec(argv[-1], {"__name__": "__main__"})
            return 0, b""

        runner.run.side_effect = execute
        with (patch.object(host, "qualification_workspace", return_value=nullcontext((source, runner, verify, None))),
              patch.object(host, "qualification_sandbox", return_value=["checks-sandbox"])):
            report = hs.Host.probe_qualification(host, {"base_tree": host.tree}, [], lambda: 10, lambda: None,
                                                 capabilities=["ipv4_loopback"])
        self.assertEqual(report["observations"]["ipv4_loopback"]["status"], "verified")
        verify.assert_called_once()
        listener.bind.assert_called_once_with(("127.0.0.1", 0))
        listener.listen.assert_called_once_with(1)
        client.connect.assert_called_once_with(listener.getsockname.return_value)
        listener.accept.assert_called_once_with()
        client.sendall.assert_called_once_with(b"q")
        peer.sendall.assert_called_once_with(b"a")
        for endpoint in (client, peer):
            self.assertEqual(endpoint.recv.call_count, 2)
            endpoint.shutdown.assert_called_once_with(sockets.SHUT_WR)
        for endpoint in (listener, client, peer):
            endpoint.__exit__.assert_called_once()
            endpoint.fileno.assert_called_once()

    def test_expired_copied_observation_refreshes_before_writer_delivery(self):
        names = ["ipv4_loopback", "writable_outputs"]
        request = self.proposal() | {"evidence_requests": [dict(kind="qualification", capabilities=names)]}
        self.delegated(self.proposal(), self.review("REVISE", A=["Correct semantics"], B=["Verify loopback"]),
                       request, self.proposal(), self.review())
        probe, app = self.host.probe_qualification, self.host.app

        def measure(*args, **kwargs):
            report = probe(*args, **kwargs)
            if not kwargs:
                report["observations"]["writable_outputs"]["observed_at"] -= 1500
            return report

        def interrupt(*args, **kwargs):
            if len(self.calls) == 5:
                raise KeyboardInterrupt
            return app(*args, **kwargs)

        with patch.object(self.host, "probe_qualification", side_effect=measure), patch.object(
                self.host, "app", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        before = self.current()
        original = before["progress"]["evidence_jobs"][-1]["receipt"]
        self.assertTrue(before["progress"]["evidence_delivery"])
        self.host.recover()
        with (patch.object(time, "time", return_value=time.time()+360),
              patch.object(self.host, "start_planned")):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        job = next(j for j in record["progress"]["evidence_jobs"] if j["origin"] == "request")
        self.assertEqual(job["previous_receipts"], [original])
        self.assertEqual(record["progress"]["corrections"]["plan"], 1)
        self.assertEqual(len(record["inference"]), 7)
        self.assertEqual(record["inference"][5]["evidence_input"]["coverage"]["writable_outputs"]["status"], "verified")
        self.host.record_answers(record)

    def test_worker_environment_change_remeasures_completed_writer_request(self):
        names = ["ipv4_loopback"]
        request = self.proposal() | {"evidence_requests": [dict(kind="qualification", capabilities=names)]}
        self.delegated(self.proposal(), self.review("REVISE", A=["Correct semantics"], B=["Verify loopback"]),
                       request, self.proposal(), self.review())
        app = self.host.app

        def interrupt(*args, **kwargs):
            if len(self.calls) == 5:
                raise KeyboardInterrupt
            return app(*args, **kwargs)

        with patch.object(self.host, "app", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        before = self.current()
        original_job = before["progress"]["evidence_jobs"][-1]
        self.host.recover()
        with (patch.object(self.host, "capability_environment", return_value="b"*64),
              patch.object(time, "time", return_value=self.current()["retry_at"] + 1),
              patch.object(self.host, "start_planned")):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "plan-approved", record.get("reason"))
        job = next(j for j in record["progress"]["evidence_jobs"] if j["origin"] == "request")
        self.assertEqual(job["previous_receipts"], [original_job["receipt"]])
        self.assertEqual(job["prior_environment"]["environment"], original_job["binding"]["environment"])
        self.assertEqual(job["binding"]["environment"], "b"*64)
        next_input = record["inference"][5]["evidence_input"]
        self.assertEqual(next_input["coverage"]["ipv4_loopback"]["source"], [job["receipt"]["sha256"], 0])
        self.assertNotIn(original_job["receipt"]["sha256"], next_input["receipts"])
        self.assertEqual(record["inference"][:5], before["inference"])
        self.host.record_answers(record)

    def test_unavailable_socket_capability_preserves_findings_and_no_plan_approval(self):
        names = ["ipv4_loopback"]
        self.delegated(self.proposal(), self.review("REVISE", A=["Correct semantics"], B=["Verify runner"]),
                       self.proposal() | {"evidence_requests": [dict(kind="qualification", capabilities=names)]})
        probe = self.host.probe_qualification
        def unavailable(*a, **kwargs):
            result = probe(*a, **kwargs)
            if kwargs.get("capabilities") == names:
                result["result"] = "unavailable"
                row = result["observations"]["ipv4_loopback"]
                row.update(status="failed", checks=[dict(check="ipv4_loopback", status="failed")])
            return result
        with patch.object(self.host, "probe_qualification", side_effect=unavailable):
            self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "blocked")
        self.assertEqual(record["blocker_class"], "unavailable_capability")
        self.assertNotIn("approved_plan", record["progress"])
        self.assertEqual(self.host.record_answers(record)[-2]["A"], ["Correct semantics"])
        self.assertEqual(self.inspect_issue()["attempts"][-1]["requested_capabilities"], {"ipv4_loopback": "failed"})

    def test_answered_evidence_request_gets_one_reassessment(self):
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[{"kind": "qualification"}])
        self.delegated(self.proposal(), request, request)
        self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "blocked")
        self.assertIn("progress", record["reason"])
        self.assertEqual(len(self.calls), 5)
        self.assertEqual(len(record["progress"]["evidence_jobs"]), 2)
        self.assertEqual(record["progress"]["corrections"]["plan"], 0)
        for request in ([{"kind": "shell", "argv": ["uname"]}], [{"kind": "prerequisite", "issue": True}],
                        [{"kind": "prerequisite", "path": "../private", "reference": "Foundation1"}],
                        [{"kind": "qualification", "capabilities": ["execute_shell"]}],
                        [{"kind": "qualification", "capabilities": ["ipv4_loopback"], "argv": ["uname"]}]):
            with self.assertRaisesRegex(rt.AttemptError, "Unsupported evidence selector"):
                hs.workflow.evidence_selectors(request)

    def test_evidence_receipt_survives_interruption_before_ledger_commit(self):
        host = self.host
        self.delegated(self.proposal(), self.review())
        save = hs.save_report

        def interrupted(folder, name, report):
            save(folder, name, report)
            if name.startswith("dispatcher-evidence-"):
                raise KeyboardInterrupt

        with patch.object(hs, "save_report", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
            host.poll()
        before = self.current()
        self.assertEqual(len(self.calls), 3)
        folder = host.evidence_dir(before)
        [path] = list(folder.glob("dispatcher-evidence-*.json"))
        raw = path.read_bytes()
        host.recover()
        self.assertEqual(self.current()["status"], "answered")
        with host.ledger.transaction(write=True) as state:
            current = state["attempts"][str(self.number)][-1]
            current["retry_at"] = 0
            current["progress"]["evidence_jobs"][0]["attempts"] = 2
        with (patch.object(host, "probe_qualification", side_effect=AssertionError("Repeated probe")),
              patch.object(host, "start_planned")):
            host.poll()
        self.assertEqual(self.current()["status"], "plan-approved", self.current().get("reason"))
        self.assertEqual(self.current()["id"], before["id"])
        self.assertEqual(path.read_bytes(), raw)
        self.assertEqual(len(self.calls), 4)

    def test_committed_evidence_is_delivered_after_interruption_before_submission(self):
        host = self.host
        self.delegated(self.proposal(), self.review())
        app = host.app

        def interrupted(*args, **kwargs):
            if len(self.calls) == 3:
                raise KeyboardInterrupt
            return app(*args, **kwargs)

        with patch.object(host, "app", side_effect=interrupted), self.assertRaises(KeyboardInterrupt):
            host.poll()
        before = self.current()
        self.assertTrue(before["progress"]["evidence_delivery"])
        self.assertFalse(before["progress"]["pending"])
        receipt = before["progress"]["evidence_jobs"][0]["receipt"]
        host.recover()
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["retry_at"] = 0
        with (patch.object(host, "probe_qualification", side_effect=AssertionError("Repeated probe")),
              patch.object(host, "start_planned")):
            host.poll()
        after = self.current()
        self.assertEqual(after["id"], before["id"])
        self.assertEqual(after["status"], "plan-approved", after.get("reason"))
        self.assertEqual(after["inference"][-1]["evidence_input"]["receipts"], [receipt["sha256"]])
        self.assertNotIn("evidence_delivery", after["progress"])

    def test_qualification_readiness_probes_fixed_tools_and_reports_missing_component(self):
        host = self.host
        runner, verify = Mock(), Mock()
        runner.env = {"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER": "fixture"}
        source = self.root / "pinned"
        working = {"source_tree": host.tree}

        def run(argv, cwd, **options):
            self.assertEqual(cwd, source)
            self.assertEqual(argv[0], "sandbox")
            args = [str(part) for part in argv[1:]]
            if args[1:] == ["--version"]:
                return 0, f"{Path(args[0]).name} 1.92.0 fixture".encode()
            if args[1:3] == ["fmt", "--version"]:
                return 1, b"private tool output"
            if args[1:3] == ["clippy", "--version"]:
                return 0, b"clippy 0.1.92"
            if len(args) > 1 and args[1] == "metadata":
                self.assertIn("--locked", args)
                self.assertIn("--offline", args)
                self.assertEqual(args[-1], str(source / "Cargo.toml"))
            return 0, b""

        runner.run.side_effect = run
        from contextlib import nullcontext
        with (patch.object(host, "qualification_workspace", return_value=nullcontext((source, runner, verify, "fixture"))) as ws,
              patch.object(host, "qualification_sandbox", return_value=["sandbox"]),
              patch.object(host, "check_clippy_environment") as clippy):
            report = hs.Host.probe_qualification(host, {"base_tree": host.tree}, ["cargo clippy", "cargo fmt"],
                                                 lambda: 10, lambda: None)
        ws.assert_called_once()
        self.assertEqual(ws.call_args.args[1], working)
        self.assertTrue(ws.call_args.kwargs["pinned"])
        clippy.assert_called_once()
        self.assertEqual(report["result"], "unavailable")
        self.assertIn({"check": "rustfmt", "status": "failed"}, report["checks"])
        self.assertNotIn("private tool output", json.dumps(report))

    def test_inspect_inherited_requirements_follow_the_current_review_subject(self):
        names = ["ipv4_loopback", "writable_outputs"]
        plan = self.proposal()
        request = plan | {"evidence_requests": [dict(kind="qualification", capabilities=names)]}
        self.delegated(plan, self.review("REVISE", A=["Correct matching"], B=["Check local sockets"]),
                       request, plan | {"artifact": "Corrected plan with unchanged tests"}, self.review())
        probe = self.host.probe_qualification
        pending = []

        def remeasure(*args, **kwargs):
            report = probe(*args, **kwargs)
            if "ipv4_loopback" in report["observations"] and not kwargs.get("capabilities"):
                pending.append(self.current())
                report["observations"]["ipv4_loopback"].update(
                    status="failed", checks=[dict(check="ipv4_loopback", status="failed")])
                report["result"] = "unavailable"
                report["checks"] = [c for obs in report["observations"].values() for c in obs["checks"]]
            return report

        with patch.object(self.host, "probe_qualification", side_effect=remeasure):
            self.host.poll()
        self.assertEqual(len(pending), 1)

        def inspect(record):
            return hs.inspect_attempt(self.host, record, True, self.host.workflow_config())

        # A submitted replacement already has its own subject before the next review.
        self.assertEqual(inspect(pending[0])["requested_capabilities"], dict.fromkeys(names, "unverified"))
        record = self.current()
        self.assertEqual(record["status"], "blocked")
        proof = record["progress"]["turns"][-1]["evidence_input"]
        row = inspect(record)
        self.assertEqual(row["requested_capabilities"], {n: proof["coverage"][n]["status"] for n in names})
        self.assertEqual(row["unresolved_capabilities"], ["ipv4_loopback"])
        historical = [v for job in row["evidence"] for v in job["results"] if v["applicability"] == "historical"]
        self.assertTrue(any(v.get("observations", {}).get("ipv4_loopback", {}).get("status") == "verified"
                            for v in historical))
        with patch.object(time, "time", return_value=proof["at"] + 1801):
            self.assertEqual(inspect(record)["requested_capabilities"], dict.fromkeys(names, "expired"))
        with patch.object(self.host, "capability_environment", return_value="0" * 64):
            self.assertEqual(inspect(record)["requested_capabilities"], dict.fromkeys(names, "incompatible"))
        self.assertEqual(hs.inspect_attempt(self.host, record, True, None)["requested_capabilities"],
                         dict.fromkeys(names, "incompatible"))
        damaged = deepcopy(record)
        del damaged["progress"]["evidence_jobs"][-1]["binding"]
        row = inspect(damaged)
        self.assertEqual(row["blocker_class"], "integrity")
        self.assertEqual(row["recovery"], "operator_required")
        self.assertIn("evidence_availability", row)

    def test_inspect_distinguishes_unavailable_and_conflicting_measurements(self):
        names = ["ipv4_loopback"]
        bound = dict(subject="plan", families=["make"], protocol=2, after_ordinal=4, review_capabilities=names)
        def receipt(digest, **data):
            job = dict(binding=bound.copy(), receipt={"sha256": digest})
            evidence = dict(observed_at=100, result="unavailable") | data
            return job, dict(results=[dict(selector=dict(kind="qualification"), evidence=evidence)])
        def state(*pairs):
            entries = {job["receipt"]["sha256"]: (job, report) for job, report in pairs}
            applicability = hs.current_evidence(pairs, subject="plan", families=["make"], at=200)
            return hs.inspect_capabilities(names, pairs, entries, lambda b: True, "plan", ["make"],
                                           applicability, 200)["ipv4_loopback"]
        self.assertEqual(state(receipt("setup")), "unavailable")
        def measurement(status):
            observed = status == "verified"
            row = dict(observed_at=100, status=status,
                       checks=[dict(check="ipv4_loopback", status="observed" if observed else "failed")])
            return receipt(status, result="observed" if observed else "unavailable", observations={"ipv4_loopback": row})
        self.assertEqual(state(measurement("failed"), measurement("verified")), "contradictory")
        legacy = measurement("verified")
        del legacy[0]["binding"]["protocol"]
        self.assertEqual(state(legacy), "unverified")

    def test_inspect_exposes_blocking_findings_and_sanitizes_review(self):
        assessment = "Runner observation absent. Authorization: Bearer custom-token\n```\nsecret log\n```"
        self.delegated(self.proposal(), self.review("BLOCKED", B=["Verify the offline runner at /private/probe"],
                                                   assessment=assessment))
        self.host.poll()
        with patch("sys.stdout", new_callable=io.StringIO) as out:
            hs.show(self.host, SimpleNamespace(action="inspect", issue=self.number))
        record = json.loads(out.getvalue())["attempts"][-1]
        self.assertEqual(record["status"], "blocked")
        self.assertEqual(record["review"]["verdict"], "BLOCKED")
        self.assertFalse(record["owner_decision_required"])
        self.assertIn("Verify the offline runner", record["review"]["material_uncertainties"][0])
        self.assertIn("--review-recovery", record["next_action"])
        self.assertNotIn("custom-token", out.getvalue())
        self.assertNotIn("secret log", out.getvalue())
        self.assertNotIn("/private/probe", out.getvalue())
        self.assertGreater(record["corrections_remaining"]["plan"], 0)

    def test_baseline_before_writer_reused_on_correction_and_bound_to_review(self):
        host = self.host
        host.config.update(implementation_seconds=120, qualification_seconds=90)
        command = ["cargo", "test", "--lib", "-p", "css"]

        def writer(path):
            before = self.current()
            folder = host.evidence_dir(before)
            report = hs.read_report(folder, before["progress"]["baseline"])
            self.assertEqual(report["tree"], host.tree)
            self.assertEqual(report["qualification"][0]["inventory"]["passed"], 23)
            self.assertFalse((path / "candidate.txt").exists())
            return self.write_candidate(path)

        def correct(path):
            (path / "candidate.txt").write_text("corrected")
            return dict(artifact="correction", owner_action="")

        self.delegated(self.proposal(commands=[command], baseline=[0]), self.review(), writer,
                       self.review("REVISE", A=["real defect"]), correct, self.review(),
                       self.architecture(), self.review(hs.workflow.FINAL))
        host.poll()
        record = self.current()
        self.assertEqual(record["status"], "publishing", record.get("reason"))
        p, folder = record["progress"], host.evidence_dir(record)
        self.assertEqual(len(list(folder.glob("baseline-*.log"))), 1)
        self.assertEqual(len(list(folder.glob("comparison-*.json"))), 2)
        self.assertEqual(p["corrections"]["implementation"], 1)
        self.assertIn("comparison-7.json", self.calls[7].implement.call_args.args[0])
        hs.workflow.verify_draft(record, host.answers(p))
        self.assertLess(record["qualification_left"], 90)
        report = hs.read_report(folder, p["comparison"])
        self.assertEqual(len(report["comparisons"][0]["added"]), 5)
        p["turns"][-1]["comparison"] = "0"*64
        with self.assertRaisesRegex(rt.AttemptError, "comparison"):
            hs.workflow.verify_draft(record, host.answers(p))
        next(folder.glob("baseline-*.log")).write_text("different")
        with self.assertRaisesRegex(rt.AttemptError, "evidence changed"):
            host.check_source(record)

    def activate_blocked_plan_inventory(self, *following, review_requests=()):
        host = self.host
        host.config.update(implementation_seconds=120, qualification_seconds=90)
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        commands = [["cargo", "test", "--lib", "-p", "css", "--", "--test-threads=1", "--nocapture"]]
        reason = f"Incomplete or contradictory test inventory in baseline-{4+len(review_requests)}-1.log"
        with patch.object(host, "workflow_config", return_value=old), patch.object(
                hs, "test_inventory", side_effect=rt.AttemptError(reason)):
            self.delegated(self.proposal(commands=commands, baseline=[0]), *review_requests, self.review(), *following)
            host.poll()
        before = self.current()
        self.assertEqual((before["status"], before["reason"]), ("blocked", reason))
        p, folder = before["progress"], host.evidence_dir(before)
        saved = {path: path.read_bytes() for path in folder.iterdir()}
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        request = dict(source=current["source"], rollback=False, previous_programs=programs)
        entry = [before["id"], p["turns"][-1]["sha256"], before["base_tree"], "0=23"]
        for invalid in ([entry[0], "0"*64, *entry[2:]], [*entry[:2], "a"*40, entry[3]]):
            with self.assertRaises(rt.AttemptError):
                host.activate(dict(request, baselines=[invalid]))
        host.activate(dict(request, baselines=[entry]))
        activated = self.current()
        for key in ("implementation_left", "qualification_left", "authorization_revision", "approved"):
            self.assertEqual(activated[key], before[key])
        hs.update_controls(host, SimpleNamespace(action="resume"))
        return before, saved

    def test_blocked_plan_inventory_recollects_before_original_writer(self):
        before, saved = self.activate_blocked_plan_inventory(
            self.write_candidate, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        p, folder = before["progress"], self.host.evidence_dir(before)
        self.host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        for key in ("id", "thread", "reviewer_thread", "approved"):
            self.assertEqual(after[key], before[key])
        for key in ("scope", "corrections", "approved_plan"):
            self.assertEqual(after["progress"][key], p[key])
        self.assertEqual(after["progress"]["turns"][:4], p["turns"])
        self.assertEqual(saved, {path: path.read_bytes() for path in saved})
        q = hs.read_report(folder, after["progress"]["baseline"])["qualification"][0]
        self.assertEqual((q["log"], q["inventory"]["passed"]), ("baseline-4-retry-1.log", 23))
        self.assertEqual(self.calls[4].open.call_args.args[0], before["thread"])
        self.assertEqual(self.calls[5].open.call_args.args[0], before["reviewer_thread"])

    def test_recollected_inventory_cannot_admit_an_expired_review(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        name = "ipv4_loopback"
        request = self.review("REQUEST_EVIDENCE", evidence_requests=[dict(kind="qualification", capabilities=[name])])
        before, saved = self.activate_blocked_plan_inventory(self.review(), writable, review_requests=[request])
        review = before["progress"]["turns"][-1]
        now = review["evidence_input"]["at"] + 1801
        with patch.object(time, "time", return_value=now), patch.object(
                self.host, "probe_qualification", wraps=self.host.probe_qualification) as probe:
            self.host.poll()
            self.assert_automatic_refresh_reserved(before)
            self.assertEqual(self.inspect_issue()["attempts"][-1]["requested_capabilities"][name], "expired")
            self.host.recover()
            with patch.object(self.host, "start_planned"):
                self.host.poll()
            fresh = self.current()
            self.assertEqual(fresh["status"], "plan-approved", fresh.get("reason"))
            decision = fresh["progress"]["turns"][-1]
            self.assertEqual(fresh["progress"]["turns"][-2], review)
            self.assertEqual((decision["thread"], decision["subject"]), (before["reviewer_thread"], review["subject"]))
            self.assertEqual(decision["evidence_input"]["configuration"], hs.workflow.binding(fresh))
            self.assertNotEqual(review["evidence_input"]["configuration"], hs.workflow.binding(fresh))
            self.assertEqual(decision["evidence_input"]["coverage"][name]["observed_at"], now)
            self.assertEqual(len(review["supplemental_evidence"]), 1)
            self.assertNotEqual(decision["supplemental_evidence"], review["supplemental_evidence"])
            self.assertEqual(fresh["progress"]["corrections"], before["progress"]["corrections"])
            hs.workflow.verify_decisions(fresh, self.host.record_answers(fresh))
            self.assertEqual(saved, {path: path.read_bytes() for path in saved})
            self.assertTrue(probe.called)
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
        writable.assert_called_once_with(Path(before["workspace"]))

    def test_recollected_inventory_rejects_changed_qualification_environment(self):
        writable = Mock(side_effect=KeyboardInterrupt)
        before, _ = self.activate_blocked_plan_inventory(writable)
        with patch.object(self.host, "capability_environment", return_value="b"*64):
            self.host.poll()
        stopped = self.current()
        self.assertEqual(stopped["status"], "blocked")
        self.assertEqual(stopped["inference"], before["inference"])
        writable.assert_not_called()

    def test_baseline_selection_environment_and_base_invalidation(self):
        host = self.host
        commands = [["cargo", "test", "--lib", "-p", name] for name in ("css", "layout")]
        record = dict(id="fixture", workspace=host.canonical, base=host.base, base_tree=host.tree,
                      approved=dict(scope_from_plan=True), progress=dict(turns=[{}],
                      scope=dict(commands=commands, baseline=[0, 1])), qualification_left=60)
        folder = host.evidence_dir(record, create=True)
        def capture():
            host.qualify_base(record, folder, lambda: None)
            p = record["progress"]
            p["turns"].append({})
            return [q["log"] for q in hs.read_report(folder, p["baseline"])["qualification"]]
        initial = capture()
        self.assertEqual(capture(), initial)
        commands[1] += ["--features", "observation"]
        second = capture()
        self.assertEqual(second[0], initial[0])
        self.assertNotEqual(second[1], initial[1])
        host.config["policy_digest"] = "b"*64
        third = capture()
        self.assertTrue(set(third).isdisjoint(second))
        host.git(host.canonical, "commit", "--allow-empty", "-qm", "next base")
        record["base"] = host.git(host.canonical, "rev-parse", "HEAD")
        self.assertTrue(set(capture()).isdisjoint(third))

    def test_baseline_request_is_read_only_once_per_tree(self):
        self.host.config.update(implementation_seconds=120, qualification_seconds=90)
        request = self.review("REVISE", B=["need base results"], baseline=[0])
        self.delegated(self.proposal(commands=[["cargo", "test", "--lib", "-p", "css"]]), self.review(),
                       self.write_candidate, request, request)
        self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "blocked")
        self.assertIn("evidence-only", record["reason"])
        self.assertEqual(record["progress"]["corrections"]["implementation"], 0)
        self.assertEqual(len(self.calls), 7)
        self.assertEqual(self.calls[6].open.call_args.args[0], record["reviewer_thread"])
        self.assertEqual(len(list(self.host.evidence_dir(record).glob("candidate-*.patch"))), 1)

    def test_baseline_inventory_uncaptured_allocation_guards(self):
        argv = "cargo test -p css --test alloc_guards --features count-alloc --locked --offline -- --test-threads=1 --nocapture".split()
        def inventory(data, status=0):
            return hs.test_inventory(dict(log="baseline-6-4.log", argv=argv, sha256=rt.sha(data), status=status), data)
        name = "af5_matched_rule_inputs_borrow_declarations_without_vector_copy"
        inline = "parse_representative_stylesheet_allocation_is_bounded"
        raw = (f"running 2 tests\ntest {name} ... AF5 borrowed matching: low-bytes=84368 high-bytes=84368 "
               f"low-allocs=387 high-allocs=387\nok\ntest {inline} ... ok\n"
               "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.09s\n").encode()
        self.assertEqual(inventory(raw)["tests"], {name: "ok", inline: "ok"})
        failed = raw.replace(b"\nok\n", b"\nassertion failed\nFAILED\n").replace(
            b"ok. 2 passed; 0 failed", b"FAILED. 1 passed; 1 failed")
        self.assertEqual(inventory(failed, 101)["tests"], {name: "FAILED", inline: "ok"})
        for invalid in (failed, raw.replace(b"\nok\n", b"\n"), raw.replace(b"\nok\n", b"\nFAILED\n"),
                        raw.replace(b"\nok\n", b"\nok\nFAILED\n"), raw.replace(b"\nok\n", b"\ntest other ... ok\n")):
            with self.assertRaisesRegex(rt.AttemptError, "contradictory"):
                inventory(invalid)

    def test_baseline_inventory_rejects_missing_or_contradictory_execution(self):
        raw = b"test guard ... FAILED\ntest result: FAILED. 0 passed; 1 failed; 0 ignored;\n"
        def inventory(data, status):
            return hs.test_inventory(dict(log="run", argv=["cargo", "test"], sha256=rt.sha(data), status=status), data)
        self.assertEqual(inventory(raw, 101)["tests"], {"guard": "FAILED"})
        for data, status in ((raw, 0), (raw.splitlines()[1], 101), (raw.replace(b"1 failed", b"2 failed"), 101),
                             (b"", 0), (raw+raw, 101)):
            with self.assertRaises(rt.AttemptError):
                inventory(data, status)
        for indices in ([True], [-1], [1], [0, 0]):
            with self.assertRaises(rt.AttemptError):
                hs.check_plan_scope(self.proposal(baseline=indices)["scope"], 42)

    def test_baseline_failures_do_not_waive_candidate_regressions(self):
        argv = ["cargo", "test", "--lib"]
        record = dict(id="fixture", approved=dict(scope_from_plan=True), base=self.host.base, base_tree=self.host.tree)
        folder = self.host.evidence_dir(record, create=True)
        def result(tree, path, extra):
            output = (f"test prior ... FAILED\ntest changed ... {extra}\n"
                      f"test result: FAILED. {int(extra == 'ok')} passed; {1 + (extra == 'FAILED')} failed; 0 ignored;\n").encode()
            hs.atomic(folder / path, output)
            q = dict(index=0, source_tree=tree, log=path, sha256=rt.sha(output), status=101, argv=argv)
            return dict(q, inventory=hs.test_inventory(q, output))
        env = dict(cargo_lock_sha256="b"*64)
        old = result(self.host.tree, "base.log", "ok")
        base = dict(base=self.host.base, tree=self.host.tree, attempt=record["id"], qualification=[old], environment=env)
        candidate = dict(source_tree="c"*40, index_tree=self.host.tree, cargo_lock_sha256=env["cargo_lock_sha256"],
                         qualification=[result("c"*40, "new.log", "FAILED")], environment=env, passed=False)
        record["progress"] = p = dict(scope=dict(commands=[argv], baseline=[0]), approved_plan=0,
                                      turns=[dict(sha256="d"*64)], candidate=candidate,
                                      baseline=hs.save_report(folder, "baseline-1.json", base))
        self.host.compare_base(record, folder)
        row = hs.read_report(folder, p["comparison"])["comparisons"][0]
        self.assertEqual(row["existing_failures"], ["prior"])
        self.assertEqual(row["new_failures"], ["changed"])
        self.assertFalse(candidate["passed"])
        candidate["environment"] = dict(env, rustc="different")
        with self.assertRaisesRegex(rt.AttemptError, "identities differ"):
            self.host.compare_base(record, folder)

    def test_baseline_and_denied_review_activate_together(self):
        host = self.host
        host.config.update(implementation_seconds=300, qualification_seconds=120)
        peer = copy(self)
        peer.number, peer.host = 43, copy(host)
        peer.host.slot = 1
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        commands = [["cargo", "fmt", "--check"]]
        commands += [["cargo", "test", "--lib", "-p", name] for name in ("css", "layout", "browser", "browser")]
        commands[-1] += ["--features", "conformance-observation"]
        commands += self.proposal()["scope"]["commands"]
        qualify = host.qualify_changes
        def historical(*args):
            candidate = qualify(*args)
            del candidate["environment"]  # Historical manifests predate toolchain output retention.
            return candidate

        def inspect(path):
            folder = path / "evidence"
            base = json.loads((folder / "baseline-6.json").read_bytes())
            comparison = json.loads((folder / "comparison-6.json").read_bytes())
            self.assertEqual(sum(q["inventory"]["passed"] for q in base["qualification"]), 142)
            self.assertEqual(sum(q["candidate_inventory"]["passed"] for q in comparison["comparisons"]), 198)
            self.assertEqual([q["argv"] for q in base["qualification"]], commands[1:5])
            self.assertEqual(len(list(folder.glob("baseline-*.log"))), 4)
            self.assertEqual(comparison["request"]["review"], entry[1])
            return self.review()

        with (patch.object(host, "workflow_config", return_value=old),
              patch.object(peer.host, "workflow_config", return_value=old),
              patch.object(host, "qualify_changes", historical),
              patch.object(hs.workflow, "EVIDENCE_PROTOCOL", 0)):
            self.delegated(self.proposal(commands=commands), self.review(), self.write_candidate,
                           self.review("BLOCKED", B=["need base executions"]), inspect,
                           self.architecture(), self.review(hs.workflow.FINAL))
            peer.delegated(peer.proposal(), peer.review(), peer.write_candidate, peer.fail_native("cyberPolicy"), self.fail)
            host.poll()
            peer.host.poll()
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
            for history in state["attempts"].values():
                del history[-1]["inference"]
            state["attempts"]["43"][-1]["reason"] = "Codex returned a failed turn or protocol response"
            state["attempts"]["42"][-1]["progress"]["corrections"]["implementation"] = 10
        before, other = self.current(), peer.current()
        folder = host.evidence_dir(before)
        saved = {path: path.read_bytes() for path in folder.iterdir()}
        p = before["progress"]
        entry = [before["id"], p["turns"][-1]["sha256"], p["candidate"]["source_tree"], "1=23,2=35,3=42,4=42"]
        turn = [other["id"], peer.native["id"], other["progress"]["candidate"]["source_tree"]]
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        request = dict(source=current["source"], rollback=False, previous_programs=programs, turns=[turn])
        for entries in ([], [entry, entry], [[entry[0], "0"*64, *entry[2:]]],
                        [[*entry[:2], "a"*40, entry[3]]], [[*entry[:3], "0=23"]]):
            with self.assertRaises(rt.AttemptError):
                host.activate(dict(request, baselines=entries))
            self.assertEqual((self.current(), peer.current()), (before, other))
        host.activate(dict(request, baselines=[entry]))
        for unchanged, activated in ((before, self.current()), (other, peer.current())):
            for k in ("approved", "authorization_revision", "thread", "reviewer_thread", "qualification",
                      "implementation_left", "qualification_left", "id", "base"):
                self.assertEqual(activated[k], unchanged[k])
            self.assertEqual(hs.workflow.binding(activated), current["revision"])
        hs.update_controls(host, SimpleNamespace(action="resume"))
        peer.host.poll()
        peer.calls[-1].implement.assert_not_called()
        self.assertIn("cyberPolicy", peer.current()["reason"])
        with patch.object(host, "qualify_changes", side_effect=AssertionError("candidate rerun")):
            host.poll()
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertEqual(after["progress"]["turns"][:6], p["turns"])
        self.assertEqual(after["progress"]["corrections"], p["corrections"])
        self.assertEqual(after["progress"]["candidate"], p["candidate"])
        self.assertEqual(self.calls[6].open.call_args.args[0], before["reviewer_thread"])
        self.assertTrue(all(not call.open.call_args.kwargs["development"] for call in self.calls[6:]))
        self.assertEqual(saved, {path: path.read_bytes() for path in saved})
        hs.workflow.verify_draft(after, host.answers(after["progress"]))

    def test_exhausted_plan_continues_from_review_after_compatible_activation(self):
        host = self.host
        self.number = 73
        host.config.update(implementation_seconds=36000, qualification_seconds=21600)
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        prior = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        cargo = ["cargo", "test", "-p", "css", "--lib", "--locked", "--offline"]
        docs = self.proposal()["scope"]["commands"][0]
        good = self.proposal(commands=[cargo + ["media::"], cargo, docs])
        bad = self.proposal(commands=[["cargo", "--config", "vendor", *cmd[1:]]
                                     for cmd in good["scope"]["commands"][:2]] + [docs])
        revise = self.review("REVISE", A=["wrong cargo syntax"], next_prompt="Keep both CSS checks")
        with patch.object(host, "workflow_config", return_value=prior):
            self.delegated(*([bad, revise] * 4), dict(bad, owner_action="Confirm executable names"),
                           bad, revise, good, self.review())
            host.poll()
            first = host.owner_question(host.state(), self.number)
            host.answer(self.number, dict(binding=first["binding"], response="Use literal executable names"))
            host.poll()
            before = self.current()
            info = host.owner_question(host.state(), self.number)
        self.assertIn('"scope_error":', self.calls[-1].implement.call_args.args[0])
        self.assertEqual(info["binding"]["file"], "workflow-13.json")
        self.assertEqual(info["binding"]["artifact_sha256"], before["progress"]["turns"][-2]["sha256"])
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={prior["source"]: prior["revision"]})
        request = dict(source=current["source"], rollback=False, previous_programs=programs,
                       question=[before["id"], info["binding"]["sha256"]])
        with self.assertRaises(rt.AttemptError):
            host.activate(dict(request, question=[before["id"], "f"*64]))
        host.activate(request)
        binding = host.owner_question(host.state(), self.number)["binding"]
        decision = dict(binding=binding, response="Use the direct commands only", extend_corrections=1)
        for change in (dict(binding=info["binding"]), dict(extend_corrections=2),
                       dict(extend_implementation=1), dict(extend_qualification=1)):
            with self.assertRaises(rt.AttemptError):
                host.answer(self.number, decision | change)
        host.answer(self.number, decision)
        queued = self.current()
        for key in ("id", "base", "thread", "reviewer_thread", "approved", "authorization_revision",
                    "implementation_left", "qualification_left"):
            self.assertEqual(queued[key], before[key])
        self.assertEqual(queued["progress"]["corrections"], {"intake": 0, "plan": 6})
        self.assertEqual(queued["progress"]["owner_answers"][:-1], before["progress"]["owner_answers"])
        self.assertNotIn("approved_plan", queued["progress"])
        with self.assertRaises(rt.AttemptError):
            host.answer(self.number, decision)
        hs.update_controls(host, SimpleNamespace(action="resume"))
        with patch.object(host, "start_planned") as start:
            host.poll()
            start.assert_called_once()
        after = self.current()
        self.assertEqual(after["status"], "plan-approved", after.get("reason"))
        self.assertEqual(after["progress"]["turns"][:13], before["progress"]["turns"])
        self.assertEqual(after["progress"]["scope"], good["scope"])
        self.assertFalse(Path(after["workspace"]).exists())
        self.assertEqual(len(self.calls), 15)
        for call, key in zip(self.calls[13:], ("thread", "reviewer_thread")):
            self.assertEqual(call.open.call_args.args[0], before[key])
            self.assertFalse(call.open.call_args.kwargs["development"])
            self.assertEqual(call.open.call_args.kwargs["role"]["cyber_access_program"], "daybreakBlue")
            prompt = call.implement.call_args.args[0]
            self.assertIn("immediately after cargo", prompt)
            self.assertIn(decision["response"], prompt)
        self.assertIn(revise["next_prompt"], self.calls[13].implement.call_args.args[0])
        self.assertNotIn('"scope_error":', self.calls[14].implement.call_args.args[0])
        hs.workflow.verify_decisions(after, host.answers(after["progress"]))

    def test_exhausted_intake_extension_requires_new_independent_approval(self):
        intake = dict(artifact="intake", owner_action="")
        revise = self.review("REVISE", B=["unresolved requirement"])
        self.planning(*([intake, revise] * 7))
        self.authorize(self.issue_grant())
        self.host.poll()
        binding = self.assert_inspect_owner_question()["binding"]
        self.host.answer(self.number, dict(binding=binding, response="Clarify requirement", extend_corrections=1))
        self.host.poll()
        blocked = self.current()
        self.assertEqual(blocked["reason"], hs.workflow.exhausted("intake"))
        self.assertEqual(blocked["progress"]["corrections"], dict(intake=6, plan=0))
        self.assertNotIn("approved_intake", blocked["progress"])
        self.assertFalse(Path(blocked["workspace"]).exists())
        with self.assertRaises(rt.AttemptError):
            self.host.owner_question(self.host.state(), self.number)

    def test_exhausted_plan_stays_blocked_while_another_grant_proceeds(self):
        self.host.config.update(implementation_seconds=36000, qualification_seconds=21600)
        grant = self.delegated(*([self.proposal(), self.review("REVISE", B=["unverified bound"])] * 6))
        self.host.poll()
        blocked = self.current()
        self.assertEqual(blocked["reason"], hs.workflow.exhausted("plan"))
        self.assertEqual(blocked["approved"], hs.approval(grant))
        self.assertNotIn("approved_plan", blocked["progress"])
        self.assertFalse(Path(blocked["workspace"]).exists())
        self.assertEqual(self.host.answers(blocked["progress"])[-1]["B"], ["unverified bound"])
        for call in self.calls[-2:]:
            self.assertIn('"corrections_remaining": 0', call.implement.call_args.args[0])

        self.number, self.candidate_path = 43, "other.txt"
        repair = self.review("REVISE", A=["missing required behavior"])
        self.delegated(self.proposal(), self.review(), self.write_candidate, repair, self.write_candidate,
                       repair, self.write_candidate, self.review(C=["optional cleanup"]),
                       self.architecture(), self.review(hs.workflow.FINAL))
        self.host.poll()
        ready = self.current()
        self.assertEqual(ready["status"], "publishing", ready.get("reason"))
        self.assertEqual(ready["progress"]["corrections"]["implementation"], 2)
        self.assertIn('"corrections_remaining": 8', self.calls[9].implement.call_args.args[0])
        self.assertEqual(self.host.state()["attempts"]["42"][-1], blocked)

    def test_ordinary_amendment_requires_review_and_reservation(self):
        host = self.host
        host.config.update(implementation_seconds=300, qualification_seconds=300)
        old = self.proposal()
        checks = old["scope"]["commands"] + [["cargo", "test"]]
        proposal = self.proposal(paths=[self.candidate_path, "extra.rs"], commands=checks)
        def fix(path):
            (path / "extra.rs").write_text("corrected")
            return dict(artifact="fixed", owner_action="")
        grant = self.delegated(old, self.review(), self.write_candidate,
                               self.review("REVISE", A=["missing wake"], amend_plan=True),
                               proposal, self.review(), fix, self.review(), self.architecture(),
                               self.review(hs.workflow.FINAL), amendments=True)
        host.poll()
        waiting = self.current()
        self.assertEqual(waiting["status"], "plan-approved", waiting.get("reason"))
        self.assertTrue(hs.occupies(waiting))
        for call in self.calls[6:8]:
            self.assertFalse(call.open.call_args.kwargs["development"])
            self.assertIn("missing wake", call.implement.call_args.args[0])
        other = self.full_grant(43, "extra.rs")
        with host.ledger.transaction(write=True) as s:
            s["attempts"]["43"] = [dict(issue=43, status="blocked", slot=1, approved=other)]
        host.poll()
        self.assertIn('"shared_paths": {"43": ["extra.rs"]}', self.calls[8].implement.call_args.args[0])
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertEqual(after["approved"], grant)
        self.assertEqual(after["progress"]["scope"], proposal["scope"])
        self.assertEqual(after["progress"]["corrections"], dict(intake=0, plan=1, implementation=1, architecture=0, hosted=0))
        self.assertEqual([q["argv"] for q in after["qualification"]], checks)
        hs.workflow.verify_draft(after, host.answers(after["progress"]))

    def test_amendment_cannot_weaken_checks_or_bypass_approval(self):
        old = self.proposal()
        bad = self.proposal(paths=["extra.rs"], commands=[["cargo", "check"]])
        self.delegated(old, self.review(), self.write_candidate,
                       self.review("REVISE", A=["missing wake"], amend_plan=True),
                       bad, self.review(), amendments=True)
        self.host.poll()
        self.assertIn("Invalid reviewed plan", self.current()["reason"])
        self.assertIn("scope_error", self.calls[-1].implement.call_args.args[0])
        self.assertEqual(self.current()["progress"]["scope"], old["scope"])
        self.assertEqual(len(self.calls), 8)

    def test_writer_cannot_edit_then_request_amendment(self):
        def edit(path):
            return dict(self.write_candidate(path), amend_plan=True)
        self.delegated(self.proposal(), self.review(), edit, amendments=True)
        self.host.poll()
        self.assertIn("Workspace differs", self.current()["reason"])
        self.assertEqual(len(self.calls), 5)

    def test_writer_can_request_but_not_approve_additional_path(self):
        request = dict(artifact="missing wake path", owner_action="", amend_plan=True)
        proposed = self.proposal(paths=[self.candidate_path, "extra.rs"])
        self.delegated(self.proposal(), self.review(), request, proposed,
                       self.review("BLOCKED", A=["product change"], owner_action="Decide scope"), amendments=True)
        self.host.poll()
        record = self.current()
        self.assertEqual(record["status"], "awaiting", record.get("reason"))
        self.assertEqual(record["progress"]["scope"]["paths"], [self.candidate_path])
        self.assertNotIn("candidate", record["progress"])
        self.assertEqual(len(self.calls), 7)
        self.assertFalse(self.calls[-1].open.call_args.kwargs["development"])

    def test_delegated_no_unreviewed_scope_or_qualification(self):
        self.delegated(self.proposal(paths=["other.txt"]), self.review(), self.write_candidate)
        with patch.object(self.host, "qualify") as qualify:
            self.host.poll()
            qualify.assert_not_called()
        self.assertIn("approved plan paths", self.current()["reason"])
        self.assertNotIn("publication", self.current())
        for change in (dict(paths=[]), dict(paths=["../src"]), dict(paths=[".github/workflows/ci.yml"]),
                       dict(commands=[["aws", "s3"]]), dict(commands=[["make", "-f", "other"]]),
                       dict(commands=[]), dict(prerequisites=[42])):
            with self.assertRaises(rt.AttemptError):
                hs.check_plan_scope(self.proposal(**change)["scope"], 42)

    def test_delegated_wait_rechecks_capacity_and_resumes_without_replay(self):
        host = self.host
        host.config["backlog"] = 1
        self.authorize(self.full_grant(43))
        host.slot = 1
        with patch.object(host, "run_attempt"):
            host.poll()
        host.slot = 0
        self.delegated(self.proposal(), self.review(), self.write_candidate, self.review(),
                       self.architecture(), self.review(hs.workflow.FINAL))
        host.poll()
        waiting = self.current()
        self.assertEqual(waiting["status"], "plan-approved", waiting.get("reason"))
        self.assertIn("backlog full", waiting["reason"])
        self.assertFalse(Path(waiting["workspace"]).exists())
        self.assertFalse(hs.occupies(waiting))
        host.recover()
        host.poll()
        self.assertEqual(len(self.calls), 4)
        with host.ledger.transaction(write=True) as state:
            state["attempts"]["43"][0]["status"] = "accepted"
        host.poll()
        current = self.current()
        self.assertEqual(current["status"], "publishing", current.get("reason"))
        self.assertEqual(current["id"], waiting["id"])
        self.assertEqual(current["progress"]["turns"][:4], waiting["progress"]["turns"])
        self.assertEqual(len(self.calls), 8)

    def test_concurrent_writers_share_document_path_only(self):
        self.host.config["workload_memory_mib"] = {"agent": 1024, "qualification": 1024}
        # This fixture runs the entire peer poll, including qualification, on the first writer's clock.
        self.host.config["implementation_seconds"] = 90
        self.candidate_path = "docs/engine-feature-gap-tracker.md"
        peer = copy(self)
        peer.number, peer.host = 43, copy(self.host)
        peer.host.slot = 1

        def second_writer(path):
            records = self.host.state()["attempts"]
            both = [records[str(n)][-1] for n in (42, 43)]
            self.assertEqual([r["slot"] for r in both], [0, 1])
            self.assertTrue(all(hs.occupies(r) and r["progress"]["pending"] for r in both))
            self.assertEqual(len({r[k] for r in both for k in ("thread", "reviewer_thread")}), 4)
            self.assertNotEqual(both[0]["workspace"], both[1]["workspace"])
            (path / "docs").mkdir()
            return peer.write_candidate(path)

        def first_writer(path):
            peer.host.poll()  # Interleave the other worker during the first writable turn.
            self.assertEqual(peer.current()["status"], "publishing", peer.current().get("reason"))
            self.assertFalse((path / self.candidate_path).exists())
            (path / "docs").mkdir()
            return self.write_candidate(path)

        for case, writer in ((self, first_writer), (peer, second_writer)):
            case.delegated(case.proposal(), self.review(), writer, self.review(),
                           self.architecture(), self.review(hs.workflow.FINAL))
        self.host.poll()
        self.assertEqual(self.current()["status"], "publishing", self.current().get("reason"))
        for case, other in ((self, peer), (peer, self)):
            self.assertIn(f'"{other.number}": ["{self.candidate_path}"]', case.calls[5].implement.call_args.args[0])
        self.assertIn("shared_paths", peer.calls[4].implement.call_args.args[0])

    def test_delegated_parked_plans_admit_queued_prerequisite(self):
        self.host.github.add(self.number)
        parked = []
        for slot, number in enumerate((40, 41)):
            case = copy(self)
            case.number, case.candidate_path, case.host = number, "shared.txt", copy(self.host)
            case.host.slot = slot
            plan = case.proposal(prerequisites=[self.number])
            case.delegated(plan, self.review(), plan, self.review(), case.write_candidate,
                           self.review(), self.architecture(), self.review(hs.workflow.FINAL))
            case.host.poll()
            waiting = case.current()
            self.assertEqual(waiting["status"], "plan-approved", waiting.get("reason"))
            self.assertIn("prerequisite", waiting["reason"])
            self.assertFalse(hs.occupies(waiting))
            parked.append((case, waiting))

        # Both workers have a parked plan. The first must still discover and service #42.
        self.publication(self.review("MERGE-READY"), delegated=True, capacity=2)
        self.host.poll()
        self.hosted()
        self.host.poll()
        for case, waiting in parked:
            self.assertEqual(case.current()["progress"], waiting["progress"])
            self.assertFalse(Path(waiting["workspace"]).exists())
        self.owner_merge()
        self.assertFalse(hs.occupies(self.current()))

        for case, waiting in parked:
            case.host.base, case.host.tree = self.host.base, self.host.tree
            with case.host.ledger.transaction(write=True) as state:
                state["attempts"][str(case.number)][-1]["dependency_poll_at"] = 0
            case.host.poll()
            revised = case.current()
            for key in ("id", "approved", "thread", "reviewer_thread", "slot"):
                self.assertEqual(revised[key], waiting[key])
            self.assertEqual(revised["progress"]["turns"][:4], waiting["progress"]["turns"])
            self.assertEqual(revised["progress"]["corrections"]["plan"], 1)
            self.assertEqual(revised["progress"]["turns"][-1]["verdict"], "APPROVE")
            self.assertEqual(revised["base"], self.host.base)

        # Both plans can now use their own worktrees for the same path.
        first, second = (case for case, _ in parked)
        first.host.poll()
        second.host.poll()
        self.assertEqual(first.current()["status"], "publishing", first.current().get("reason"))
        self.assertEqual(second.current()["status"], "publishing", second.current().get("reason"))
        self.assertIn("shared_paths", second.calls[6].implement.call_args.args[0])

    def test_delegated_prerequisite_merge_triggers_bounded_replan(self):
        host, hub = self.host, self.host.github
        dep = hub.add(1, label=False)
        plan = self.proposal(prerequisites=[1])
        grant = self.delegated(plan, self.review(), plan, self.review(), self.write_candidate,
                               self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        host.poll()
        waiting = self.current()
        self.assertIn("prerequisite", waiting["reason"])
        self.assertFalse(Path(waiting["workspace"]).exists())
        self.assertIn('"state": "open"', self.calls[3].implement.call_args.args[0])
        dep.update(state="closed", state_reason="completed")
        host.base = host.git(host.canonical, "commit-tree", host.tree, "-p", host.base, "-m", "merged")
        hub.timeline[1] = [{"source": {"issue": {"pull_request": {
            "url": f"https://api.github.com/repos/{TEST_REPO}/pulls/10"}}}}]
        hub.pulls.append(dict(number=10, state="closed", merged=True, merge_commit_sha=host.base, body="Closes #1",
                              base=dict(ref="master", repo=dict(full_name=TEST_REPO)), head=dict(sha=host.base)))
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["dependency_poll_at"] = 0
        host.poll()
        self.assertIn(host.base, self.calls[4].implement.call_args.args[0])
        self.assertIn('"pr": 10', self.calls[4].implement.call_args.args[0])
        self.assertIn('"pr": 10', self.calls[5].implement.call_args.args[0])
        prepare = host.prepare_workspace

        def verify_reservation(record, retry):
            self.assertEqual(self.current()["dependencies"][0]["integration_commit"], host.base)
            return prepare(record, retry)

        with patch.object(host, "prepare_workspace", side_effect=verify_reservation) as create:
            host.poll()
            create.assert_called_once()
        record = self.current()
        self.assertEqual(record["status"], "publishing", record.get("reason"))
        self.assertEqual(record["approved"]["base"], grant["base"])
        self.assertEqual(record["base"], host.base)
        self.assertEqual(record["progress"]["corrections"]["plan"], 1)
        self.assertEqual(record["dependencies"][0]["integration_commit"], host.base)

    def test_private_target_is_required_verified_and_bound_to_the_source(self):
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        private = self.root / "target.json"
        current = cli["local_config"]()
        self.assertEqual(current["source"], self.host.workflow_config()["source"])
        example = json.loads((SCRIPT.parent.parent / "inventory/target.example.json").read_bytes())
        private.write_text(json.dumps(example))
        other = cli["local_config"]()
        self.assertNotEqual(current["files"]["target.json"], other["files"]["target.json"])
        self.assertNotIn("daybreak_blue", other)
        self.assertEqual(other["publication"]["base_branch"], "main")
        with patch.dict(cli["approve"].__globals__, operator=Mock(return_value={"source": current["source"]})):
            with self.assertRaisesRegex(rt.AttemptError, "diff"):
                cli["approve"](self.number)
        github = hs.GitHub(example)
        response = dict(id=example["repository_id"], full_name=example["repository"],
                        default_branch="main", private=False)
        with patch.object(github, "get", return_value=(response, "")):
            github.verify()
            for mismatch in (dict(id=999), dict(default_branch="other"), dict(private=True)):
                with patch.dict(response, mismatch), self.assertRaises(rt.AttemptError):
                    github.verify()
        for change in (dict(repository="org/../other"), dict(repository_id=True), dict(workflow="../ci.yml"),
                       dict(base_branch="-option"), dict(qualification="skip"), dict(token="unexpected")):
            private.write_text(json.dumps(example | change))
            with self.assertRaises(rt.AttemptError):
                cli["local_config"]()
        private.unlink()
        with self.assertRaises(FileNotFoundError):
            cli["local_config"]()

    def test_actions_target_checks_configured_branch_workflow_and_checkout(self):
        host, hub = self.host, self.host.github
        host.config["target"].update(base_branch="main", workflow="verify.yaml", qualification="actions")
        self.publication(self.review("MERGE-READY"))
        hub.details["/commits/main"] = dict(sha=host.base)
        host.poll()
        self.assertEqual(self.pr["base"]["ref"], "main")
        run = self.hosted()
        run.update(path=".github/workflows/verify.yaml")
        for key in list(hub.details):
            if "ci.yml" in key:
                hub.details[key.replace("ci.yml", "verify.yaml")] = hub.details.pop(key)
        artifacts = hub.details["/actions/runs/19/artifacts?per_page=100"]
        artifact = dict(artifacts["artifacts"][0], name="holy-integration-" + self.pr["merge_commit_sha"] + "-1")
        artifacts.update(total_count=1, artifacts=[artifact])
        policy = host.workflow_config()["publication"]
        rules = hub.pages("/rules/branches/master")
        with patch.object(hub, "pages", side_effect=lambda path: iter(rules) if path == "/rules/branches/main" else iter(())):
            with patch.dict(artifact, expired=True), self.assertRaises(rt.AttemptError):
                hs.publication.hosted(hub, hub, self.pr, policy)
            report = hs.publication.hosted(hub, hub, self.pr, policy)
        def save(name, data):
            return name
        report["jobs"][-1]["name"] = "AG2 Chromium other"
        with self.assertRaisesRegex(rt.AttemptError, "provenance"):
            hs.publication.review_evidence(hub, report, save)
        hub.details["/actions/jobs/1/logs"] = hub.details["/actions/jobs/3/logs"]
        evidence = hs.publication.review_evidence(hub, report, save)
        self.assertIn("job-1.log", evidence["files"])

    def test_operator_configuration_transport(self):
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        source = cli["local_config"]()["source"]
        with patch.object(subprocess, "run", return_value=SimpleNamespace(stdout="ok")) as run, patch("sys.stdout"):
            args = SimpleNamespace(operation="apply", revision="f"*64)
            with self.assertRaises(rt.AttemptError):
                cli["configuration"](args)
            run.assert_not_called()
            args.revision = source
            cli["configuration"](args)
            self.assertEqual(run.call_args_list[0].args[0], ["make", "hs5",
                             "ARGS=--tags workflow -e holy_hs5_source=" + source])
            self.assertIn("systemd-run", run.call_args.args[0][-1])
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"source": source, "rollback": False})
            run.reset_mock()
            args.operation = "rollback"
            cli["configuration"](args)
            self.assertEqual(run.call_count, 1)
            self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"source": source, "rollback": True})
            run.reset_mock()
            args.operation, args.continue_premerge = "apply", ["42-1-1234abcd"]
            active = cli["local_config"]()
            run.return_value.stdout = json.dumps(active)
            args.continue_premerge = None
            args.continue_turn = [["73-1-87654321", "00000000-0000-4000-8000-000000000001",
                                   "0"*40]]
            args.continue_baseline = [["72-1-12345678", "e"*64,
                                       "d"*40, "1=23,2=35,3=42,4=42"]]
            run.reset_mock()
            cli["configuration"](args)
            command = run.call_args_list[1].args[0][-1]
            self.assertIn("holy_hs5_turn=" + ":".join(args.continue_turn[0]), command)
            self.assertIn("holy_hs5_baseline=" + ":".join(args.continue_baseline[0]), command)
            self.assertEqual(json.loads(run.call_args.kwargs["input"])["baselines"], args.continue_baseline)
            args.continue_baseline[0][-1] = "1=23,1=35"
            with self.assertRaises(rt.AttemptError):
                cli["configuration"](args)
            args.continue_turn = args.continue_baseline = None
            args.continue_premerge = ["42-1-1234abcd"]
            run.reset_mock()
            args.continue_question = ["42-1-1234abcd", "b"*64]
            with self.assertRaises(rt.AttemptError):
                cli["configuration"](args)
            args.continue_premerge = None
            cli["configuration"](args)
            self.assertIn("holy_hs5_question=42-1-1234abcd:" + "b"*64, run.call_args_list[1].args[0][-1])
            self.assertEqual(json.loads(run.call_args.kwargs["input"])["question"], args.continue_question)
            pinned = dict(active["files"], **{"config.toml": "a"*64})
            previous = dict(active["programs"], **{"holy-hs5.py": "b"*64})
            args.retain_policy = "c"*64
            remote = dict(active, files=pinned, programs=previous, source=args.retain_policy, activated={})
            run.return_value.stdout = json.dumps(remote)
            with self.assertRaisesRegex(rt.AttemptError, "Active policy changed"):
                cli["configuration"](args)
            remote["activated"][args.retain_policy] = active["revision"]
            run.return_value.stdout = json.dumps(remote)
            run.reset_mock()
            cli["configuration"](args)
            combined = hs.sha(hs.json_bytes(dict(files=pinned, programs=active["programs"])))
            for call in run.call_args_list[1:3]:
                self.assertIn("holy_hs5_retain_policy=" + args.retain_policy, call.args[0][-1])
            self.assertIn("holy_hs5_source=" + combined, run.call_args_list[2].args[0][-1])
            self.assertEqual(json.loads(run.call_args.kwargs["input"]),
                             dict(source=combined, rollback=False, previous_programs=previous, question=args.continue_question))
            args.continue_turn = [["43-1-1234abcd", str(uuid.uuid4()), "d"*40]]
            run.reset_mock()
            cli["configuration"](args)
            command = run.call_args_list[1].args[0][-1]
            self.assertIn("holy_hs5_question=" + ":".join(args.continue_question), command)
            self.assertIn("holy_hs5_turn=" + ":".join(args.continue_turn[0]), command)
            self.assertEqual(json.loads(run.call_args.kwargs["input"]),
                             dict(source=combined, rollback=False, previous_programs=previous,
                                  question=args.continue_question, turns=args.continue_turn, baselines=[]))
            args.continue_turn[0][0] = args.continue_question[0]
            with self.assertRaises(rt.AttemptError):
                cli["configuration"](args)
            args.continue_turn = None
            args.retain_policy = None
            run.return_value.stdout = json.dumps(active)
            args.continue_question, args.continue_premerge = None, ["42-1-1234abcd"]
            run.reset_mock()
            cli["configuration"](args)
            self.assertEqual(run.call_args_list[1].args[0], ["make", "hs5", "ARGS=-e holy_hs5_premerge=42-1-1234abcd"])
            self.assertEqual(json.loads(run.call_args.kwargs["input"]),
                             dict(source=source, rollback=False, previous_programs=active["programs"],
                                  premerge=args.continue_premerge))
            run.reset_mock()
            args.replace_stale_run = 21
            cli["configuration"](args)
            self.assertIn(" -e holy_hs5_stale_run=21", run.call_args_list[1].args[0][-1])
            self.assertEqual(json.loads(run.call_args.kwargs["input"])["replace_stale_run"], 21)
            args.continue_premerge.append("43-1-1234abcd")
            with self.assertRaises(rt.AttemptError):
                cli["configuration"](args)
            args.continue_premerge.pop()
            args.supplement_evidence = "d"*64
            with self.assertRaises(rt.AttemptError):
                cli["configuration"](args)
            args.replace_stale_run = None
            run.reset_mock()
            cli["configuration"](args)
            self.assertIn(" -e holy_hs5_supplement=" + "d"*64, run.call_args_list[1].args[0][-1])
            self.assertEqual(json.loads(run.call_args.kwargs["input"])["supplement_evidence"], "d"*64)

    def hosted(self, conclusion="success", advance_master=False, run_id=19, attempt=1, *, replacement=False):
        self.assertIn(self.current()["status"], ("merge-ready", "hosted-ci") if replacement else ("hosted-ci",),
                      self.current().get("reason"))
        head, pr, hub = self.ref, self.pr, self.host.github
        if advance_master:
            # AR1 retains its approved parent while AT1 lands independently.
            def include_other(source):
                original = self.host.git(self.host.canonical, "ls-tree", source)
                other = original.splitlines()[0].replace("base.txt", "other.txt")
                return rt.git_text(self.host.worker, self.host.canonical, "mktree",
                                   input_data=(original+"\n"+other+"\n").encode())
            self.host.tree = include_other(self.host.base)
            self.host.base = self.host.git(self.host.canonical, "commit-tree", self.host.tree,
                                           "-p", self.host.base, "-m", "other documentation")
            pr["base"]["sha"] = self.host.base
            hub.details["/commits/master"] = {"sha": self.host.base}
        tree = self.host.git(self.host.canonical, "merge-tree", "--write-tree", self.host.base, head)
        merge = self.host.git(self.host.canonical, "commit-tree", tree, "-p", self.host.base, "-p", head, "-m", "CI")
        pr["merge_commit_sha"] = merge
        hub.details["/contents/.github/workflows/ci.yml?ref="+merge] = dict(sha="a"*40)
        hub.details["/git/commits/"+merge] = dict(sha=merge, tree=dict(sha=tree),
                                                  parents=[dict(sha=self.host.base), dict(sha=head)])
        for oid in {tree, self.current()["publication"]["tree"]}:
            rows = self.host.git(self.host.canonical, "ls-tree", "-r", oid).splitlines()
            hub.details[f"/git/trees/{oid}?recursive=1"] = dict(sha=oid, truncated=False,
                tree=[dict(mode=row.split()[0], sha=row.split()[2], path=row.split("\t")[1]) for row in rows])
        run = dict(id=run_id, head_sha=head, head_branch=pr["head"]["ref"], event="pull_request",
                   path=".github/workflows/ci.yml", pull_requests=[pr], status="completed", conclusion=conclusion,
                   workflow_id=TEST_TARGET["workflow_id"], check_suite_id=run_id+14, repository=pr["base"]["repo"],
                   head_repository=pr["head"]["repo"],
                   run_attempt=attempt, run_number=run_id, html_url=pr["html_url"]+"/checks")
        def page(path, key, values):
            hub.details[path+"per_page=100"] = {"total_count": len(values), key: values}
        page("/actions/workflows/ci.yml/runs?event=pull_request&head_sha="+head+"&", "workflow_runs", [run])
        page("/actions/workflows/ci.yml/runs?event=push&head_sha="+self.host.base+"&", "workflow_runs", [])
        names = ["Rust (ubuntu-latest)", "CI qualification", "Source and provenance",
                 "Streaming guard (exact PR head)", "Streaming guard (integration)"] + [str(i) for i in range(16)]
        jobs = [dict(id=i+100*(attempt-1)+10000*(run_id-19), run_id=run_id, run_attempt=attempt, head_sha=head, head_branch=run["head_branch"],
                     name=name, conclusion=conclusion, steps=[])
                for i, name in enumerate(names, 1)]
        for i, name in ((0, "Preserve required Rust status"), (1, "Require every qualification job to succeed"),
                        (3, "Qualify streaming guard on exact PR head")):
            jobs[i]["steps"].append(dict(name=name, conclusion=conclusion))
        page(f"/actions/runs/{run_id}/attempts/{attempt}/jobs?", "jobs", jobs)
        hub.details[f'/actions/jobs/{jobs[2]["id"]}/logs'] = (
            f"2026-12-16T16:41:07Z integration_commit={merge} integration_tree={tree} parents={self.host.base} {head}\n")
        page("/commits/"+head+"/check-runs?filter=latest&", "check_runs",
             [dict(jobs[0], app={"id": 15368}, check_suite={"id": run["check_suite_id"]}, status="completed")])
        page(f"/actions/runs/{run_id}/artifacts?", "artifacts",
             [dict(name=(f"css-instrumented-{run_id}-{attempt}-"+merge if name == "css-instrumented" else name+"-"+merge+f"-{attempt}"),
                   workflow_run=dict(id=run_id, head_sha=head), id=i, expired=False,
                   size_in_bytes=10, digest="sha256:"+"d"*64)
              for i, name in enumerate(("aj9-debug", "aj9-release", "aj10-debug", "aj10-release",
                                        "css-instrumented", "ci-1458-head", "ci-1458-integration"))])
        return run

    def regenerate_merge(self):
        hub = self.host.github
        tested = self.pr["merge_commit_sha"]
        obj = hub.details["/git/commits/"+tested]
        merge = self.host.git(self.host.canonical, "commit-tree", obj["tree"]["sha"],
                              "-p", self.host.base, "-p", self.ref, "-m", "regenerated")
        hub.details["/git/commits/"+merge] = dict(obj, sha=merge)
        self.pr["merge_commit_sha"] = merge
        return tested

    def owner_merge(self):
        self.assertEqual(self.current()["status"], "merge-ready")
        self.assertFalse(self.pr["draft"])
        self.simulate_owner_merge()
        self.host.poll()
        self.assertEqual(self.current()["status"], "accepted", self.current().get("reason"))

    def simulate_owner_merge(self):
        hub = self.host.github
        self.pr.update(merged=True, state="closed", merged_by={"login": TEST_REPO.split("/")[0]})
        hub.items[self.number].update(state="closed", state_reason="completed")
        hub.timeline[self.number] = [{"source": {"issue": {"pull_request": {
            "url": f"https://api.github.com/repos/{TEST_REPO}/pulls/{self.pr_number}"}}}}]
        self.host.base = self.pr["merge_commit_sha"]
        self.host.tree = self.current()["publication"]["merge_tree"]
        hub.details["/commits/master"] = {"sha": self.host.base}
        for oid in (self.host.base, self.ref):
            hub.details["/commits/"+oid] = dict(sha=oid, commit=hub.details["/git/commits/"+oid])

    def test_autonomous_queue_retains_approved_base_after_owner_merge(self):
        self.publication(self.review("MERGE-READY"), automatic=True)
        host = self.host
        host.poll()
        self.hosted()
        host.poll()
        original_tree = host.tree
        queued = copy(self)
        queued.number, queued.candidate_path = 44, "candidate.txt"
        queued.planning(dict(artifact="intake", owner_action=""), self.review(),
                        dict(artifact="plan", owner_action=""), self.review(),
                        queued.write_candidate, self.review(), self.architecture(), self.review(hs.workflow.FINAL))
        self.authorize(self.full_grant(43, "candidate.txt"))
        host.github.items[43]["title"] = "Requirements changed after approval"
        self.authorize(self.full_grant(queued.number, queued.candidate_path))
        grant = host.state()["approvals"]["44"]
        host.poll()
        self.assertEqual(set(host.state()["attempts"]), {"42"})
        self.owner_merge()
        state = host.state()
        self.assertIn("requirements changed", state["queue"]["43"])
        self.assertNotIn("43", state["attempts"])
        next_issue = state["attempts"]["44"][0]
        self.assertEqual(next_issue["status"], "publishing", next_issue.get("reason"))
        self.assertEqual(len(queued.calls), 8)
        self.assertEqual(next_issue["approved"], grant)
        self.assertEqual(next_issue["authorization_revision"], rt.sha(rt.json_bytes(grant)))
        self.assertNotEqual(next_issue["base"], host.base)
        self.assertEqual((next_issue["base"], next_issue["base_tree"]), (grant["base"], original_tree))
        with self.assertRaisesRegex(rt.AttemptError, "no longer reachable"):
            host.applicable_base(grant, host.git(host.canonical, "commit-tree", original_tree, "-m", "unrelated"))

    def land(self, name, text):
        host = self.host
        (host.canonical / name).write_text(text)
        host.git(host.canonical, "add", name)
        host.git(host.canonical, "commit", "-qm", "owner merged independent issue")
        host.base = host.git(host.canonical, "rev-parse", "HEAD")
        host.tree = host.git(host.canonical, "rev-parse", "HEAD^{tree}")
        host.github.details["/commits/master"] = {"sha": host.base}
        if getattr(self, "pr", None):
            self.pr["base"]["sha"] = host.base

    def test_clean_same_rust_file_reviews_combined_tree_without_republishing(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        self.candidate_path = "engine.rs"
        original = "fn first() {}\n\n// independent functions\n\nfn second() {}\n"
        self.land(self.candidate_path, original)
        def edit(path):
            (path / self.candidate_path).write_text(original.replace("first", "one"))
            return dict(artifact="first", owner_action="")
        def review(path):
            self.assertEqual((path / "candidate/engine.rs").read_text(), original.replace("first", "one"))
            self.assertEqual((path / "integration/engine.rs").read_text(),
                             original.replace("first", "one").replace("second", "two"))
            return self.review("MERGE-READY")
        self.write_candidate = edit
        self.publication(self.review("MERGE-READY"), review, delegated=True)
        host.poll()
        self.hosted()
        host.poll()
        before = self.current()
        self.land(self.candidate_path, original.replace("second", "two"))
        host.poll()
        self.hosted(run_id=20)
        host.poll()
        self.assertTrue(self.pr["draft"])
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "merge-ready", after.get("reason"))
        self.assertEqual(after["publication"]["head"], before["publication"]["head"])
        self.assertEqual(after["qualification"], before["qualification"])
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertEqual(self.calls[-1].open.call_args.args[0], before["reviewer_thread"])
        self.assertIn("semantic conflicts", self.calls[-1].implement.call_args.args[0])
        report = host.hosted_record(after)
        self.assertEqual(report["run"], 20)
        self.assertIn("engine.rs", report["evidence"]["master_changes"]["integrated_files"])
        with self.assertRaisesRegex(rt.AttemptError, "differs from local Git integration"):
            hs.publication.integration_evidence(host, host.github, dict(report, integration_tree=host.tree),
                                                 report["integration"], after["progress"]["candidate"], None)

    def test_rename_conflict_amends_scope_before_first_publication(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        self.candidate_path = "old.rs"
        original = "fn first() {}\nfn second() {}\nfn third() {}\nfn fourth() {}\n"
        self.land("old.rs", original)
        def edit(path):
            (path/"old.rs").write_text(original.replace("first", "ours"))
            return dict(artifact="ours", owner_action="")
        def amend(path):
            self.assertIn("ours", (path/"candidate/old.rs").read_text())
            self.assertIn("theirs", (path/"integration/new.rs").read_text())
            return self.proposal(paths=["old.rs", "new.rs"])
        def resolve(path):
            self.assertEqual(self.current()["progress"]["turns"][-1]["verdict"], "APPROVE")
            self.assertFalse((path/"old.rs").exists())
            self.assertIn("<<<<<<<", (path/"new.rs").read_text())
            self.candidate_path = "new.rs"
            (path/"new.rs").write_text("fn ours() {}\n" + original.replace("first", "theirs"))
            return dict(artifact="both", owner_action="")
        self.write_candidate = edit
        self.publication(amend, self.review(), resolve, self.review(), self.architecture(),
                         self.review(hs.workflow.FINAL), delegated=True, amendments=True)
        host.git(host.canonical, "mv", "old.rs", "new.rs")
        self.land("new.rs", original.replace("first", "theirs"))
        host.poll()
        record = self.current()
        self.assertEqual(self.writes, [])
        self.assertEqual(record["status"], "publishing", record.get("reason"))
        self.assertEqual(record["progress"]["scope"]["paths"], ["old.rs", "new.rs"])
        self.assertEqual(record["progress"]["corrections"]["plan"], 1)
        self.assertEqual(record["progress"]["corrections"]["implementation"], 1)
        self.assertEqual([c.open.call_args.kwargs["development"] for c in self.calls[8:11]], [False, False, True])
        host.poll()
        self.assertEqual(self.current()["status"], "hosted-ci", self.current().get("reason"))
        self.assertEqual(self.current()["publication"]["parents"], [host.base])

    def test_text_conflict_repairs_same_draft_and_requalifies(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        self.candidate_path = "tracker.md"
        def resolve(path):
            text = (path / self.candidate_path).read_text()
            self.assertIn("<<<<<<<", text)
            self.assertIn("other issue", text)
            self.assertIn("implementation", text)
            (path / self.candidate_path).write_text("other issue\nimplementation\n")
            return dict(artifact="preserved both entries", owner_action="")
        self.publication(self.review("MERGE-READY"), resolve, self.review(), self.architecture(),
                         self.review(hs.workflow.FINAL), self.review("MERGE-READY"), delegated=True)
        host.poll()
        self.hosted()
        host.poll()
        before = self.current()
        self.land(self.candidate_path, "other issue\n")
        self.pr.update(mergeable=False, merge_commit_sha=None)
        # Interrupt after each real Git mutation, then after the final ledger write.
        # Recovery must complete only the missing steps of the same three-way result.
        run, update = host.worker.run, host.ledger.update
        applied = []
        def interrupt_git(argv, cwd, **kwargs):
            result = run(argv, cwd, **kwargs)
            for step in ("apply", "read-tree", "update-ref"):
                if str(cwd) == before["workspace"] and step in argv:
                    applied.append(step)
                    if step == "update-ref":
                        hs.request_stop()
                        host.monitored(self.current())()  # Observe the stop without waiting for a poll interval.
                    raise KeyboardInterrupt
            return result
        def interrupt_checkpoint(record, **changes):
            update(record, **changes)
            if "base_tree" in changes:
                applied.append("checkpoint")
                raise KeyboardInterrupt
        steps = ["apply", "read-tree", "update-ref", "checkpoint"]
        with patch.object(host.worker, "run", interrupt_git), patch.object(host.ledger, "update", interrupt_checkpoint):
            for i, step in enumerate(steps, 1):
                if step == "update-ref":
                    with patch.object(hs, "STOP", False):
                        host.poll()
                    self.assertEqual(self.current()["status"], "answered")
                else:
                    with self.assertRaises(KeyboardInterrupt):
                        host.poll()
                self.assertEqual(applied, steps[:i])
                p = self.current()["progress"]
                self.assertEqual(p["turns"], before["progress"]["turns"])
                self.assertFalse(p["pending"])
                if step == "apply":
                    retained = p["reconciling"]
                    path = Path(before["workspace"]) / self.candidate_path
                    result = path.read_bytes()
                    path.write_bytes(b"unexpected change\n")
                    with self.assertRaisesRegex(rt.AttemptError, "differs from integration checkpoint"):
                        host.reconcile_candidate(self.current(), host.evidence_dir(before))
                    self.assertEqual(path.read_bytes(), b"unexpected change\n")
                    path.write_bytes(result)
                if step == "checkpoint":
                    self.assertEqual(p["candidate"], retained["target"])
                    self.assertEqual(p["reconciliations"], [retained["change"]])
                else:
                    self.assertEqual(p["candidate"], before["progress"]["candidate"])
                    self.assertEqual(p["reconciling"], retained)
                host.recover()
                self.assertEqual(self.current()["status"], "answered")
        self.assertEqual(len(self.calls), 9)
        host.poll()
        fixed = self.current()
        self.assertEqual(fixed["status"], "publishing", fixed.get("reason"))
        self.assertTrue(self.pr["draft"])
        self.assertNotIn("ready_sha256", fixed["publication"])
        self.assertEqual(fixed["progress"]["corrections"]["hosted"], 1)
        self.assertNotIn("publication_retries", fixed)
        self.assertEqual(self.transitions, [])
        self.assertEqual(fixed["base"], host.base)
        self.assertEqual(fixed["progress"]["turns"][:-4], before["progress"]["turns"])
        self.assertEqual(fixed["progress"]["reconciliations"][0]["conflicts"], [self.candidate_path])
        self.assertEqual(self.calls[9].open.call_args.args[0], before["thread"])
        self.assertEqual(self.calls[10].open.call_args.args[0], before["reviewer_thread"])
        hs.workflow.verify_draft(fixed, host.answers(fixed["progress"]))
        self.crash = "/git/refs/heads/" + fixed["branch"]
        with self.assertRaises(KeyboardInterrupt):
            host.poll()
        host.poll()
        self.assertEqual(host.git(host.canonical, "show", self.ref+":tracker.md"), "other issue\nimplementation")
        self.assertEqual(self.current()["publication"]["parents"], [before["publication"]["head"], host.base])
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.assertEqual(self.writes.count("/git/commits"), 2)
        self.pr["mergeable"] = True
        self.hosted(run_id=20)
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "merge-ready", after.get("reason"))
        for key in ("id", "thread", "reviewer_thread", "approved", "authorization_revision"):
            self.assertEqual(after[key], before[key])
        self.assertEqual(after["publication"]["pr"], before["publication"]["pr"])
        self.assertEqual(after["publication"]["ci_run"], 20)
        self.assertEqual(after["qualification"][0]["source_tree"], after["publication"]["tree"])
        self.assertNotEqual(after["qualification"][0]["log"], before["qualification"][0]["log"])

    def test_clean_merge_semantic_drift_needs_fresh_reviews(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        def incompatible(path):
            self.assertIn("new contract", (path/"integration/contract.rs").read_text())
            return self.review("NOT READY", A=["caller violates new contract"], next_prompt="adapt caller")
        def fix(path):
            self.assertIn("new contract", (path/"contract.rs").read_text())
            (path/self.candidate_path).write_text("adapted caller\n")
            return dict(artifact="adapt caller", owner_action="")
        self.publication(incompatible, fix, self.review(), self.architecture(), self.review(hs.workflow.FINAL),
                         self.review("MERGE-READY"), delegated=True)
        host.poll()
        old = self.ref
        self.land("contract.rs", "// new contract\n")
        self.hosted(run_id=21)
        host.poll()
        host.poll()
        record = self.current()
        self.assertEqual(record["status"], "hosted-ci", record.get("reason"))
        self.assertTrue(self.pr["draft"])
        self.assertEqual(record["publication"]["parents"], [old, host.base])
        self.assertIn("adapt caller", self.calls[9].implement.call_args.args[0])
        self.assertEqual(record["qualification"][0]["log"], "qualification-10-1.log")
        self.assertEqual([turn.get("verdict") for turn in record["progress"]["turns"][-4:]],
                         [None, "APPROVE", "READY FOR EXTERNAL REVIEW", hs.workflow.FINAL])
        self.hosted(run_id=22)
        host.poll()
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
        self.assertEqual(self.current()["publication"]["ci_run"], 22)

    def test_autonomous_two_prs_requalify_survivor_after_owner_merge(self):
        self.host.config["implementation_seconds"] = 90
        peer = copy(self)
        peer.number, peer.pr_number, peer.candidate_path = 43, 76, "other.txt"
        peer.host = copy(self.host)
        peer.host.slot = 1
        peer.host.github = copy(self.host.github)  # Separate clients, shared repository and ledger.
        for i, worker in enumerate((self, peer)):
            worker.publication(self.review("MERGE-READY"), self.review("MERGE-READY"),
                               delegated=True, capacity=2)
            worker.host.poll()
            worker.hosted(run_id=19+i)["pull_requests"] = []
            worker.host.poll()
            self.assertEqual(worker.current()["status"], "merge-ready", worker.current().get("reason"))
        original = self.current()
        peer.owner_merge()
        self.host.base, self.host.tree = peer.host.base, peer.host.tree
        self.pr["base"]["sha"] = self.host.base
        # The PR shows the merge before the branch endpoint. Withdraw immediately and wait.
        with patch.dict(self.host.github.details, {"/commits/master": {"sha": original["base"]}}):
            self.host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertEqual(self.transitions, [])
        self.assertEqual(self.current()["status"], "hosted-ci")
        # Lose both PATCH replies. Restart must observe each effect without repeating it.
        for state in ("closed", "open"):
            self.crash = state
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
            self.assertEqual(self.pr["state"], state)
            self.assertTrue(self.pr["draft"])
            self.assertNotIn("ready_sha256", self.current()["publication"])
            self.host.recover()
        self.host.poll()
        self.host.poll()  # The old run is still the latest, with no PR links.
        self.assertEqual(self.current()["status"], "hosted-ci", self.current().get("reason"))
        self.assertEqual(len(self.calls), 9)
        run = self.hosted(run_id=21)
        run.update(status="in_progress", pull_requests=[])
        self.host.poll()
        self.assertTrue(self.pr["draft"])
        run["status"] = "completed"
        self.host.poll()
        current = self.current()
        self.assertEqual(current["status"], "merge-ready", current.get("reason"))
        self.assertFalse(self.pr["draft"])
        self.assertEqual(self.transitions, ["closed", "open"])
        self.assertNotIn("publication_retries", current)
        self.assertEqual(current["publication"]["qualified_base"], peer.host.base)
        self.assertEqual(current["publication"]["ci_run"], 21)
        self.assertNotEqual(current["publication"]["ready_sha256"], original["publication"]["ready_sha256"])
        for name in ("head", "tree", "pr", "node"):
            self.assertEqual(current["publication"][name], original["publication"][name])
        self.assertEqual(current["progress"]["turns"][:-1], original["progress"]["turns"])
        self.assertEqual(self.calls[-1].open.call_args.args[0], original["reviewer_thread"])
        self.assertEqual(len(self.calls), 10)
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.assertEqual(peer.current()["status"], "accepted")
        self.owner_merge()

    def test_autonomous_master_advances_while_draft_still_shows_qualified_base(self):
        self.host.config["implementation_seconds"] = 90
        self.publication(self.review("MERGE-READY"), self.review("MERGE-READY"), delegated=True)
        host = self.host
        host.poll()
        self.hosted()["pull_requests"] = []
        host.poll()
        original = self.current()
        self.assertEqual(original["status"], "merge-ready", original.get("reason"))
        # AQ1: master advanced but the PR and its test merge still describe the old integration.
        host.base = host.git(host.canonical, "commit-tree", host.tree, "-p", host.base, "-m", "independent")
        host.github.details["/commits/master"] = {"sha": host.base}
        host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertEqual(self.transitions, ["closed", "open"])
        self.assertEqual(self.current()["publication"]["refresh"], "waiting")
        self.assertIn("Fresh CI pending", self.pr["body"])
        host.poll()
        self.pr["base"]["sha"] = host.base
        host.poll()  # The old merge commit can lag the base too.
        self.assertEqual(self.current()["status"], "hosted-ci", self.current().get("reason"))
        self.assertEqual(len(self.calls), 9)
        self.hosted(run_id=21)["pull_requests"] = []
        host.poll()
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "merge-ready", after.get("reason"))
        self.assertEqual(self.transitions, ["closed", "open"])
        self.assertNotIn("publication_retries", after)
        self.assertEqual(after["publication"]["qualified_base"], host.base)
        self.assertEqual(after["publication"]["ci_run"], 21)
        for key in ("head", "tree", "pr", "node"):
            self.assertEqual(after["publication"][key], original["publication"][key])
        self.assertEqual(after["progress"]["turns"][:-1], original["progress"]["turns"])
        self.assertEqual(self.calls[-1].open.call_args.args[0], original["reviewer_thread"])

    def test_autonomous_successive_integrations_preserve_review_history(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        self.publication(*(self.review("MERGE-READY") for _ in range(4)), delegated=True)
        host.poll()
        self.land("initial.md", "independent change\n")
        self.hosted()  # GitHub already has a run for this new integration.
        host.poll()
        host.poll()
        original = self.current()
        self.assertEqual(original["status"], "merge-ready", original.get("reason"))
        self.assertEqual(self.transitions, [])
        folder = host.evidence_dir(original)
        retained = {}
        for i in range(1, 4):
            before = self.current()["progress"]
            n = len(before["turns"])
            retained[folder / f"review-{n}.json"] = (folder / "review.json").read_bytes()
            retained[folder / before["hosted_file"]] = rt.json_bytes(host.hosted_record(self.current()))
            if i == 2:
                # Another merge during an interrupted close needs only the outstanding reopen.
                self.land("intermediate.md", "one more change\n")
                self.crash = "closed"
                with self.assertRaises(KeyboardInterrupt):
                    host.poll()
                host.recover()
            self.land(f"other-{i}.md", f"independent change {i}\n")
            host.poll()
            host.poll()  # Polling the same stale run cannot trigger another close or review.
            self.assertTrue(self.pr["draft"])
            self.assertEqual(self.transitions, ["closed", "open"] * i)
            self.assertEqual(len(self.calls), n)
            self.hosted(run_id=19+i)
            host.poll()
            host.poll()
            current = self.current()
            self.assertEqual(current["status"], "merge-ready", current.get("reason"))
            self.assertFalse(self.pr["draft"])
            for key in ("id", "thread", "reviewer_thread", "approved", "authorization_revision"):
                self.assertEqual(current[key], original[key])
            pub, progress = current["publication"], current["progress"]
            for key in ("pr", "node", "head", "tree"):
                self.assertEqual(pub[key], original["publication"][key])
            self.assertEqual(pub["refresh_for"], [self.ref, host.base])
            self.assertEqual(pub["qualified_base"], host.base)
            self.assertEqual(progress["turns"][:-1], before["turns"])
            review, report = progress["turns"][-1], host.hosted_record(current)
            self.assertEqual((report["run"], report["base"], report["head"]), (19+i, host.base, self.ref))
            self.assertEqual(review["hosted_sha256"], pub["ready_sha256"])
            self.assertEqual(review["verdict"], "MERGE-READY")
            self.assertEqual(self.calls[-1].open.call_args.args[0], original["reviewer_thread"])
            self.assertTrue(all(path.read_bytes() == data for path, data in retained.items()))
        self.assertNotIn("publication_retries", current)
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertEqual(self.writes.count("/pulls"), 1)
        # A failed publication on the same pair still has only one retry.
        args = SimpleNamespace(action="retry", issue=self.number)
        with patch.object(host, "check_source", side_effect=rt.AttemptError("stale readiness")):
            host.poll()
        hs.update_controls(host, args)
        with patch.object(host, "check_source", side_effect=rt.AttemptError("unavailable", "awaiting")):
            host.poll()
        with self.assertRaisesRegex(rt.AttemptError, "Cannot replay"):
            hs.update_controls(host, args)
        self.assertEqual(self.current()["publication_retries"], 1)
        self.assertEqual(self.transitions, ["closed", "open"] * 3)

    def test_first_ci_refresh_tested_an_ancestor_before_any_premerge_review(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        # Original installations stored the action IDs and model override in TOML.
        original = (hs.WORKFLOW / "config.toml").read_text().replace(
            'qualification = """\n' + current["policy"]["qualification"] + '"""\n', '')
        original += '\n[daybreak_blue]\nissue = 73\nmodel = "gpt-6-sol"\n'
        fields = "".join(f"{key} = {json.dumps(TEST_TARGET[key])}\n"
                         for key in ("actions_app", "required_check", "workflow_id"))
        original = original.replace("[publication]\n", "[publication]\n" + fields)
        with self.assertRaises(rt.AttemptError):
            hs.workflow.legacy_ci_files(original.replace("workflows = 2", "workflows = 1"), current)
        files = hs.workflow.legacy_ci_files(original, current)
        prior = current | hs.workflow.identity(files, programs, {k: v for k, v in host.config.items() if k != "target"})
        with patch.object(host, "workflow_config", return_value=prior):
            self.publication(self.review("MERGE-READY"), delegated=True, capacity=host.config["backlog"])
            host.poll()
            self.hosted()["pull_requests"] = []
            old = self.pr["merge_commit_sha"]
            self.land("peer.md", "owner merge\n")
            host.poll()
            self.hosted(run_id=21)
            new = self.pr["merge_commit_sha"]
            artifacts = host.github.details["/actions/runs/21/artifacts?per_page=100"]["artifacts"]
            for item in artifacts:
                item["name"] = item["name"].replace(new, old)
            host.poll()
        blocked = self.current()
        self.assertEqual(blocked["reason"], "Actions tested the previous integration")
        self.assertNotIn("ci_run", blocked["publication"])
        self.assertEqual(self.transitions, ["closed", "open"])
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        shutil.copytree(hs.WORKFLOW, root / prior["source"])
        (root / prior["source"] / "config.toml").write_text(original)
        (self.root / "active").symlink_to(root / prior["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={prior["source"]: prior["revision"]})
            state["attempts"]["42"][-1]["reason"] = hs.publication.COMMIT_CHANGED
        request = dict(source=current["source"], rollback=False, previous_programs=programs, premerge=[blocked["id"]])
        with self.assertRaises(rt.AttemptError):
            host.activate(request)
        with self.assertRaises(rt.AttemptError):
            host.activate(dict(request, replace_stale_run=21, legacy_source="b"*64))
        request["legacy_source"] = prior["source"]
        host.activate(dict(request, replace_stale_run=21))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        obj = host.github.details["/git/commits/"+old]
        unrelated = host.git(host.canonical, "commit-tree", host.tree, "-m", "unrelated")
        for change in (dict(tree={"sha": "a"*40}), dict(parents=obj["parents"][::-1]),
                       dict(parents=[dict(sha=unrelated), dict(sha=self.ref)])):
            with patch.dict(obj, change), self.assertRaises(rt.AttemptError):
                host.publish_or_review(self.current(), host.github)
        self.assertEqual(self.transitions, ["closed", "open"])
        host.poll()
        host.poll()
        self.assertEqual(self.transitions, ["closed", "open"] * 2)
        self.assertEqual(len(self.calls), 8)
        self.assertEqual(self.current()["publication"]["stale_runs"], [19, 21])
        self.hosted(run_id=22)
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "merge-ready", after.get("reason"))
        self.assertEqual(after["publication"]["ci_run"], 22)
        self.assertEqual(len(self.calls), 9)
        for key in ("id", "approved", "authorization_revision", "thread", "reviewer_thread"):
            self.assertEqual(after[key], blocked[key])
        for key in ("candidate", "corrections"):
            self.assertEqual(after["progress"][key], blocked["progress"][key])

    def test_premerge_reopened_run_checked_out_previous_integration(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        prior = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        history = {}

        def finish_run(run_id):
            self.hosted(run_id=run_id)
            # GitHub returns the latest Rust check in each suite for this head.
            runs = f"/actions/workflows/ci.yml/runs?event=pull_request&head_sha={self.ref}&per_page=100"
            checks = f"/commits/{self.ref}/check-runs?filter=latest&per_page=100"
            for url, key in ((runs, "workflow_runs"), (checks, "check_runs")):
                page = host.github.details[url]
                page[key].extend(history.get(key, []))
                page["total_count"] = len(page[key])
                history[key] = page[key]

        with patch.object(host, "workflow_config", return_value=prior):
            self.publication(self.review("MERGE-READY"), self.review("MERGE-READY"),
                             delegated=True, capacity=host.config["backlog"])
            host.poll()
            finish_run(19)
            host.poll()
            original = self.current()
            host.base = host.git(host.canonical, "commit-tree", host.tree, "-p", host.base, "-m", "other")
            host.github.details["/commits/master"] = {"sha": host.base}
            host.poll()
            # The run links the new base, but its event captured the old GitHub test merge.
            self.pr["base"]["sha"] = host.base
            finish_run(21)
            artifacts = host.github.details["/actions/runs/21/artifacts?per_page=100"]["artifacts"]
            for a in artifacts:
                a["name"] = a["name"].replace(self.pr["merge_commit_sha"], original["publication"]["integration"])
            host.poll()
            host.poll()
        blocked = self.current()
        self.assertEqual(blocked["reason"], "Actions tested the previous integration")
        self.assertEqual(self.transitions, ["closed", "open"])
        self.assertEqual(len(self.calls), 9)
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={prior["source"]: prior["revision"]})
            # The deployed version stopped at the duplicate checks before inspecting artifacts.
            state["attempts"]["42"][-1]["reason"] = "Required check belongs to a different Actions suite, job or attempt"
        request = dict(source=current["source"], rollback=False, previous_programs=programs, premerge=[blocked["id"]])
        with self.assertRaises(rt.AttemptError):
            host.activate(request)
        host.activate(dict(request, replace_stale_run=21))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        with self.assertRaisesRegex(rt.AttemptError, "Required check belongs"):
            hs.publication.hosted(host.github, host.github, self.pr, current["publication"])
        with patch.dict(history["check_runs"][0], check_suite={"id": 999}), self.assertRaisesRegex(
                rt.AttemptError, "Required check belongs"):
            host.publish_or_review(self.current(), host.github)
        with patch.dict(artifacts[-1], expired=True), self.assertRaisesRegex(rt.AttemptError, "Missing integration"):
            host.publish_or_review(self.current(), host.github)
        self.assertEqual(self.transitions, ["closed", "open"])
        host.poll()
        host.poll()
        self.assertEqual(self.transitions, ["closed", "open"] * 2)
        self.assertEqual(self.current()["publication"]["stale_runs"], [19, 21])
        self.assertEqual(len(self.calls), 9)
        finish_run(22)
        tested = self.regenerate_merge()
        # The previous dispatcher blocked before saving a report or starting a turn.
        host.record_error(self.current(), rt.AttemptError("Missing integration evidence for this Actions run and attempt"))
        with host.ledger.transaction(write=True) as state:
            state["paused"] = True
            state["attempts"]["42"][-1]["premerge_configuration"] = prior["revision"]
        with self.assertRaises(rt.AttemptError):
            host.activate(dict(request, replace_stale_run=22))
        host.activate(request)
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "merge-ready", after.get("reason"))
        self.assertEqual(self.transitions, ["closed", "open"] * 2)
        self.assertEqual(len(self.calls), 10)
        self.assertEqual(after["publication"]["integration"], tested)
        report = host.hosted_record(after)
        self.assertEqual(report["integration"], tested)
        self.assertEqual(report["evidence"]["equivalent_merge_at_review"], self.pr["merge_commit_sha"])
        self.assertNotIn("publication_retries", after)
        self.assertEqual(after["publication"]["replacement"], 21)
        self.assertEqual(after["publication"]["ci_run"], 22)
        self.assertEqual(after["progress"]["turns"][:-1], original["progress"]["turns"])
        self.assertEqual(self.calls[-1].open.call_args.args[0], original["reviewer_thread"])
        self.owner_merge()

    def test_premerge_activation_keeps_existing_draft_refresh_reservation(self):
        host = self.host
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        prior = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        self.publication(self.review("MERGE-READY"), delegated=True, capacity=host.config["backlog"])
        with host.ledger.transaction(write=True) as state:
            state["attempts"]["42"][-1]["premerge_configuration"] = prior["revision"]
        with patch.object(host, "workflow_config", return_value=prior):
            host.poll()
            self.hosted()
            host.poll()
            host.base = host.git(host.canonical, "commit-tree", host.tree, "-p", host.base, "-m", "other")
            host.github.details["/commits/master"] = {"sha": host.base}
            with patch.object(host, "baseline", return_value=(self.pr["base"]["sha"], host.tree)):
                host.poll()  # Stop before the first PATCH, with the original PR base still visible.
        waiting = self.current()
        self.assertEqual(waiting["publication"]["refresh"], "draft")
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        request = dict(source=current["source"], rollback=False, previous_programs=programs,
                       premerge=[waiting["id"]])
        for reason in ("different blocker", "PR base did not converge with master", None):
            with host.ledger.transaction(write=True) as state:
                state.update(paused=True, configurations={prior["source"]: prior["revision"]})
                record = state["attempts"]["42"][-1] = dict(waiting)
                if reason:
                    record.update(status="blocked", reason=reason, resume_status="hosted-ci")
            if reason == "different blocker":
                with self.assertRaisesRegex(rt.AttemptError, "Not waiting"):
                    host.activate(request)
                continue
            host.activate(request)
            self.assertEqual(self.current(), dict(waiting, premerge_configuration=current["revision"]))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        self.assertEqual(self.transitions, ["closed", "open"])
        self.assertNotIn("publication_retries", self.current())

    def test_publication_empty_run_pr_links_require_exact_check_and_integration(self):
        self.publication(self.review("MERGE-READY"))
        self.host.poll()
        run = self.hosted(advance_master=True)
        hub = self.host.github
        policy = self.host.workflow_config()["publication"]
        def verify():
            return hs.publication.hosted(hub, hub, self.pr, policy)

        run["pull_requests"] = [dict(self.pr, number=76)]
        self.assertIsNone(verify())
        run["pull_requests"] = []
        with patch.dict(run, workflow_id=999):
            self.assertIsNone(verify())
        check = hub.details[f"/commits/{self.ref}/check-runs?filter=latest&per_page=100"]["check_runs"][0]
        for mismatch in (dict(check_suite={"id": 99}), dict(id=99)):
            with patch.dict(check, mismatch), self.assertRaisesRegex(rt.AttemptError, "Required check"):
                verify()
        artifact = hub.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"][0]
        for mismatch in (dict(name="aj9-debug-"+"f"*40+"-1"), dict(name=artifact["name"][:-1]+"2"),
                         dict(workflow_run=dict(id=20, head_sha=self.ref))):
            with patch.dict(artifact, mismatch), self.assertRaisesRegex(rt.AttemptError, "integration evidence"):
                verify()
        self.host.poll()
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
        self.assertEqual(len(self.calls), 9)

    def test_publication_regenerated_merge_requires_matching_parents_tree_and_provenance(self):
        self.publication(self.review("MERGE-READY"))
        self.host.poll()
        self.hosted(advance_master=True)
        hub = self.host.github
        policy = self.host.workflow_config()["publication"]
        tested = self.regenerate_merge()
        current = self.pr["merge_commit_sha"]

        def verify():
            return hs.publication.hosted(hub, hub, self.pr, policy)

        report = verify()
        self.assertEqual(report["integration"], tested)
        self.assertNotEqual(tested, current)
        for oid in (tested, current):
            obj = hub.details["/git/commits/"+oid]
            for change in (dict(tree={"sha": "a"*40}), dict(parents=obj["parents"][::-1]),
                           dict(parents=[{"sha": "b"*40}, obj["parents"][1]]), dict(parents=obj["parents"][:1])):
                with patch.dict(obj, change), self.assertRaisesRegex(rt.AttemptError, "parents or tree"):
                    verify()
        artifacts = hub.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"]
        with patch.dict(artifacts[-1], expired=True), self.assertRaisesRegex(rt.AttemptError, "Missing integration"):
            verify()
        with patch.dict(artifacts[0], name=artifacts[-1]["name"].replace(tested, current)), self.assertRaisesRegex(
                rt.AttemptError, "ambiguous"):
            verify()
        with patch.dict(artifacts[0], name=artifacts[0]["name"].replace(tested, current)), self.assertRaisesRegex(
                rt.AttemptError, "Conflicting integration"):
            verify()
        log = "/actions/jobs/3/logs"
        with patch.dict(hub.details, {log: hub.details[log].replace(tested, current)}):
            self.host.poll()
        self.assertIn("provenance", self.current()["reason"])
        self.assertTrue(self.pr["draft"])
        self.assertEqual(len(self.calls), 8)

    def test_publication_recovery_readiness_and_closeout(self):
        self.publication(self.review("MERGE-READY"))
        for path in ("/git/refs", "/pulls"):
            self.crash = path
            with self.assertRaises(KeyboardInterrupt):
                self.host.poll()
            self.host.recover()
        self.host.poll()
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.assertEqual(self.current()["status"], "hosted-ci", self.current().get("reason"))
        self.assertTrue(self.pr["draft"])
        run = self.hosted(advance_master=True)
        run["status"] = "in_progress"
        self.host.poll()
        self.assertEqual(len(self.calls), 8)
        run["status"] = "completed"
        self.crash = "/graphql"
        with self.assertRaisesRegex(rt.AttemptError, "Lost ready reply"):
            self.host.poll()
        self.assertEqual(self.current()["status"], "premerge-approved")
        self.assertFalse(self.pr["draft"])
        self.host.recover()
        self.host.poll()
        self.assertEqual(len(self.calls), 9)
        self.assertEqual(self.writes.count("/graphql"), 1)
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
        self.assertNotEqual(self.current()["publication"]["merge_tree"], self.current()["publication"]["tree"])
        self.assertFalse(self.pr["draft"])
        self.assertEqual(self.host.state()["attempts"]["42"][1], self.draft)
        self.assertEqual(self.calls[-1].open.call_args.args[0], self.draft["reviewer_thread"])
        self.host.approve(43)
        self.pr.update(merged=True, state="closed", merged_by={"login": TEST_REPO.split("/")[0]})
        hub = self.host.github
        self.host.poll()
        self.assertNotIn("43", self.host.state()["attempts"])
        hub.items[42].update(state="closed", state_reason="completed")
        hub.timeline[42] = [{"source": {"issue": {"pull_request": {
            "url": f"https://api.github.com/repos/{TEST_REPO}/pulls/75"}}}}]
        self.host.base = self.pr["merge_commit_sha"]
        hub.details["/commits/master"] = {"sha": self.host.base}
        for oid in (self.host.base, self.ref):
            hub.details["/commits/"+oid] = dict(sha=oid, commit=hub.details["/git/commits/"+oid])
        self.host.app = FixtureHost.app.__get__(self.host)
        self.host.poll()
        self.assertEqual(self.current()["status"], "accepted", self.current().get("reason"))
        self.assertEqual(self.host.state()["attempts"]["43"][0]["status"], "review-ready")

    def test_approved_publication_below_intensive_memory_floor(self):
        host = self.host
        host.config.update(free_gib=20, available_mib=3072, backlog=2,
                           implementation_seconds=60, qualification_seconds=60)
        hub = host.github
        unrelated, linked_pull = 7, 17
        prerequisite, prerequisite_pull = 6, 16
        host.approve(unrelated)
        host.poll()
        reviewed = host.state()["attempts"][str(unrelated)][-1]
        self.assertEqual(reviewed["status"], "review-ready")
        tree = reviewed["source"]["source_tree"]
        old_tip = host.base
        merge = host.git(host.canonical, "commit-tree", tree, "-p", old_tip, "-m", "Accepted prerequisite")
        host.base, host.tree = merge, tree
        hub.details[f"/pulls/{linked_pull}"] = dict(number=linked_pull, merged=True, merge_commit_sha=merge,
            head=dict(sha=merge), base=dict(ref=host.base_branch, repo=dict(full_name=TEST_REPO)))
        hub.details[f"/commits/{merge}"] = dict(sha=merge, commit=dict(tree=dict(sha=tree)))
        hub.items[unrelated].update(state="closed", state_reason="completed")
        hub.timeline[unrelated] = [dict(event="connected", source=dict(issue=dict(
            pull_request=dict(url=f"https://api.github.com/repos/{TEST_REPO}/pulls/{linked_pull}"))))]
        hub.add(prerequisite).update(state="closed", state_reason="completed")
        hub.details[f"/pulls/{prerequisite_pull}"] = dict(merged=True, merge_commit_sha=old_tip,
                                                         base=dict(ref=host.base_branch))
        hub.timeline[prerequisite] = [dict(event="connected", source=dict(issue=dict(
            pull_request=dict(url=f"https://api.github.com/repos/{TEST_REPO}/pulls/{prerequisite_pull}"))))]
        # The qualifying prerequisite is already integrated, while the unrelated
        # local workflow still awaits its automatic acceptance in the constrained poll.
        with patch.object(host, "accept_reviewed"):
            self.publication(self.review("MERGE-READY"), automatic=True, capacity=2,
                             prerequisites={str(prerequisite): prerequisite_pull},
                             commands=[["python3", "ok", f"fixture-{index}"] for index in range(12)])
        initial = self.current()
        self.assertEqual(initial["status"], "publishing")
        self.assertTrue(initial["progress"]["candidate"]["passed"])
        self.assertEqual([row["status"] for row in initial["progress"]["candidate"]["qualification"]], [0] * 12)
        self.assertEqual(initial["dependencies"][0]["integration_commit"], old_tip)
        self.assertEqual(host.workflow_config()["revision"], hs.workflow.binding(initial))
        self.assertEqual(host.git(host.canonical, "rev-parse", hs.REF), old_tip)
        hub.details["/commits/master"] = {"sha": merge, "commit": {"tree": {"sha": tree}}}
        host.platform = Mock()
        host.platform.run.return_value = (0, b"success\n")
        available = 3000
        original_read = Path.read_text
        original_private_read = hs.private_read

        def read(path, *args, **kwargs):
            if path == Path("/proc/swaps"):
                return "Filename Type Size Used Priority\n"
            if path == Path("/proc/meminfo"):
                return f"MemTotal: 8388608 kB\nMemAvailable: {available * 1024} kB\n"
            return original_read(path, *args, **kwargs)

        def read_private(path, *args, **kwargs):
            if path == self.root / ".holy-backup/last-success":
                return f"{int(time.time())} {'a' * 64} backup\n".encode()
            return original_private_read(path, *args, **kwargs)

        disk = SimpleNamespace(f_bavail=40 * 2**30, f_frsize=1)
        with patch.object(host, "health", hs.Host.health.__get__(host)), \
                patch.object(host, "resource_sample", hs.Host.resource_sample.__get__(host)), \
                patch.object(host, "baseline", hs.Host.baseline.__get__(host)), \
                patch.object(Path, "read_text", read), patch.object(hs, "private_read", read_private), \
                patch.object(hs.os, "statvfs", return_value=disk):
            host.poll()
            self.assertEqual(self.current()["status"], "hosted-ci", self.current().get("reason"))
            self.assertTrue(self.pr["draft"])
            self.assertEqual(host.state()["attempts"][str(unrelated)][-1]["status"], "accepted")
            run = self.hosted()
            run["status"] = "in_progress"
            host.poll()
            self.assertIn(f"/pulls/{self.pr_number}", hub.requests)
            run["status"] = "completed"
            turn_count = len(self.calls)
            host.poll()
            wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual(wait["operation"], "prepare hosted evidence")
            self.assertEqual(wait["observation"]["host_available_mib"], 3000)
            self.assertEqual(wait["observation"]["host_floor_mib"], 3072)
            self.assertTrue(wait["automatic"])
            with io.StringIO() as console, patch("sys.stdout", console):
                hs.show(host, SimpleNamespace(action="inspect", issue=self.number))
                inspection = json.loads(console.getvalue())
            self.assertEqual(inspection["status"], "hosted-ci")
            self.assertEqual(inspection["resources"]["operation"], "prepare hosted evidence")
            self.assertEqual(self.current()["implementation_left"], initial["implementation_left"])
            self.assertEqual(self.current()["qualification_left"], initial["qualification_left"])
            self.assertEqual(len(self.calls), turn_count)
            host.recover()
            self.assertEqual(hs.resource_wait_view(host.state(), str(self.number))["first_at"], wait["first_at"])

            available = 5000
            checkpoint = host.publication_checkpoint

            def after_evidence(record, **changes):
                nonlocal available
                checkpoint(record, **changes)
                if changes.get("progress", {}).get("hosted_file"):
                    available = 3000

            with (patch.object(host, "publication_checkpoint", side_effect=after_evidence),
                  patch.object(time, "time", return_value=wait["next_at"])):
                host.poll()
            saved = self.current()
            self.assertEqual(saved["status"], "hosted-ci")
            self.assertEqual(hs.resource_wait_view(host.state(), str(self.number))["operation"],
                             "premerge independent review")
            self.assertEqual(len(self.calls), turn_count)
            hosted_wait = hs.resource_wait_view(host.state(), str(self.number))
            for now in (hosted_wait["next_at"], hosted_wait["next_at"] + 3700):
                with patch.object(time, "time", return_value=now), patch("builtins.print"):
                    host.recover()
                    host.poll()
                self.assertEqual(self.current()["progress"]["hosted_sha256"], saved["progress"]["hosted_sha256"])
                self.assertEqual(self.current()["implementation_left"], saved["implementation_left"])
                self.assertEqual(self.current()["qualification_left"], saved["qualification_left"])
                self.assertEqual(len(self.calls), turn_count)
            available = 5000
            due = hs.resource_wait_view(host.state(), str(self.number))["next_at"]
            with patch.object(time, "time", return_value=due), patch("builtins.print"):
                host.poll()
            self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
            self.assertEqual(self.current()["progress"]["hosted_sha256"], saved["progress"]["hosted_sha256"])
            self.assertEqual(len(self.calls), turn_count + 1)
            available = 3000
            self.owner_merge()

        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertEqual(self.writes.count("/git/refs"), 1)
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.assertEqual(self.writes.count("/graphql"), 1)
        self.assertEqual(self.current()["progress"]["candidate"], initial["progress"]["candidate"])
        self.assertEqual(self.current()["progress"]["corrections"], initial["progress"]["corrections"])
        self.assertFalse(any(hs.occupies(history[-1]) for history in host.state()["attempts"].values()))

    def test_hs10_completed_writer_resumes_without_another_turn(self):
        self.check_candidate_handoff("writer")

    def test_hs10_completed_qualification_resumes_independent_review(self):
        self.check_candidate_handoff("qualification")

    def test_hs10_legacy_workspace_can_wait_before_first_native_submission(self):
        host = self.host
        host.approve(self.number)
        prepare = host.prepare_workspace
        sample = host.resource_sample
        available = 5000

        def finish_workspace(record, retry):
            nonlocal available
            result = prepare(record, retry)
            if not retry:
                available = 3000
            return result

        with (patch.object(host, "prepare_workspace", side_effect=finish_workspace),
              patch.object(host, "resource_sample", side_effect=lambda: dict(sample(), available=available * rt.MIB))):
            host.poll()
            record = self.current()
            self.assertEqual(record["status"], "answered", record.get("reason"))
            self.assertIsNone(record["thread"])
            self.assertTrue(Path(record["workspace"]).is_dir())
            self.assertFalse(record["workspace_pending"])
            wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual(wait["operation"], "legacy implementation")
            host.recover()
            self.assertEqual(self.current()["implementation_left"], record["implementation_left"])
            available = 5000
            with patch.object(time, "time", return_value=wait["next_at"]):
                host.poll()
        self.assertEqual(self.current()["status"], "review-ready", self.current().get("reason"))
        self.assertEqual(self.current()["id"], record["id"])

    def test_hs10_resource_loss_after_admission_preserves_workspace_creation(self):
        host = self.host
        host.approve(self.number)
        sample = host.resource_sample
        available = 3000
        run_attempt = host.run_attempt

        def lose_resources(*args):
            nonlocal available
            available = 3000
            return run_attempt(*args)

        with patch.object(host, "resource_sample", side_effect=lambda: dict(sample(), available=available * rt.MIB)):
            host.poll()
            self.assertNotIn(str(self.number), host.state()["attempts"])
            due = hs.resource_wait_view(host.state(), str(self.number))["next_at"]
            available = 5000
            with patch.object(time, "time", return_value=due), patch.object(host, "run_attempt", lose_resources):
                host.poll()
            record = self.current()
            self.assertEqual(record["status"], "answered", record.get("reason"))
            self.assertTrue(record["workspace_pending"])
            self.assertFalse(Path(record["workspace"]).exists())
            self.assertTrue(host.evidence_dir(record).is_dir())
            host.recover()
            available = 5000
            due = hs.resource_wait_view(host.state(), str(self.number))["next_at"]
            with patch.object(time, "time", return_value=due):
                host.poll()
        self.assertEqual(self.current()["status"], "review-ready", self.current().get("reason"))
        self.assertEqual(self.current()["id"], record["id"])

    def check_candidate_handoff(self, boundary):
        host = self.host
        available = 5000
        original_sample = host.resource_sample
        original_qualify = host.qualify_changes

        def sample():
            return dict(original_sample(), available=available * rt.MIB)

        def writer(workspace):
            nonlocal available
            result = self.write_candidate(workspace)
            if boundary == "writer":
                available = 3000
            return result

        def qualification(*args, **kwargs):
            nonlocal available
            result = original_qualify(*args, **kwargs)
            if boundary == "qualification":
                available = 3000
            return result

        with patch.object(host, "resource_sample", side_effect=sample), \
                patch.object(host, "qualify_changes", side_effect=qualification) as qualify:
            self.delegated(self.proposal(), self.review(), writer, self.review(), self.architecture(),
                           self.review(hs.workflow.FINAL))
            host.poll()
            deferred = self.current()
            self.assertEqual(deferred["status"], "answered", deferred.get("reason"))
            self.assertNotIn(deferred["status"], hs.ACTIVE | hs.RETRIABLE)
            wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual(wait["operation"], "candidate qualification" if boundary == "writer"
                             else "implementation independent review")
            self.assertEqual(qualify.call_count, int(boundary == "qualification"))
            committed = len(self.calls)
            for delay in (-1, 0, 0, 600, 1800, 3700):
                due = hs.resource_wait_view(host.state(), str(self.number))["next_at"]
                with patch.object(time, "time", return_value=due + delay), patch("builtins.print"):
                    host.recover()
                    host.poll()
                latest = self.current()
                self.assertEqual(len(self.calls), committed)
                self.assertEqual(latest["implementation_left"], deferred["implementation_left"])
                self.assertEqual(latest["qualification_left"], deferred["qualification_left"])
                self.assertEqual(latest["progress"], deferred["progress"])
            latest_wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual(latest_wait["count"], 6)
            self.assertIn("prolonged_at", latest_wait)
            available = 5000
            with patch.object(time, "time", return_value=latest_wait["next_at"]), patch("builtins.print"):
                host.poll()
            self.assertEqual(self.current()["status"], "publishing", self.current().get("reason"))
            self.assertEqual(qualify.call_count, 1)
            self.assertEqual(len(self.calls), committed + 3)
            self.assertLessEqual(self.current()["implementation_left"], deferred["implementation_left"])

    def test_hs10_cached_default_branch_never_uses_stale_tracking_ref(self):
        host = self.host
        old = host.base
        tip = host.git(host.canonical, "commit-tree", host.tree, "-p", old, "-m", "Unrelated implementation")
        host.github.details["/commits/master"] = dict(sha=tip, commit=dict(tree=dict(sha=host.tree)))
        host.github.timeline[61] = [dict(event="referenced", commit_id=tip)]
        sample = dict(host.resource_sample(), available=3000 * rt.MIB)
        with patch.object(host, "baseline", hs.Host.baseline.__get__(host)), \
                patch.object(host, "resource_sample", side_effect=lambda: dict(sample, sampled=time.monotonic())):
            self.assertEqual(host.baseline(), (tip, host.tree))
            self.assertEqual(host.git(host.canonical, "rev-parse", hs.REF), old)
            with self.assertRaisesRegex(rt.AttemptError, "Existing implementation reference"):
                host.conflicts(61)
            host.github.details["/commits/master"]["sha"] = "a" * 40
            with self.assertRaises(rt.ResourceWait) as failure:
                host.baseline()
            self.assertEqual(failure.exception.details["operation"], "fetch default branch")
            self.assertEqual(failure.exception.details["code"], "host_memory")

    def test_hs10_publication_revalidates_the_default_branch_before_writing_ref(self):
        self.publication(self.review("MERGE-READY"), automatic=True)
        host, hub = self.host, self.host.github
        tip = host.git(host.canonical, "commit-tree", host.tree, "-p", host.base, "-m", "New default tip")
        original_request = hub.request

        def move_default(method, path, body=None, **options):
            result = original_request(method, path, body, **options)
            if method == "POST" and path == "/git/commits":
                hub.details["/commits/master"] = {"sha": tip, "commit": {"tree": {"sha": host.tree}}}
            return result

        with patch.object(hub, "request", side_effect=move_default):
            host.poll()
        self.assertEqual(self.current()["status"], "publishing")
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertNotIn("/git/refs", self.writes)
        self.assertNotIn("/pulls", self.writes)
        self.assertIsNone(self.pr)
        self.assertTrue(self.current()["publication"]["target"])
        host.base = tip
        host.poll()
        self.assertEqual(self.current()["status"], "hosted-ci", self.current().get("reason"))
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertEqual(self.writes.count("/pulls"), 1)

    def test_a3_new_attempt_on_observed_run_times_out(self):
        self.check_superseding_pending_ci(run_id=19, attempt=2)

    @staticmethod
    def scheduling_memory(slot, *, available=5000, shared=256, leaf=128, pressure=0, host_pressure=0):
        row = dict(current=shared * rt.MIB, hard=2816 * rt.MIB, high=2304 * rt.MIB, pressure=0)
        return dict(available=available * rt.MIB, total=8192 * rt.MIB, sampled=time.monotonic(),
                    pressure=host_pressure, groups={"shared": row,
                    f"fixture-{slot}": dict(row, current=leaf * rt.MIB, pressure=pressure)})

    def test_a5_failed_new_attempt_cannot_accept_stale_readiness_after_restart(self):
        self.publication(self.review("MERGE-READY"), automatic=True)
        host = self.host
        host.poll()
        self.hosted()
        host.poll()
        ready = self.current()
        self.assertEqual(ready["status"], "merge-ready")
        self.hosted("failure", attempt=2, replacement=True)
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(
                host.slot, available=3000, shared=2304)):
            host.poll()
            observed = self.current()
            was_draft = self.pr["draft"]
            host.poll()
            wait = hs.resource_wait_view(host.state(), str(self.number))
            host.recover()
            self.simulate_owner_merge()
            clock = wait["next_at"] if wait else time.time() + host.config["poll_seconds"]
            with patch.object(time, "time", return_value=clock):
                host.poll()
        final = self.current()
        self.assertNotEqual(final["status"], "accepted",
                            (observed["status"], wait and wait["operation"], self.writes))
        self.assertEqual(wait["operation"], "verify completed hosted CI")
        self.assertTrue(was_draft)
        self.assertEqual(final["status"], "blocked")
        self.assertEqual(final["publication"]["readiness_invalidated"]["review"], ready["publication"]["ready_sha256"])
        self.assertEqual(final["publication"]["readiness_invalidated"]["execution"]["attempt"], 2)
        self.assertEqual(final["progress"]["hosted_sha256"], ready["progress"]["hosted_sha256"])
        self.assertEqual(self.writes.count("/graphql"), 2)

    def a5_ready(self, *reviews, reopen=True):
        self.publication(self.review("MERGE-READY"), *reviews, automatic=True, reopen=reopen)
        host = self.host
        host.poll()
        self.hosted()
        host.poll()
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
        return host, self.current()

    def test_a7_changed_guard_cannot_authorize_owner_merge_under_low_headroom(self):
        host, ready = self.a5_ready()
        endpoint = "/actions/runs/19/artifacts?per_page=100"
        guard = next(a for a in host.github.details[endpoint]["artifacts"]
                     if a["name"].startswith("ci-1458-integration-"))
        guard.update(id=999, digest="sha256:" + "1" * 64)
        host.github.requests.clear()
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(
                host.slot, available=3000, shared=2304)):
            host.poll()
            observed = self.current()
            was_draft = self.pr["draft"]
            reads = host.github.requests.count(endpoint)
            wait = hs.resource_wait_view(host.state(), str(self.number))
            host.recover()
            self.simulate_owner_merge()
            due = wait["next_at"] if wait else time.time() + host.config["poll_seconds"]
            with patch.object(time, "time", return_value=due):
                host.poll()
        final = self.current()
        self.assertEqual(final["status"], "blocked",
                         (observed["status"], was_draft, reads, wait and wait["operation"],
                          self.writes.count("/graphql") - 1))
        self.assertEqual(reads, 1)
        self.assertTrue(was_draft)
        self.assertEqual(self.writes.count("/graphql"), 2)
        self.assertEqual(final["progress"]["hosted_sha256"], ready["progress"]["hosted_sha256"])
        self.assertEqual(final["publication"]["readiness_invalidated"]["review"], ready["publication"]["ready_sha256"])
        self.assertEqual(final["publication"]["readiness_invalidated"]["disposition"], "merged")

    def test_a7_changed_guard_with_normal_memory_withdraws_readiness(self):
        host, ready = self.a5_ready()
        artifacts = host.github.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"]
        guard = next(a for a in artifacts if a["name"].startswith("ci-1458-integration-"))
        guard.update(id=999, digest="sha256:" + "1" * 64)
        host.poll()
        final = self.current()
        self.assertEqual(final["status"], "blocked", final.get("reason"))
        self.assertTrue(self.pr["draft"])
        self.assertEqual(self.writes.count("/graphql"), 2)
        self.assertEqual(final["publication"]["readiness_invalidated"]["review"], ready["publication"]["ready_sha256"])

    def test_a7_changed_artifact_id_with_same_digest(self):
        self.check_a7_artifact("ci-1458-integration-", id=999)

    def test_a7_changed_artifact_digest_with_same_id(self):
        self.check_a7_artifact("ci-1458-integration-", digest="sha256:" + "1" * 64)

    def test_a7_changed_non_integration_qualification_artifact(self):
        self.check_a7_artifact("css-instrumented-", digest="sha256:" + "1" * 64)

    def test_a7_changed_artifact_name_keeps_its_reviewed_id(self):
        self.check_a7_artifact("aj9-release-", name="renamed")

    def test_a7_partial_page_can_contain_a_confirmed_digest_change(self):
        self.check_a7_artifact("ci-1458-integration-", incomplete=True, digest="sha256:" + "1" * 64)

    def test_a7_reviewed_artifact_explicitly_moves_to_another_head(self):
        self.check_a7_artifact("ci-1458-integration-", workflow_run={"id": 19, "head_sha": "f" * 40})

    def check_a7_artifact(self, prefix, *, incomplete=False, **changes):
        host, ready = self.a5_ready()
        endpoint = "/actions/runs/19/artifacts?per_page=100"
        row = next(a for a in host.github.details[endpoint]["artifacts"] if a["name"].startswith(prefix))
        row.update(changes)
        if incomplete:
            host.github.details[endpoint]["total_count"] += 1
        host.github.requests.clear()
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(
                host.slot, available=3000, shared=2304)):
            host.poll()
        final = self.current()
        self.assertEqual(final["status"], "blocked", final.get("reason"))
        self.assertIn("artifact identity", final["reason"])
        self.assertTrue(self.pr["draft"])
        self.assertEqual(host.github.requests.count(endpoint), 1)
        self.assertEqual(self.writes.count("/graphql"), 2)
        self.assertEqual(final["progress"]["turns"], ready["progress"]["turns"])
        self.assertEqual(final["publication"]["readiness_invalidated"]["review"], ready["publication"]["ready_sha256"])
        self.assertIsNone(hs.resource_wait_view(host.state(), str(self.number)))

    def test_a7_artifact_order_does_not_change_readiness_or_low_memory_acceptance(self):
        host, ready = self.a5_ready()
        host.github.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"].reverse()
        host.poll()
        self.assertEqual(self.current()["publication"]["ready_execution"], ready["publication"]["ready_execution"])
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(
                host.slot, available=3000, shared=2304)):
            self.owner_merge()
        self.assertEqual(self.writes.count("/graphql"), 1)

    def test_a7_unavailable_artifact_observations_keep_the_protected_decision(self):
        host, ready = self.a5_ready()
        hub = host.github
        endpoint = "/actions/runs/19/artifacts?per_page=100"
        old = hub.details[endpoint]
        rows = old["artifacts"]
        guard = next(a for a in rows if a["name"].startswith("ci-1458-integration-"))
        missing = [item for item in rows if item != guard]
        expired = [dict(item, expired=True) if item == guard else item for item in rows]
        duplicate = [*rows, guard]
        invalid = [dict(item, digest=None) if item == guard else item for item in rows]
        outage = rt.AttemptError("Artifact metadata temporarily unavailable", "awaiting", True, time.time() + 60)
        get = hub.get

        def artifact_outage(path):
            if path == endpoint:
                raise outage
            return get(path)

        with patch.object(hub, "get", side_effect=artifact_outage), self.assertRaisesRegex(rt.AttemptError, "unavailable"):
            host.poll()
        for entries, total in ((missing, len(missing)), (expired, len(expired)), (duplicate, len(duplicate)),
                               (invalid, len(invalid)), (missing, len(rows)), (rows, None)):
            with self.subTest(total=total, observed=len(entries)), patch.dict(
                    hub.details, {endpoint: {"total_count": total, "artifacts": entries}}):
                host.poll()
                self.assertEqual(self.current()["status"], "merge-ready")
                self.assertEqual(self.current()["publication"]["ready_sha256"], ready["publication"]["ready_sha256"])
                self.assertFalse(self.pr["draft"])
        checks = hub.details[f"/commits/{self.ref}/check-runs?filter=latest&per_page=100"]["check_runs"]
        for result in ("", "unrecognized", {}):
            with patch.dict(checks[0], conclusion=result):
                host.poll()
                self.assertEqual(self.current()["status"], "merge-ready")
        checks[0].pop("check_suite")
        host.poll()
        self.assertEqual(self.current()["status"], "merge-ready")
        self.assertEqual(self.writes.count("/graphql"), 1)

    def test_a7_distinct_competing_qualification_artifact_is_positive_evidence(self):
        host, _ = self.a5_ready()
        endpoint = "/actions/runs/19/artifacts?per_page=100"
        observed = host.github.details[endpoint]
        artifact = next(a for a in observed["artifacts"] if a["name"].startswith("aj9-release-"))
        observed["artifacts"].append(dict(artifact, id=999))
        observed["total_count"] += 1
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            host.poll()
        self.assertEqual(self.current()["status"], "blocked")
        self.assertTrue(self.pr["draft"])

    def test_a7_old_readiness_uses_the_protected_artifact_list(self):
        host, ready = self.a5_ready()
        with host.ledger.transaction(write=True) as state:
            pub = state["attempts"][str(self.number)][-1]["publication"]
            pub["ready_execution"].pop("artifact_identities")
        artifacts = host.github.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"]
        next(a for a in artifacts if a["name"].startswith("aj9-release-"))["id"] = 999
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            host.poll()
        final = self.current()
        self.assertEqual(final["status"], "blocked")
        self.assertEqual(final["publication"]["readiness_invalidated"]["review"], ready["publication"]["ready_sha256"])

    def test_a7_retained_large_report_authenticates_the_artifact_prefix(self):
        host, ready = self.a5_ready()
        report = host.hosted_record(ready)
        report["discussion"] = [["x" * (rt.BOUNDED_LIST + 1)]]
        directory = host.evidence_dir(ready)
        data = rt.json_bytes(report)
        hs.atomic(directory / ready["progress"]["hosted_file"], data)
        ready["progress"]["hosted_sha256"] = ready["publication"]["ready_sha256"] = rt.sha(data)
        ready["publication"].pop("ready_execution")
        ready["publication"].pop("observed_ci")
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            execution = host.reviewed_execution(ready)
        self.assertEqual(execution["artifact_identities"], hs.publication.artifact_identities(report["artifacts"]))
        self.assertEqual(execution["attempt"], report["attempt"])

    def test_a7_withdrawal_denial_and_lost_response_preserve_veto(self):
        host, ready = self.a5_ready()
        artifacts = host.github.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"]
        artifacts[0]["digest"] = "sha256:" + "1" * 64
        shared = 2304
        invalidate = host.invalidate_readiness

        def deny_after_veto(*args, **kwargs):
            nonlocal shared
            invalidate(*args, **kwargs)
            shared = 2784

        with (patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=shared)),
              patch.object(host, "invalidate_readiness", side_effect=deny_after_veto)):
            host.poll()
            wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual(wait["operation"], "withdraw invalidated PR readiness")
            self.assertTrue(self.current()["draft_pending"])
            self.assertFalse(self.pr["draft"])
            self.assertEqual(self.current()["publication"]["readiness_invalidated"]["review"], ready["publication"]["ready_sha256"])
            host.recover()
            shared = 2304
            self.crash = "/graphql"
            with (patch.object(time, "time", return_value=wait["next_at"]),
                  self.assertRaisesRegex(rt.AttemptError, "Lost ready reply")):
                host.poll()
            self.assertTrue(self.pr["draft"])
            self.assertTrue(self.current()["draft_pending"])
            host.recover()
            with patch.object(time, "time", return_value=wait["next_at"]):
                host.poll()
        self.assertFalse(self.current()["draft_pending"])
        self.assertEqual(self.writes.count("/graphql"), 2)
        self.assertEqual(self.current()["progress"]["turns"], ready["progress"]["turns"])

    def test_a7_authorized_retry_needs_new_execution_and_independent_review(self):
        host, ready = self.a5_ready(self.review("MERGE-READY"))
        artifacts = host.github.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"]
        artifacts[0]["digest"] = "sha256:" + "1" * 64
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            host.poll()
        turns = len(self.calls)
        host.recover()
        host.poll()  # Resources alone leave the invalidated review blocked.
        self.assertEqual(self.current()["status"], "blocked")
        hs.update_controls(host, SimpleNamespace(action="retry", issue=self.number))
        host.poll()  # The contradicted execution is never reviewed again.
        self.assertEqual(self.current()["status"], "hosted-ci")
        self.assertEqual(len(self.calls), turns)
        self.hosted(attempt=2, replacement=True)
        host.poll()
        final = self.current()
        self.assertEqual(final["status"], "merge-ready", final.get("reason"))
        self.assertEqual(final["publication"]["ready_execution"]["attempt"], 2)
        self.assertNotEqual(final["publication"]["ready_sha256"], ready["publication"]["ready_sha256"])
        self.assertEqual(final["progress"]["turns"][:-1], ready["progress"]["turns"])
        self.assertEqual(final["progress"]["corrections"], ready["progress"]["corrections"])
        self.assertEqual(self.writes.count("/graphql"), 3)
        self.assertEqual(self.writes.count("/pulls"), 1)

    def test_a7_observed_required_check_suite_change_invalidates_before_full_verification(self):
        self.check_a7_required_check(check_suite={"id": 101})

    def test_a7_observed_required_check_renamed_with_unchanged_id(self):
        self.check_a7_required_check(name="Renamed required check")

    def test_a7_required_check_identity_change_with_unknown_result_still_invalidates(self):
        self.check_a7_required_check(id=999, conclusion={})

    def check_a7_required_check(self, **changes):
        host, _ = self.a5_ready()
        path = f"/commits/{self.ref}/check-runs?filter=latest&per_page=100"
        host.github.details[path]["check_runs"][0].update(changes)
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertIn("required check", self.current()["publication"]["readiness_invalidated"]["reason"])

    def test_a7_same_run_number_with_different_run_id_is_a_contradiction(self):
        host, _ = self.a5_ready()
        self.hosted(run_id=20, replacement=True).update(run_number=19, check_suite_id=33)
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertEqual(self.current()["publication"]["readiness_invalidated"]["execution"]["run"], 20)

    def test_a7_partial_execution_page_preserves_a_known_contradiction(self):
        self.check_a7_partial_execution("failure")

    def test_a7_newer_execution_with_unavailable_conclusion_still_invalidates(self):
        self.check_a7_partial_execution("")

    def test_a7_newer_execution_with_malformed_conclusion_still_invalidates(self):
        self.check_a7_partial_execution({})

    def check_a7_partial_execution(self, conclusion):
        host, ready = self.a5_ready()
        self.hosted(conclusion, attempt=2, replacement=True)
        endpoint = f"/actions/workflows/ci.yml/runs?event=pull_request&head_sha={self.ref}&per_page=100"
        host.github.details[endpoint]["total_count"] += 1
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, available=3000, shared=2304)):
            host.poll()
            host.recover()
            self.simulate_owner_merge()
            host.poll()
        final = self.current()
        self.assertEqual(final["status"], "blocked")
        self.assertEqual(final["publication"]["readiness_invalidated"]["review"], ready["publication"]["ready_sha256"])
        self.assertEqual(self.writes.count("/graphql"), 2)

    def test_a7_incomplete_execution_without_a_contradiction_is_unknown(self):
        host, ready = self.a5_ready()
        endpoint = f"/actions/workflows/ci.yml/runs?event=pull_request&head_sha={self.ref}&per_page=100"
        page = host.github.details[endpoint]
        run = page["workflow_runs"][0]
        for rows in ([run], [dict(run, run_attempt=None)], [dict(run, repository=None)],
                     [dict(run, pull_requests=[{}])], [dict(run, check_suite_id=None)],
                     [dict(run, conclusion="")], [dict(run, conclusion="unrecognized")], [dict(run, conclusion={})]):
            with self.subTest(rows=rows), patch.dict(page, workflow_runs=rows, total_count=2):
                host.poll()
                self.assertEqual(self.current()["status"], "merge-ready")
                self.assertEqual(self.current()["publication"]["ready_sha256"], ready["publication"]["ready_sha256"])
        self.assertEqual(self.writes.count("/graphql"), 1)

    def test_a7_reviewed_qualification_job_can_contradict_readiness_in_check_metadata(self):
        self.check_a7_job("failure", invalidated=True)

    def test_a7_unavailable_job_conclusion_is_not_a_positive_contradiction(self):
        self.check_a7_job("", invalidated=False)

    def test_a7_malformed_job_conclusion_is_not_a_positive_contradiction(self):
        self.check_a7_job({}, invalidated=False)

    def check_a7_job(self, conclusion, *, invalidated):
        host, _ = self.a5_ready()
        hub = host.github
        checks = hub.details[f"/commits/{self.ref}/check-runs?filter=latest&per_page=100"]
        job = hub.details["/actions/runs/19/attempts/1/jobs?per_page=100"]["jobs"][1]
        checks["check_runs"].append(dict(job, app={"id": 15368}, check_suite={"id": 33},
                                         status="completed", conclusion=conclusion))
        checks["total_count"] += 1
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            host.poll()
        self.assertEqual(self.pr["draft"], invalidated)
        if invalidated:
            self.assertIn("qualification job", self.current()["publication"]["readiness_invalidated"]["reason"])
        else:
            self.assertEqual(self.current()["status"], "merge-ready")
            self.assertNotIn("readiness_invalidated", self.current()["publication"])

    def test_a8_reviewed_job_changed_suite_cannot_accept_after_restart(self):
        self.check_a8_job(check_suite={"id": 34})

    def test_a8_reviewed_job_renamed_without_result_cannot_accept_after_restart(self):
        self.check_a8_job(name="Renamed qualification", conclusion=None)

    def test_a8_renamed_job_with_success_still_invalidates(self):
        self.check_a8_job(name="Renamed qualification")

    def test_a8_unchanged_job_without_result_preserves_readiness(self):
        self.check_a8_job(invalidated=False, conclusion=None)

    def test_a8_reviewed_job_moved_to_stale_suite_is_not_filtered(self):
        self.check_a8_job(stale=True, check_suite={"id": 7})

    def test_a8_unrelated_job_in_stale_suite_is_ignored(self):
        self.check_a8_job(stale=True, invalidated=False, id=900, check_suite={"id": 7})

    def test_a8_reviewed_job_changed_head_is_a_contradiction(self):
        self.check_a8_job(head_sha="f" * 40)

    def test_a8_reviewed_job_changed_app_is_a_contradiction(self):
        self.check_a8_job(app={"id": 999})

    def test_a8_reviewed_job_renamed_with_malformed_result_is_a_contradiction(self):
        self.check_a8_job(name="Renamed qualification", conclusion={})

    def test_a8_unchanged_permitted_skipped_job_without_result_preserves_readiness(self):
        self.check_a8_job(skipped=True, invalidated=False, conclusion=None)

    def check_a8_job(self, *, stale=False, skipped=False, invalidated=True, **changes):
        self.publication(self.review("MERGE-READY"), automatic=True)
        host, hub = self.host, self.host.github
        host.poll()
        run = self.hosted()
        jobs_page = hub.details["/actions/runs/19/attempts/1/jobs?per_page=100"]
        jobs = jobs_page["jobs"]
        if skipped:
            jobs.append(dict(jobs[-1], id=900, name="AG4 native Linux proxy cleanup timing", conclusion="skipped"))
            jobs_page["total_count"] += 1
        host.poll()
        ready = self.current()
        self.assertEqual(ready["status"], "merge-ready", ready.get("reason"))
        job = jobs[-1] if skipped else jobs[1]
        endpoint = f"/commits/{self.ref}/check-runs?filter=latest&per_page=100"
        checks = hub.details[endpoint]
        check = dict(job, app={"id": 15368}, check_suite={"id": 33}, status="completed")
        check.update(changes)
        checks["check_runs"].append(check)
        checks["total_count"] += 1
        if stale:
            runs = hub.details[f"/actions/workflows/ci.yml/runs?event=pull_request&head_sha={self.ref}&per_page=100"]
            runs["workflow_runs"].append(dict(run, id=18, run_number=18, check_suite_id=7))
            runs["total_count"] += 1
            with host.ledger.transaction(write=True) as state:
                state["attempts"][str(self.number)][-1]["publication"]["stale_runs"] = [18]
        hub.requests.clear()
        writes_before = self.writes.count("/graphql")
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(
                host.slot, available=3000, shared=2304)):
            host.poll()
            observed = self.current()
            self.assertIn(endpoint, hub.requests)
            was_draft = self.pr["draft"]
            wait = hs.resource_wait_view(host.state(), str(self.number))
            host.recover()
            self.simulate_owner_merge()
            due = wait["next_at"] if wait else time.time() + host.config["poll_seconds"]
            with patch.object(time, "time", return_value=due + 1):
                host.poll()
        final = self.current()
        observed_state = (observed["status"], was_draft, self.writes.count("/graphql") - writes_before, final["status"])
        expected = ("blocked", True, 1, "blocked") if invalidated else ("merge-ready", False, 0, "accepted")
        self.assertEqual(observed_state, expected, wait and wait["operation"])
        self.assertEqual(self.writes.count("/graphql"), 2 if invalidated else 1)
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.assertEqual(final["progress"]["hosted_sha256"], ready["progress"]["hosted_sha256"])
        self.assertEqual(final["progress"]["turns"], ready["progress"]["turns"])
        self.assertEqual(final["progress"]["corrections"], ready["progress"]["corrections"])
        self.assertEqual(final["approved"], ready["approved"])
        for key in ("implementation_left", "qualification_left", "authorization_revision"):
            self.assertEqual(final[key], ready[key])
        if invalidated:
            veto = final["publication"]["readiness_invalidated"]
            self.assertEqual(veto["review"], ready["publication"]["ready_sha256"])
            self.assertEqual(veto["disposition"], "merged")
            self.assertIn("qualification job", veto["reason"])
        else:
            self.assertEqual(final["publication"]["ready_sha256"], ready["publication"]["ready_sha256"])
            self.assertNotIn("readiness_invalidated", final["publication"])

    def test_a5_new_failed_run_is_persisted_before_completed_ci_admission(self):
        host, old = self.a5_ready()
        self.hosted("failure", run_id=20, replacement=True)
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, available=3000, shared=2304)):
            host.poll()
            host.poll()
        latest = self.current()
        self.assertEqual(latest["status"], "hosted-ci", latest.get("reason"))
        self.assertTrue(self.pr["draft"])
        evidence = latest["publication"]["readiness_invalidated"]
        self.assertEqual(evidence["execution"]["run"], 20)
        self.assertEqual(evidence["review"], old["publication"]["ready_sha256"])
        self.assertEqual(latest["progress"]["turns"], old["progress"]["turns"])
        self.assertEqual(hs.resource_wait_view(host.state(), str(self.number))["operation"], "verify completed hosted CI")
        self.assertEqual(self.writes.count("/graphql"), 2)

    def test_a5_pending_replacement_recovers_through_fresh_independent_review(self):
        host, old = self.a5_ready(self.review("MERGE-READY"))
        run = self.hosted(run_id=20, replacement=True)
        run.update(status="queued", conclusion=None)
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["publication"]["submitted"] -= 24 * 3600
        available = 3000
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(
                0, available=available, shared=2304 if available == 3000 else 256)):
            host.poll()
            deadline_origin = self.current()["publication"]["submitted"]
            host.recover()
            host.poll()
            self.assertTrue(self.pr["draft"])
            self.assertEqual(self.current()["publication"]["submitted"], deadline_origin)
            self.assertEqual(self.current()["progress"]["turns"], old["progress"]["turns"])
            run.update(status="completed", conclusion="success")
            host.poll()
            wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual(wait["operation"], "verify completed hosted CI")
            available = 5000
            with patch.object(time, "time", return_value=wait["next_at"]):
                host.poll()
        ready = self.current()
        self.assertEqual(ready["status"], "merge-ready", ready.get("reason"))
        self.assertEqual(ready["publication"]["ready_execution"]["run"], 20)
        self.assertNotEqual(ready["publication"]["ready_sha256"], old["publication"]["ready_sha256"])
        self.assertEqual(ready["progress"]["turns"][:-1], old["progress"]["turns"])
        self.assertEqual(self.writes.count("/graphql"), 3)
        self.assertEqual(self.writes.count("/pulls"), 1)

    def test_a5_positive_required_check_change_withdraws_under_low_headroom(self):
        host, _ = self.a5_ready()
        path = f"/commits/{self.ref}/check-runs?filter=latest&per_page=100"
        host.github.details[path]["check_runs"][0]["id"] += 200
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            host.poll()
            self.simulate_owner_merge()
            host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertIn("required check", self.current()["publication"]["readiness_invalidated"]["reason"])
        self.assertEqual(self.current()["publication"]["readiness_invalidated"]["disposition"], "merged")
        self.assertEqual(self.writes.count("/graphql"), 2)

    def test_a5_positive_tested_integration_change_withdraws_under_low_headroom(self):
        host, _ = self.a5_ready()
        artifacts = host.github.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"]
        artifact = next(item for item in artifacts if item["name"].startswith("ci-1458-integration-"))
        artifact["name"] = f'ci-1458-integration-{"b" * 40}-1'
        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=2304)):
            host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertIn("tested integration", self.current()["publication"]["readiness_invalidated"]["reason"])
        self.assertEqual(self.writes.count("/graphql"), 2)

    def test_a5_changed_blocked_pr_identity_does_not_stop_queue_evaluation(self):
        host, old = self.a5_ready(reopen=False)
        host.github.details["/commits/master"] = {"sha": "a" * 40}
        host.poll()
        self.assertEqual(self.current()["resume_status"], "merge-ready")
        self.pr["body"] = "Unverified publication marker"
        host.config["backlog"] = 2
        other = self.number + 1
        self.authorize(self.full_grant(other, "unrelated.txt"))
        host.poll()
        self.assertEqual(host.state()["queue"].get(str(other)), "Worker already has an autonomous issue")
        invalidation = self.current()["publication"]["readiness_invalidated"]
        self.assertEqual(invalidation["disposition"], "identity-changed")
        self.assertEqual(invalidation["review"], old["publication"]["ready_sha256"])
        self.assertIsNone(self.current()["resume_status"])
        self.assertEqual(self.writes.count("/graphql"), 2)

    def test_a5_withdrawal_denial_and_lost_reply_preserve_restart_checkpoint(self):
        host, old = self.a5_ready()
        self.hosted("failure", attempt=2, replacement=True)
        shared = 2304
        invalidate = host.invalidate_readiness

        def pressure_after_veto(*args, **kwargs):
            nonlocal shared
            invalidate(*args, **kwargs)
            shared = 2784

        with (patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, shared=shared)),
              patch.object(host, "invalidate_readiness", side_effect=pressure_after_veto)):
            host.poll()
            pending = self.current()
            wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual(wait["operation"], "withdraw invalidated PR readiness")
            self.assertTrue(pending["draft_pending"])
            self.assertEqual(pending["publication"]["readiness_invalidated"]["review"], old["publication"]["ready_sha256"])
            self.assertEqual(self.writes.count("/graphql"), 1)
            host.recover()
            shared = 2304
            self.crash = "/graphql"
            with (patch.object(time, "time", return_value=wait["next_at"]),
                  self.assertRaisesRegex(rt.AttemptError, "Lost ready reply")):
                host.poll()
            self.assertTrue(self.pr["draft"])
            self.assertTrue(self.current()["draft_pending"])
            host.recover()
            with patch.object(time, "time", return_value=wait["next_at"]):
                host.poll()
        self.assertFalse(self.current()["draft_pending"])
        self.assertEqual(self.writes.count("/graphql"), 2)
        self.assertEqual(self.current()["progress"]["turns"], old["progress"]["turns"])

    def test_a5_outage_without_positive_invalidation_keeps_low_memory_acceptance(self):
        host, old = self.a5_ready()
        outage = rt.AttemptError("GitHub temporarily unavailable", "awaiting", True, time.time() + 60)
        hub = host.github
        get = hub.get

        def fail_runs(path):
            if path.startswith("/actions/workflows/"):
                raise outage
            return get(path)

        with patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, available=3000, shared=2304)):
            with patch.object(hub, "get", side_effect=fail_runs), self.assertRaisesRegex(rt.AttemptError, "unavailable"):
                host.poll()
            host.recover()
            self.assertEqual(self.current()["publication"]["ready_sha256"], old["publication"]["ready_sha256"])
            self.assertFalse(self.pr["draft"])
            self.owner_merge()
        self.assertEqual(self.writes.count("/graphql"), 1)

    def test_a6_first_poller_local_pressure_cannot_starve_peer_for_fourteen_cycles(self):
        host, peer = self.host, copy(self.host)
        peer.slot = 1
        self.authorize(self.full_grant(self.number))
        base_clock = time.time()
        monotonic = time.monotonic()
        identity = host.resource_identity()
        with host.resource_state(identity["boot"], "prime sustained pressure", "bounded") as state:
            state["stalled"][identity["scope"]] = monotonic - 301
        launches = []

        def finish(record, *_):
            launches.append(record["slot"])
            host.ledger.update(record, status="awaiting")

        with (patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, pressure=1)),
              patch.object(peer, "resource_sample", side_effect=lambda: self.scheduling_memory(1)),
              patch.object(host, "run_attempt", side_effect=finish),
              patch.object(peer, "run_attempt", side_effect=finish), patch("builtins.print")):
            for cycle in range(14):
                with patch.object(time, "time", return_value=base_clock + 300 * cycle):
                    host.poll()
                with patch.object(time, "time", return_value=base_clock + 300 * cycle + 1):
                    peer.poll()
        self.assertEqual(launches, [1], host.state().get("resource_waits"))
        self.assertEqual(len(host.state()["attempts"][str(self.number)]), 1)

    def test_a6_worker_one_local_pressure_leaves_worker_zero_eligible(self):
        self.check_a6_domains(1, "leaf_pressure", expected=0)

    def test_a6_local_hard_headroom_leaves_peer_eligible(self):
        self.check_a6_domains(0, "leaf_headroom", expected=1)

    def test_a6_missing_worker_observation_leaves_peer_eligible(self):
        self.check_a6_domains(1, "observation", expected=0)

    def test_a6_healthy_worker_can_poll_first(self):
        self.check_a6_domains(0, "leaf_pressure", expected=1, healthy_first=True)

    def test_a6_shared_headroom_defers_both_workers(self):
        self.check_a6_domains(0, "shared", expected=None)

    def test_a6_host_pressure_defers_both_workers(self):
        self.check_a6_domains(1, "host", expected=None)

    def test_a6_local_waits_deduplicate_and_cannot_follow_a_changed_grant(self):
        host, peer = self.host, copy(self.host)
        peer.slot = 1
        key = str(self.number)
        self.authorize(self.full_grant(self.number))
        old_grant = host.state()["approvals"][key]
        identity = host.resource_identity()
        with host.resource_state(identity["boot"], "prime sustained pressure", "bounded") as state:
            for slot in (0, 1):
                state["stalled"][f"fixture-{slot}"] = time.monotonic() - 301
        start = time.time()
        real_print = print
        with (patch.object(host, "resource_sample", side_effect=lambda: self.scheduling_memory(0, pressure=1)),
              patch.object(peer, "resource_sample", side_effect=lambda: self.scheduling_memory(1, pressure=1)),
              patch("builtins.print") as journal):
            for cycle in range(14):
                for worker in (host, peer):
                    with patch.object(time, "time", return_value=start + 300 * cycle + worker.slot):
                        worker.poll()
            peer.recover()
            view = hs.resource_wait_view(host.state(), key)
            self.assertEqual({slot: row["count"] for slot, row in view["worker_waits"].items()}, {"0": 14, "1": 14})
            journal.assert_called_once()
            with io.StringIO() as console, patch("sys.stdout", console), patch("builtins.print", real_print):
                hs.show(host, SimpleNamespace(action="inspect", issue=self.number))
                self.assertEqual(set(json.loads(console.getvalue())["resources"]["worker_waits"]), {"0", "1"})
            with host.ledger.transaction(write=True) as state:
                state["approvals"].pop(key)
            self.assertIsNone(hs.resource_wait_view(host.state(), key))
            peer.poll()
            self.assertNotIn(key, host.state()["attempts"])
        self.authorize(self.full_grant(self.number, "changed.txt"))
        with patch.object(peer, "run_attempt", side_effect=lambda record, *_: peer.ledger.update(record, status="answered")):
            peer.poll()
        host.queue_resource_wait(rt.ResourceWait("verify base ancestry", "bounded", "pressure", "Obsolete wait"),
                                 [(self.number, old_grant)], {})
        self.assertEqual(self.current()["slot"], 1)
        self.assertIsNone(hs.resource_wait_view(host.state(), key))

    def check_a6_domains(self, constrained, condition, *, expected, healthy_first=False):
        host, peer = self.host, copy(self.host)
        peer.slot = 1
        workers = (host, peer)
        self.authorize(self.full_grant(self.number))
        key = str(self.number)
        grant = host.state()["approvals"][key]
        identity = host.resource_identity()
        with host.resource_state(identity["boot"], "prime sustained pressure", "bounded") as state:
            scope = "host" if condition == "host" else f"fixture-{constrained}"
            state["stalled"][scope] = time.monotonic() - 301

        def sample(slot):
            limited = slot == constrained
            if limited and condition == "observation":
                raise ValueError("unavailable worker memory.stat")
            result = self.scheduling_memory(slot, shared=2304 if condition == "shared" else 256,
                                            pressure=int(limited and condition == "leaf_pressure"),
                                            host_pressure=int(condition == "host"))
            if limited and condition == "leaf_headroom":
                result["groups"][f"fixture-{slot}"]["hard"] = 768 * rt.MIB
            return result

        launches = []

        def finish(record, *_):
            launches.append(record["slot"])
            host.ledger.update(record, status="answered", retry_at=time.time() + 3600)

        starting = time.time()
        order = (1 - constrained, constrained) if healthy_first else (constrained, 1 - constrained)
        with (patch.object(host, "resource_sample", side_effect=lambda: sample(0)),
              patch.object(peer, "resource_sample", side_effect=lambda: sample(1)),
              patch.object(host, "run_attempt", side_effect=finish),
              patch.object(peer, "run_attempt", side_effect=finish)):
            for offset, slot in enumerate(order):
                with patch.object(time, "time", return_value=starting + offset):
                    workers[slot].recover()
                    workers[slot].poll()
                if offset == 0 and not healthy_first:
                    view = hs.resource_wait_view(host.state(), key)
                    scope = condition if condition in ("shared", "host") else "worker"
                    self.assertEqual(view["scope"], scope)
                    if scope == "worker":
                        self.assertEqual(view["worker"], constrained)
                        self.assertIsNone(hs.resource_wait_view(host.state(), key, 1 - constrained))
        self.assertEqual(launches, [] if expected is None else [expected])
        if expected is not None:
            observed = host.state()
            self.assertEqual(len(observed["attempts"][key]), 1)
            self.assertEqual(observed["attempts"][key][-1]["slot"], expected)
            delayed = rt.ResourceWait("verify base ancestry", "bounded", "pressure", "Late local denial")
            workers[1 - expected].queue_resource_wait(delayed, [(self.number, grant)], {})
            self.assertIsNone(hs.resource_wait_view(host.state(), key))
        else:
            self.assertEqual(hs.resource_wait_view(host.state(), key)["count"], 1)

    def test_a6_concurrent_processes_can_admit_one_attempt_for_the_same_grant(self):
        self.authorize(self.full_grant(self.number))
        ctx = multiprocessing.get_context("fork")
        rendezvous, launched = ctx.Barrier(2), ctx.Queue()

        def dispatch(slot):
            worker = copy(self.host)
            worker.slot = slot
            worker.resource_identity = lambda: dict(boot="fork-fixture", pid=os.getpid(), start="running",
                                                     scope=f"fixture-{slot}")

            def process_start(pid):
                try:
                    os.kill(pid, 0)
                    return "running"
                except ProcessLookupError:
                    return None

            worker.process_start = process_start
            worker.resource_sample = lambda: self.scheduling_memory(slot)
            workload = worker.workload

            @contextmanager
            def simultaneous(operation, category, **options):
                compete = operation == "intake writer" and options.get("check_only")
                if compete:
                    rendezvous.wait(20)
                with workload(operation, category, **options):
                    if compete:
                        rendezvous.wait(20)
                    yield

            def finish(record, *_):
                launched.put(slot)
                worker.ledger.update(record, status="answered")

            worker.workload, worker.run_attempt = simultaneous, finish
            worker.poll()

        processes = [ctx.Process(target=dispatch, args=(slot,)) for slot in (0, 1)]
        for process in processes:
            process.start()
        try:
            for process in processes:
                process.join(30)
                self.assertEqual(process.exitcode, 0)
            winner = launched.get(timeout=5)
            self.assertTrue(launched.empty())
            history = self.host.state()["attempts"][str(self.number)]
            self.assertEqual(len(history), 1)
            self.assertEqual(history[0]["slot"], winner)
        finally:
            for process in processes:
                if process.is_alive():
                    process.kill()
                    process.join()

    def test_a3_new_run_on_observed_source_times_out(self):
        self.check_superseding_pending_ci(run_id=20, attempt=1)

    def test_a3_complete_ci_survives_timeout_and_restart_while_parked(self):
        self.publication(self.review("MERGE-READY"), automatic=True)
        host = self.host
        host.poll()
        self.hosted()
        sample = host.resource_sample
        self.assertEqual(self.current()["status"], "hosted-ci")
        with patch.object(host, "resource_sample", side_effect=lambda: dict(sample(), available=3000 * rt.MIB)):
            host.poll()
        record = self.current()
        complete = record["publication"]["observed_ci"]
        self.assertEqual((complete["run"], complete["attempt"]), (19, 1))
        wait = hs.resource_wait_view(host.state(), str(self.number))
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["publication"]["submitted"] -= 24 * 3600
        host = copy(host)
        host.recover()
        with (patch.object(time, "time", return_value=wait["next_at"]),
              patch.object(host, "resource_sample", side_effect=lambda: dict(sample(), available=3000 * rt.MIB))):
            host.poll()
        self.assertEqual(self.current()["status"], "hosted-ci")
        self.assertEqual(self.current()["publication"]["observed_ci"], complete)
        due = hs.resource_wait_view(host.state(), str(self.number))["next_at"]
        hub = host.github
        route = hub.request
        api = hs.GitHub(host.target, "fixture", admission=host.workload,
                       verify_mutation=host.verify_publication_mutation)

        class Response(io.BytesIO):
            headers = {}

        def mutate(request, **_):
            result, _ = route(request.method, "/graphql", json.loads(request.data))
            return Response(rt.json_bytes(result))

        def request(method, url, body=None, **options):
            if url == "/graphql":
                return api.request(method, url, body, **options)
            return route(method, url, body, **options)

        api.client.open = mutate
        with patch.object(time, "time", return_value=due), patch.object(hub, "request", side_effect=request):
            host.poll()
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))

    def check_superseding_pending_ci(self, *, run_id, attempt):
        self.publication(self.review("MERGE-READY"), automatic=True)
        host = self.host
        host.poll()
        self.hosted()
        sample = host.resource_sample
        with patch.object(host, "resource_sample", side_effect=lambda: dict(sample(), available=3000 * rt.MIB)):
            host.poll()
        self.assertIn("observed_ci", self.current()["publication"],
                      (self.current().get("reason"), host.state().get("resource_waits")))
        pending = self.hosted(run_id=run_id, attempt=attempt)
        pending["status"] = "in_progress"
        with host.ledger.transaction(write=True) as state:
            state["attempts"][str(self.number)][-1]["publication"]["submitted"] -= 24 * 3600
        config = host.workflow_config()
        config["publication"]["ci_timeout_minutes"] = 60
        host = copy(host)
        host.recover()
        due = hs.resource_wait_view(host.state(), str(self.number))["next_at"]
        with patch.object(host, "workflow_config", return_value=config), patch.object(time, "time", return_value=due):
            host.poll()
        latest = host.state()["attempts"][str(self.number)][-1]
        self.assertEqual(latest["status"], "blocked", latest.get("reason"))
        self.assertIn("CI not complete", latest["reason"])

    def test_a4_backup_failure_stops_a_second_publication_in_the_same_poll(self):
        host = self.host
        host.config["free_gib"] = 20
        with host.ledger.transaction(write=True) as state:
            for issue in (41, 42):
                state["attempts"][str(issue)] = [dict(issue=issue, status="hosted-ci", publication={})]
        host.platform = Mock()
        host.platform.run.return_value = (0, b"success\n")
        visited = []
        read = Path.read_text
        read_private = hs.private_read

        def publish(record):
            visited.append(record["issue"])
            host.platform.run.return_value = (1, b"failed\n")

        def proc(path, *args, **kwargs):
            return "Header\n" if path == Path("/proc/swaps") else read(path, *args, **kwargs)

        def protected(path, *args, **kwargs):
            if path == self.root / ".holy-backup/last-success":
                return f"{int(time.time())} {'a' * 64} backup\n".encode()
            return read_private(path, *args, **kwargs)

        volume = SimpleNamespace(f_bavail=40 * 2**30, f_frsize=1)
        with patch.object(host, "health", hs.Host.health.__get__(host)), \
                patch.object(host, "poll_publication", side_effect=publish), patch.object(Path, "read_text", proc), \
                patch.object(hs, "private_read", protected), patch.object(hs.os, "statvfs", return_value=volume), \
                self.assertRaisesRegex(rt.AttemptError, "backup is unhealthy") as failure:
            host.poll()
        self.assertTrue(failure.exception.systemic)
        self.assertEqual(visited, [41])
        self.assertFalse(host.state().get("resource_waits"))

    def test_a4_grant_withdrawal_during_final_tip_read_prevents_ref_write(self):
        self.publication(self.review("MERGE-READY"), automatic=True)
        host = self.host
        remote_tip = host.remote_tip

        def withdraw():
            tip = remote_tip()
            if "/git/commits" in self.writes:
                with host.ledger.transaction(write=True) as state:
                    state["approvals"].pop(str(self.number))
            return tip

        with patch.object(host, "remote_tip", side_effect=withdraw):
            host.poll()
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertNotIn("/git/refs", self.writes)
        self.assertNotIn("/pulls", self.writes)
        self.assertEqual(self.current()["status"], "awaiting")

    def test_hs10_resource_notice_episodes_survive_restart(self):
        host = self.host
        host.approve(self.number)
        host.poll()
        record = self.current()
        operation = "read or update GitHub metadata"
        denied = rt.ResourceWait(operation, "metadata", "headroom", "Insufficient current memory headroom")
        resumption = 5500
        with patch("builtins.print") as journal:
            for now in (1000, 1002, 1500, 5000):
                with patch.object(time, "time", return_value=now):
                    host.defer(self.current(), denied)
            host = copy(host)
            host.recover()
            wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual((wait["count"], wait["first_at"], wait["prolonged_at"]), (3, 1000, 5000))
            with patch.object(time, "time", return_value=resumption), host.progressing(self.current()):
                host.resource_resumed(operation, "metadata")
                host.resource_resumed(operation, "metadata")
            self.assertEqual(hs.resource_wait_view(host.state(), str(self.number))["recovery_at"], resumption)
            with patch.object(time, "time", return_value=6000):
                host.defer(self.current(), denied)
            wait = hs.resource_wait_view(host.state(), str(self.number))
            self.assertEqual((wait["count"], wait["first_at"]), (1, 6000))
            self.assertNotIn("recovery_at", wait)
            self.assertEqual(journal.call_count, 2)
        for key in ("id", "status", "implementation_left", "qualification_left", "source"):
            self.assertEqual(self.current()[key], record[key])

    def test_hs10_final_acceptance_revalidates_ledger_authority(self):
        host = self.host
        grant = host.approve(7)
        host.poll()
        record = host.state()["attempts"]["7"][-1]
        tree = record["source"]["source_tree"]
        merge = host.git(host.canonical, "commit-tree", tree, "-p", host.base, "-m", "Owner merge")
        host.base, host.tree = merge, tree
        hub = host.github
        hub.items[7].update(state="closed", state_reason="completed")
        hub.timeline[7] = [dict(source=dict(issue=dict(
            pull_request=dict(url=f"https://api.github.com/repos/{TEST_REPO}/pulls/17"))))]
        hub.details["/pulls/17"] = dict(number=17, merged=True, merge_commit_sha=merge,
                                      head={"sha": merge}, base=dict(ref=host.base_branch, repo=dict(full_name=TEST_REPO)))
        hub.details[f"/commits/{merge}"] = dict(sha=merge, commit=dict(tree=dict(sha=tree)))
        finish = host.ledger.finish_review
        for action in ("withdraw", "cancel", "pause", "hold", "manual"):
            with self.subTest(action=action):
                def changed(*args, **kwargs):
                    with host.ledger.transaction(write=True) as state:
                        if action == "withdraw":
                            state["approvals"].pop("7")
                        elif action == "cancel":
                            state["attempts"]["7"][-1]["cancel"] = True
                        else:
                            state[{"pause": "paused"}.get(action, action)] = True
                    return finish(*args, **kwargs)

                with patch.object(host.ledger, "finish_review", side_effect=changed) as guarded:
                    host.accept_reviewed(7, record, merge)
                guarded.assert_called_once()
                self.assertEqual(host.state()["attempts"]["7"][-1]["status"], "review-ready")
                with host.ledger.transaction(write=True) as state:
                    state["approvals"]["7"] = grant
                    state["attempts"]["7"][-1].pop("cancel", None)
                    state.update(paused=False, hold=None, manual=None)
        host.accept_reviewed(7, record, merge)
        self.assertEqual(host.state()["attempts"]["7"][-1]["status"], "accepted")

    def test_publication_failure_requalification_and_drift(self):
        self.host.config["implementation_seconds"] = 90
        def repair(path):
            (path/"candidate.txt").write_text("repair\n")
            return dict(artifact="repair", owner_action="")
        self.publication(self.review("NOT READY", A=["wrong boundary"]), repair, self.review(),
                         self.architecture(), self.review(hs.workflow.FINAL), self.review("MERGE-READY"))
        self.host.poll()
        before = self.ref
        self.hosted("failure")
        self.host.poll()
        self.assertEqual(self.current()["status"], "hosted-ci", self.current().get("reason"))
        self.assertNotEqual(before, self.ref)
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.assertTrue(self.pr["draft"])
        self.assertIn("test regression", self.calls[8].implement.call_args.args[0])
        self.assertIn("wrong boundary", self.calls[9].implement.call_args.args[0])
        self.assertEqual(self.calls[9].open.call_args.args[0], self.draft["thread"])
        self.assertEqual(self.current()["progress"]["candidate"]["qualification"][0]["log"], "qualification-10-1.log")
        self.hosted()
        self.host.poll()
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
        self.pr["head"]["sha"] = "e"*40
        self.host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertEqual(self.current()["status"], "blocked")

    def test_publication_waits_for_previous_pr_head_after_fast_forward(self):
        def repair(path):
            (path / "candidate.txt").write_text("repair\n")
            return dict(artifact="repair", owner_action="")
        self.publication(self.review("NOT READY", A=["lint"]), repair, self.review(),
                         self.architecture(), self.review(hs.workflow.FINAL))
        self.host.poll()
        old = self.ref
        self.hosted("failure")
        request = self.host.github.request
        def delayed(method, path, *args, **kwargs):
            result = request(method, path, *args, **kwargs)
            if method == "PATCH" and path.startswith("/git/refs/"):
                self.pr["head"]["sha"] = old
            return result
        with patch.object(self.host.github, "request", delayed):
            self.host.poll()
        saved = self.current()
        self.assertEqual(saved["status"], "publishing", saved.get("reason"))
        self.assertEqual(saved["publication"]["target"], self.ref)
        self.assertNotEqual(old, self.ref)
        for _ in range(2):
            self.host.poll()
            self.assertEqual(self.current()["publication"]["head_wait"], saved["publication"]["head_wait"])
            self.assertEqual(self.current()["status"], "publishing")
        self.pr["head"]["sha"] = self.ref
        self.host.poll()
        after = self.current()
        self.assertEqual(after["status"], "hosted-ci", after.get("reason"))
        self.assertEqual(after["publication"]["head"], self.ref)
        self.assertEqual(after["progress"], saved["progress"])
        self.assertEqual(self.writes.count("/git/commits"), 2)
        self.assertEqual(self.writes.count("/pulls"), 1)

    def test_blocked_publication_only_reconciles_exact_remote_target(self):
        def repair(path):
            (path / "candidate.txt").write_text("fixed\n")
            return dict(artifact="fixed", owner_action="")
        self.publication(self.review("NOT READY", A=["lint"]), repair, self.review(),
                         self.architecture(), self.review(hs.workflow.FINAL))
        self.host.poll()
        self.hosted("failure")
        self.crash = "/git/refs/heads/" + self.current()["branch"]
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        stopped = dict(self.current(), status="blocked", resume_status="publishing",
                       reason=hs.publication.PR_CHANGED)
        target = self.ref
        commit = self.host.github.details["/git/commits/"+target]
        for obj, change in [(self.pr, dict(node_id="another")), (commit, dict(parents=[])),
                            (commit, dict(tree=dict(sha="0"*40))), (self.pr["head"], dict(sha="e"*40)),
                            (self.pr, dict(auto_merge=True)), (self.pr, dict(body="unrelated")), (self.pr, {})]:
            with self.host.ledger.transaction(write=True) as state:
                state["attempts"]["42"][-1] = stopped
            self.ref = target if change else stopped["publication"]["head"]
            with patch.dict(obj, change):
                self.host.poll()
                self.assertEqual(self.current()["status"], "blocked")
        self.ref = target
        with self.host.ledger.transaction(write=True) as state:
            state["attempts"]["42"][-1] = stopped
        error = rt.AttemptError("GitHub unavailable", "awaiting", True, time.time()+60)
        with patch.object(self.host.github, "verify", side_effect=error), self.assertRaises(rt.AttemptError):
            self.host.poll_publication(stopped)
        self.assertEqual(self.current(), stopped)
        self.host.poll()
        self.assertEqual(self.current()["status"], "hosted-ci", self.current().get("reason"))
        self.assertEqual(self.current()["progress"], stopped["progress"])
        self.assertEqual(self.writes.count("/git/commits"), 2)
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.assertEqual(self.writes.count("/git/refs/heads/"+stopped["branch"]), 1)

    def test_exhausted_hosted_amendment_keeps_candidate_and_checks(self):
        host = self.host
        host.config.update(implementation_seconds=300, qualification_seconds=300)
        path, cmd = "fixture.snap", "cargo test -p css --test model_golden --locked --offline".split()
        scope = self.proposal()["scope"]
        plan = self.proposal(paths=scope["paths"]+[path], commands=scope["commands"]+[cmd])
        def repair(workspace):
            (workspace / path).write_text("reviewed snapshot\n")
            return dict(artifact="fixture", owner_action="")
        self.publication(self.review("NOT READY", A=["snapshot"], amend_plan=True,
                                     next_prompt=path+" `"+" ".join(cmd)+"`"), plan, self.review(), repair,
                         self.review(), self.architecture(), self.review(hs.workflow.FINAL),
                         delegated=True, amendments=True)
        host.poll()
        self.hosted("failure")
        with host.ledger.transaction(write=True) as state:
            p = state["attempts"]["42"][-1]["progress"]
            p["corrections"]["plan"] = 6
            p["plan_extension"] = dict(allocation=dict(corrections=dict(new_limit=6)))
        host.poll()
        before = self.current()
        self.assertEqual(before["reason"], hs.workflow.exhausted("plan"))
        binding = self.assert_inspect_owner_question()["binding"]
        decision = dict(binding=binding, response="fixture only", extend_corrections=1,
                        amend_path=path, amend_command=cmd)
        for change in (dict(amend_path="other"), dict(amend_command=["cargo", "build"]),
                       dict(amend_path="snap"), dict(amend_command=["cargo", "test"]),
                       dict(amend_command=cmd[:-2]+["--locked --offline"]),
                       dict(extend_implementation=1), dict(extend_corrections=2),
                       dict(binding=dict(binding, head="a"*40))):
            with self.assertRaises(rt.AttemptError):
                host.answer(42, decision | change)
        host.answer(42, decision)
        with self.assertRaises(rt.AttemptError):
            host.answer(42, decision)
        queued = self.current()
        for key in ("thread", "reviewer_thread", "approved", "implementation_left", "qualification_left", "publication"):
            self.assertEqual(queued[key], before[key])
        self.assertEqual(queued["progress"]["corrections"], dict(before["progress"]["corrections"], plan=7))
        self.assertEqual(queued["progress"]["plan_extension"], before["progress"]["plan_extension"])
        host.poll()
        for call in self.calls[9:11]:
            self.assertFalse(call.open.call_args.kwargs["development"])
        after = self.current()
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertEqual(after["publication"]["paths"], plan["scope"]["paths"])
        self.assertEqual([q["argv"] for q in after["qualification"]], plan["scope"]["commands"])
        hs.workflow.verify_draft(after, host.answers(after["progress"]))

    def test_publication_source_and_budget(self):
        self.publication(self.review("NOT READY", A=["defect"]), budget=0)
        self.host.poll()
        self.hosted("failure")
        self.host.poll()
        self.assertIn("budget exhausted", self.current()["reason"])
        self.assertTrue(self.pr["draft"])
        self.assertEqual(len(self.calls), 9)

    def test_premerge_blocked_failure_rechecks_full_rerun_on_original_draft(self):
        self.host.config["implementation_seconds"] = 90
        self.publication(self.review("BLOCKED", A=["mandatory job failed"]), self.review("MERGE-READY"),
                         delegated=True)
        host = self.host
        host.poll()
        self.hosted("failure")
        host.poll()
        old = self.current()
        self.assertEqual(old["status"], "blocked", old.get("reason"))
        with patch.dict(old["progress"], pending=True), self.assertRaises(rt.AttemptError):
            host.premerge_checkpoint(old)
        hs.update_controls(host, SimpleNamespace(action="retry", issue=42))
        self.hosted(attempt=2)
        host.poll()
        new = self.current()
        self.assertEqual(new["status"], "merge-ready", new.get("reason"))
        self.assertEqual(new["progress"]["turns"][:-1], old["progress"]["turns"])
        self.assertEqual(self.calls[-1].open.call_args.args[0], old["reviewer_thread"])
        self.assertEqual(new["thread"], old["thread"])
        self.assertEqual(new["approved"], old["approved"])
        self.assertEqual(new["progress"]["corrections"]["hosted"], 0)
        self.assertEqual(new.get("publication_retries", 0), 0)
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.assertEqual(host.hosted_record(old)["conclusion"], "failure")
        report = host.hosted_record(new)
        self.assertEqual(report["attempt"], 2)
        self.assertEqual(report["evidence"]["prior_failure"]["attempt"], 1)

    def test_premerge_pending_requires_new_evidence_and_explicit_compatible_binding(self):
        host = self.host
        host.config["implementation_seconds"] = 90
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        old = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)
        def recheck(workspace):
            exported = workspace / "evidence/hosted-10-job-1.log"
            self.assertEqual(exported.read_text(), "test regression at candidate.txt:1")
            self.assertEqual(exported.stat().st_mode & 0o222, 0)
            return self.review("MERGE-READY")
        with patch.object(host, "workflow_config", return_value=old), \
                patch.object(hs.publication, "review_evidence", return_value={"files": {}}):
            self.publication(self.review("PENDING", B=["need actual counts"]), recheck,
                             delegated=True, capacity=host.config["backlog"])
            host.poll()
            self.hosted()
            host.poll()
        before = self.current()
        self.assertEqual(before["status"], "blocked", before.get("reason"))
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={old["source"]: old["revision"]})
        request = dict(source=current["source"], rollback=False)
        with self.assertRaisesRegex(rt.AttemptError, "pinned"):
            host.activate(request)
        request.update(premerge=[before["id"]], previous_programs=programs)
        with patch.dict(host.config, implementation_seconds=123), self.assertRaisesRegex(rt.AttemptError, "settings"):
            host.activate(request)
        host.activate(request)
        hs.update_controls(host, SimpleNamespace(action="retry", issue=42))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        after = self.current()
        self.assertEqual(after["status"], "merge-ready", after.get("reason"))
        self.assertEqual(after["approved"], before["approved"])
        self.assertEqual(after["premerge_configuration"], current["revision"])
        self.assertEqual(after["progress"]["turns"][:-1], before["progress"]["turns"])
        self.assertEqual(after["reviewer_thread"], before["reviewer_thread"])
        self.assertEqual(host.hosted_record(after)["run"], host.hosted_record(before)["run"])
        self.assertNotEqual(after["progress"]["hosted_sha256"], before["progress"]["hosted_sha256"])
        self.assertIn("hosted-10-job-1.log", self.calls[-1].implement.call_args.args[0])
        self.assertIn("need actual counts", self.calls[-1].implement.call_args.args[0])
        (host.evidence_dir(after) / "hosted-10-job-1.log").write_bytes(b"changed")
        host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertIn("Candidate evidence changed", self.current()["reason"])

    def test_premerge_supplement_reuses_exact_run_once(self):
        host, hub = self.host, self.host.github
        host.config["implementation_seconds"] = 90
        current = host.workflow_config()
        programs = dict(current["programs"], **{"holy-hs5.py": "a"*64})
        prior = hs.workflow.load(hs.WORKFLOW, host.config, previous_programs=programs)

        def recheck(workspace):
            report = host.hosted_record(self.current())
            evidence = report["evidence"]
            self.assertEqual(evidence["supplements"], old_digest)
            for role, oid in (("tested", tested), ("current", self.pr["merge_commit_sha"])):
                self.assertEqual(evidence["integrations"][role],
                                 dict(sha=oid, parents=[host.base, self.ref], tree=report["integration_tree"]))
            changes = evidence["master_changes"]
            self.assertEqual(changes["numstat"], [["1", "0", "other.txt"]])
            self.assertEqual(changes["preserved_files"][self.candidate_path],
                             dict(mode="100644", sha=host.git(host.canonical, "rev-parse", self.ref+":"+self.candidate_path)))
            patch_file = workspace / "evidence" / changes["patch"]
            self.assertEqual(patch_file.stat().st_mode & 0o222, 0)
            self.assertIn("new file mode 100644", patch_file.read_text())
            self.assertIn("+" + (workspace/"candidate/base.txt").read_text(), patch_file.read_text())
            self.assertTrue((workspace/"evidence/hosted-9-job-1.log").is_file())
            return self.review("MERGE-READY")

        # Reproduce a pending decision on an older report with logs but no master patch.
        with patch.object(host, "workflow_config", return_value=prior), patch.object(hs.publication, "integration_evidence"):
            self.publication(self.review("PENDING", B=["need master changes"]), recheck,
                             delegated=True, capacity=host.config["backlog"])
            host.poll()
            run = self.hosted(advance_master=True)
            tested = self.regenerate_merge()
            host.poll()
            host.poll()
        before = self.current()
        self.assertEqual(before["status"], "blocked", before.get("reason"))
        old_digest = before["progress"]["hosted_sha256"]
        retained = [host.evidence_dir(before) / name for name in ("hosted-9.json", "workflow-9.json")]
        originals = [path.read_bytes() for path in retained]
        root = self.root / "revisions"
        shutil.copytree(hs.WORKFLOW, root / current["source"])
        (self.root / "active").symlink_to(hs.WORKFLOW)
        self.enterContext(patch.multiple(hs, WORKFLOW=self.root / "active", REVISIONS=root))
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={prior["source"]: prior["revision"]})
            saved = state["attempts"]["42"][-1]
            saved["premerge_configuration"] = prior["revision"]
            saved["publication"]["recheck"] = "b"*64
        request = dict(source=current["source"], rollback=False, previous_programs=programs, premerge=[before["id"]])
        for kwargs in ({}, dict(supplement_evidence="e"*64)):
            with self.assertRaises(rt.AttemptError):
                host.activate(dict(request, **kwargs))
        host.activate(dict(request, supplement_evidence=old_digest))
        with self.assertRaises(rt.AttemptError):
            host.activate(dict(request, previous_programs=current["programs"], supplement_evidence=old_digest))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        with patch.dict(self.pr["head"], sha="b"*40), self.assertRaisesRegex(rt.AttemptError, "PR identity"):
            host.publish_or_review(self.current(), hub)
        obj = hub.details["/git/commits/"+self.pr["merge_commit_sha"]]
        with patch.dict(obj, tree={"sha": "c"*40}), self.assertRaisesRegex(rt.AttemptError, "parents or tree"):
            host.publish_or_review(self.current(), hub)
        with patch.dict(hub.details["/commits/master"], sha="d"*40), self.assertRaisesRegex(rt.AttemptError, "Master changed"):
            host.publish_or_review(self.current(), hub)
        with patch.dict(run, html_url="different"), self.assertRaisesRegex(rt.AttemptError, "changed since"):
            host.publish_or_review(self.current(), hub)
        tree = hub.details["/git/trees/"+obj["tree"]["sha"]+"?recursive=1"]
        row = next(item for item in tree["tree"] if item["path"] == self.candidate_path)
        with patch.dict(row, mode="100755"), self.assertRaisesRegex(rt.AttemptError, "reviewed file or mode"):
            host.publish_or_review(self.current(), hub)
        self.assertEqual(len(self.calls), 9)
        with patch.object(hs.publication, "review_evidence", side_effect=AssertionError("CI downloads repeated")):
            host.poll()
            host.poll()
        after = self.current()
        self.assertEqual(after["status"], "merge-ready", after.get("reason"))
        self.assertEqual(after["progress"]["turns"][:-1], before["progress"]["turns"])
        self.assertEqual([path.read_bytes() for path in retained], originals)
        self.assertEqual(after.get("publication_retries"), before.get("publication_retries"))
        self.assertEqual(after["publication"]["recheck"], "b"*64)
        self.assertEqual(after["publication"]["ci_run"], run["id"])
        self.assertEqual(self.calls[-1].open.call_args.args[0], before["reviewer_thread"])
        self.assertIn("need master changes", self.calls[-1].implement.call_args.args[0])
        self.assertIn("hosted-10-master.patch", self.calls[-1].implement.call_args.args[0])
        self.assertEqual(len(self.calls), 10)
        self.assertEqual(self.transitions, [])

    def test_premerge_failure_diagnostic_and_digest_bound_ag2_export(self):
        api, files = Mock(), {}
        api.get.return_value = (dict(sha="a"*40), "")
        def save(name, data):
            files[name] = data
            return name
        log = "panicked at execute.rs:1532\nlistener refusal unverified\n##[error]exit 101\n" + "tail"*5000
        api.request.return_value = (log, "")
        report = dict(integration="c"*40, workflow=".github/workflows/ci.yml", conclusion="failure",
                      jobs=[dict(id=11, result="failure", name="Rust correctness")], base="d"*40, attempt=1)
        with patch.object(hs.publication, "page", return_value=[]):
            data = hs.publication.review_evidence(api, report, save)
        self.assertIn("listener refusal unverified", data["failed_logs"]["Rust correctness"])
        self.assertEqual(files["job-11.log"], log.encode())
        archive = io.BytesIO()
        witness = json.dumps(dict(complete=True, source_bytes=8, retained_bytes=8))
        with zipfile.ZipFile(archive, "w") as z:
            for name in ("environment.log", "native-status.txt", "native.log", "conformance.log",
                         "ag41-witness.log", "result.txt"):
                z.writestr(name, "evidence")
            z.writestr("ag41-witness-status.json", witness)
            z.writestr("remaining-artifacts.log", "")
            z.writestr("../unexpected", "must not be exported")
        api.request.return_value = (archive.getvalue(), "")
        artifact = ["ag2-linux-x86-64-"+report["integration"]+"-1", 99, "sha256:"+"0"*64]
        report.update(jobs=[], conclusion="success", artifacts=[artifact])
        with self.assertRaisesRegex(rt.AttemptError, "digest mismatch"):
            hs.publication.review_evidence(api, report, save)
        artifact[2] = "sha256:" + rt.sha(archive.getvalue())
        data = hs.publication.review_evidence(api, report, save)
        self.assertEqual(data["files"]["ag2-99-ag41-witness-status.json"], rt.sha(witness.encode()))
        self.assertEqual(len(data["files"]), 7)

    def test_publication_changed_before_first_write(self):
        self.publication()
        (Path(self.draft["workspace"])/"candidate.txt").write_text("drift")
        self.host.poll()
        self.assertIn("Source or index", self.current()["reason"])
        self.assertEqual(self.writes, [])

    def test_publication_missing_integration_artifact(self):
        self.publication()
        self.host.poll()
        self.hosted()
        artifacts = self.host.github.details["/actions/runs/19/artifacts?per_page=100"]["artifacts"]
        artifacts[0]["expired"] = True
        self.host.poll()
        self.assertIn("Missing integration evidence", self.current()["reason"])
        self.assertTrue(self.pr["draft"])
        self.assertEqual(len(self.calls), 8)

    def test_publication_wrong_owner_merge_tree(self):
        self.publication(self.review("MERGE-READY"))
        self.host.poll()
        self.hosted()
        self.host.poll()
        current = self.current()
        self.assertEqual(current["status"], "merge-ready", current.get("reason"))
        pub, hub = current["publication"], self.host.github
        self.pr.update(merged=True, state="closed", merged_by={"login": TEST_REPO.split("/")[0]})
        hub.items[42].update(state="closed", state_reason="completed")
        hub.timeline[42] = [{"source": {"issue": {"pull_request": {
            "url": f"https://api.github.com/repos/{TEST_REPO}/pulls/75"}}}}]
        self.host.base = self.pr["merge_commit_sha"]
        hub.details["/commits/master"] = {"sha": self.host.base}
        for oid, tree in ((self.ref, pub["tree"]), (self.host.base, "f"*40)):
            hub.details["/commits/"+oid] = dict(sha=oid, commit={"tree": {"sha": tree}})
        self.host.poll()
        self.assertEqual(self.current()["status"], "blocked")
        self.assertIn("tested integration", self.current()["reason"])

    def test_publication_changed_ci_invalidates_readiness(self):
        self.publication(self.review("MERGE-READY"))
        self.host.poll()
        run = self.hosted()
        self.host.poll()
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
        run["status"] = "in_progress"
        self.host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertEqual(self.current()["status"], "blocked")

    def test_publication_ready_monitor_and_draft_withdrawal_survive_outages(self):
        self.publication(self.review("MERGE-READY"))
        self.host.poll()
        run = self.hosted()
        self.host.poll()
        hub = self.host.github
        outage = rt.AttemptError("GitHub unavailable", "awaiting", True, time.time()+60)
        with patch.object(hub, "get", side_effect=outage), self.assertRaisesRegex(rt.AttemptError, "unavailable"):
            self.host.poll()
        self.assertEqual(self.current()["status"], "merge-ready")
        self.host.recover()
        self.host.poll()
        self.assertFalse(self.pr["draft"])
        run["status"] = "in_progress"
        with patch.object(hub, "request", side_effect=outage), self.assertRaisesRegex(rt.AttemptError, "unavailable"):
            self.host.poll()
        blocked = self.current()
        self.assertEqual(blocked["status"], "blocked")
        self.assertTrue(blocked["draft_pending"])
        self.assertFalse(self.pr["draft"])
        self.host.recover()
        run["status"] = "completed"
        self.crash = "/graphql"  # GitHub converted the PR but the reply was lost.
        with self.assertRaisesRegex(rt.AttemptError, "Lost ready reply"):
            self.host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertTrue(self.current()["draft_pending"])
        denied = rt.ResourceWait("read or update GitHub metadata", "metadata", "headroom", "Fixture memory pressure")
        first = time.time()
        with patch("builtins.print") as journal:
            for now in (first, first + self.host.config["poll_seconds"], first + 3700):
                with patch.object(time, "time", return_value=now), patch.object(hub, "get", side_effect=denied):
                    self.host.poll()
            wait = hs.resource_wait_view(self.host.state(), str(self.number))
            self.assertEqual(wait["count"], 3)
            self.assertIn("prolonged_at", wait)
            self.host.recover()
            with patch.object(time, "time", return_value=wait["next_at"]):
                self.host.poll()
            self.assertEqual(journal.call_count, 2)
            self.assertEqual(hs.resource_wait_view(self.host.state(), str(self.number))["recovery_at"], wait["next_at"])
        self.assertFalse(self.current()["draft_pending"])
        self.assertEqual(self.current()["status"], "blocked")
        self.assertEqual(self.current()["reason"], blocked["reason"])
        self.assertIn("Blocked.", self.pr["body"])
        self.assertEqual(self.writes.count("/graphql"), 2)
        self.assertEqual(len(self.calls), 9)

    def test_publication_premerge_checkpoint_and_master_drift(self):
        self.publication(KeyboardInterrupt(), self.review("MERGE-READY"))
        self.host.poll()
        self.hosted()
        with self.assertRaises(KeyboardInterrupt):
            self.host.poll()
        self.host.recover()
        hs.update_controls(self.host, SimpleNamespace(action="retry", issue=42))
        self.host.poll()
        self.assertEqual(self.current()["status"], "merge-ready", self.current().get("reason"))
        self.assertEqual(self.writes.count("/git/commits"), 1)
        self.assertEqual(self.writes.count("/pulls"), 1)
        self.host.github.details["/commits/master"] = {"sha": "a"*40}
        self.host.poll()
        self.assertTrue(self.pr["draft"])
        self.assertIn("current master", self.current()["reason"])

    def test_select_independent_in_order_and_keep_completed(self):
        # Model the service's read-only policy mount during the real startup path.
        self.enterContext(patch.object(hs, "SETTINGS", self.root / "settings.json"))
        self.host.config["checks_policy_digest"] = rt.sha(hs.POLICY.read_bytes())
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
                "url": f"https://api.github.com/repos/{TEST_REPO}/pulls/{pull}"}}}}]
            hub.details[f"/pulls/{pull}"] = {"number": pull, "merged": True, "merge_commit_sha": head,
                                            "head": {"sha": head},
                                            "base": {"ref": "master", "repo": {"full_name": TEST_REPO}}}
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
            "url": f"https://api.github.com/repos/{TEST_REPO}/pulls/22"}}}}]
        hub.details["/pulls/22"] = {"number": 22, "merged": True, "merge_commit_sha": head, "head": {"sha": head},
                                    "base": {"ref": "master", "repo": {"full_name": TEST_REPO}}}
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
        old_lane = [*self.host.qualification_sandbox(original), "/usr/bin/python3", "ignored"]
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

    def test_materialized_modes_preserve_git_executability_and_reject_mode_drift(self):
        host = self.host
        executable = host.canonical / "script"
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o755)
        host.git(host.canonical, "add", "script")
        host.git(host.canonical, "commit", "-qm", "Executable fixture")
        tree = host.git(host.canonical, "rev-parse", "HEAD^{tree}")
        source = self.root / "source-export"
        source.mkdir()
        entries = rt.materialize_tree(host.worker, host.canonical, tree, source, lambda: 5)
        rt.verify_materialized(source, entries)
        self.assertEqual((source / "base.txt").stat().st_mode & 0o777, 0o644)
        self.assertEqual((source / "script").stat().st_mode & 0o777, 0o755)
        (source / "base.txt").chmod(0o666)
        with self.assertRaisesRegex(rt.AttemptError, "source file permissions"):
            rt.verify_materialized(source, entries)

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

        def exhausted(approved, base, candidate=None, **options):
            if candidate is not None and candidate["status"] == "qualifying":
                raise rt.AttemptError("GitHub read quota reached", "awaiting", True, int(time.time()) + 600)
            return original(approved, base, candidate, **options)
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

    def historical_reference(self, number):
        # AI3's PR mentions AK4 only under deliberate exclusions.
        owner, pull = number + 1, self.pr_number
        source = dict(number=pull, title=f"AI3 — Typed fetch response contracts (#{owner})", state="closed",
                      body=f"Related issue: [#{owner} — AI3]\n## Deliberate exclusions\n"
                           f"- AK4 #{number}: broader image results, retries and lifecycle.",
                      pull_request=dict(url=f"https://api.github.com/repos/{TEST_REPO}/pulls/{pull}",
                                        merged_at="2026-11-07T06:24:32Z"))
        hub = self.host.github
        hub.timeline[number] = [dict(event="cross-referenced", source=dict(issue=source))]
        pr = dict(number=pull, title=source["title"], body=source["body"],
                  state="closed", merged=True, merge_commit_sha=self.host.base,
                  head=dict(ref=f"feat/{owner}-typed-fetch-response", sha=self.host.base),
                  base=dict(ref="master", repo=dict(full_name=TEST_REPO)))
        hub.details[f"/pulls/{pull}"] = pr
        return source, pr

    def test_historical_exclusion_requires_consistent_fetched_pr_evidence(self):
        host, number = self.host, self.number
        source, pr = self.historical_reference(number)
        event = host.github.timeline[number][0]
        for change in (dict(title=f"Implement #{number}"), dict(body=f"Closes #{number}"),
                       dict(title=None), dict(body=None), dict(body=" ")):
            with self.subTest(change=change), patch.dict(pr, change):
                host.github.requests.clear()
                self.assertEqual(host.linked_pull(number, event), pr["number"])
                self.assertEqual(host.github.requests, [f"/pulls/{pr['number']}"])
        for change in (dict(body=f"Resolves #{number}"), dict(body=None)):
            with self.subTest(timeline=change), patch.dict(source, change):
                host.github.requests.clear()
                self.assertEqual(host.linked_pull(number, event), pr["number"])
                self.assertEqual(host.github.requests, [])

    def test_historical_exclusion_allows_autonomous_admission_but_implementation_blocks(self):
        host, number = self.host, self.number
        grant = self.delegated()
        source, pr = self.historical_reference(number)
        for obj, change in ((source, dict(title=f"Implement #{number}")),
                            (source, dict(body=f"Closes #{number}")),
                            (source, dict(body=f"Fixes: https://github.com/{TEST_REPO}/issues/{number}")),
                            (pr["head"], dict(ref=f"feat/{number}-existing")),
                            (pr["head"], dict(ref="unknown")),
                            (pr, dict(merged=False)),
                            (source["pull_request"], dict(merged_at=None))):
            with self.subTest(change=change), patch.dict(obj, change):
                with self.assertRaisesRegex(rt.AttemptError, "Existing linked pull request"):
                    host.conflicts(number)
                host.conflicts(number, allowed_pr=pr["number"])
        timeline = host.github.timeline[number]
        timeline.append(dict(event="referenced", commit_id=host.base))
        with self.assertRaisesRegex(rt.AttemptError, "Existing implementation reference"):
            host.conflicts(number)
        timeline.pop()
        with patch.object(host, "git", return_value=f"refs/heads/feat/{number}-existing"):
            with self.assertRaisesRegex(rt.AttemptError, "Existing local branch"):
                host.conflicts(number)
        with patch.object(host, "run_attempt") as start:
            host.poll()
            start.assert_called_once()
        self.assertEqual(self.current()["approved"], hs.approval(grant))

    def test_historical_exclusion_cannot_prove_prerequisite_or_closeout(self):
        host, number = self.host, self.number
        host.github.add(number).update(state="closed", state_reason="completed")
        _, pr = self.historical_reference(number)
        grant = host.approve(number + 2, prerequisites={str(number): pr["number"]})
        with self.assertRaisesRegex(rt.AttemptError, "lacks accepted integration"):
            host.fixed_dependencies(grant, host.base)
        self.assertNotIn("pr", host.plan_dependencies(grant["issue"], host.base, [number])[0])
        with patch.object(host.ledger, "finish_review") as finish, patch.object(host, "commit_tree", return_value=host.tree):
            host.accept_reviewed(number, dict(status="review-ready", source=dict(source_tree=host.tree)), host.base)
            finish.assert_not_called()

    def test_dependencies_require_merged_ancestry_and_issue_link(self):
        approved = self.host.approve(3, prerequisites={"1": 10})
        issue = self.host.github.add(1)
        self.host.github.deps[3] = [issue]
        issue.update(state="closed", state_reason="completed")
        pr = {"number": 10, "merged": False, "base": {"ref": "master"},
              "head": {"ref": "feat/1-dependency"}, "merge_commit_sha": self.host.base, "title": "Prerequisite"}
        self.host.github.pulls = [pr]
        self.host.github.timeline[1] = [{"source": {"issue": {"pull_request": {
            "url": f"https://api.github.com/repos/{TEST_REPO}/pulls/10"}}}}]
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
        github = hs.GitHub(TEST_TARGET)
        with patch.object(github, "get", side_effect=[([1], 'rel="next"'), ([2], "")]) as get:
            self.assertEqual(list(github.pages("/issues?state=open")), [1, 2])
            self.assertIn("page=2", get.call_args.args[0])

    def test_quota_headers_gate_requests_until_reset(self):
        github = hs.GitHub(TEST_TARGET)
        with patch.object(hs.time, "time", return_value=100), patch.object(github.client, "open") as opener:
            github.observe_quota({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "500"})
            with self.assertRaises(rt.AttemptError) as result:
                github.get("/issues/2")
            self.assertEqual(result.exception.retry_at, 501)
            opener.assert_not_called()
        with patch.object(hs.time, "time", return_value=501):
            github.reserve(10)


class ProtocolTests(unittest.TestCase):
    def test_check_models_covers_exception_and_shares_catalog(self):
        cli = runpy.run_path(str(SCRIPT.parent.parent / "holy"))
        config = hs.workflow.load(SCRIPT.parent.parent / "workflow", {"target": TEST_TARGET})
        config["implementation"].update(model="writer-fixture", effort="low")
        config["reviewer"].update(model="reviewer-fixture", effort="high")
        roles = hs.workflow.configured_roles(config)
        self.assertEqual(list(roles), ["implementation", "reviewer", "daybreak_blue #73 implementation",
                                       "daybreak_blue #73 reviewer"])
        exception = roles["daybreak_blue #73 reviewer"]
        data = {}
        for role in roles.values():
            row = data.setdefault(role["model"], dict(model=role["model"], supportedReasoningEfforts=[],
                                  availableAccessPrograms={"cyber": ["standard", "daybreakBlue"]}))
            row["supportedReasoningEfforts"].append({"reasoningEffort": role["effort"]})
        limits = {"ordinaryUsageAllowed": True, "rateLimits": {"primary": {"usedPercent": 7}, "credits": {
            "hasCredits": False, "balance": "0", "unlimited": False}}}
        server = object.__new__(rt.AppServer)
        server.initialize = Mock()
        server.close = Mock()
        model = data[exception["model"]]
        with patch.dict(cli["configuration"].__globals__, local_config=Mock(return_value=config),
                        AppServer=Mock(return_value=server)), patch("sys.stdout", new_callable=io.StringIO):
            for catalog, message in (
                    (list(data.values()), None),
                    ([v for v in data.values() if v is not model], "model .* unavailable"),
                    ([v for v in data.values() if v is not model] +
                     [model | {"supportedReasoningEfforts": [{"reasoningEffort": "low"}]}],
                     "reviewer: .*does not advertise effort high"),
                    ([v for v in data.values() if v is not model] +
                     [model | {"availableAccessPrograms": {"cyber": ["standard"]}}],
                     "access program daybreakBlue is unavailable")):
                server.call = Mock(side_effect=[limits, {"data": catalog}])
                args = SimpleNamespace(operation="validate", check_models=True)
                if message:
                    with self.assertRaisesRegex(rt.AttemptError, "daybreak_blue #73 .*" + message):
                        cli["configuration"](args)
                else:
                    cli["configuration"](args)
                self.assertEqual([c.args[0] for c in server.call.call_args_list],
                                 ["account/rateLimits/read", "model/list"])
            server.call.reset_mock()
            cli["configuration"](SimpleNamespace(operation="validate", check_models=False))
            server.call.assert_not_called()

    def test_native_history_checks_cursor_input_and_policy(self):
        server, _ = self.functions("ok")
        server.thread = "00000000-0000-4000-8000-000000000002"
        prior = dict(id="00000000-0000-4000-8000-000000000003", status="completed")
        turn = dict(id="00000000-0000-4000-8000-000000000001", status="failed",
                    error=dict(codexErrorInfo="cyberPolicy", message="restricted"))
        pending = dict(turn=turn["id"], previous=prior["id"], previous_status="completed")
        page = dict(data=[turn, prior])
        item = dict(type="userMessage", content=[dict(type="text", text="original")])
        full = dict(data=[dict(turn, items=[item])])
        with patch.object(server, "call", side_effect=[page, full]) as call:
            native = server.history(pending)
            self.assertEqual(call.call_args.args[1]["itemsView"], "full")
            self.assertEqual(server.error(native["error"]).classification, "policy")
        for changed in (dict(turn=prior["id"]), dict(previous="stale"),
                        dict(turn=None, prompt_sha256=rt.sha(b"other"))):
            with patch.object(server, "call", side_effect=[page, full]), self.assertRaises(rt.AttemptError):
                server.history(pending | changed)
        server.role = {"model": "configured-reviewer", "effort": "xhigh", "service_tier": "default",
                       "cyber_access_program": "daybreakBlue"}
        events = [{"method": "error", "params": {"threadId": server.thread, "turnId": turn["id"],
                                                 "error": turn["error"], "willRetry": False}},
                  {"method": "turn/completed", "params": {"threadId": server.thread, "turn": turn}}]
        server.on_started = Mock()
        with patch.object(server, "call", return_value={"turn": {"id": turn["id"]}}), \
                patch.object(server, "read", side_effect=events), self.assertRaises(rt.AttemptError) as failed:
            server.implement("fixture")
        server.on_started.assert_called_once_with(turn["id"])
        self.assertEqual(server.outcome, "failed")
        self.assertEqual(failed.exception.native_error, turn["error"])
        self.assertEqual(failed.exception.classification, "policy")

    def test_native_specialist_failure_cannot_authorize_parent_retry(self):
        server, _ = self.functions("ok")
        server.role, server.thread, server.turn = {"model": "configured"}, "parent", "request"
        for code in ("serverOverloaded", "cyberPolicy", "unauthorized", "sandboxError"):
            event = dict(method="error", params=dict(threadId="child", turnId="other", willRetry=False,
                                                     error=dict(codexErrorInfo=code)))
            with self.assertRaises(rt.AttemptError) as failed:
                server.event(event)
            self.assertEqual(failed.exception.classification, "policy" if code == "cyberPolicy" else "specialist")
            self.assertEqual(failed.exception.systemic, code in ("unauthorized", "sandboxError"))
            self.assertIsNone(server.outcome)

    def test_native_allowance_never_enables_credits(self):
        server, _ = self.functions("ok")
        server.role = {"model": "configured"}
        rate = dict(primary=dict(usedPercent=100, resetsAt=2100000000),
                    credits=dict(hasCredits=False, unlimited=False, balance="0"))
        with patch.object(server, "call", return_value=dict(ordinaryUsageAllowed=False, rateLimits=rate)):
            with self.assertRaises(rt.AttemptError) as waiting:
                server.check_subscription(server.role)
            self.assertEqual(waiting.exception.retry_at, 2100000000)
            self.assertFalse(waiting.exception.systemic)
            rate["credits"]["balance"] = "1"
            with self.assertRaises(rt.AttemptError) as blocked:
                server.check_subscription(server.role)
            self.assertTrue(blocked.exception.systemic)
            self.assertFalse(blocked.exception.retry_at)

    def test_workflow_native_role_settings_and_resumption(self):
        server, _ = self.functions("ok")
        role = {"model": "configured-reviewer", "effort": "xhigh", "service_tier": "default",
                "cyber_access_program": "daybreakBlue"}
        thread = str(uuid.uuid4())
        response = {"thread": {"id": thread, "ephemeral": False}, "model": role["model"],
                    "modelProvider": "openai", "serviceTier": "default", "reasoningEffort": "xhigh",
                    "cwd": str(server.workspace), "activePermissionProfile": {"id": "holy-qualification"},
                    "approvalPolicy": "on-request", "approvalsReviewer": "user", "sandbox": {"networkAccess": False}}
        limits = {"ordinaryUsageAllowed": True, "rateLimits": {"primary": {"usedPercent": 7}, "credits": {
            "hasCredits": False, "balance": "0", "unlimited": False}}}
        models = {"data": [{"model": role["model"], "availableAccessPrograms": {"cyber": ["standard", "daybreakBlue"]},
                            "supportedReasoningEfforts": [{"reasoningEffort": "xhigh"}]}]}
        for access in (None, {}, {"cyber": ["standard"]}):
            unsupported = {"data": [dict(models["data"][0], availableAccessPrograms=access)]}
            with patch.object(server, "call", side_effect=[limits, unsupported]), self.assertRaises(rt.AttemptError):
                server.check_subscription(role)
        replies = [{}, {"account": {"type": "chatgpt"}}, limits, models, response,
                   {"data": [{"id": "last", "status": "completed"}]}]
        with patch.object(server, "call", side_effect=replies) as call:
            server.open(thread, lambda saved: self.assertEqual(saved, thread), role=role, last_turn="last")
            self.assertTrue(call.call_args_list[0].args[1]["capabilities"]["experimentalApi"])
            self.assertEqual(call.call_args_list[4].args[0], "thread/resume")
            self.assertTrue(call.call_args_list[4].args[1]["excludeTurns"])
        with patch.object(server, "call", side_effect=replies[:4] + [response | {"serviceTier": None}]) as call:
            server.open(None, lambda saved: self.assertEqual(saved, thread), role=role)
            self.assertEqual(call.call_args_list[4].args[0], "thread/start")
            self.assertEqual(call.call_args_list[4].args[1]["serviceTier"], "default")
        writer = response | {"activePermissionProfile": {"id": "holy-development"}}
        with patch.object(server, "call", side_effect=replies[:4] + [writer, replies[-1]]) as call:
            server.open(thread, lambda _: None, role=role, last_turn="last", development=True)
            self.assertEqual(call.call_args_list[4].args[1]["config"]["default_permissions"], "holy-development")
        for change in ({"serviceTier": "priority"}, {"serviceTier": "ultrafast"}, {"reasoningEffort": "high"},
                       {"model": "fallback"},
                       {"activePermissionProfile": {"id": "holy-development"}}):
            with patch.object(server, "call", side_effect=replies[:4] + [response | change]), \
                    self.assertRaises(rt.AttemptError):
                server.open(thread, self.fail, role=role, last_turn="last")
        with patch.object(server, "call", side_effect=replies), self.assertRaisesRegex(rt.AttemptError, "differs"):
            server.open(thread, self.fail, role=role, last_turn="drift")
        for invalid in ({"ordinaryUsageAllowed": None}, {"rateLimits": {}},
                        {"rateLimits": {"credits": {"hasCredits": True, "balance": "1", "unlimited": False}}}):
            with patch.object(server, "call", return_value=limits | invalid), self.assertRaises(rt.AttemptError):
                server.check_subscription(role)
        with patch.object(server, "call", side_effect=[limits, models]), self.assertRaisesRegex(
                rt.AttemptError, "Choose from xhigh"):
            server.check_subscription(role | {"effort": "high"})
        with patch.object(server, "call", side_effect=[limits, models]), self.assertRaisesRegex(
                rt.AttemptError, "model unavailable-model is unavailable"):
            server.check_subscription(role | {"model": "unavailable-model"})
        with patch.object(server, "call", side_effect=[limits, dict(data=[], nextCursor="next"), models]) as call:
            server.check_subscription(role)
            self.assertEqual(call.call_args.args[1]["cursor"], "next")

    def test_native_specialist_must_use_the_coordinating_role(self):
        server, _ = self.functions("ok")
        for model, effort in (("chosen-implementation", "high"), ("chosen-reviewer", "xhigh")):
            server.role = {"model": model, "effort": effort, "service_tier": "default"}
            item = dict(type="subAgentActivity", kind="started", model=model, reasoningEffort=effort)
            self.assertIsNone(server.event(dict(method="item/completed", params=dict(item=item))))
            for change in (dict(model="other-model"), dict(reasoningEffort=None)):
                with self.assertRaisesRegex(rt.AttemptError, "specialist did not inherit") as rejected:
                    server.event(dict(method="item/completed", params=dict(item=item | change)))
                self.assertTrue(rejected.exception.systemic)

    def test_workflow_skill_inputs_and_complete_final_artifact(self):
        server, _ = self.functions("ok")
        folder = Path("/managed/skills")
        skills = [{"name": name, "path": str(folder / name / "SKILL.md"), "enabled": True}
                  for name in hs.workflow.SKILLS]
        with patch.object(server, "call", return_value={"data": [{"cwd": str(server.workspace), "skills": skills}]}):
            inputs = server.skills(folder, hs.workflow.SKILLS)
            skills[0]["enabled"] = False
            with self.assertRaisesRegex(rt.AttemptError, "unavailable"):
                server.skills(folder, hs.workflow.SKILLS)
        server.thread = "thread"
        server.role = {"model": "configured-writer", "effort": "high", "service_tier": "default",
                       "cyber_access_program": "daybreakBlue"}
        artifact = json.dumps({"artifact": "a" * 17000, "owner_action": ""})
        events = [{"method": "item/completed", "params": {"threadId": "thread", "turnId": "turn",
                   "item": {"type": "agentMessage", "phase": "final_answer", "text": artifact}}},
                  {"method": "turn/completed", "params": {"threadId": "thread",
                   "turn": {"id": "turn", "status": "completed"}}}]
        schema = hs.workflow.schema("implementation")
        with patch.object(server, "call", return_value={"turn": {"id": "turn"}}) as call, \
                patch.object(server, "read", side_effect=events):
            self.assertEqual(server.implement("intake", skills=inputs, schema=schema), artifact)
            method, turn = call.call_args.args
            self.assertEqual(method, "turn/start")
            self.assertEqual(turn["serviceTierForTurn"], "default")
            self.assertEqual(turn["cyberAccessProgram"], "daybreakBlue")
            self.assertEqual(turn["effort"], "high")
            self.assertEqual(turn["model"], "configured-writer")
            self.assertEqual(turn["outputSchema"], schema)
            self.assertEqual([item["name"] for item in turn["input"][1:]], list(hs.workflow.SKILLS))
        with self.assertRaisesRegex(rt.AttemptError, "rerouted"):
            server.event({"method": "model/rerouted", "params": {}})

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


def capability_boundary(unit_path, rustc=None):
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
        (scratch / "work").mkdir()
        (scratch / "work").chmod(0o755)
        worker.run([sys.executable, "-c", "from pathlib import Path\n"
                    "Path('source').write_text('captured')\n"
                    "exe = Path('executable')\nexe.write_text('#!/bin/sh\\nexit 0\\n')\nexe.chmod(0o755)"], original)
        rt.git(worker, original, "init", "-q")
        rt.git(worker, original, "add", "source", "executable")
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
assert Path("source").stat().st_mode & 0o777 == 0o644
assert Path("executable").stat().st_mode & 0o777 == 0o755
scratch = Path(os.environ["CARGO_TARGET_DIR"])
scratch.mkdir()
replacement = scratch / "replacement"
replacement.write_text("replacement")
source = Path("source")
for operation in (source.unlink, lambda: source.rename("new-source"),
                  lambda: replacement.replace(source), lambda: source.chmod(0o600)):
    try:
        operation()
    except PermissionError:
        pass
    else:
        raise AssertionError("worker altered the original source entry")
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
                        if rustc and result == 0:
                            verify_rust_fixture_copies(root, source, runner, rustc)
                        code, output = runner.run([sys.executable, "-c", probe, str(engineer.pw_uid),
                                                   str(engineer.pw_gid), str(result)], source, check=False)
                        assert code == result, output
                        print(output.decode().strip())
                        if code:
                            raise rt.AttemptError(f"qualification returned {code}", "failed")
                        verify()
                except rt.AttemptError as error:
                    assert result == 13 and str(error) == "qualification returned 13", error
                assert not any((scratch / "work").iterdir())
                assert (original / "source").read_text() == "captured"
                print(f"PASS initialization and cleanup for qualification exit {result}")


def verify_rust_fixture_copies(root, source, runner, rustc):
    """Reproduce permission inheritance and the fixture mutations using pinned Linux Rust."""
    _, version = runner.run([rustc, "--version"], source)
    assert version.startswith(b"rustc 1.92.0 "), version
    probe = root / "fixture-copy.rs"
    probe.write_text(r'''
use std::{env, fs, io, os::unix::fs::PermissionsExt, process::Command};

fn main() {
    let legacy = env::args().nth(1).unwrap() == "legacy";
    let root = env::temp_dir();
    let captured = fs::read("source").unwrap();
    let enlarged = vec![b' '; 65537];
    let mutations: [(&str, &[u8]); 5] = [
        ("metadata", br#"{"relationship":"changed"}"#),
        ("addressing", br#"{"kind":"documents","kind":"url"}"#),
        ("assembly", br#"{"assembly":{},"networking":true}"#),
        ("asset", b"captured\n"),
        ("size-limit", &enlarged),
    ];
    for (name, data) in mutations {
        let destination = root.join(name);
        fs::copy("source", &destination).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), captured);
        let mode = fs::metadata(&destination).unwrap().permissions().mode() & 0o777;
        if legacy {
            assert_eq!(mode, 0o444);
            assert_eq!(fs::write(&destination, data).unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        } else {
            assert_eq!(mode, 0o644);
            fs::write(&destination, data).unwrap();
            assert_eq!(fs::read(&destination).unwrap(), data);
        }
        fs::remove_file(destination).unwrap();
    }
    let executable = root.join("copied-executable");
    fs::copy("executable", &executable).unwrap();
    assert_eq!(fs::metadata(&executable).unwrap().permissions().mode() & 0o777, 0o755);
    assert!(Command::new(&executable).status().unwrap().success());
    fs::remove_file(executable).unwrap();
    assert_eq!(fs::read("source").unwrap(), captured);
}
''')
    probe.chmod(0o644)
    binary = Path(runner.env["TMPDIR"]) / "fixture-copy"
    runner.run([rustc, "--edition=2021", str(probe), "-o", str(binary)], source)
    original = source / "source"
    original.chmod(0o444)
    try:
        runner.run([str(binary), "legacy"], source)
    finally:
        original.chmod(0o644)
    runner.run([str(binary), "corrected"], source)
    print("PASS Rust 1.92.0 copied fixture permissions, five mutations, and executable mode")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "fake-agent":
        fake_agent(*sys.argv[2:])
    elif len(sys.argv) > 1 and sys.argv[1] == "fake-qualifier":
        del sys.argv[1]
        fake_qualifier()
    elif len(sys.argv) > 1 and sys.argv[1] == "capability-boundary":
        capability_boundary(*sys.argv[2:])
    else:
        unittest.main()
