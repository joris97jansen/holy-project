#!/usr/bin/env python3
"""Exercise the HS9 planning checkpoint with the actual predecessor and its own fixture dispatcher."""
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
HS9 = "b648bf4027f182bc8b1976f261a4439875ca55db"
HS10 = "6dab827f083a2e62ed73492c6e261f61ee277ff1"
PROGRAMS = ("holy-hs5.py", "hs5_runtime.py", "workflow_v2.py", "hs5_publication.py")


def archive_programs(archive, revision):
    files = ["workflow", "inventory/target.example.json", "scripts/test-hs5.py",
             *["scripts/" + name for name in PROGRAMS]]
    archive.mkdir(parents=True)
    data = subprocess.check_output(["git", "archive", revision, *files], cwd=ROOT)
    with tarfile.open(fileobj=io.BytesIO(data)) as stream:
        stream.extractall(archive, filter="data")


def seed_hs9(root, archive, *, dependency=False, approved=False, amendments=False):
    """Populate an isolated host, including its repository, original grants, answers and receipts."""
    archive_programs(archive, HS9)
    root.mkdir(parents=True)
    subprocess.run([sys.executable, "-IB", __file__, "--seed", root, archive,
                    *(["--dependency"] if dependency else []), *(["--approved"] if approved else []),
                    *(["--amendments"] if amendments else [])], check=True)
    return json.loads((root / "seed.json").read_bytes())


def generate(root, archive, *, dependency, approved, amendments):
    # Use a new interpreter so imports and globals belong exclusively to the archived program set.
    sys.path.insert(0, str(archive / "scripts"))
    old = runpy.run_path(str(archive / "scripts/test-hs5.py"))
    case = old["HS5Tests"]()
    with patch.object(tempfile, "TemporaryDirectory", return_value=SimpleNamespace(name=str(root), cleanup=lambda: None)):
        case.setUp()
    try:
        host = case.host
        host.config.update(implementation_seconds=180, qualification_seconds=90)
        plan = case.proposal()
        review = case.review("REVISE", A=["Correct media evaluation", "Preserve element declarations"],
                             B=["Verify isolated IPv4 communication"])
        request = plan | {"evidence_requests": [{"kind": "qualification"}]}
        if approved:
            case.delegated(plan, case.review())
            case.enterContext(patch.object(host, "start_planned"))
        elif dependency:
            case.delegated(plan, case.review("BLOCKED", B=["Verify the prerequisite"]), review, request)
            case.evidence_dependency("open")
        else:
            case.delegated(plan, review, request, amendments=amendments)
        with patch.object(host, "probe_qualification", side_effect=lambda r, f, left, tick: dict(
                families=f, result="observed", observed_at=time.time()-229, profile="holy-checks",
                cargo_lock_sha256=None, checks=[{"check": "command resolution", "status": "observed"},
                                                {"check": "writable build outputs", "status": "observed"},
                                                {"check": "python3", "status": "observed", "version": "3.13"}])):
            host.poll()
            if dependency:
                previous = case.current()
                host.recover_plan_review(case.number, dict(attempt=previous["id"],
                    review=previous["progress"]["turns"][-1]["sha256"], selectors=[{"kind": "prerequisite", "issue": 41}]))
                host.poll()
        before = case.current()
        host.poll()
        case.assertEqual(case.current(), before)
        if approved:
            case.assertEqual(before["status"], "plan-approved")
            old["hs"].workflow.verify_decisions(before, host.record_answers(before))
        else:
            case.assertEqual(before["reason"], "Requested dispatcher evidence was already supplied")
        case.assertFalse(before["progress"]["pending"])
        case.assertEqual(len(case.calls), 4 if approved else 6 if dependency else 5)
        active = host.workflow_config()
        with host.ledger.transaction(write=True) as state:
            state.update(paused=True, configurations={active["source"]: active["revision"]})
        (root / "seed.json").write_text(json.dumps(dict(issue=host.github.items[case.number],
            settings=host.config, configuration={k: active[k] for k in ("source", "revision", "programs", "files")})))
    finally:
        case.doCleanups()


def baseline_timeout(archive):
    sys.path.insert(0, str(archive / "scripts"))
    old = runpy.run_path(str(archive / "scripts/test-hs5.py"))
    case = old["HS5Tests"]()
    case.setUp()
    try:
        case.planning(dict(artifact="intake", owner_action=""), case.review(),
                      dict(artifact="plan", owner_action=""), case.review())
        reader = old["hs"].GitHub(old["TEST_TARGET"])
        authorize = case.host.authorized_issue
        with patch.object(reader.client, "open", side_effect=TimeoutError("fixture")) as get:
            def authorize_once(grant):
                if len(case.calls) == 1 and not get.called:
                    reader.get("/issues/42")
                return authorize(grant)

            with (patch.object(case.host, "authorized_issue", side_effect=authorize_once),
                  case.assertRaisesRegex(old["rt"].AttemptError, "GitHub temporarily unavailable")):
                case.host.poll()
        stopped = case.current()
        case.assertEqual(stopped["status"], "awaiting", stopped.get("reason"))
        case.assertFalse(stopped["progress"]["pending"])
        case.assertEqual(len(stopped["progress"]["turns"]), 1)
        with patch.object(time, "time", return_value=time.time() + 900):
            case.host.poll()
        case.assertEqual(case.current(), stopped)
    finally:
        case.doCleanups()


class UpgradeTests(unittest.TestCase):
    def test_baseline_stranded_read_and_mixed_program_import(self):
        with tempfile.TemporaryDirectory() as temp:
            archive = Path(temp).resolve() / "release"
            archive_programs(archive, HS10)
            subprocess.run([sys.executable, "-IB", __file__, "--original-read", archive], check=True)
            dispatcher = archive / "scripts/holy-hs5.py"
            predecessor = archive.parent / "predecessor"
            archive_programs(predecessor, HS9)
            mixed = predecessor / "scripts/holy-hs5.py"
            shutil.copyfile(dispatcher, mixed)
            result = subprocess.run([sys.executable, "-IB", mixed, "--help"], text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("cannot import name 'BOUNDED_LIST'", result.stderr)

    def test_archived_predecessor_checkpoint(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve() / "host"
            seed = seed_hs9(root, root.parent / "archive")
            state = json.loads((root / "state/ledger.json").read_bytes())
            record, = state["attempts"][str(seed["issue"]["number"])]
            self.assertEqual(record["status"], "blocked")
            self.assertEqual(record["progress"]["turns"][-2]["verdict"], "REVISE")
            self.assertTrue(record["progress"]["turns"][-1]["evidence_request"])
            self.assertEqual(state["generation"], (root / "anchor/generation").read_text().strip())

    def test_approved_hs9_decision_verifies_with_its_original_evidence_protocol(self):
        current = runpy.run_path(str(ROOT / "scripts/test-hs5.py"))
        case = current["HS5Tests"]()
        case.setUp()
        self.addCleanup(case.doCleanups)
        host = case.host
        root = case.root / "host"
        seed = seed_hs9(root, case.root / "archive", approved=True)
        record, = json.loads((root / "state/ledger.json").read_bytes())["attempts"][str(seed["issue"]["number"])]
        host.home = root / "engineering"
        with patch.object(current["hs"], "STATE", root / "state"):
            answers = host.record_answers(record)
        current["hs"].workflow.verify_decisions(record, answers)
        self.assertEqual(record["progress"]["turns"][-1]["evidence_input"]["version"], 1)
        self.assertNotIn("retired_capabilities", answers[-1])

    def test_retained_writer_activation_and_progress(self):
        self.continue_writer(dependency=False)

    def test_retained_writer_preserves_discovered_prerequisite(self):
        self.continue_writer(dependency=True)

    def test_retained_writer_requirements_persist_across_secondary_revision(self):
        self.continue_writer(dependency=False, revise_again=True)

    def test_retained_writer_obligation_returns_when_amendment_restores_hs9_command(self):
        self.continue_writer(dependency=False, restore=True)

    def continue_writer(self, *, dependency, revise_again=False, restore=False):
        current = runpy.run_path(str(ROOT / "scripts/test-hs5.py"))
        hs, rt = current["hs"], current["rt"]
        case = current["HS5Tests"]()
        case.setUp()
        self.addCleanup(case.doCleanups)
        root, archive = case.root / "host", case.root / "archive"
        seed = seed_hs9(root, archive, dependency=dependency, amendments=restore)
        host = case.host
        host.config = seed["settings"]
        host.home = root / "engineering"
        host.workspace, host.canonical = host.home / "hs5-worktrees", host.home / "hs5-source"
        host.ledger = hs.Ledger(root / "state", root / "anchor", host.storage, os.getuid())
        host.github.items[case.number] = seed["issue"]
        if dependency:
            case.evidence_dependency("open")
        before = case.current()
        host.base, host.tree = before["base"], before["base_tree"]
        prior = seed["configuration"]
        proposed = host.workflow_config()
        revisions, active = case.root / "revisions", case.root / "active"
        for config in (prior, proposed):
            shutil.copytree(archive / "workflow", revisions / config["source"])
        active.symlink_to(revisions / prior["source"])
        self.enterContext(patch.multiple(hs, WORKFLOW=active, REVISIONS=revisions, STATE=root / "state"))
        self.enterContext(patch.object(host, "workers_stopped", return_value=True))
        p = before["progress"]
        link = dict(attempt=before["id"], review=p["turns"][-2]["sha256"], request=p["turns"][-1]["sha256"],
                    record_sha256=rt.sha(rt.json_bytes(before)), generation=host.state()["generation"],
                    previous_source=prior["source"], previous_revision=prior["revision"])
        activation = dict(source=proposed["source"], rollback=False, previous_programs=prior["programs"],
                          writer_continuation=link)
        preview = hs.inspect_attempt(host, before, True, proposed)
        self.assertEqual(preview["recovery"], "compatible-continuation-required")
        self.assertNotIn("requested_capabilities", preview)
        self.assertIn(f"config validate --continue-plan-review {before['id']} {link['review']}", preview["next_action"])
        folder = host.evidence_dir(before)
        files = {path: path.read_bytes() for path in folder.glob("*.json")}
        for field in ("request", "review", "record_sha256", "previous_revision", "generation"):
            with self.subTest(field=field), self.assertRaises(rt.AttemptError):
                host.activate(activation | {"writer_continuation": link | {field: "0" * len(link[field])}})
            self.assertEqual(active.resolve(), revisions / prior["source"])
        issue = host.github.items[case.number]
        with patch.dict(issue, state="closed"), self.assertRaises(rt.AttemptError):
            host.activate(activation)
        with patch.dict(issue, body="Changed after approval"), self.assertRaises(rt.AttemptError):
            host.activate(activation)
        with patch.object(host, "workers_stopped", return_value=False), self.assertRaises(rt.AttemptError):
            host.activate(activation)
        forged = json.loads(json.dumps(before))
        forged["progress"]["turns"][-1]["retired_capabilities"] = ["ipv4_loopback"]
        with self.assertRaisesRegex(rt.AttemptError, "independent decision"):
            host.record_answers(forged)
        self.assertEqual(before, case.current())
        self.assertEqual(host.activate(activation), proposed["revision"])
        bound = case.current()
        self.assertEqual(bound["status"], "answered")
        required = hs.workflow.CONTINUATION_CAPABILITIES
        self.assertEqual(hs.inspect_attempt(host, bound, True, proposed)["requested_capabilities"],
                         dict.fromkeys(required, "unverified"))
        for key in ("qualification_left", "implementation_left", "authorization_revision", "approved", "inference"):
            self.assertEqual(bound[key], before[key])
        self.assertEqual(bound["progress"]["turns"], p["turns"])
        self.assertEqual(bound["progress"]["corrections"], p["corrections"])
        self.assertEqual(host.activate(activation), proposed["revision"])
        self.assertEqual(bound, case.current())
        revised = case.proposal(prerequisites=[41] if dependency else []) | {
            "artifact": "Apply media conditions and preserve inline declarations"}
        if restore:
            original = host.record_answers(bound)[-1]["scope"]["commands"]
            removed = case.proposal(commands=[["make", "check"]])
            amended = case.proposal(commands=removed["scope"]["commands"] + original)
            case.script_replies(removed, case.review(retired_capabilities=list(required)), case.write_candidate,
                                case.review("REVISE", A=["Restore the original tests"], amend_plan=True), amended,
                                case.review(), case.review())
            hs.update_controls(host, SimpleNamespace(action="resume"))
            host.poll()
            after = case.current()
            self.assertEqual((after["id"], after["status"], after["approved"]),
                             (before["id"], "plan-approved", before["approved"]), after.get("reason"))
            p = after["progress"]
            self.assertEqual(p["turns"][:-6], before["progress"]["turns"])
            self.assertEqual(p["turns"][-5]["retired_capabilities"], list(required))
            proof = p["turns"][-1]["evidence_input"]
            self.assertEqual(proof["tree"], p["candidate"]["source_tree"])
            self.assertEqual(proof["required_capabilities"], list(required))
            self.assertTrue(all(proof["coverage"][name]["status"] == "verified" for name in required))
            hs.workflow.verify_decisions(after, host.record_answers(after))
            wake = proof["at"] + 1801
            with patch.object(time, "time", return_value=wake):
                host.poll()
                host.recover()
                with patch.object(host, "start_planned"):
                    host.poll()
            fresh = case.current()
            self.assertEqual((fresh["id"], fresh["approved"], fresh["status"]), (before["id"], before["approved"], "plan-approved"))
            self.assertEqual(fresh["progress"]["turns"][:-1], p["turns"])
            self.assertEqual(fresh["progress"]["corrections"], p["corrections"])
            self.assertEqual(fresh["progress"]["candidate"], p["candidate"])
            renewed = fresh["progress"]["turns"][-1]
            self.assertEqual(renewed["thread"], before["reviewer_thread"])
            self.assertTrue(all(renewed["evidence_input"]["coverage"][name]["observed_at"] == wake for name in required))
            hs.workflow.verify_decisions(fresh, host.record_answers(fresh))
            self.assertEqual(files, {path: path.read_bytes() for path in files})
            return
        extra = ([case.review("REVISE", A=["Correct remaining case"]), revised | {"artifact": "Second correction"}]
                 if revise_again else [])
        case.script_replies(revised, *extra, case.review(), case.write_candidate, case.review(),
                            case.architecture(), case.review(hs.workflow.FINAL), case.review("MERGE-READY"))
        hs.update_controls(host, SimpleNamespace(action="resume"))
        host.poll()
        after = case.current()
        inspected = hs.inspect_attempt(host, after, True, proposed)
        self.assertEqual(inspected["requested_capabilities"], dict.fromkeys(required, "verified"))
        self.assertEqual(inspected["unresolved_capabilities"], [])
        if dependency:
            self.assertEqual(bound["progress"]["required_prerequisites"], [41])
            self.assertEqual(after["status"], "plan-approved", after.get("reason"))
            self.assertIn("Waiting for prerequisite", after["reason"])
            self.assertFalse(Path(after["workspace"]).exists())
            return
        self.assertEqual(after["status"], "publishing", after.get("reason"))
        self.assertEqual(len(host.state()["attempts"][str(case.number)]), 1)
        self.assertEqual(after["id"], before["id"])
        self.assertEqual(after["authorization_revision"], before["authorization_revision"])
        self.assertEqual(after["progress"]["turns"][:len(p["turns"])], p["turns"])
        self.assertEqual(after["progress"]["approved_intake"], p["approved_intake"])
        self.assertEqual(after["progress"]["corrections"]["plan"], p["corrections"]["plan"] + int(revise_again))
        reviews = [t for t in after["progress"]["turns"][len(p["turns"]):] if t["stage"] == "plan" and t["role"] == "reviewer"]
        self.assertEqual(len(reviews), 1+int(revise_again))
        for review in reviews:
            proof = review["evidence_input"]
            self.assertEqual(proof["capability_subject"], review["subject"])
            self.assertEqual(proof["required_capabilities"], list(hs.workflow.CONTINUATION_CAPABILITIES))
            for name in proof["required_capabilities"]:
                self.assertEqual(proof["coverage"][name]["status"], "verified")
        self.assertEqual(after["inference"][:len(before["inference"])], before["inference"])
        self.assertEqual(case.calls[0].open.call_args.args[0], before["thread"])
        self.assertEqual(case.calls[1].open.call_args.args[0], before["reviewer_thread"])
        for server, step in zip(case.calls[:2], reversed(p["turns"][-2:])):
            entry, = [e for e in before["inference"] if e["turn"] == step["turn"]]
            server.verify_completed_turn.assert_called_once_with(entry)
        prompt = case.calls[0].implement.call_args.args[0]
        for fact in ("Correct media evaluation", "Preserve element declarations", "ipv4_loopback"):
            self.assertIn(fact, prompt)
        reassessment = case.calls[1].implement.call_args.args[0]
        self.assertIn(revised["artifact"], reassessment)
        self.assertIn("ipv4_loopback", reassessment)
        self.assertEqual(files, {path: path.read_bytes() for path in files})
        hs.workflow.verify_draft(after, host.record_answers(after))
        case.simulate_github_publication(after["branch"])
        host.poll()
        case.hosted()
        host.poll()
        host.poll()
        final = case.current()
        self.assertEqual(final["status"], "merge-ready", final.get("reason"))
        self.assertEqual(final["id"], before["id"])
        self.assertEqual(final["reviewer_thread"], before["reviewer_thread"])
        self.assertEqual(case.writes.count("/git/refs"), 1)
        self.assertEqual(case.writes.count("/pulls"), 1)
        self.assertFalse(case.pr["merged"])

    def test_retained_native_input_and_final_are_checked_before_new_inference(self):
        current = runpy.run_path(str(ROOT / "scripts/test-hs5.py"))
        rt = current["rt"]
        case = current["ProtocolTests"]()
        self.addCleanup(case.doCleanups)
        server, _ = case.functions("ok")
        server.thread = "00000000-0000-4000-8000-000000000001"
        turn = dict(id="00000000-0000-4000-8000-000000000002", status="completed", error=None)
        prior = dict(id="00000000-0000-4000-8000-000000000003", status="completed")
        entry = dict(thread=server.thread, previous=prior["id"], previous_status="completed",
                     turn=turn["id"], prompt_sha256=rt.sha(b"original input"), response=rt.sha(b"original output"))
        user = dict(type="userMessage", content=[dict(type="text", text="original input")])
        final = dict(type="agentMessage", phase="final_answer", text="original output")
        for items, valid in (([user, final], True), ([user], False), ([user, final, final], False),
                             ([user | {"content": [{"type": "text", "text": "changed"}]}, final], False),
                             ([user, final | {"text": "changed"}], False)):
            replies = [dict(data=[turn, prior]), dict(data=[dict(turn, items=items)])]
            with self.subTest(items=items), patch.object(server, "call", side_effect=replies) as rpc:
                if valid:
                    server.verify_completed_turn(entry)
                else:
                    with self.assertRaises(rt.AttemptError):
                        server.verify_completed_turn(entry)
                self.assertEqual([call.args[0] for call in rpc.call_args_list], ["thread/turns/list"] * 2)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--seed"]:
        generate(Path(sys.argv[2]), Path(sys.argv[3]), dependency="--dependency" in sys.argv[4:],
                 approved="--approved" in sys.argv[4:], amendments="--amendments" in sys.argv[4:])
    elif sys.argv[1:2] == ["--original-read"]:
        baseline_timeout(Path(sys.argv[2]))
    else:
        unittest.main()
