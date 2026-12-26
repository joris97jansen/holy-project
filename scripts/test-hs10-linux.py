#!/usr/bin/env python3
"""HS10 policy, process contention, and optional delegated cgroup v2 checks."""
import argparse
from base64 import b64decode
from contextlib import contextmanager
import hashlib
import importlib.util
from io import BytesIO
import multiprocessing
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import hs5_runtime as rt


SPEC = importlib.util.spec_from_file_location("hs5", Path(__file__).with_name("holy-hs5.py"))
hs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hs)
NATIVE_ROOT = None


def observation(slot=0, *, available=5000, hard=2816, current=256):
    row = dict(current=current * rt.MIB, anon=128 * rt.MIB, high=2304 * rt.MIB,
               hard=hard * rt.MIB, clean_cache=64 * rt.MIB, pressure=0, events={})
    return dict(available=available * rt.MIB, total=8192 * rt.MIB, sampled=time.monotonic(),
                groups={"shared": row, f"worker-{slot}": dict(row, current=128 * rt.MIB)})


class FixtureDispatcher(hs.Host):
    def __init__(self, slot, peak):
        self.slot, self.scope = slot, None
        self.config = dict(poll_seconds=60, workload_memory_mib=dict(agent=peak))

    def resource_identity(self):
        return dict(boot="fixture", pid=os.getpid(), start="running", scope=f"worker-{self.slot}")

    def process_start(self, pid):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return None
        return "running"

    def resource_sample(self):
        return observation(self.slot)

    def require_idle(self):
        pass

    def health(self):
        pass


def compete(path, slot, peak, release, outcomes, barrier=None, current=256):
    with patch.multiple(hs, STATE=Path(path), AUTHORITY_UID=os.getuid()):
        host = FixtureDispatcher(slot, peak)
        host.resource_sample = lambda: observation(slot, current=current)
        if barrier is not None:
            barrier.wait(timeout=10)
        try:
            with host.workload("independent test turn", "agent"):
                outcomes.put((slot, "admitted"))
                if release is not None and not release.wait(10):
                    raise TimeoutError("Parent failed to release the held lease")
        except rt.ResourceWait as wait:
            outcomes.put((slot, wait.details["code"]))


def poll_metadata(path, slot, release, outcomes, barrier):
    with patch.multiple(hs, STATE=Path(path), AUTHORITY_UID=os.getuid()):
        host = FixtureDispatcher(slot, 1000)
        host.resource_sample = lambda: observation(slot, current=2720)
        host.health = lambda: None
        host.config["backlog"] = 2
        state = dict(paused=False, manual=None, hold=None, attempts={}, queue={},
                     approvals={"1": {"workflow": hs.workflow.AUTONOMOUS}})

        @contextmanager
        def transaction(**_):
            yield state

        def pages(_):
            claim_path = Path(path) / ".admission"
            claims = hs.json.loads(claim_path.read_bytes())["claims"]
            outcomes.put((slot, "claimed" if str(os.getpid()) in claims else "unclaimed"))
            if not release.wait(10):
                raise TimeoutError("Parent failed to release metadata fixture")
            return ()

        host.ledger = SimpleNamespace(transaction=transaction)
        host.github = SimpleNamespace(pages=pages)
        barrier.wait(10)
        try:
            host.poll()
        except rt.ResourceWait as wait:
            outcomes.put((slot, wait.details["code"]))
        else:
            wait = state.get("coordination_wait") or state.get("resource_waits", {}).get("1")
            if wait:
                outcomes.put((slot, wait["code"]))


def bounded_publication_fixture():
    work = Path.cwd()
    identity = {}
    if os.getuid() == 0:
        identity = dict(uid=65534, gid=65534)
        for path in (work, *work.rglob("*")):
            os.chown(path, identity["uid"], identity["gid"])
    runner = rt.Runner(os.environ.copy(), **identity)
    runner.bounded = True
    _, base = rt.git(runner, work, "rev-parse", "HEAD^{tree}")
    base = base.decode().strip()
    dispatcher = SimpleNamespace(worker=runner, verify_workspace=lambda _: None)
    snapshot = hs.Host._snapshot(dispatcher, dict(workspace=work, base="HEAD", approved={}), False,
                                 60, lambda: None)
    candidate = snapshot["source_tree"]
    assert snapshot["index_tree"] == candidate
    record = dict(workspace=work, base_tree=base, started=1, approved={"slug": "fixture"}, issue=1)
    calls = []

    @contextmanager
    def admitted(operation, category):
        calls.append((operation, category))
        yield  # The parent attaches the controlled process and its Git children to the capped cgroup.

    api = hs.GitHub({"repository": "example/fixture"}, token="fixture", admission=admitted)
    commit = "1" * 40

    class Response(BytesIO):
        headers = {}

    def simulate(request, **_):
        path = request.full_url.split("/repos/example/fixture", 1)[-1]
        if path == "/git/blobs":
            body = hs.json.loads(request.data)
            blob = b64decode(body["content"])
            return Response(rt.json_bytes({"sha": hashlib.sha1(f"blob {len(blob)}\0".encode() + blob).hexdigest()}))
        if path == "/git/trees":
            assert len(hs.json.loads(request.data)["tree"]) == rt.BOUNDED_LIST // 256 - 1
            return Response(rt.json_bytes({"sha": candidate}))
        if path == "/git/commits":
            assert hs.json.loads(request.data)["tree"] == candidate
            return Response(rt.json_bytes({"sha": commit}))
        if path.startswith("/git/commits/"):
            return Response(rt.json_bytes({"sha": commit, "tree": {"sha": candidate}, "parents": []}))
        if path.startswith("/large"):
            return Response(b'{"body":"' + b"x" * (2 * rt.MIB) + b'"}')
        return Response(rt.json_bytes([{"id": 1, "user": {"login": "fixture"}, "body": "x" * 170000}]))

    api.client.open = simulate
    assert hs.publication.create_commit(SimpleNamespace(worker=runner), api, record, {"source_tree": candidate}, [],
                                        {"author": "Fixture", "email": "fixture@example.invalid"}) == commit
    assert len(api.get("/large")[0]["body"]) == 2 * rt.MIB
    assert ("decode large GitHub response", "bounded") in calls
    report = {"conclusion": "success"}
    hs.publication.discussion(api, {"number": 1}, report, rt.BOUNDED_LIST)
    data = rt.json_bytes(report)
    receipt = work / "receipt.json"
    hs.atomic(receipt, data)
    with patch.object(hs, "AUTHORITY_UID", os.getuid()):
        assert hs.read_report(work, {"file": receipt.name, "sha256": rt.sha(data)}) == report

    (work / "oversized").write_bytes(b"x" * (rt.BOUNDED_BLOB + 1))
    rt.git(runner, work, "add", "oversized")
    too_large = rt.git(runner, work, "write-tree")[1].decode().strip()
    try:
        hs.publication.create_commit(SimpleNamespace(worker=runner), api, record, {"source_tree": too_large}, [],
                                     {"author": "Fixture", "email": "fixture@example.invalid"})
    except rt.BoundedLimit:
        return
    raise AssertionError("Oversized upload did not reach the intensive admission boundary")


class ResourcePolicyTests(unittest.TestCase):
    def test_a1_independent_growth_reduces_headroom_for_outstanding_claim(self):
        ctx = multiprocessing.get_context("fork")
        with tempfile.TemporaryDirectory() as path:
            release, outcomes = ctx.Event(), ctx.Queue()
            first = ctx.Process(target=compete, args=(path, 0, 1000, release, outcomes))
            second = ctx.Process(target=compete, args=(path, 1, 1000, None, outcomes, None, 1216))
            first.start()
            try:
                self.assertEqual(outcomes.get(timeout=10), (0, "admitted"))
                second.start()
                self.assertEqual(outcomes.get(timeout=10), (1, "reserved"))
            finally:
                release.set()
                for worker in (first, second):
                    if worker.pid is not None:
                        worker.join(10)
                        if worker.is_alive():
                            worker.kill()
                            worker.join()

    def test_a2_dispatcher_metadata_holds_a_claim_through_the_read(self):
        ctx = multiprocessing.get_context("fork")
        with tempfile.TemporaryDirectory() as path:
            release, outcomes, barrier = ctx.Event(), ctx.Queue(), ctx.Barrier(2)
            workers = [ctx.Process(target=poll_metadata, args=(path, slot, release, outcomes, barrier))
                       for slot in (0, 1)]
            for worker in workers:
                worker.start()
            try:
                self.assertEqual(sorted(outcomes.get(timeout=10)[1] for _ in workers), ["claimed", "reserved"])
            finally:
                release.set()
                for worker in workers:
                    worker.join(10)
                    if worker.is_alive():
                        worker.kill()
                        worker.join()

    def decision(self, category, sample, profiles=None, remaining=None, **options):
        return rt.memory_decision(sample, category, "fixture operation", 3072 * rt.MIB,
                                  profiles or {}, remaining or {}, **options)

    def reason(self, code, category, sample, **options):
        with self.assertRaises(rt.ResourceWait) as failure:
            self.decision(category, sample, **options)
        self.assertEqual(failure.exception.details["code"], code)
        return failure.exception.details

    def test_reference_limits_admit_unprofiled_work_and_identify_impossible_profiles(self):
        for category in sorted(rt.WORKLOAD_CLASSES):
            with self.subTest(category=category):
                sample = observation()
                demand, unknown = self.decision(category, sample)
                self.assertTrue(unknown)
                self.assertEqual(demand // rt.MIB, 2048)
                impossible = self.reason("configuration", category, sample, profiles={category: 2816})
                self.assertFalse(impossible["automatic"])
                self.assertEqual(impossible["observation"]["hard_capacity_mib"], 2816)
                self.reason("host_memory", category, observation(available=3000))
        self.assertEqual(self.decision("bounded", observation(available=3000))[0], rt.BOUNDED_PUBLICATION)

    def test_pressure_invalid_samples_and_raw_cache_headroom(self):
        self.reason("pressure", "agent", observation(), pressure=True)
        stale = observation()
        stale["sampled"] -= 10
        self.reason("observation", "bounded", stale)
        self.reason("observation", "agent", None)
        sample = observation(current=2500)
        sample["groups"]["shared"]["clean_cache"] = 1024 * rt.MIB
        self.reason("headroom", "bounded", sample)
        for invalid in ({"agent": -1}, {"agent": True}, {"git": "800"}, {"model": 800}, [], {"agent": 63}):
            with self.subTest(profile=invalid), self.assertRaises(ValueError):
                rt.workload_profiles(invalid)

    def test_shared_and_host_commitments_are_independent(self):
        sample = observation()
        self.reason("reserved", "agent", sample, profiles={"agent": 1400},
                    remaining={"shared": 1400 * rt.MIB, None: 1400 * rt.MIB})
        self.reason("reserved", "agent", sample, profiles={"agent": 1400}, remaining={None: 4000 * rt.MIB})
        demand, unknown = self.decision("agent", sample, {"agent": 1000}, {"shared": 1000 * rt.MIB})
        self.assertEqual(demand, 1000 * rt.MIB)
        self.assertFalse(unknown)

    def test_credit_tracks_only_stable_supervised_anonymous_memory(self):
        dispatcher = FixtureDispatcher(1, 1000)
        claim = dict(owner={"scope": "worker-0"}, bytes=1000 * rt.MIB, coordination=64 * rt.MIB,
                     scopes=["shared", "parent", "worker-0"], charge=[1, 2, [[1, "start"]], 0, 0, 0])
        for materialized, child, changed, expected in (
                (0, 0, False, 1064),
                (600, 600, False, 464),
                (1000, 1000, False, 64),
                (1000, 0, False, 1064),
                (1000, 1000, True, 1064),
                (0, 0, False, 1064)):  # A child which already released its memory leaves the claim intact.
            with self.subTest(materialized=materialized, child=child, changed=changed):
                sample = [1, 2, [[1, "start"], [2, "child"]], materialized * rt.MIB, 0, child * rt.MIB]
                dispatcher.claim_charge = lambda _: sample if not changed else sample[:3] + [0, 0, 0]
                outstanding = dispatcher.outstanding_claims({"test": claim}, {"test": sample},
                                                            ["shared", "parent", "worker-1"])
                self.assertEqual(outstanding, {scope: expected * rt.MIB for scope in (None, "parent", "shared")})
        sample = observation(current=1216)
        self.reason("reserved", "agent", sample, profiles={"agent": 1000}, remaining=outstanding)
        sample["groups"]["parent"] = dict(sample["groups"]["shared"], current=1700 * rt.MIB)
        peer = {None: 464 * rt.MIB, "shared": 464 * rt.MIB, "parent": 464 * rt.MIB}
        self.reason("reserved", "agent", sample, profiles={"agent": 1000}, remaining=peer)
        del sample["groups"]["parent"]
        self.assertEqual(self.decision("agent", sample, {"agent": 1000}, peer)[0], 1000 * rt.MIB)
        sample["groups"]["worker-0"]["current"] = 1800 * rt.MIB
        self.reason("headroom", "agent", sample, profiles={"agent": 1000}, remaining=peer)

    def test_peer_metadata_cannot_spend_intensive_coordination_headroom(self):
        ctx = multiprocessing.get_context("fork")
        with tempfile.TemporaryDirectory() as path, patch.multiple(hs, STATE=Path(path), AUTHORITY_UID=os.getuid()):
            release, outcomes = ctx.Event(), ctx.Queue()
            first = ctx.Process(target=compete, args=(path, 0, 1000, release, outcomes))
            first.start()
            try:
                self.assertEqual(outcomes.get(timeout=10), (0, "admitted"))
                second = FixtureDispatcher(1, 1000)
                second.resource_sample = lambda: observation(1, current=1752)
                with self.assertRaises(rt.ResourceWait) as denial, second.workload("read metadata", "metadata"):
                    self.fail("Peer spent the holder's coordination allowance")
                self.assertEqual(denial.exception.details["code"], "reserved")
            finally:
                release.set()
                first.join(10)
                if first.is_alive():
                    first.kill()
                    first.join()

    def test_metadata_cannot_authorize_bounded_or_intensive_git(self):
        with tempfile.TemporaryDirectory() as path, patch.multiple(hs, STATE=Path(path), AUTHORITY_UID=os.getuid()):
            host = FixtureDispatcher(0, 1000)
            host.worker = SimpleNamespace(bounded=False)
            host.resource_sample = lambda: observation(current=2200, available=3000)
            with host.workload("small observation", "metadata"):
                with self.assertRaises(rt.ResourceWait) as denial:
                    host.bounded_operation("reconstruct source", lambda: self.fail("Bounded phase ran"))
                self.assertEqual(denial.exception.details["category"], "bounded")
                with self.assertRaises(rt.ResourceWait) as denial, host.workload("fetch", "git"):
                    self.fail("Intensive phase ran")
                self.assertEqual(denial.exception.details["code"], "host_memory")

    def test_bounded_overflow_cannot_start_intensive_git_under_the_host_floor(self):
        with tempfile.TemporaryDirectory() as path, patch.multiple(hs, STATE=Path(path), AUTHORITY_UID=os.getuid()):
            host = FixtureDispatcher(0, 1000)
            host.worker = SimpleNamespace(bounded=False)
            available = 3000
            host.resource_sample = lambda: observation(available=available)
            seen = []

            def reconstruct():
                seen.append(host._workload)
                if host.worker.bounded:
                    raise rt.BoundedLimit("Source exceeds bounded reconstruction")
                return "verified"

            with self.assertRaises(rt.ResourceWait) as denial:
                host.bounded_operation("reconstruct source", reconstruct)
            self.assertEqual((denial.exception.details["category"], denial.exception.details["code"]),
                             ("git", "host_memory"))
            self.assertEqual(seen, ["bounded"])
            available = 5000
            self.assertEqual(host.bounded_operation("reconstruct source", reconstruct), "verified")
            self.assertEqual(seen, ["bounded", "bounded", "git"])

    def test_idle_service_restart_reconciles_its_own_orphaned_claim(self):
        with tempfile.TemporaryDirectory() as path, patch.multiple(hs, STATE=Path(path), AUTHORITY_UID=os.getuid()):
            dispatcher = FixtureDispatcher(0, 1000)
            dispatcher.scope = Path(path) / "worker-0"
            dispatcher.members = lambda: ()
            current = dispatcher.resource_identity()
            orphan = dict(current, start="previous")
            with dispatcher.resource_state(current["boot"], "fixture", "agent") as state:
                state["claims"]["old"] = dict(owner=orphan)
            dispatcher.reconcile_startup_claims()
            with dispatcher.resource_state(current["boot"], "fixture", "agent") as state:
                self.assertEqual(state["claims"], {})

    def test_multiprocess_contention_and_next_admission_opportunity(self):
        ctx = multiprocessing.get_context("fork")
        for peak in (1000, 1400):
            with self.subTest(peak=peak), tempfile.TemporaryDirectory() as directory:
                release, outcomes, barrier = ctx.Event(), ctx.Queue(), ctx.Barrier(2)
                workers = [ctx.Process(target=compete, args=(directory, slot, peak, release, outcomes, barrier))
                           for slot in (0, 1)]
                for worker in workers:
                    worker.start()
                try:
                    results = dict(outcomes.get(timeout=10) for _ in workers)
                finally:
                    release.set()
                    for worker in workers:
                        worker.join(10)
                        if worker.is_alive():
                            worker.kill()
                            worker.join()
                self.assertTrue(all(worker.exitcode == 0 for worker in workers))
                if peak == 1000:
                    self.assertEqual(sorted(results.values()), ["admitted", "admitted"])
                    continue
                self.assertEqual(sorted(results.values()), ["admitted", "reserved"])
                winner = next(slot for slot, result in results.items() if result == "admitted")
                compete(directory, winner, peak, None, outcomes)
                self.assertEqual(outcomes.get(timeout=10), (winner, "fairness"))
                compete(directory, 1 - winner, peak, None, outcomes)
                self.assertEqual(outcomes.get(timeout=10), (1 - winner, "admitted"))
                compete(directory, winner, peak, None, outcomes)
                self.assertEqual(outcomes.get(timeout=10), (winner, "admitted"))


class NativeCgroupTests(unittest.TestCase):
    def test_dead_dispatcher_claim_survives_only_while_cgroup_populated(self):
        if NATIVE_ROOT is None:
            self.skipTest("Pass an existing isolated delegated cgroup with --native-root")
        child = NATIVE_ROOT / f"holy-hs10-cleanup-{os.getpid()}"
        child.mkdir()
        controller = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
        member = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(20)"])
        host = hs.Host.__new__(hs.Host)
        owner = dict(pid=controller.pid, start=host.process_start(controller.pid), scope=str(child))
        try:
            controller.kill()
            controller.wait(10)
            self.assertFalse(host.claim_alive(owner, {"scope": "peer"}))
            (child / "cgroup.procs").write_text(str(member.pid))
            self.assertTrue(host.claim_alive(owner, {"scope": "peer"}))
            member.kill()
            member.wait(10)
            self.assertFalse(host.claim_alive(owner, {"scope": "peer"}))
        finally:
            for process in (controller, member):
                if process.poll() is None:
                    process.kill()
                    process.wait()
            child.rmdir()

    def test_nested_hard_limits_and_actual_exhaustion(self):
        if NATIVE_ROOT is None:
            self.skipTest("Pass an existing isolated delegated cgroup with --native-root")
        root = NATIVE_ROOT
        self.assertIn("memory", (root / "cgroup.subtree_control").read_text().split())
        parent = root / f"holy-hs10-{os.getpid()}"
        child = parent / "qualification"
        parent.mkdir()
        process = None
        try:
            (parent / "memory.max").write_text(str(56 * rt.MIB))
            (parent / "memory.high").write_text(str(40 * rt.MIB))
            (parent / "cgroup.subtree_control").write_text("+memory")
            child.mkdir()
            (child / "memory.max").write_text(str(48 * rt.MIB))
            sample = rt.memory_snapshot(child, root)
            self.assertEqual(sample["groups"][str(parent)]["high"], 40 * rt.MIB)
            self.assertEqual(sample["groups"][str(parent)]["hard"], 56 * rt.MIB)
            self.assertEqual(sample["groups"][str(child)]["hard"], 48 * rt.MIB)
            (parent / "memory.high").write_text("max")
            process = subprocess.Popen([sys.executable, "-c",
                "import mmap, sys; sys.stdin.read(1); data = mmap.mmap(-1, 96*1024*1024); "
                "data[::4096] = b'x' * (96*1024*1024//4096)"], stdin=subprocess.PIPE)
            (child / "cgroup.procs").write_text(str(process.pid))
            process.communicate(b"x", timeout=20)
            observed = rt.memory_snapshot(child, root)["groups"][str(child)]
            self.assertEqual(process.returncode, -9)
            self.assertGreaterEqual(observed["events"]["oom_kill"], 1)
        finally:
            if process and process.poll() is None:
                process.kill()
                process.wait()
            if child.exists():
                child.rmdir()
            parent.rmdir()

    def test_native_bound_for_large_local_source_snapshot(self):
        if NATIVE_ROOT is None:
            self.skipTest("Pass an existing isolated delegated cgroup with --native-root")
        child = NATIVE_ROOT / f"holy-hs10-source-{os.getpid()}"
        child.mkdir()
        process = None
        try:
            (child / "memory.max").write_text(str(rt.BOUNDED_PUBLICATION))
            with tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
                           GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                           GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
                           HOLY_HS5_BOUNDED="1", PYTHONPATH=str(Path(__file__).resolve().parent))
                for index in range(16):
                    (work / f"candidate-{index}").write_bytes(bytes([index]) * rt.BOUNDED_BLOB)
                for index in range(rt.BOUNDED_LIST // 256 - 16):
                    (work / f"empty-{index}").touch()
                for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "Synthetic source"]):
                    subprocess.run(["git", *args], cwd=work, env=env, check=True)
                program = ("import sys; from pathlib import Path; from hs5_runtime import source_snapshot; "
                           "sys.stdin.read(1); result=source_snapshot(Path.cwd(), 'HEAD', []); "
                           "assert result['source_tree'] == result['index_tree']")
                process = subprocess.Popen(["/usr/bin/prlimit", f"--as={rt.BOUNDED_PROCESS}",
                                            "--", sys.executable, "-B", "-c", program],
                                           cwd=work, stdin=subprocess.PIPE, env=env)
                (child / "cgroup.procs").write_text(str(process.pid))
                process.communicate(b"x", timeout=60)
                self.assertEqual(process.returncode, 0)
                peak = int((child / "memory.peak").read_text())
                self.assertGreater(peak, 0)
                self.assertLess(peak, rt.BOUNDED_PUBLICATION)
                print(f"Bounded synthetic source snapshot cgroup peak: {peak / rt.MIB:.2f} MiB", flush=True)
        finally:
            if process and process.poll() is None:
                process.kill()
                process.wait()
            child.rmdir()

    def test_native_bounded_publication_coordinator_and_git_aggregate(self):
        if NATIVE_ROOT is None:
            self.skipTest("Pass an existing isolated delegated cgroup with --native-root")
        child = NATIVE_ROOT / f"holy-hs10-publication-{os.getpid()}"
        child.mkdir()
        try:
            (child / "memory.max").write_text(str(rt.BOUNDED_PUBLICATION))
            with tempfile.TemporaryDirectory() as directory:
                work = Path(directory)
                env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1",
                           GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
                           GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
                           HOLY_HS5_BOUNDED="1")
                base_paths = rt.BOUNDED_LIST // 256 - 17
                for index in range(base_paths):
                    (work / f"base-{index}").touch()
                for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "Synthetic base"]):
                    subprocess.run(["git", *args], cwd=work, env=env, check=True)
                for index in range(base_paths):
                    (work / f"base-{index}").unlink()
                for index in range(16):
                    (work / f"candidate-{index}").write_bytes(bytes([index]) * rt.BOUNDED_BLOB)
                subprocess.run(["git", "add", "-A"], cwd=work, env=env, check=True)
                with subprocess.Popen([sys.executable, "-B", str(Path(__file__).resolve()), "--envelope-fixture"],
                                      cwd=work, stdin=subprocess.PIPE, env=env) as process:
                    try:
                        (child / "cgroup.procs").write_text(str(process.pid))
                        process.communicate(b"x", timeout=120)
                    finally:
                        if process.poll() is None:
                            process.kill()
                    self.assertEqual(process.returncode, 0)
                peak = int((child / "memory.peak").read_text())
                self.assertGreater(peak, 0)
                self.assertLess(peak, rt.BOUNDED_PUBLICATION)
                print(f"Bounded publication fixture coordinator + Git peak: {peak / rt.MIB:.2f} MiB", flush=True)
        finally:
            child.rmdir()


if __name__ == "__main__":
    if sys.argv[1:] == ["--envelope-fixture"]:
        sys.stdin.buffer.read(1)
        bounded_publication_fixture()
        sys.exit(0)
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--native-root", type=Path)
    options, other = parser.parse_known_args()
    NATIVE_ROOT = options.native_root
    unittest.main(argv=[sys.argv[0], *other])
